use std::error::Error as _;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::ptr;
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, sleep};
use std::time::{Duration, Instant};

use windows_service::service::{
    PowerEventParam, ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl,
    ServiceExitCode, Service, ServiceInfo, ServiceStartType, ServiceState, ServiceStatus,
    ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};
use windows_sys::Win32::Foundation::{ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfigW, SERVICE_AUTO_START, SERVICE_BOOT_START, SERVICE_DEMAND_START,
    SERVICE_DISABLED, SERVICE_NO_CHANGE, SERVICE_START_TYPE, SERVICE_SYSTEM_START,
};

use serde::{Deserialize, Serialize};

use crate::acl;
use crate::config::{self, Config, CustomServer};
use crate::ipc::{self, Client, Reply, Request};
use crate::network_watch::{self, NetworkWatcher};
use crate::policy::{PolicySource, PolicyState};
use crate::registry::{self, Root};
use crate::servers::{self, Protocol};
use crate::sync::{self, Candidate, Command, Control, Status, SyncConfig};

pub const SERVICE_NAME: &str = "nts-client";
const DISPLAY_NAME: &str = "NTS Client";
const DESCRIPTION: &str = "Keeps the system clock in sync using NTS-authenticated NTP.";
const ACCOUNT: &str = r"NT AUTHORITY\LocalService";
const W32TIME: &str = "W32Time";
/// The service behind Windows' "Set time zone automatically"
const TZ_AUTO_UPDATE: &str = "tzautoupdate";
/// Log is moved to `sync.log.old` past this size
const MAX_LOG_BYTES: u64 = 1024 * 1024;
/// Administratively protected (HKLM) immutable record of Windows Time before our takeover
const SNAPSHOT_KEY: &str = r"SOFTWARE\nts-client";
const SNAPSHOT_VALUE: &str = "W32TimeSnapshot";

define_windows_service!(ffi_service_main, service_main);

/// Registers the service
pub fn install() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    if let Some(profile) = std::env::var_os("USERPROFILE") {
        let exe_lower = exe.to_string_lossy().to_lowercase();
        let profile_lower = profile.to_string_lossy().to_lowercase();
        if exe_lower.starts_with(&format!("{profile_lower}\\")) {
            return Err(format!(
                "{} is inside your user folder, which the service account (LOCAL SERVICE) \
                 can't read. Copy nts-client.exe to e.g. C:\\Program Files\\nts-client\\ \
                 and run --install from there",
                exe.display()
            ));
        }
    }
    // Protect policy/CA files and the directory holding them on new installs
    // and upgrades, including pre-created directories/files.
    acl::harden_data_dir(&config::data_dir())?;

    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(|e| {
        format!(
            "could not open the service manager (run elevated): {}",
            describe(e)
        )
    })?;
    let info = ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: DISPLAY_NAME.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe,
        launch_arguments: vec![OsString::from("--service")],
        dependencies: vec![],
        account_name: Some(ACCOUNT.into()),
        account_password: None,
    };
    let access = ServiceAccess::CHANGE_CONFIG | ServiceAccess::DELETE;
    let (service, existed) = match manager.create_service(&info, access) {
        Ok(s) => (s, false),
        // Installing over an older version: point the existing one at this exe
        Err(windows_service::Error::Winapi(e))
            if e.raw_os_error() == Some(ERROR_SERVICE_EXISTS as i32) =>
        {
            let s = manager
                .open_service(SERVICE_NAME, ServiceAccess::CHANGE_CONFIG)
                .map_err(|e| format!("could not open the service: {}", describe(e)))?;
            s.change_config(&info)
                .map_err(|e| format!("could not update the service: {}", describe(e)))?;
            (s, true)
        }
        Err(e) => return Err(format!("could not create the service: {}", describe(e))),
    };
    // A failed fresh install must not leave an auto-start service without
    // a snapshot: a retry would mistake it for a legacy install.
    let setup = service
        .set_description(DESCRIPTION)
        .map_err(describe)
        .and_then(|()| ensure_snapshot(&manager, existed));
    if let Err(e) = setup {
        if !existed && let Err(remove_err) = service.delete() {
            return Err(format!(
                "{e}; could not remove the new service: {}",
                describe(remove_err)
            ));
        }
        return Err(e);
    }
    Ok(())
}

/// Stops the service and waits, e.g. so an installer can replace the exe. Fine if it isn't installed.
pub fn stop() -> Result<(), String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("could not open the service manager: {}", describe(e)))?;
    let service = match manager
        .open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP)
    {
        Ok(s) => s,
        Err(windows_service::Error::Winapi(e))
            if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) =>
        {
            return Ok(());
        }
        Err(e) => return Err(format!("could not open the service (run elevated): {}", describe(e))),
    };
    if state_of(&service)? != ServiceState::Stopped {
        service.stop().map_err(describe)?;
        wait_for(&service, ServiceState::Stopped, Duration::from_secs(40))?;
    }
    Ok(())
}

/// Stops the service if it's running then removes it, restoring Windows Time
/// to the state saved before the first takeover when it is still safe to do so
pub fn uninstall() -> Result<(), String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("could not open the service manager: {}", describe(e)))?;
    let snapshot = match manager.open_service(
        SERVICE_NAME,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
    ) {
        Ok(service) => {
            // Only an installed service is evidence of a legacy takeover.
            // Keep the marker for a retry if restoration fails after deletion.
            let snapshot = ensure_snapshot(&manager, true);
            if state_of(&service)? != ServiceState::Stopped {
                service.stop().map_err(describe)?;
                // A burst in progress can take ~20 s to notice the stop
                wait_for(&service, ServiceState::Stopped, Duration::from_secs(40))?;
            }
            service.delete().map_err(describe)?;
            Some(snapshot.map_err(|e| format!("removed the service, but {e}"))?)
        }
        Err(windows_service::Error::Winapi(e))
            if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) => load_snapshot()?,
        Err(e) => {
            return Err(format!(
                "could not open the service (run elevated): {}",
                describe(e)
            ));
        }
    };
    let current = if snapshot.is_some() {
        query_w32time(&manager).map_err(|e| format!("removed the service, but {e}"))?
    } else {
        None
    };
    let decision = uninstall_decision(snapshot.as_ref(), current);
    let outcome = match &decision {
        UninstallAction::Nothing => Ok(()),
        UninstallAction::LegacyManual => restore_w32time_legacy(&manager),
        UninstallAction::Restore {
            start_type,
            start,
            stop,
        } => apply_w32time_restore(&manager, *start_type, *start, *stop),
        UninstallAction::Conflict(msg) => Err(msg.clone()),
    };
    // A conflict is deliberate: the external state wins and a stale snapshot
    // must not affect a later install. On a real restore failure keep the
    // snapshot so a retry still knows the original state.
    let clear_snapshot = outcome.is_ok() || matches!(&decision, UninstallAction::Conflict(_));
    if clear_snapshot
        && snapshot.is_some()
        && let Err(e) = delete_snapshot()
        && outcome.is_ok()
    {
        return Err(format!(
            "removed the service, but could not clear the Windows Time snapshot: {e}"
        ));
    }
    outcome.map_err(|e| format!("removed the service, but {e}"))
}

/// Stops and disables Windows Time, then starts the service. Records Windows
/// Time's actual state first; rolls the takeover back if starting fails.
pub fn start() -> Result<(), String> {
    // Refuse before touching Windows Time or the service if the administrator
    // policy is malformed/unreadable. The service checks again on startup.
    if let PolicyState::Invalid(reason) = PolicyState::load(&config::data_dir()) {
        return Err(format!(
            "{} is invalid: {reason}; refusing to start the service",
            crate::policy::policy_path().display()
        ));
    }
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("could not open the service manager: {}", describe(e)))?;
    let service = manager
        .open_service(
            SERVICE_NAME,
            ServiceAccess::QUERY_STATUS | ServiceAccess::START | ServiceAccess::STOP,
        )
        .map_err(|e| format!("could not open the service (run elevated): {}", describe(e)))?;

    // A service without a snapshot predates snapshot support: record a legacy
    // marker instead of claiming its current (already disabled) Windows Time
    // state is the original one.
    let snapshot = ensure_snapshot(&manager, true)?;
    // On a retry an administrator may have changed Windows Time since install.
    let pre_start = query_w32time(&manager)?;

    let mut started_here = false;
    let result = (|| -> Result<(), String> {
        disable_w32time(&manager)?;
        if state_of(&service)? != ServiceState::Running {
            service
                .start::<&str>(&[])
                .map_err(|e| format!("could not start the service: {}", describe(e)))?;
            started_here = true;
            wait_for(&service, ServiceState::Running, Duration::from_secs(30))?;
        }
        Ok(())
    })();

    if let Err(e) = result {
        let stopped = stop_nts_service(&service, started_here);
        return Err(failed_start_error(e, stopped, || {
            let rollback = rollback_snapshot(snapshot, pre_start);
            restore_after_failed_start(&manager, &rollback)
        }));
    }
    Ok(())
}

fn failed_start_error(
    error: String,
    stopped: Result<(), String>,
    restore: impl FnOnce() -> Result<(), String>,
) -> String {
    if let Err(e) = stopped {
        return format!(
            "{error} [could not confirm NTS Client stopped: {e}; Windows Time was not restored]"
        );
    }
    match restore() {
        Ok(()) => format!("{error} [Windows Time was restored]"),
        Err(e) => format!("{error} [could not restore Windows Time: {e}]"),
    }
}

pub fn query() -> Result<Option<ServiceState>, String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(describe)?;
    match manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) {
        Ok(service) => state_of(&service).map(Some),
        Err(windows_service::Error::Winapi(e))
            if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) =>
        {
            Ok(None)
        }
        Err(e) => Err(describe(e)),
    }
}

/// Opens Windows Time; `Ok(None)` if this Windows doesn't have it
fn open_w32time(manager: &ServiceManager, access: ServiceAccess) -> Result<Option<Service>, String> {
    match manager.open_service(W32TIME, access) {
        Ok(s) => Ok(Some(s)),
        Err(windows_service::Error::Winapi(e))
            if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) =>
        {
            Ok(None)
        }
        Err(e) => Err(format!("could not open Windows Time (run elevated): {}", describe(e))),
    }
}

/// Windows Time's start type in a form that is independent of the SCM API
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum W32StartType {
    Boot,
    System,
    Auto,
    Demand,
    Disabled,
}

impl W32StartType {
    fn from_service(start_type: ServiceStartType) -> Self {
        match start_type {
            ServiceStartType::BootStart => Self::Boot,
            ServiceStartType::SystemStart => Self::System,
            ServiceStartType::AutoStart => Self::Auto,
            ServiceStartType::OnDemand => Self::Demand,
            ServiceStartType::Disabled => Self::Disabled,
        }
    }

    fn to_raw(self) -> SERVICE_START_TYPE {
        match self {
            Self::Boot => SERVICE_BOOT_START,
            Self::System => SERVICE_SYSTEM_START,
            Self::Auto => SERVICE_AUTO_START,
            Self::Demand => SERVICE_DEMAND_START,
            Self::Disabled => SERVICE_DISABLED,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Boot => "boot",
            Self::System => "system",
            Self::Auto => "automatic",
            Self::Demand => "manual",
            Self::Disabled => "disabled",
        }
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Record of Windows Time before NTS Client first took over. Stored once in
/// HKLM and never overwritten by later starts or installs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct W32TimeSnapshot {
    version: u32,
    /// Installed by a version without snapshots; the original state is unknown.
    #[serde(default, skip_serializing_if = "is_false")]
    legacy: bool,
    /// `None` means Windows Time was not installed at capture time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    start_type: Option<W32StartType>,
    #[serde(default, skip_serializing_if = "is_false")]
    running: bool,
}

impl W32TimeSnapshot {
    const VERSION: u32 = 1;

    fn capture(current: Option<(W32StartType, bool)>) -> Self {
        match current {
            Some((start_type, running)) => Self {
                version: Self::VERSION,
                legacy: false,
                start_type: Some(start_type),
                running,
            },
            None => Self {
                version: Self::VERSION,
                legacy: false,
                start_type: None,
                running: false,
            },
        }
    }

    fn legacy() -> Self {
        Self {
            version: Self::VERSION,
            legacy: true,
            start_type: None,
            running: false,
        }
    }

    fn encode(&self) -> String {
        serde_json::to_string(self).expect("snapshot serialization cannot fail")
    }

    fn decode(raw: &str) -> Result<Self, String> {
        let snapshot: Self = serde_json::from_str(raw).map_err(|e| e.to_string())?;
        if snapshot.version != Self::VERSION {
            return Err(format!("unsupported snapshot version {}", snapshot.version));
        }
        if snapshot.legacy && (snapshot.start_type.is_some() || snapshot.running) {
            return Err("legacy snapshot must not claim a captured state".into());
        }
        if snapshot.start_type.is_none() && snapshot.running {
            return Err("snapshot has a running state without a start type".into());
        }
        Ok(snapshot)
    }
}

/// Decide whether to keep the stored snapshot or record a new one. Only a
/// first takeover writes; repeated starts/installs keep the original unchanged.
fn snapshot_decision(
    stored: Option<W32TimeSnapshot>,
    service_existed: bool,
    current: Option<(W32StartType, bool)>,
) -> (W32TimeSnapshot, bool) {
    match stored {
        Some(snapshot) => (snapshot, false),
        // Service without a snapshot: legacy install, original state unknown.
        None if service_existed => (W32TimeSnapshot::legacy(), true),
        None => (W32TimeSnapshot::capture(current), true),
    }
}

fn rollback_snapshot(
    saved: W32TimeSnapshot,
    before: Option<(W32StartType, bool)>,
) -> W32TimeSnapshot {
    // After --stop for an upgrade, undo the original takeover. Otherwise
    // undo only what this attempt changed, not an administrator's changes.
    if !saved.legacy && before == Some((W32StartType::Disabled, false)) {
        saved
    } else {
        W32TimeSnapshot::capture(before)
    }
}

fn desired_state(snapshot: &W32TimeSnapshot) -> Option<(W32StartType, bool)> {
    snapshot
        .start_type
        .map(|start_type| (start_type, snapshot.running))
}

/// What restoring Windows Time should do
#[derive(Debug, Clone, PartialEq, Eq)]
enum RestoreAction {
    None,
    Apply {
        start_type: W32StartType,
        start: bool,
        stop: bool,
    },
    Conflict(String),
}

/// Undo a failed start using the state captured before that transition
fn rollback_decision(
    snapshot: &W32TimeSnapshot,
    current: Option<(W32StartType, bool)>,
) -> RestoreAction {
    let Some((start_type, running)) = desired_state(snapshot) else {
        return RestoreAction::None;
    };
    let Some((cur_type, cur_running)) = current else {
        return RestoreAction::Conflict(
            "Windows Time service is missing; cannot restore its previous state".into(),
        );
    };
    if cur_type == start_type && cur_running == running {
        RestoreAction::None
    } else {
        RestoreAction::Apply {
            start_type,
            start: running && !cur_running,
            stop: !running && cur_running,
        }
    }
}

/// What uninstall should do with Windows Time
#[derive(Debug, Clone, PartialEq, Eq)]
enum UninstallAction {
    Nothing,
    /// An installed legacy service had no snapshot of the original state.
    LegacyManual,
    Restore {
        start_type: W32StartType,
        start: bool,
        stop: bool,
    },
    Conflict(String),
}

fn describe_w32(state: (W32StartType, bool)) -> String {
    format!(
        "{} ({})",
        state.0.label(),
        if state.1 { "running" } else { "stopped" }
    )
}

fn legacy_uninstall_decision(current: Option<(W32StartType, bool)>) -> UninstallAction {
    match current {
        Some((W32StartType::Disabled, _)) => UninstallAction::LegacyManual,
        _ => UninstallAction::Nothing,
    }
}

fn uninstall_decision(
    snapshot: Option<&W32TimeSnapshot>,
    current: Option<(W32StartType, bool)>,
) -> UninstallAction {
    let Some(snapshot) = snapshot else {
        return UninstallAction::Nothing;
    };
    if snapshot.legacy {
        return legacy_uninstall_decision(current);
    }
    let Some((orig_type, orig_running)) = desired_state(snapshot) else {
        // Windows Time was missing at capture; we never changed it.
        return UninstallAction::Nothing;
    };
    let Some((cur_type, cur_running)) = current else {
        return UninstallAction::Conflict(format!(
            "Windows Time was present when NTS Client took over ({}), but the service is missing now; not restoring it",
            describe_w32((orig_type, orig_running))
        ));
    };
    if cur_type == orig_type && cur_running == orig_running {
        return UninstallAction::Nothing;
    }
    // Our takeover always stops the service as well as disabling it.
    if cur_type == W32StartType::Disabled && !cur_running {
        return UninstallAction::Restore {
            start_type: orig_type,
            start: orig_running && !cur_running,
            stop: !orig_running && cur_running,
        };
    }
    // Anything else was changed outside NTS Client; never overwrite it.
    UninstallAction::Conflict(format!(
        "Windows Time was changed outside NTS Client (now {}, saved state was {}); left it unchanged",
        describe_w32((cur_type, cur_running)),
        describe_w32((orig_type, orig_running))
    ))
}

fn load_snapshot() -> Result<Option<W32TimeSnapshot>, String> {
    match registry::read_string(Root::LocalMachine, SNAPSHOT_KEY, SNAPSHOT_VALUE) {
        Ok(Some(raw)) => W32TimeSnapshot::decode(&raw)
            .map(Some)
            .map_err(|e| format!("stored Windows Time snapshot is invalid: {e}")),
        Ok(None) => Ok(None),
        Err(e) => Err(format!("could not read the Windows Time snapshot: {e}")),
    }
}

fn save_snapshot(snapshot: &W32TimeSnapshot) -> Result<(), String> {
    registry::set_string(
        Root::LocalMachine,
        SNAPSHOT_KEY,
        SNAPSHOT_VALUE,
        &snapshot.encode(),
    )
    .map_err(|e| format!("could not save the Windows Time snapshot: {e}"))
}

fn delete_snapshot() -> Result<(), String> {
    registry::delete_value(Root::LocalMachine, SNAPSHOT_KEY, SNAPSHOT_VALUE)
        .map_err(|e| format!("could not delete the Windows Time snapshot: {e}"))
}

fn query_w32time(manager: &ServiceManager) -> Result<Option<(W32StartType, bool)>, String> {
    let Some(w32time) = open_w32time(
        manager,
        ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG,
    )?
    else {
        return Ok(None);
    };
    let start_type =
        W32StartType::from_service(w32time.query_config().map_err(describe)?.start_type);
    let running = state_of(&w32time)? == ServiceState::Running;
    Ok(Some((start_type, running)))
}

fn ensure_snapshot(
    manager: &ServiceManager,
    service_existed: bool,
) -> Result<W32TimeSnapshot, String> {
    let stored = load_snapshot()?;
    if let Some(snapshot) = stored {
        return Ok(snapshot);
    }
    let current = query_w32time(manager)?;
    let (snapshot, write) = snapshot_decision(stored, service_existed, current);
    if write {
        save_snapshot(&snapshot)?;
    }
    Ok(snapshot)
}

fn apply_w32time_restore(
    manager: &ServiceManager,
    start_type: W32StartType,
    start: bool,
    stop: bool,
) -> Result<(), String> {
    let access = ServiceAccess::QUERY_STATUS
        | ServiceAccess::STOP
        | ServiceAccess::START
        | ServiceAccess::QUERY_CONFIG
        | ServiceAccess::CHANGE_CONFIG;
    let Some(w32time) = open_w32time(manager, access)? else {
        return Err("Windows Time service is missing".into());
    };
    let current =
        W32StartType::from_service(w32time.query_config().map_err(describe)?.start_type);
    // Disabled controls future starts; a service may already have been
    // running when disabled. In that case enable it only for StartService.
    let temporary = start && start_type == W32StartType::Disabled;
    let initial_type = if temporary {
        W32StartType::Demand
    } else {
        start_type
    };
    if current != initial_type {
        set_start_type(&w32time, initial_type.to_raw())
            .map_err(|e| format!("could not restore Windows Time start type: {e}"))?;
    }
    let result = restore_running_state(&w32time, start, stop);
    if temporary && let Err(e) = set_start_type(&w32time, SERVICE_DISABLED) {
        let failure = format!("could not return Windows Time to disabled: {e}");
        return Err(match result {
            Ok(()) => failure,
            Err(start_err) => format!("{start_err}; {failure}"),
        });
    }
    result
}

fn restore_running_state(w32time: &Service, start: bool, stop: bool) -> Result<(), String> {
    let state = state_of(w32time)?;
    if stop && state != ServiceState::Stopped {
        w32time
            .stop()
            .map_err(|e| format!("could not stop Windows Time: {}", describe(e)))?;
        wait_for(w32time, ServiceState::Stopped, Duration::from_secs(30))?;
    } else if start && state != ServiceState::Running {
        w32time
            .start::<&str>(&[])
            .map_err(|e| format!("could not start Windows Time: {}", describe(e)))?;
        wait_for(w32time, ServiceState::Running, Duration::from_secs(30))?;
    }
    Ok(())
}

fn restore_after_failed_start(
    manager: &ServiceManager,
    snapshot: &W32TimeSnapshot,
) -> Result<(), String> {
    let current = query_w32time(manager)?;
    match rollback_decision(snapshot, current) {
        RestoreAction::None => Ok(()),
        RestoreAction::Conflict(msg) => Err(msg),
        RestoreAction::Apply {
            start_type,
            start,
            stop,
        } => apply_w32time_restore(manager, start_type, start, stop),
    }
}

/// Legacy fallback (no snapshot): back to manual if we/old versions disabled it
fn restore_w32time_legacy(manager: &ServiceManager) -> Result<(), String> {
    let access = ServiceAccess::QUERY_CONFIG | ServiceAccess::CHANGE_CONFIG;
    let Some(w32time) = open_w32time(manager, access)? else {
        return Ok(());
    };
    if W32StartType::from_service(w32time.query_config().map_err(describe)?.start_type)
        == W32StartType::Disabled
    {
        set_start_type(&w32time, W32StartType::Demand.to_raw())
            .map_err(|e| format!("could not re-enable Windows Time: {e}"))?;
    }
    Ok(())
}

fn stop_nts_service(service: &Service, started_here: bool) -> Result<(), String> {
    match state_of(service)? {
        ServiceState::Stopped => return Ok(()),
        ServiceState::StopPending => {}
        // A concurrent start (or an already running service) isn't ours to stop.
        state if !started_here => return Err(format!("service is {state:?}")),
        _ => {
            service.stop().map_err(describe)?;
        }
    }
    wait_for(service, ServiceState::Stopped, Duration::from_secs(40))
}

/// Disabling, not just stopping, keeps it down: otherwise its domain-join
/// trigger, the weekly "SynchronizeTime" scheduled task, or "Sync now" in
/// Settings start it again and it fights the service over the clock
fn disable_w32time(manager: &ServiceManager) -> Result<(), String> {
    let access = ServiceAccess::QUERY_STATUS
        | ServiceAccess::STOP
        | ServiceAccess::QUERY_CONFIG
        | ServiceAccess::CHANGE_CONFIG;
    let Some(w32time) = open_w32time(manager, access)? else {
        return Ok(());
    };
    if W32StartType::from_service(w32time.query_config().map_err(describe)?.start_type)
        != W32StartType::Disabled
    {
        set_start_type(&w32time, SERVICE_DISABLED)
            .map_err(|e| format!("could not disable Windows Time: {e}"))?;
    }
    if state_of(&w32time)? != ServiceState::Stopped {
        w32time
            .stop()
            .map_err(|e| format!("could not stop Windows Time: {}", describe(e)))?;
        wait_for(&w32time, ServiceState::Stopped, Duration::from_secs(30))?;
    }
    Ok(())
}

/// Whether Windows Time is disabled (or absent). Read-only, works without admin rights.
pub fn w32time_disabled() -> Result<bool, String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(describe)?;
    match open_w32time(&manager, ServiceAccess::QUERY_CONFIG)? {
        None => Ok(true),
        Some(s) => Ok(s.query_config().map_err(describe)?.start_type == ServiceStartType::Disabled),
    }
}

/// Turns Windows' "Set time zone automatically" on or off
pub fn set_auto_time_zone(on: bool) -> Result<(), String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("could not open the service manager: {}", describe(e)))?;
    let access = ServiceAccess::QUERY_STATUS
        | ServiceAccess::START
        | ServiceAccess::STOP
        | ServiceAccess::CHANGE_CONFIG;
    let service = manager
        .open_service(TZ_AUTO_UPDATE, access)
        .map_err(|e| format!("could not open the automatic time zone service (run elevated): {}", describe(e)))?;
    let start_type = if on { SERVICE_DEMAND_START } else { SERVICE_DISABLED };
    set_start_type(&service, start_type)
        .map_err(|e| format!("could not change automatic time zone: {e}"))?;
    if on {
        let _ = service.start::<&str>(&[]);
    } else if state_of(&service)? != ServiceState::Stopped {
        let _ = service.stop();
    }
    Ok(())
}

/// Changes only the start type; `windows_service`'s `change_config` wants every field
fn set_start_type(service: &Service, start_type: SERVICE_START_TYPE) -> Result<(), String> {
    let ok = unsafe {
        ChangeServiceConfigW(
            service.raw_handle(),
            SERVICE_NO_CHANGE,
            start_type,
            SERVICE_NO_CHANGE,
            ptr::null(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    Ok(())
}

fn state_of(service: &Service) -> Result<ServiceState, String> {
    service
        .query_status()
        .map(|s| s.current_state)
        .map_err(describe)
}

fn wait_for(service: &Service, target: ServiceState, timeout: Duration) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    loop {
        let state = state_of(service)?;
        if state == target {
            return Ok(());
        }
        if target == ServiceState::Running && state == ServiceState::Stopped {
            return Err(format!(
                "the service stopped right after starting; see {}",
                config::data_dir().join("sync.log").display()
            ));
        }
        if Instant::now() > deadline {
            return Err(format!(
                "still {state:?} after {} s, expected {target:?}",
                timeout.as_secs()
            ));
        }
        sleep(Duration::from_millis(300));
    }
}

/// Entry point when the SCM launches us (`--service`) - blocks until the service stops
pub fn dispatch() -> ExitCode {
    match service_dispatcher::start(SERVICE_NAME, ffi_service_main) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!(
                "error: {}\n--service is used by the Windows service manager; install with --install",
                describe(e)
            );
            ExitCode::FAILURE
        }
    }
}

/// The crate's errors say "IO error in winapi call", the Windows error is in `source()`
fn describe(e: windows_service::Error) -> String {
    match e.source() {
        Some(cause) => format!("{e}: {cause}"),
        None => e.to_string(),
    }
}

/// Runs on a thread the SCM creates
fn service_main(_start_arguments: Vec<OsString>) {
    let log = Arc::new(Mutex::new(FileLog::open()));
    let write_log = |line: &str| {
        if let Ok(mut l) = log.lock() {
            l.write(line);
        }
    };

    let (commands, command_rx) = mpsc::channel();
    let doorbell = network_watch::doorbell();
    let stop = commands.clone();
    let watcher_commands = commands.clone();
    let power_doorbell = doorbell.clone();
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = stop.send(Command::Stop);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        ServiceControl::PowerEvent(param) => {
            let bits = match param {
                PowerEventParam::Suspend => network_watch::SUSPEND,
                PowerEventParam::ResumeAutomatic
                | PowerEventParam::ResumeSuspend
                | PowerEventParam::ResumeCritical => network_watch::RESUME,
                _ => 0,
            };
            network_watch::signal(&power_doorbell, &stop, bits);
            ServiceControlHandlerResult::NoError
        }
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let status_handle = match service_control_handler::register(SERVICE_NAME, handler) {
        Ok(s) => s,
        Err(e) => {
            write_log(&format!(
                "could not register with the service manager: {}",
                describe(e)
            ));
            return;
        }
    };
    let report = |state, accept, exit_code| {
        status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code,
            checkpoint: 0,
            wait_hint: Duration::ZERO,
            process_id: None,
        })
    };

    let managed = match policy_mode(PolicyState::load(&config::data_dir())) {
        Ok(m) => m.map(Arc::new),
        Err(e) => {
            write_log(&format!("error: {e}"));
            if let Err(e) = report(
                ServiceState::Stopped,
                ServiceControlAccept::empty(),
                ServiceExitCode::ServiceSpecific(2),
            ) {
                write_log(&format!("could not report stopped: {}", describe(e)));
            }
            return;
        }
    };
    // In managed mode the legacy config is ignored for the active source; do
    // not even load it. Invalid policies have already stopped startup above.
    let config = Arc::new(Mutex::new(if managed.is_some() {
        Config::default()
    } else {
        Config::load()
    }));
    let sync_candidates: Vec<Candidate> = match managed.as_deref() {
        Some(sources) => candidates_from_policy(sources),
        None => {
            let legacy = config
                .lock()
                .map(|c| c.clone())
                .unwrap_or_else(|_| Config::default());
            vec![Candidate {
                id: legacy.server.clone(),
                source: legacy.source(),
            }]
        }
    };
    let mut initial_status = Status {
        mode: Some(if managed.is_some() { "managed" } else { "legacy" }.into()),
        favorite_id: sync_candidates.first().map(|c| c.id.clone()),
        ..Status::default()
    };
    initial_status.refresh_times_at(Instant::now());
    let status = Arc::new(Mutex::new(initial_status));

    {
        let (config, status, log, managed) =
            (config.clone(), status.clone(), log.clone(), managed.clone());
        let commands = Mutex::new(commands);
        thread::spawn(move || {
            let handler = move |req, client| {
                handle_request(
                    req,
                    client,
                    managed.as_ref().map(|sources| sources.as_slice()),
                    &config,
                    &status,
                    &commands,
                )
            };
            if let Err(e) = ipc::serve(ipc::PIPE_NAME, handler)
                && let Ok(mut l) = log.lock()
            {
                l.write(&format!("pipe for the tray app failed: {e}"));
            }
        });
    }

    let sync_config = SyncConfig {
        candidates: sync_candidates,
        samples: 4,
        timeout: Duration::from_secs(5),
        poll: Duration::from_secs(64),
    };
    let control = Control::on_with_doorbell(command_rx, doorbell.clone());
    let result = {
        // Network notifications are registered only after SCM registration and
        // are optional: failures are logged and normal polling still applies.
        let (watcher, errors) = NetworkWatcher::register(doorbell.clone(), watcher_commands);
        for error in errors {
            write_log(&format!(
                "network change notifications unavailable, using polling: {error}"
            ));
        }
        let result = sync::run(
            sync_config,
            &control,
            &status,
            &mut |line| write_log(line),
            || {
                report(
                    ServiceState::Running,
                    ServiceControlAccept::STOP
                        | ServiceControlAccept::SHUTDOWN
                        | ServiceControlAccept::POWER_EVENT,
                    ServiceExitCode::Win32(0),
                )
                .map_err(describe)
            },
        );
        // Cancel and synchronize with any in-flight callback before the
        // control receiver and command channel are released.
        drop(watcher);
        result
    };
    drop(control);
    let exit_code = match result {
        Ok(()) => ServiceExitCode::Win32(0),
        Err(e) => {
            write_log(&format!("error: {e}"));
            ServiceExitCode::ServiceSpecific(1)
        }
    };
    if let Err(e) = report(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        exit_code,
    ) {
        write_log(&format!("could not report stopped: {}", describe(e)));
    }
}

/// Turns a loaded policy into the effective service mode. Invalid policies
/// stop the service; only true absence selects legacy configuration. The
/// returned sources are kept in priority order with the favorite first.
fn policy_mode(state: PolicyState) -> Result<Option<Vec<PolicySource>>, String> {
    match state {
        PolicyState::Absent => Ok(None),
        PolicyState::Valid(policy) => {
            if policy.sources.is_empty() {
                Err("policy.json has no sources".to_string())
            } else {
                Ok(Some(policy.sources))
            }
        }
        PolicyState::Invalid(reason) => Err(format!(
            "{} is invalid: {reason}",
            crate::policy::policy_path().display()
        )),
    }
}

/// Builds the ordered sync-loop candidates from a valid policy. The first
/// policy source is the configured favorite; later sources are fallbacks only.
fn candidates_from_policy(sources: &[PolicySource]) -> Vec<Candidate> {
    sources
        .iter()
        .map(|policy_source| Candidate {
            id: policy_source.id.clone(),
            source: policy_source.source(),
        })
        .collect()
}

/// Answers the tray app
fn handle_request(
    request: Request,
    client: Client,
    managed: Option<&[PolicySource]>,
    config: &Mutex<Config>,
    status: &Mutex<Status>,
    commands: &Mutex<mpsc::Sender<Command>>,
) -> Reply {
    let favorite = managed.and_then(|sources| sources.first());
    let error = if let Some(favorite) = favorite {
        match request {
            Request::Status => None,
            Request::SetServer { .. } | Request::SetCustom { .. } => Some(format!(
                "the server is managed by the administrator (source {:?} in policy.json); \
                 selection changes are disabled",
                favorite.id
            )),
        }
    } else {
        match request {
            Request::Status => None,
            Request::SetServer {
                id,
                accept_unauthenticated,
            } => set_server(&id, accept_unauthenticated, config, commands).err(),
            Request::SetCustom {
                host,
                protocol,
                accept_unauthenticated,
            } => set_custom(
                host,
                protocol,
                accept_unauthenticated,
                client,
                config,
                commands,
            )
            .err(),
        }
    };
    let (server_id, custom, managed_flag) = if let Some(favorite) = favorite {
        (favorite.id.clone(), None, true)
    } else {
        let (id, custom) = config
            .lock()
            .map(|c| (c.server.clone(), c.custom.clone()))
            .unwrap_or_default();
        (id, custom, false)
    };
    let mut served = status.lock().map(|s| s.clone()).unwrap_or_default();
    // The mode indicator always agrees with the managed flag from policy D.
    served.mode = Some(if managed_flag { "managed" } else { "legacy" }.into());
    let served = served.refreshed_at(Instant::now());
    Reply {
        error: error.map(|e| sync::sanitize_reason(&e)),
        server_id,
        custom,
        status: served,
        managed: managed_flag,
    }
}

fn set_server(
    id: &str,
    accept_unauthenticated: bool,
    config: &Mutex<Config>,
    commands: &Mutex<mpsc::Sender<Command>>,
) -> Result<(), String> {
    let server = servers::find(id).ok_or_else(|| format!("unknown server {id:?}"))?;
    if server.protocol == Protocol::Ntp && !accept_unauthenticated {
        return Err(format!(
            "{} is unauthenticated NTP; the risk must be accepted first",
            server.host
        ));
    }
    switch(config, commands, |c| Config {
        server: server.id.into(),
        // Remembered so it can be picked again
        custom: c.custom.clone(),
    })
}

fn set_custom(
    host: String,
    protocol: Protocol,
    accept_unauthenticated: bool,
    client: Client,
    config: &Mutex<Config>,
    commands: &Mutex<mpsc::Sender<Command>>,
) -> Result<(), String> {
    if !client.is_admin {
        return Err("custom servers can only be set from an administrator account".into());
    }
    let host = host.trim().to_string();
    if !config::valid_host(&host) {
        return Err(format!("{host:?} isn't a valid hostname or IP address"));
    }
    if protocol == Protocol::Ntp && !accept_unauthenticated {
        return Err(format!(
            "{host} is unauthenticated NTP; the risk must be accepted first"
        ));
    }
    switch(config, commands, |_| Config {
        server: config::CUSTOM_ID.into(),
        custom: Some(CustomServer { host, protocol }),
    })
}

/// Saves the new config and points the sync loop at it, unless nothing changed
fn switch(
    config: &Mutex<Config>,
    commands: &Mutex<mpsc::Sender<Command>>,
    make: impl FnOnce(&Config) -> Config,
) -> Result<(), String> {
    let mut config = config.lock().map_err(|_| "config lock poisoned")?;
    let new = make(&config);
    if new.source() == config.source() {
        return Ok(());
    }
    new.save()?;
    let candidate = Candidate {
        id: new.server.clone(),
        source: new.source(),
    };
    *config = new;
    commands
        .lock()
        .map_err(|_| "command lock poisoned")?
        .send(Command::SetSource(candidate))
        .map_err(|_| "the sync loop has stopped".to_string())
}

/// Appends lines to `%ProgramData%\nts-client\sync.log`, keeping one old file
struct FileLog {
    path: PathBuf,
    file: Option<File>,
}

impl FileLog {
    fn open() -> Self {
        let dir = config::data_dir();
        let path = dir.join("sync.log");
        let _ = fs::create_dir_all(&dir);
        let mut log = Self { path, file: None };
        log.reopen();
        log
    }

    fn reopen(&mut self) {
        self.file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .ok();
    }

    /// Logging must never take the service down, so failures are ignored
    fn write(&mut self, line: &str) {
        let too_big = fs::metadata(&self.path).is_ok_and(|m| m.len() > MAX_LOG_BYTES);
        if too_big {
            self.file = None;
            let old = self.path.with_extension("log.old");
            if fs::rename(&self.path, &old).is_err() {
                // Hardened data directories deny LocalService DELETE, so a
                // rename can fail. Preserve one old log by copying and
                // truncating instead of deleting the protected file.
                if fs::copy(&self.path, &old).is_ok() {
                    let _ = OpenOptions::new()
                        .write(true)
                        .truncate(true)
                        .open(&self.path);
                }
            }
            self.reopen();
        }
        if let Some(f) = &mut self.file {
            let _ = writeln!(f, "{line}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AUTO_RUNNING: Option<(W32StartType, bool)> = Some((W32StartType::Auto, true));
    const DEMAND_STOPPED: Option<(W32StartType, bool)> = Some((W32StartType::Demand, false));
    const DISABLED_STOPPED: Option<(W32StartType, bool)> = Some((W32StartType::Disabled, false));

    #[derive(Debug, PartialEq, Eq)]
    enum StopAction {
        ServiceOnly,
    }

    /// --stop (used by updates) must not restore W32Time or clear its snapshot.
    fn stop_action() -> StopAction {
        StopAction::ServiceOnly
    }

    #[test]
    fn snapshot_serialization_roundtrip_and_rejection() {
        let auto = W32TimeSnapshot::capture(AUTO_RUNNING);
        assert_eq!(auto.encode(), r#"{"version":1,"start_type":"auto","running":true}"#);
        assert_eq!(W32TimeSnapshot::decode(&auto.encode()).unwrap(), auto);

        let disabled = W32TimeSnapshot::capture(DISABLED_STOPPED);
        assert_eq!(disabled.encode(), r#"{"version":1,"start_type":"disabled"}"#);
        assert_eq!(W32TimeSnapshot::decode(&disabled.encode()).unwrap(), disabled);

        let missing = W32TimeSnapshot::capture(None);
        assert_eq!(missing.encode(), r#"{"version":1}"#);
        assert_eq!(W32TimeSnapshot::decode(&missing.encode()).unwrap(), missing);

        let legacy = W32TimeSnapshot::legacy();
        assert_eq!(legacy.encode(), r#"{"version":1,"legacy":true}"#);
        assert_eq!(W32TimeSnapshot::decode(&legacy.encode()).unwrap(), legacy);

        assert!(W32TimeSnapshot::decode(r#"{"version":2,"start_type":"auto"}"#).is_err());
        assert!(W32TimeSnapshot::decode(r#"{"version":1,"unknown":true}"#).is_err());
        assert!(
            W32TimeSnapshot::decode(r#"{"version":1,"legacy":true,"start_type":"auto"}"#).is_err()
        );
        assert!(W32TimeSnapshot::decode(r#"{"version":1,"running":true}"#).is_err());
    }

    #[test]
    fn captures_existing_disabled_running_and_missing_w32time() {
        let (snap, write) = snapshot_decision(None, false, AUTO_RUNNING);
        assert!(write);
        assert_eq!(snap, W32TimeSnapshot::capture(AUTO_RUNNING));
        assert_eq!(snap.start_type, Some(W32StartType::Auto));
        assert!(snap.running);
        assert!(!snap.legacy);

        let (snap, write) = snapshot_decision(None, false, DISABLED_STOPPED);
        assert!(write);
        assert_eq!(snap.start_type, Some(W32StartType::Disabled));
        assert!(!snap.running);

        let (snap, write) = snapshot_decision(None, false, None);
        assert!(write);
        assert_eq!(snap.start_type, None);
        assert!(!snap.running);
        assert!(!snap.legacy);
    }

    #[test]
    fn repeated_start_does_not_overwrite_snapshot() {
        let original = W32TimeSnapshot::capture(AUTO_RUNNING);
        let (snap, write) = snapshot_decision(Some(original), true, DISABLED_STOPPED);
        assert_eq!(snap, original);
        assert!(!write);

        // A legacy marker is never replaced by the currently-disabled state.
        let legacy = W32TimeSnapshot::legacy();
        let (snap, write) = snapshot_decision(Some(legacy), true, DISABLED_STOPPED);
        assert_eq!(snap, legacy);
        assert!(!write);
    }

    #[test]
    fn existing_service_without_snapshot_is_marked_legacy() {
        for current in [AUTO_RUNNING, DISABLED_STOPPED, None] {
            let (snap, write) = snapshot_decision(None, true, current);
            assert!(write);
            assert!(snap.legacy);
            assert_eq!(snap.start_type, None);
            assert!(!snap.running);
        }
    }

    #[test]
    fn failed_start_rolls_back_to_captured_state() {
        let auto = W32TimeSnapshot::capture(AUTO_RUNNING);
        assert_eq!(
            rollback_decision(&auto, DISABLED_STOPPED),
            RestoreAction::Apply {
                start_type: W32StartType::Auto,
                start: true,
                stop: false,
            }
        );

        let demand = W32TimeSnapshot::capture(DEMAND_STOPPED);
        assert_eq!(
            rollback_decision(&demand, DISABLED_STOPPED),
            RestoreAction::Apply {
                start_type: W32StartType::Demand,
                start: false,
                stop: false,
            }
        );

        // Original missing: nothing to restore, and we do not invent a state.
        let missing = W32TimeSnapshot::capture(None);
        assert_eq!(rollback_decision(&missing, None), RestoreAction::None);
        assert_eq!(rollback_decision(&missing, DISABLED_STOPPED), RestoreAction::None);

        // Already restored / unchanged.
        assert_eq!(rollback_decision(&auto, AUTO_RUNNING), RestoreAction::None);

        // Present originally but vanished: report a conflict instead of guessing.
        assert!(matches!(
            rollback_decision(&auto, None),
            RestoreAction::Conflict(_)
        ));
    }

    #[test]
    fn failed_stop_prevents_windows_time_restart() {
        let error = failed_start_error("start timed out".into(), Err("still running".into()), || {
            panic!("must not restore Windows Time while NTS Client may be running")
        });
        assert!(error.contains("start timed out"));
        assert!(error.contains("still running"));
        assert!(error.contains("Windows Time was not restored"));
    }

    #[test]
    fn failed_retry_preserves_admin_changes_but_failed_upgrade_undoes_takeover() {
        let original = W32TimeSnapshot::capture(AUTO_RUNNING);
        assert_eq!(rollback_snapshot(original, DISABLED_STOPPED), original);
        assert_eq!(
            rollback_snapshot(original, DEMAND_STOPPED),
            W32TimeSnapshot::capture(DEMAND_STOPPED)
        );
        assert_eq!(
            rollback_snapshot(W32TimeSnapshot::legacy(), DISABLED_STOPPED),
            W32TimeSnapshot::capture(DISABLED_STOPPED)
        );
    }

    #[test]
    fn disabled_and_running_is_not_the_takeover_state() {
        let running = Some((W32StartType::Disabled, true));
        let original = W32TimeSnapshot::capture(running);
        assert_eq!(
            uninstall_decision(Some(&original), DISABLED_STOPPED),
            UninstallAction::Restore {
                start_type: W32StartType::Disabled,
                start: true,
                stop: false,
            }
        );
        assert_eq!(rollback_decision(&original, running), RestoreAction::None);
        let manual = W32TimeSnapshot::capture(DEMAND_STOPPED);
        assert!(matches!(
            uninstall_decision(Some(&manual), running),
            UninstallAction::Conflict(_)
        ));
    }

    #[test]
    fn stop_only_stops_the_nts_service_and_preserves_snapshot() {
        assert_eq!(stop_action(), StopAction::ServiceOnly);
        let original = W32TimeSnapshot::capture(DEMAND_STOPPED);
        // The state left by a stop is still the snapshot, so uninstall restores it.
        let (snap, write) = snapshot_decision(Some(original), true, DEMAND_STOPPED);
        assert_eq!(snap, original);
        assert!(!write);
        assert_eq!(
            uninstall_decision(Some(&snap), Some((W32StartType::Disabled, false))),
            UninstallAction::Restore {
                start_type: W32StartType::Demand,
                start: false,
                stop: false,
            }
        );
    }

    #[test]
    fn uninstall_restores_when_still_ours() {
        let auto = W32TimeSnapshot::capture(AUTO_RUNNING);
        assert_eq!(
            uninstall_decision(Some(&auto), DISABLED_STOPPED),
            UninstallAction::Restore {
                start_type: W32StartType::Auto,
                start: true,
                stop: false,
            }
        );

        let demand = W32TimeSnapshot::capture(DEMAND_STOPPED);
        assert_eq!(
            uninstall_decision(Some(&demand), DISABLED_STOPPED),
            UninstallAction::Restore {
                start_type: W32StartType::Demand,
                start: false,
                stop: false,
            }
        );

        // Originally disabled: nothing to change, no claimed "manual".
        let disabled = W32TimeSnapshot::capture(DISABLED_STOPPED);
        assert_eq!(
            uninstall_decision(Some(&disabled), DISABLED_STOPPED),
            UninstallAction::Nothing
        );

        // Originally missing: leave whatever Windows currently has.
        let missing = W32TimeSnapshot::capture(None);
        assert_eq!(uninstall_decision(Some(&missing), None), UninstallAction::Nothing);
        assert_eq!(
            uninstall_decision(Some(&missing), DISABLED_STOPPED),
            UninstallAction::Nothing
        );

        // Already matches the snapshot (e.g. restored by an admin).
        assert_eq!(
            uninstall_decision(Some(&auto), AUTO_RUNNING),
            UninstallAction::Nothing
        );
    }

    #[test]
    fn uninstall_detects_external_changes() {
        let auto = W32TimeSnapshot::capture(AUTO_RUNNING);
        // Admin set Windows Time back to manual (or another start type).
        let action = uninstall_decision(Some(&auto), DEMAND_STOPPED);
        let UninstallAction::Conflict(msg) = action else {
            panic!("expected conflict, got {action:?}");
        };
        assert!(msg.contains("changed outside NTS Client"));

        // Same start type but running state changed externally.
        assert!(matches!(
            uninstall_decision(Some(&auto), Some((W32StartType::Auto, false))),
            UninstallAction::Conflict(_)
        ));

        // Snapshot said present, but the service disappeared.
        assert!(matches!(
            uninstall_decision(Some(&auto), None),
            UninstallAction::Conflict(_)
        ));
    }

    #[test]
    fn uninstall_without_service_or_snapshot_never_enables_windows_time() {
        assert_eq!(
            uninstall_decision(None, DISABLED_STOPPED),
            UninstallAction::Nothing
        );
        assert_eq!(
            uninstall_decision(None, Some((W32StartType::Auto, true))),
            UninstallAction::Nothing
        );
        assert_eq!(uninstall_decision(None, None), UninstallAction::Nothing);
    }

    #[test]
    fn legacy_without_snapshot_max_restores_disabled_to_manual() {
        let (legacy, _) = snapshot_decision(None, true, DISABLED_STOPPED);
        assert!(legacy.legacy);
        assert_eq!(
            uninstall_decision(Some(&legacy), DISABLED_STOPPED),
            UninstallAction::LegacyManual
        );
        assert_eq!(
            uninstall_decision(Some(&legacy), Some((W32StartType::Demand, true))),
            UninstallAction::Nothing
        );
    }

    use std::os::windows::fs::OpenOptionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};

    use crate::config::CUSTOM_ID;
    use crate::policy::Policy;

    fn managed_source(id: &str, host: &str) -> PolicySource {
        PolicySource {
            id: id.into(),
            host: host.into(),
            ca_file: None,
            trust: crate::nts_ke::TrustContext::System,
        }
    }

    #[test]
    fn policy_mode_separates_absent_valid_and_invalid() {
        assert!(policy_mode(PolicyState::Absent).unwrap().is_none());

        let valid = PolicyState::Valid(Policy {
            version: 1,
            sources: vec![
                managed_source("home", "192.0.2.10"),
                managed_source("travel-a", "nts-a.example.org"),
                managed_source("travel-b", "nts-b.example.org"),
            ],
        });
        let managed = policy_mode(valid).unwrap().unwrap();
        assert_eq!(managed.len(), 3);
        assert_eq!(managed[0].id, "home");
        assert_eq!(managed[0].source().host, "192.0.2.10");
        assert_eq!(managed[0].source().protocol, Protocol::Nts);

        let candidates = candidates_from_policy(&managed);
        let ids: Vec<&str> = candidates.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, ["home", "travel-a", "travel-b"]);
        let hosts: Vec<&str> = candidates
            .iter()
            .map(|c| c.source.host.as_str())
            .collect();
        assert_eq!(hosts, ["192.0.2.10", "nts-a.example.org", "nts-b.example.org"]);
        assert!(candidates.iter().all(|c| c.source.protocol == Protocol::Nts));

        let invalid = PolicyState::Invalid("malformed policy".into());
        let err = policy_mode(invalid).unwrap_err();
        assert!(err.contains("malformed policy"), "{err}");
    }

    #[test]
    fn managed_mode_rejects_both_selection_requests_before_switch() {
        let managed = vec![
            managed_source("home", "192.0.2.10"),
            managed_source("travel-a", "nts-a.example.org"),
        ];
        // Even if a legacy custom config were present in memory, managed mode
        // must never report it or mutate it.
        let legacy = Config {
            server: CUSTOM_ID.into(),
            custom: Some(CustomServer {
                host: "legacy.example.org".into(),
                protocol: Protocol::Ntp,
            }),
        };
        let config = Mutex::new(legacy);
        let status = Mutex::new(Status {
            host: "192.0.2.10".into(),
            protocol: Some(Protocol::Nts),
            state: "Connected".into(),
            ..Status::default()
        });
        let (tx, rx) = mpsc::channel();
        let commands = Mutex::new(tx);

        // accept_unauthenticated=true is deliberately set to prove the policy
        // rejection happens before any switch/consent handling.
        let r1 = handle_request(
            Request::SetServer {
                id: "pool".into(),
                accept_unauthenticated: true,
            },
            Client { is_admin: true },
            Some(&managed),
            &config,
            &status,
            &commands,
        );
        assert!(r1.error.as_deref().unwrap().contains("managed"), "{:?}", r1.error);
        assert!(r1.managed);
        assert_eq!(r1.server_id, "home");
        assert_eq!(r1.custom, None);

        let r2 = handle_request(
            Request::SetCustom {
                host: "evil.example.org".into(),
                protocol: Protocol::Ntp,
                accept_unauthenticated: true,
            },
            Client { is_admin: true },
            Some(&managed),
            &config,
            &status,
            &commands,
        );
        assert!(r2.error.as_deref().unwrap().contains("managed"), "{:?}", r2.error);
        assert!(r2.managed);
        assert_eq!(r2.server_id, "home");
        assert_eq!(r2.custom, None);

        // No Command::SetSource was queued and legacy config is untouched.
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::TryRecvError::Empty | mpsc::TryRecvError::Disconnected)
        ));
        {
            let c = config.lock().unwrap();
            assert_eq!(c.server, CUSTOM_ID);
            assert_eq!(c.custom.as_ref().unwrap().host, "legacy.example.org");
        }

        let status_reply = handle_request(
            Request::Status,
            Client { is_admin: false },
            Some(&managed),
            &config,
            &status,
            &commands,
        );
        assert_eq!(status_reply.error, None);
        assert!(status_reply.managed);
        assert_eq!(status_reply.server_id, "home");
        assert_eq!(status_reply.status.host, "192.0.2.10");
        assert_eq!(status_reply.status.mode.as_deref(), Some("managed"));
    }

    #[test]
    fn legacy_mode_still_switches_and_reports_unmanaged() {
        let config = Mutex::new(Config {
            server: "ptb".into(),
            custom: None,
        });
        let status = Mutex::new(Status::default());
        let (tx, rx) = mpsc::channel();
        let commands = Mutex::new(tx);

        let r = handle_request(
            Request::SetServer {
                id: "netnod".into(),
                accept_unauthenticated: false,
            },
            Client { is_admin: false },
            None,
            &config,
            &status,
            &commands,
        );
        assert_eq!(r.error, None);
        assert!(!r.managed);
        assert_eq!(r.server_id, "netnod");
        assert_eq!(r.status.mode.as_deref(), Some("legacy"));
        assert_eq!(Config::load().server, "netnod");
        let Ok(Command::SetSource(candidate)) = rx.try_recv() else {
            panic!("expected a server switch");
        };
        assert_eq!(candidate.id, r.server_id);
        assert_eq!(candidate.source, config.lock().unwrap().source());
    }

    #[test]
    fn status_reply_uses_monotonic_age_and_sanitizes_reason() {
        let now = Instant::now();
        let status = Mutex::new(Status {
            last_valid_at: Some(now - Duration::from_secs(10)),
            next_check_at: Some(now + Duration::from_secs(5)),
            last_sync: Some(4_000_000_000.0), // wildly different wall time is ignored
            switch_reason: Some("timeout-failover".into()),
            ..Status::default()
        });
        let config = Mutex::new(Config::default());
        let (tx, _rx) = mpsc::channel();
        let commands = Mutex::new(tx);
        let reply = handle_request(
            Request::Status,
            Client { is_admin: false },
            None,
            &config,
            &status,
            &commands,
        );
        let st = reply.status;
        assert_eq!(st.mode.as_deref(), Some("legacy"));
        let age = st.last_valid_age_s.expect("age computed from monotonic instant");
        assert!((9.0..=11.0).contains(&age), "age {age}");
        let next = st.next_check_in_s.expect("next check computed");
        assert!((0.0..=5.0).contains(&next), "next {next}");
        assert_eq!(st.switch_reason.as_deref(), Some("timeout-failover"));
    }

    #[test]
    fn status_reason_is_bounded_and_redacts_paths_and_secrets() {
        let raw = format!(
            "failed reading C:\\Users\\alice\\secret\\root.pem cookie=ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 {{\"packet\":\"raw\"}} {}",
            "z".repeat(500)
        );
        let clean = sync::sanitize_reason(&raw);
        assert!(clean.chars().count() <= sync::MAX_REASON_CHARS);
        assert!(!clean.contains("Users"), "{clean}");
        assert!(!clean.contains("root.pem"), "{clean}");
        assert!(!clean.contains("ABCDEFGHIJKLMNOP"), "{clean}");
        assert!(!clean.contains('\n'), "{clean}");
    }

    #[test]
    fn log_rotation_keeps_one_old_file() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir: PathBuf = std::env::temp_dir().join(format!(
            "nts-client-log-test-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sync.log");
        fs::write(&path, vec![b'x'; MAX_LOG_BYTES as usize + 1]).unwrap();
        let file = OpenOptions::new().append(true).open(&path).ok();
        let mut log = FileLog { path: path.clone(), file };
        log.write("new line");
        let old = path.with_extension("log.old");
        assert!(old.exists());
        assert_eq!(fs::metadata(&old).unwrap().len(), MAX_LOG_BYTES + 1);
        let current = fs::read_to_string(&path).unwrap();
        assert_eq!(current, "new line\n");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn log_rotation_falls_back_when_delete_is_denied() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir: PathBuf = std::env::temp_dir().join(format!(
            "nts-client-log-fallback-test-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sync.log");
        let old = path.with_extension("log.old");
        let big = vec![b'x'; MAX_LOG_BYTES as usize + 1];
        fs::write(&path, &big).unwrap();
        fs::write(&old, b"previous").unwrap();
        // A handle that shares read/write but denies delete makes rename fail,
        // as the hardened ACL does for LocalService.
        let _deny_delete = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(&path)
            .unwrap();
        let file = OpenOptions::new().append(true).open(&path).ok();
        let mut log = FileLog { path: path.clone(), file };
        log.write("after fallback");
        assert_eq!(fs::read(&old).unwrap(), big);
        assert_eq!(fs::read_to_string(&path).unwrap(), "after fallback\n");
        drop(_deny_delete);
        let _ = fs::remove_dir_all(&dir);
    }
}
