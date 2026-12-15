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
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
    Service, ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};
use windows_sys::Win32::Foundation::{ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfigW, SERVICE_DEMAND_START, SERVICE_DISABLED, SERVICE_NO_CHANGE,
    SERVICE_START_TYPE,
};

use crate::acl;
use crate::config::{self, Config, CustomServer};
use crate::ipc::{self, Client, Reply, Request};
use crate::policy::{PolicySource, PolicyState};
use crate::servers::{self, Protocol};
use crate::sync::{self, Command, Control, Status, SyncConfig};

pub const SERVICE_NAME: &str = "nts-client";
const DISPLAY_NAME: &str = "NTS Client";
const DESCRIPTION: &str = "Keeps the system clock in sync using NTS-authenticated NTP.";
const ACCOUNT: &str = r"NT AUTHORITY\LocalService";
const W32TIME: &str = "W32Time";
/// The service behind Windows' "Set time zone automatically"
const TZ_AUTO_UPDATE: &str = "tzautoupdate";
/// Log is moved to `sync.log.old` past this size
const MAX_LOG_BYTES: u64 = 1024 * 1024;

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
    let service = match manager.create_service(&info, ServiceAccess::CHANGE_CONFIG) {
        Ok(s) => s,
        // Installing over an older version: point the existing one at this exe
        Err(windows_service::Error::Winapi(e))
            if e.raw_os_error() == Some(ERROR_SERVICE_EXISTS as i32) =>
        {
            let s = manager
                .open_service(SERVICE_NAME, ServiceAccess::CHANGE_CONFIG)
                .map_err(|e| format!("could not open the service: {}", describe(e)))?;
            s.change_config(&info)
                .map_err(|e| format!("could not update the service: {}", describe(e)))?;
            s
        }
        Err(e) => return Err(format!("could not create the service: {}", describe(e))),
    };
    service.set_description(DESCRIPTION).map_err(describe)?;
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

/// Stops the service if it's running then removes it
pub fn uninstall() -> Result<(), String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("could not open the service manager: {}", describe(e)))?;
    let service = manager
        .open_service(
            SERVICE_NAME,
            ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
        )
        .map_err(|e| format!("could not open the service (run elevated): {}", describe(e)))?;

    if state_of(&service)? != ServiceState::Stopped {
        service.stop().map_err(describe)?;
        // A burst in progress can take ~20 s to notice the stop
        wait_for(&service, ServiceState::Stopped, Duration::from_secs(40))?;
    }
    service.delete().map_err(describe)?;
    restore_w32time(&manager)
        .map_err(|e| format!("removed the service, but could not re-enable Windows Time: {e}"))
}

/// Stops and disables Windows Time, then starts the service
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

    disable_w32time(&manager)?;

    let service = manager
        .open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::START)
        .map_err(|e| format!("could not open the service (run elevated): {}", describe(e)))?;
    if state_of(&service)? != ServiceState::Running {
        service
            .start::<&str>(&[])
            .map_err(|e| format!("could not start the service: {}", describe(e)))?;
        wait_for(&service, ServiceState::Running, Duration::from_secs(30))?;
    }
    Ok(())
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
    if w32time.query_config().map_err(describe)?.start_type != ServiceStartType::Disabled {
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

/// Back to Windows' default (manual, started by its triggers), if we disabled it
fn restore_w32time(manager: &ServiceManager) -> Result<(), String> {
    let access = ServiceAccess::QUERY_CONFIG | ServiceAccess::CHANGE_CONFIG;
    let Some(w32time) = open_w32time(manager, access)? else {
        return Ok(());
    };
    if w32time.query_config().map_err(describe)?.start_type == ServiceStartType::Disabled {
        set_start_type(&w32time, SERVICE_DEMAND_START)?;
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
    let stop = commands.clone();
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = stop.send(Command::Stop);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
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
        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code,
            checkpoint: 0,
            wait_hint: Duration::ZERO,
            process_id: None,
        });
    };

    let managed = match policy_mode(PolicyState::load(&config::data_dir())) {
        Ok(m) => m.map(Arc::new),
        Err(e) => {
            write_log(&format!("error: {e}"));
            report(
                ServiceState::Stopped,
                ServiceControlAccept::empty(),
                ServiceExitCode::ServiceSpecific(2),
            );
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
    let status = Arc::new(Mutex::new(Status::default()));
    let source = match &managed {
        Some(m) => m.source(),
        None => config
            .lock()
            .map(|c| c.source())
            .unwrap_or_else(|_| Config::default().source()),
    };

    {
        let (config, status, log, managed) =
            (config.clone(), status.clone(), log.clone(), managed.clone());
        let commands = Mutex::new(commands);
        thread::spawn(move || {
            let handler = move |req, client| {
                handle_request(req, client, managed.as_deref(), &config, &status, &commands)
            };
            if let Err(e) = ipc::serve(ipc::PIPE_NAME, handler)
                && let Ok(mut l) = log.lock()
            {
                l.write(&format!("pipe for the tray app failed: {e}"));
            }
        });
    }

    report(
        ServiceState::Running,
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        ServiceExitCode::Win32(0),
    );
    let sync_config = SyncConfig {
        source,
        samples: 4,
        timeout: Duration::from_secs(5),
        poll: Duration::from_secs(64),
    };
    let result = sync::run(
        sync_config,
        &Control::on(command_rx),
        &status,
        &mut |line| write_log(line),
    );
    let exit_code = match result {
        Ok(()) => ServiceExitCode::Win32(0),
        Err(e) => {
            write_log(&format!("error: {e}"));
            ServiceExitCode::ServiceSpecific(1)
        }
    };
    report(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        exit_code,
    );
}

/// Turns a loaded policy into the effective service mode. Invalid policies
/// stop the service; only true absence selects legacy configuration.
fn policy_mode(state: PolicyState) -> Result<Option<PolicySource>, String> {
    match state {
        PolicyState::Absent => Ok(None),
        PolicyState::Valid(policy) => policy
            .sources
            .into_iter()
            .next()
            .map(Some)
            .ok_or_else(|| "policy.json has no sources".to_string()),
        PolicyState::Invalid(reason) => Err(format!(
            "{} is invalid: {reason}",
            crate::policy::policy_path().display()
        )),
    }
}

/// Answers the tray app
fn handle_request(
    request: Request,
    client: Client,
    managed: Option<&PolicySource>,
    config: &Mutex<Config>,
    status: &Mutex<Status>,
    commands: &Mutex<mpsc::Sender<Command>>,
) -> Reply {
    let error = if let Some(managed) = managed {
        match request {
            Request::Status => None,
            Request::SetServer { .. } | Request::SetCustom { .. } => Some(format!(
                "the server is managed by the administrator (source {:?} in policy.json); \
                 selection changes are disabled",
                managed.id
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
    let (server_id, custom, managed_flag) = if let Some(managed) = managed {
        (managed.id.clone(), None, true)
    } else {
        let (id, custom) = config
            .lock()
            .map(|c| (c.server.clone(), c.custom.clone()))
            .unwrap_or_default();
        (id, custom, false)
    };
    Reply {
        error,
        server_id,
        custom,
        status: status.lock().map(|s| s.clone()).unwrap_or_default(),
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
    let source = new.source();
    *config = new;
    commands
        .lock()
        .map_err(|_| "command lock poisoned")?
        .send(Command::SetSource(source))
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
        }
    }

    #[test]
    fn policy_mode_separates_absent_valid_and_invalid() {
        assert!(policy_mode(PolicyState::Absent).unwrap().is_none());

        let valid = PolicyState::Valid(Policy {
            version: 1,
            sources: vec![managed_source("home", "192.0.2.10")],
        });
        let managed = policy_mode(valid).unwrap().unwrap();
        assert_eq!(managed.id, "home");
        assert_eq!(managed.source().host, "192.0.2.10");
        assert_eq!(managed.source().protocol, Protocol::Nts);

        let invalid = PolicyState::Invalid("malformed policy".into());
        let err = policy_mode(invalid).unwrap_err();
        assert!(err.contains("malformed policy"), "{err}");
    }

    #[test]
    fn managed_mode_rejects_both_selection_requests_before_switch() {
        let managed = managed_source("home", "192.0.2.10");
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
        assert_eq!(Config::load().server, "netnod");
        assert!(matches!(rx.try_recv(), Ok(Command::SetSource(_))));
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
