#![cfg_attr(not(test), windows_subsystem = "windows")]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, Margin, RichText, Stroke,
    Theme, ViewportCommand, Visuals,
};
use lucide_icons::Icon;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use serde::{Deserialize, Serialize};
use tray_icon::menu::{Menu, MenuEvent, MenuItem};
use tray_icon::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use windows_service::service::ServiceState;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, HWND, SYSTEMTIME};
use windows_sys::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_CLOAK};
use windows_sys::Win32::System::SystemInformation::{GetLocalTime, GetSystemTime};
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE};
use windows_sys::Win32::UI::Shell::{
    ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetSystemMetrics, SM_CXSMICON, SW_HIDE, SW_SHOWNORMAL,
};

use nts_client::autostart;
use nts_client::config::CUSTOM_ID;
use nts_client::ipc::{self, Reply, Request};
use nts_client::nts_ke::TrustContext;
use nts_client::probe::{self, Probe};
use nts_client::servers::{self, Protocol, Server};
use nts_client::service;
use nts_client::sync::Status;
use nts_client::timezone::{self, Zone};
use nts_client::tzdetect;
use nts_client::update::{self, Release, Version};

/// How often the service is asked for its status
const POLL: Duration = Duration::from_secs(2);
/// While Automatic is on, the time zone is checked against this PC's location this often
const ZONE_RECHECK: Duration = Duration::from_secs(60 * 60);
/// First update check after start-up, then this often
const UPDATE_FIRST_CHECK: Duration = Duration::from_secs(15);
const UPDATE_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
/// Per-attempt timeout when checking a custom server
const PROBE_TIMEOUT: Duration = Duration::from_secs(4);

const ACCENT: Color32 = Color32::from_rgb(0x3b, 0x82, 0xf6);
const GOOD: Color32 = Color32::from_rgb(0x22, 0xa0, 0x5b);
const WARN: Color32 = Color32::from_rgb(0xe0, 0x8e, 0x0b);
const HOLD: Color32 = Color32::from_rgb(0xc8, 0x5a, 0x1e);
const BAD: Color32 = Color32::from_rgb(0xe5, 0x48, 0x4d);

fn main() -> eframe::Result {
    let start_hidden = std::env::args().any(|a| a == "--hidden");
    let window_icon =
        eframe::icon_data::from_png_bytes(include_bytes!("../../assets/icon-256.png"))
            .expect("the bundled icon is a valid PNG");
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("NTS Client")
            .with_inner_size([420.0, 660.0])
            .with_min_inner_size([360.0, 520.0])
            .with_active(!start_hidden)
            .with_icon(window_icon),
        ..Default::default()
    };
    eframe::run_native(
        "NTS Client",
        options,
        Box::new(move |cc| {
            style(&cc.egui_ctx);
            // Cloaked, the window can be "shown" without appearing on screen or
            // in the taskbar, until the tray icon opens it
            let cloaked = start_hidden.then(|| window_hwnd(cc)).flatten();
            if let Some(hwnd) = cloaked {
                set_cloaked(hwnd, true);
            }
            Ok(Box::new(TrayApp::new(&cc.egui_ctx, start_hidden, cloaked)?))
        }),
    )
}

fn window_hwnd(cc: &eframe::CreationContext) -> Option<HWND> {
    match cc.window_handle().ok()?.as_raw() {
        RawWindowHandle::Win32(handle) => Some(handle.hwnd.get() as HWND),
        _ => None,
    }
}

/// A cloaked window isn't drawn or listed in the taskbar, even while visible
fn set_cloaked(hwnd: HWND, cloaked: bool) {
    let value: i32 = cloaked.into();
    unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_CLOAK as u32,
            (&raw const value).cast(),
            size_of::<i32>() as u32,
        );
    }
}

/// Per-user settings for the tray app, in `%APPDATA%\nts-client\tray.json`
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct Prefs {
    #[serde(default)]
    skip_ntp_warning: bool,
    /// "Start with Windows" is switched on once, the first time the app runs
    #[serde(default)]
    autostart_set_up: bool,
    /// "Automatic" time zone: set from this PC's location by the tray
    #[serde(default)]
    auto_time_zone: bool,
}

/// The last automatic time zone check
#[derive(Clone, PartialEq)]
enum Detect {
    Idle,
    Detecting,
    Done,
    Failed(String),
}

impl Prefs {
    fn path() -> Option<PathBuf> {
        std::env::var_os("APPDATA").map(|d| PathBuf::from(d).join("nts-client").join("tray.json"))
    }

    fn load() -> Self {
        Self::path()
            .and_then(|p| fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    fn save(&self) {
        if let Some(path) = Self::path() {
            if let Some(dir) = path.parent() {
                let _ = fs::create_dir_all(dir);
            }
            if let Ok(json) = serde_json::to_string_pretty(self) {
                let _ = fs::write(path, json);
            }
        }
    }
}

/// What the background thread last heard from the service
#[derive(Default)]
struct Shared {
    reply: Option<Reply>,
    /// Couldn't reach the service at all
    unreachable: Option<String>,
    /// The service refused the last server change
    refused: Option<String>,
    /// Server id we've asked to switch to and are waiting on
    pending: Option<String>,
    /// From the Service Control Manager while the pipe isn't answering: `Ok(None)` = not installed
    service: Option<Result<Option<ServiceState>, String>>,
    /// The elevated `nts-client --start` helper
    helper: Helper,
    /// Whether Windows Time is disabled, so it can't fight the service over the clock
    w32time_disabled: Option<bool>,
}

#[derive(Default, Clone, PartialEq)]
enum Helper {
    #[default]
    Idle,
    Running,
    Failed(String),
}

/// What the status card's button asks for
#[derive(Clone, Copy)]
enum ServiceAction {
    Start,
    InstallAndStart,
    /// `--start` also disables Windows Time
    DisableW32Time,
}

/// A plain NTP server waiting for the user to accept the risk
#[derive(Clone)]
enum NtpChoice {
    Listed(&'static Server),
    /// A custom server that only answered NTP
    Custom(String),
}

enum Dialog {
    None,
    /// Typing a custom server, or checking it
    Custom {
        input: String,
        checking: Option<Arc<Mutex<Option<Probe>>>>,
        /// Why the last check failed: summary and details
        failed: Option<(String, String)>,
    },
    Ntp {
        choice: NtpChoice,
        dont_show_again: bool,
    },
}

#[derive(Clone)]
enum UpdateState {
    /// A local build, which doesn't update itself
    Off,
    Idle,
    Checking,
    UpToDate,
    Available(Release),
    /// Downloading or waiting on the admin prompt; the text says which
    Installing(Release, &'static str),
    Failed {
        /// Still offered, so it can be retried
        release: Option<Release>,
        error: String,
    },
}

type Slot<T> = Arc<Mutex<Option<T>>>;

struct TrayApp {
    shared: Arc<Mutex<Shared>>,
    requests: Sender<Request>,
    dialog: Dialog,
    prefs: Prefs,
    show: Arc<AtomicBool>,
    quit: Arc<AtomicBool>,
    was_minimized: bool,
    /// Started with --hidden: undo eframe showing the window after its first frame
    hide_at_start: bool,
    /// The window while it's cloaked by a hidden start
    cloaked: Option<HWND>,
    zones: Vec<Zone>,
    zone_search: String,
    /// An elevated change to automatic time zone, while it runs; then its result
    zone_change: Option<Slot<Result<(), String>>>,
    /// Mirrors `prefs.auto_time_zone` for the location thread
    zone_auto: Arc<AtomicBool>,
    zone_detect: Arc<Mutex<Detect>>,
    /// Asks the location thread to check now
    detect_now: Sender<()>,
    autostart: bool,
    /// Why the last time zone or startup change failed
    settings_error: Option<String>,
    update: Arc<Mutex<UpdateState>>,
    /// Asks the update thread to check now
    check_now: Sender<()>,
    tooltip_says_update: bool,
    /// Removed from the tray when dropped
    _tray: TrayIcon,
}

impl TrayApp {
    fn new(
        ctx: &egui::Context,
        start_hidden: bool,
        cloaked: Option<HWND>,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let show = Arc::new(AtomicBool::new(false));
        let quit = Arc::new(AtomicBool::new(false));

        let open_item = MenuItem::new("Open", true, None);
        let quit_item = MenuItem::new("Quit", true, None);
        let menu = Menu::new();
        menu.append(&open_item)?;
        menu.append(&quit_item)?;

        let tray = TrayIconBuilder::new()
            .with_tooltip("NTS Client")
            .with_icon(tray_icon_image()?)
            .with_menu(Box::new(menu))
            .with_menu_on_left_click(false)
            .build()?;

        {
            let (show, ctx) = (show.clone(), ctx.clone());
            TrayIconEvent::set_event_handler(Some(move |event| {
                if let TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } = event
                {
                    show.store(true, Ordering::Relaxed);
                    ctx.request_repaint();
                }
            }));
        }
        {
            let (show, quit, ctx) = (show.clone(), quit.clone(), ctx.clone());
            let (open_id, quit_id) = (open_item.id().clone(), quit_item.id().clone());
            MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
                if event.id == open_id {
                    show.store(true, Ordering::Relaxed);
                } else if event.id == quit_id {
                    quit.store(true, Ordering::Relaxed);
                }
                ctx.request_repaint();
            }));
        }

        let shared = Arc::new(Mutex::new(Shared::default()));
        let (requests, request_rx) = mpsc::channel();
        {
            let (shared, ctx) = (shared.clone(), ctx.clone());
            thread::spawn(move || talk_to_service(request_rx, shared, ctx));
        }

        let update = Arc::new(Mutex::new(if update::enabled() {
            UpdateState::Idle
        } else {
            UpdateState::Off
        }));
        let (check_now, check_rx) = mpsc::channel();
        if update::enabled() {
            let (update, ctx) = (update.clone(), ctx.clone());
            thread::spawn(move || check_for_updates(check_rx, update, ctx));
        }

        let mut prefs = Prefs::load();
        if !prefs.autostart_set_up {
            if let Ok(exe) = std::env::current_exe() {
                let _ = autostart::enable(&exe);
            }
            prefs.autostart_set_up = true;
            prefs.save();
        }

        let zone_auto = Arc::new(AtomicBool::new(prefs.auto_time_zone));
        let zone_detect = Arc::new(Mutex::new(Detect::Idle));
        let (detect_now, detect_rx) = mpsc::channel();
        {
            let (auto, state, ctx) = (zone_auto.clone(), zone_detect.clone(), ctx.clone());
            thread::spawn(move || follow_location(detect_rx, auto, state, ctx));
        }

        Ok(Self {
            shared,
            requests,
            dialog: Dialog::None,
            prefs,
            show,
            quit,
            was_minimized: false,
            hide_at_start: start_hidden,
            cloaked,
            zones: timezone::list(),
            zone_search: String::new(),
            zone_change: None,
            zone_auto,
            zone_detect,
            detect_now,
            autostart: autostart::is_enabled(),
            settings_error: None,
            update,
            check_now,
            tooltip_says_update: false,
            _tray: tray,
        })
    }

    fn send(&self, pending_id: &str, request: Request) {
        if let Ok(mut s) = self.shared.lock() {
            s.pending = Some(pending_id.into());
            s.refused = None;
        }
        let _ = self.requests.send(request);
    }

    /// True while the service reports an administrator-managed policy lock
    fn managed(&self) -> bool {
        self.shared
            .lock()
            .ok()
            .and_then(|s| s.reply.as_ref().map(is_managed_reply))
            .unwrap_or(false)
    }

    fn use_listed(&self, server: &Server, accept_unauthenticated: bool) {
        if self.managed() {
            return;
        }
        self.send(
            server.id,
            Request::SetServer {
                id: server.id.into(),
                accept_unauthenticated,
            },
        );
    }

    fn use_custom(&self, host: String, protocol: Protocol) {
        if self.managed() {
            return;
        }
        self.send(
            CUSTOM_ID,
            Request::SetCustom {
                host,
                protocol,
                accept_unauthenticated: protocol == Protocol::Ntp,
            },
        );
    }

    /// Plain NTP: straight away if the user turned the warning off, else ask
    fn use_ntp(&mut self, choice: NtpChoice) {
        if self.prefs.skip_ntp_warning {
            self.accept_ntp(choice);
        } else {
            self.dialog = Dialog::Ntp {
                choice,
                dont_show_again: false,
            };
        }
    }

    fn accept_ntp(&self, choice: NtpChoice) {
        match choice {
            NtpChoice::Listed(server) => self.use_listed(server, true),
            NtpChoice::Custom(host) => self.use_custom(host, Protocol::Ntp),
        }
    }
}

/// Background thread: while Automatic is on, sets the time zone from this PC's
/// location at start-up, when it's switched on, and then hourly
fn follow_location(
    detect_now: Receiver<()>,
    auto: Arc<AtomicBool>,
    state: Arc<Mutex<Detect>>,
    ctx: egui::Context,
) {
    let mut wait = Duration::ZERO;
    loop {
        match detect_now.recv_timeout(wait) {
            Ok(()) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        wait = ZONE_RECHECK;
        if !auto.load(Ordering::Relaxed) {
            continue;
        }
        let set = |new: Detect| {
            if let Ok(mut s) = state.lock() {
                *s = new;
            }
            ctx.request_repaint();
        };
        set(Detect::Detecting);
        let result = tzdetect::detect().and_then(|found| {
            // Picked a zone by hand while this was running: leave theirs
            if !auto.load(Ordering::Relaxed) {
                return Ok(());
            }
            apply_zone(&found.windows_key)
        });
        set(match result {
            Ok(()) if !auto.load(Ordering::Relaxed) => Detect::Idle,
            Ok(()) => Detect::Done,
            Err(e) => Detect::Failed(e),
        });
    }
}

fn apply_zone(key: &str) -> Result<(), String> {
    if timezone::current().as_deref() == Some(key) {
        return Ok(());
    }
    let zone = timezone::list()
        .into_iter()
        .find(|z| z.key == key)
        .ok_or_else(|| format!("the {key} time zone isn't on this PC"))?;
    timezone::set(&zone)
}

/// Background thread: checks GitHub soon after start-up, then daily, or when asked
fn check_for_updates(check_now: Receiver<()>, state: Arc<Mutex<UpdateState>>, ctx: egui::Context) {
    let mut wait = UPDATE_FIRST_CHECK;
    loop {
        match check_now.recv_timeout(wait) {
            Ok(()) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        wait = UPDATE_INTERVAL;
        let set = |new: UpdateState| {
            if let Ok(mut s) = state.lock() {
                *s = new;
            }
            ctx.request_repaint();
        };
        // Don't disturb an install in progress
        if matches!(state.lock().as_deref(), Ok(UpdateState::Installing(..))) {
            continue;
        }
        set(UpdateState::Checking);
        set(match update::check() {
            Ok(Some(release)) => UpdateState::Available(release),
            Ok(None) => UpdateState::UpToDate,
            Err(error) => UpdateState::Failed {
                release: None,
                error,
            },
        });
    }
}

/// Background thread: polls the service and forwards server changes, so a slow or missing service never blocks the UI
fn talk_to_service(requests: Receiver<Request>, shared: Arc<Mutex<Shared>>, ctx: egui::Context) {
    loop {
        let request = match requests.recv_timeout(POLL) {
            Ok(r) => r,
            Err(RecvTimeoutError::Timeout) => Request::Status,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        let is_change = !matches!(request, Request::Status);
        let result = ipc::request(ipc::PIPE_NAME, &request);
        let w32time_disabled = service::w32time_disabled().ok();
        if let Ok(mut s) = shared.lock() {
            s.w32time_disabled = w32time_disabled;
            match result {
                Ok(reply) => {
                    if is_change {
                        s.refused = reply.error.clone();
                        s.pending = None;
                    }
                    s.unreachable = None;
                    s.reply = Some(reply);
                    s.service = None;
                }
                Err(e) => {
                    if is_change {
                        s.pending = None;
                    }
                    s.unreachable = Some(match e.kind() {
                        std::io::ErrorKind::NotFound => {
                            "The service isn't running, or is an older version without \
                             the tray connection."
                                .into()
                        }
                        _ => e.to_string(),
                    });
                    // Read-only query, fine without admin rights
                    s.service = Some(service::query());
                }
            }
        }
        ctx.request_repaint();
    }
}

impl eframe::App for TrayApp {
    /// Also runs while the window is hidden, so the tray can bring it back
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.quit.load(Ordering::Relaxed) {
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }
        let update_ready = matches!(
            self.update.lock().as_deref(),
            Ok(UpdateState::Available(_)
                | UpdateState::Failed {
                    release: Some(_),
                    ..
                })
        );
        if update_ready != self.tooltip_says_update {
            let tooltip = if update_ready {
                "NTS Client · update available"
            } else {
                "NTS Client"
            };
            let _ = self._tray.set_tooltip(Some(tooltip));
            self.tooltip_says_update = update_ready;
        }
        if self.show.swap(false, Ordering::Relaxed) {
            if let Some(hwnd) = self.cloaked.take() {
                set_cloaked(hwnd, false);
            }
            // May have been changed from Task Manager while hidden
            self.autostart = autostart::is_enabled();
            ctx.send_viewport_cmd(ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(ViewportCommand::Focus);
            return;
        }

        let (minimized, close_requested) = ctx.input(|i| {
            let v = i.viewport();
            (v.minimized == Some(true), v.close_requested())
        });
        if minimized && !self.was_minimized {
            ctx.send_viewport_cmd(ViewportCommand::Visible(false));
        }
        self.was_minimized = minimized;
        if close_requested {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(ViewportCommand::Visible(false));
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        // eframe shows the window after drawing its first frame, whatever the
        // viewport asked for, then carries out that frame's commands. ui()
        // only runs on drawn frames, so hiding here undoes the show at once.
        if self.hide_at_start {
            self.hide_at_start = false;
            ui.ctx().send_viewport_cmd(ViewportCommand::Visible(false));
        }
        let (reply, unreachable, refused, pending, svc, helper, w32time_disabled) =
            match self.shared.lock() {
                Ok(s) => (
                    s.reply.clone(),
                    s.unreachable.clone(),
                    s.refused.clone(),
                    s.pending.clone(),
                    s.service.clone(),
                    s.helper.clone(),
                    s.w32time_disabled,
                ),
                Err(_) => {
                    let e = Some("internal error".into());
                    (None, e, None, None, None, Helper::Idle, None)
                }
            };
        let connected = unreachable.is_none() && reply.is_some();
        let managed = reply.as_ref().is_some_and(is_managed_reply);
        let update_state = self
            .update
            .lock()
            .map(|u| u.clone())
            .unwrap_or(UpdateState::Off);

        let mut picked = None;
        let mut action = None;
        let mut update_action = None;
        let panel = egui::Frame::new()
            .fill(ui.visuals().panel_fill)
            .inner_margin(Margin::same(16));
        egui::CentralPanel::default().frame(panel).show(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 12.0;
                if let Some(release) = offered_release(&update_state) {
                    card(ui, |ui| {
                        update_action = update_banner(ui, release, &update_state)
                    });
                }
                card(ui, clock);
                card(ui, |ui| {
                    action = status(
                        ui,
                        reply.as_ref(),
                        unreachable.as_deref(),
                        svc.as_ref(),
                        &helper,
                        w32time_disabled,
                    );
                });
                card(ui, |ui| {
                    picked = server_picker(ui, reply.as_ref(), connected, pending.as_deref());
                    if let Some(e) = &refused {
                        ui.colored_label(BAD, format!("Not changed: {e}"));
                    }
                    ui.add_space(6.0);
                    self.timezone_picker(ui);
                    ui.add_space(6.0);
                    self.startup_toggle(ui);
                    if let Some(e) = &self.settings_error {
                        ui.colored_label(BAD, e);
                    }
                });
                if let Some(a) = version_line(ui, &update_state) {
                    update_action = Some(a);
                }
            });
        });

        match update_action {
            Some(UpdateAction::CheckNow) => {
                let _ = self.check_now.send(());
            }
            Some(UpdateAction::Install(release)) => self.install_update(ui.ctx(), release),
            None => {}
        }

        if let Some(action) = action {
            self.run_helper(ui.ctx(), action);
        }
        if managed {
            // A managed policy can arrive after a dialog was opened: close it
            // and never send a source change while the lock is reported.
            self.dialog = Dialog::None;
        } else {
            match picked {
                Some(Pick::Listed(server)) if server.protocol == Protocol::Nts => {
                    self.use_listed(server, false)
                }
                Some(Pick::Listed(server)) => self.use_ntp(NtpChoice::Listed(server)),
                Some(Pick::SavedCustom(host, Protocol::Nts)) => {
                    self.use_custom(host, Protocol::Nts)
                }
                Some(Pick::SavedCustom(host, Protocol::Ntp)) => {
                    self.use_ntp(NtpChoice::Custom(host))
                }
                Some(Pick::NewCustom) => {
                    self.dialog = Dialog::Custom {
                        input: String::new(),
                        checking: None,
                        failed: None,
                    }
                }
                None => {}
            }
        }

        self.dialogs(ui.ctx(), managed);

        // Tick the clock on the next second
        let ms_into_second = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_millis())
            .unwrap_or(0);
        ui.ctx()
            .request_repaint_after(Duration::from_millis(1000 - ms_into_second as u64 + 5));
    }
}

impl TrayApp {
    /// Downloads and verifies the installer, starts it, then quits so it can replace this exe
    fn install_update(&self, ctx: &egui::Context, release: Release) {
        let (state, quit, ctx) = (self.update.clone(), self.quit.clone(), ctx.clone());
        thread::spawn(move || {
            let set = |new: UpdateState| {
                if let Ok(mut s) = state.lock() {
                    *s = new;
                }
                ctx.request_repaint();
            };
            set(UpdateState::Installing(release.clone(), "Downloading..."));
            let result = update::download(&release).and_then(|path| {
                set(UpdateState::Installing(
                    release.clone(),
                    "Approve the Windows prompt to continue...",
                ));
                update::run_installer(&path)
            });
            match result {
                Ok(()) => {
                    quit.store(true, Ordering::Relaxed);
                    ctx.request_repaint();
                }
                Err(error) => set(UpdateState::Failed {
                    release: Some(release),
                    error,
                }),
            }
        });
    }

    fn run_helper(&self, ctx: &egui::Context, action: ServiceAction) {
        let args = match action {
            ServiceAction::Start | ServiceAction::DisableW32Time => "--start",
            ServiceAction::InstallAndStart => "--install --start",
        };
        if let Ok(mut s) = self.shared.lock() {
            s.helper = Helper::Running;
        }
        let (shared, ctx) = (self.shared.clone(), ctx.clone());
        thread::spawn(move || {
            let result = run_elevated(args);
            if let Ok(mut s) = shared.lock() {
                s.helper = match result {
                    Ok(()) => Helper::Idle,
                    Err(e) => Helper::Failed(e),
                };
                // Look again straight away rather than waiting for the next poll
                s.service = Some(service::query());
            }
            ctx.request_repaint();
        });
    }

    fn timezone_picker(&mut self, ui: &mut egui::Ui) {
        caption(ui, "Time zone");
        // A finished admin-prompt change reports back here
        let finished = self
            .zone_change
            .as_ref()
            .and_then(|slot| slot.lock().ok().and_then(|mut r| r.take()));
        if let Some(result) = finished {
            self.zone_change = None;
            self.settings_error = result.err();
        }

        // Ours, or Windows' own "Set time zone automatically"
        let automatic = self.prefs.auto_time_zone || timezone::auto_update_on();
        let current = timezone::current();
        let selected = self
            .zones
            .iter()
            .position(|z| Some(&z.key) == current.as_ref());
        let current_name = match selected {
            Some(i) => self.zones[i].display.clone(),
            None => current.unwrap_or_else(|| "—".into()),
        };
        let text = if automatic {
            "Automatic".to_string()
        } else {
            current_name.clone()
        };

        let mut pick = None;
        let busy = self.zone_change.is_some();
        let detect = self
            .zone_detect
            .lock()
            .map(|d| d.clone())
            .unwrap_or(Detect::Idle);
        let visuals = ui.visuals();
        let subtle = visuals
            .weak_text_color()
            .lerp_to_gamma(visuals.text_color(), 0.4);
        // The dropdown and the lines under it sit close together
        ui.scope(|ui| {
            ui.spacing_mut().item_spacing.y = 3.0;
            ui.add_enabled_ui(!busy, |ui| {
                egui::ComboBox::from_id_salt("timezone")
                    .width(ui.available_width())
                    .height(360.0)
                    .selected_text(RichText::new(text).size(15.0))
                    .show_ui(ui, |ui| {
                        let search = ui.add(
                            egui::TextEdit::singleline(&mut self.zone_search)
                                .hint_text("Search, e.g. Singapore or UTC+08")
                                .desired_width(f32::INFINITY),
                        );
                        if ui.memory(|m| m.focused().is_none()) {
                            search.request_focus();
                        }
                        let query = self.zone_search.to_lowercase();
                        if ("automatic".contains(&query) || query.is_empty())
                            && ui.selectable_label(automatic, "Automatic").clicked()
                            && !automatic
                        {
                            pick = Some(ZonePick::Automatic);
                        }
                        for (i, zone) in self.zones.iter().enumerate() {
                            let matches = query.is_empty()
                                || zone.display.to_lowercase().contains(&query)
                                || zone.key.to_lowercase().contains(&query);
                            let is_selected = !automatic && selected == Some(i);
                            if matches
                                && ui.selectable_label(is_selected, &zone.display).clicked()
                                && !is_selected
                            {
                                pick = Some(ZonePick::Zone(i));
                            }
                        }
                    });
            });

            if busy {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(
                        RichText::new("Approve the Windows prompt to continue...")
                            .small()
                            .color(subtle),
                    );
                });
            } else {
                if self.prefs.auto_time_zone {
                    match &detect {
                        Detect::Detecting => {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.label(
                                    RichText::new("Finding your location...")
                                        .small()
                                        .color(subtle),
                                );
                            });
                        }
                        Detect::Failed(e) => {
                            ui.label(
                                RichText::new(format!(
                                    "Couldn't set the time zone automatically: {e}"
                                ))
                                .small()
                                .color(BAD),
                            );
                        }
                        Detect::Idle | Detect::Done => {}
                    }
                }
                ui.label(
                    RichText::new(format!("Selected: {current_name}"))
                        .small()
                        .color(subtle),
                );
            }
        });

        match pick {
            Some(ZonePick::Automatic) => {
                self.zone_search.clear();
                self.settings_error = None;
                self.prefs.auto_time_zone = true;
                self.prefs.save();
                self.zone_auto.store(true, Ordering::Relaxed);
                let _ = self.detect_now.send(());
            }
            Some(ZonePick::Zone(i)) => {
                self.zone_search.clear();
                if self.prefs.auto_time_zone {
                    self.prefs.auto_time_zone = false;
                    self.prefs.save();
                    self.zone_auto.store(false, Ordering::Relaxed);
                    if let Ok(mut d) = self.zone_detect.lock() {
                        *d = Detect::Idle;
                    }
                }
                let zone = self.zones[i].clone();
                if timezone::auto_update_on() {
                    // Windows' own automatic time zone would change it back
                    self.change_zone_elevated(ui.ctx(), zone);
                } else {
                    self.settings_error = timezone::set(&zone).err();
                }
            }
            None => {}
        }
    }

    /// Switches off Windows' own automatic time zone, then sets `zone`.
    /// Changing that setting needs administrator permission.
    fn change_zone_elevated(&mut self, ctx: &egui::Context, zone: Zone) {
        let slot = Arc::new(Mutex::new(None));
        let (out, ctx) = (slot.clone(), ctx.clone());
        thread::spawn(move || {
            let result = run_elevated("--auto-timezone off").and_then(|()| timezone::set(&zone));
            if let Ok(mut r) = out.lock() {
                *r = Some(result);
            }
            ctx.request_repaint();
        });
        self.settings_error = None;
        self.zone_change = Some(slot);
    }

    fn startup_toggle(&mut self, ui: &mut egui::Ui) {
        let mut on = self.autostart;
        if ui.checkbox(&mut on, "Start with Windows").changed() {
            let result = if on {
                std::env::current_exe().and_then(|exe| autostart::enable(&exe))
            } else {
                autostart::disable()
            };
            self.settings_error = result
                .err()
                .map(|e| format!("Could not change the startup setting: {e}"));
            self.autostart = autostart::is_enabled();
        }
        ui.label(
            RichText::new("Opens in the tray when you sign in.")
                .small()
                .weak(),
        );
    }

    fn dialogs(&mut self, ctx: &egui::Context, managed: bool) {
        if managed {
            self.dialog = Dialog::None;
            return;
        }
        match std::mem::replace(&mut self.dialog, Dialog::None) {
            Dialog::None => {}
            Dialog::Custom {
                input,
                checking,
                failed,
            } => self.custom_dialog(ctx, input, checking, failed),
            Dialog::Ntp {
                choice,
                mut dont_show_again,
            } => match ntp_dialog(ctx, &choice, &mut dont_show_again) {
                Some(true) => {
                    if dont_show_again {
                        self.prefs.skip_ntp_warning = true;
                        self.prefs.save();
                    }
                    self.accept_ntp(choice);
                }
                Some(false) => {}
                None => {
                    self.dialog = Dialog::Ntp {
                        choice,
                        dont_show_again,
                    }
                }
            },
        }
    }

    fn custom_dialog(
        &mut self,
        ctx: &egui::Context,
        mut input: String,
        mut checking: Option<Arc<Mutex<Option<Probe>>>>,
        mut failed: Option<(String, String)>,
    ) {
        // A finished check decides what happens next
        let result = checking
            .as_ref()
            .and_then(|c| c.lock().ok().and_then(|mut r| r.take()));
        if let Some(result) = result {
            checking = None;
            let host = input.trim().to_string();
            match result {
                Probe::Nts { .. } => return self.use_custom(host, Protocol::Nts),
                Probe::NtpOnly { .. } => return self.use_ntp(NtpChoice::Custom(host)),
                Probe::Neither {
                    nts_error,
                    ntp_error,
                } => {
                    failed = Some((
                        format!("No NTS or NTP server is running on {host}."),
                        format!("NTS: {nts_error}\nNTP: {ntp_error}"),
                    ));
                }
            }
        }

        let mut close = false;
        let mut start = false;
        let modal = egui::Modal::new(egui::Id::unique("custom-server")).show(ctx, |ui| {
            ui.set_width(340.0);
            ui.spacing_mut().item_spacing.y = 8.0;
            ui.label(RichText::new("Custom server").size(18.0).strong());
            ui.label(
                RichText::new(
                    "Enter a hostname or IP address. NTS is tried first, then plain NTP.",
                )
                .weak(),
            );

            let busy = checking.is_some();
            let edit = ui.add_enabled(
                !busy,
                egui::TextEdit::singleline(&mut input)
                    .hint_text("time.example.com or 192.168.1.10")
                    .desired_width(f32::INFINITY)
                    .margin(Margin::symmetric(8, 6)),
            );
            if !busy && failed.is_none() && input.is_empty() {
                edit.request_focus();
            }
            let entered = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));

            if busy {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(format!("Checking {}...", input.trim()));
                });
            } else if let Some((summary, details)) = &failed {
                ui.colored_label(BAD, summary);
                ui.label(RichText::new(details).weak().small());
            }

            ui.add_space(4.0);
            ui.horizontal(|ui| {
                let valid = nts_client::config::valid_host(input.trim());
                let check = ui.add_enabled(!busy && valid, accent_button("Check and use"));
                if check.clicked() || (entered && valid && !busy) {
                    start = true;
                }
                if ui.button("Cancel").clicked() {
                    close = true;
                }
            });
        });
        if modal.should_close() && checking.is_none() {
            close = true;
        }
        if close {
            return;
        }

        if start {
            failed = None;
            let slot = Arc::new(Mutex::new(None));
            let (host, out, ctx) = (input.trim().to_string(), slot.clone(), ctx.clone());
            thread::spawn(move || {
                let result = probe::probe(&host, PROBE_TIMEOUT, &TrustContext::System);
                if let Ok(mut r) = out.lock() {
                    *r = Some(result);
                }
                ctx.request_repaint();
            });
            checking = Some(slot);
        }
        self.dialog = Dialog::Custom {
            input,
            checking,
            failed,
        };
    }
}

enum ZonePick {
    Automatic,
    Zone(usize),
}

enum UpdateAction {
    CheckNow,
    Install(Release),
}

/// The release the banner offers, if any
fn offered_release(state: &UpdateState) -> Option<&Release> {
    match state {
        UpdateState::Available(r)
        | UpdateState::Installing(r, _)
        | UpdateState::Failed {
            release: Some(r), ..
        } => Some(r),
        _ => None,
    }
}

fn update_banner(
    ui: &mut egui::Ui,
    release: &Release,
    state: &UpdateState,
) -> Option<UpdateAction> {
    let mut action = None;
    ui.horizontal(|ui| {
        ui.label(icon(Icon::CircleArrowUp).size(18.0).color(ACCENT));
        ui.label(
            RichText::new(format!("Version {} is available", release.version))
                .size(15.0)
                .strong(),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if let UpdateState::Installing(..) = state {
                ui.spinner();
            } else if ui.add(accent_button("Install")).clicked() {
                action = Some(UpdateAction::Install(release.clone()));
            }
        });
    });
    match state {
        UpdateState::Installing(_, step) => {
            ui.label(RichText::new(*step).weak());
        }
        UpdateState::Failed { error, .. } => {
            ui.colored_label(BAD, error);
        }
        _ => {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Needs administrator permission. The service restarts after.")
                        .small()
                        .weak(),
                );
                let link = ui.link(RichText::new("What's new").small());
                if link.on_hover_text(&release.changelog_url).clicked() {
                    open_in_browser(&release.changelog_url);
                }
            });
        }
    }
    action
}

/// "NTS Client 1.0.0 (abc1234) · Up to date · Check now" under the cards
fn version_line(ui: &mut egui::Ui, state: &UpdateState) -> Option<UpdateAction> {
    let mut action = None;
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(format!(
                "NTS Client {} ({})",
                Version::current(),
                update::COMMIT
            ))
            .small()
            .weak(),
        );
        let (text, can_check) = match state {
            UpdateState::Off => ("Local build, doesn't update itself".to_string(), false),
            UpdateState::Idle => (String::new(), true),
            UpdateState::Checking => ("Checking for updates...".into(), false),
            UpdateState::UpToDate => ("Up to date".into(), true),
            UpdateState::Available(_) | UpdateState::Installing(..) => (String::new(), false),
            UpdateState::Failed {
                release: Some(_), ..
            } => (String::new(), false),
            UpdateState::Failed { error, .. } => (format!("Update check failed: {error}"), true),
        };
        if !text.is_empty() {
            ui.label(RichText::new("·").small().weak());
            ui.label(RichText::new(text).small().weak());
        }
        if can_check && ui.link(RichText::new("Check now").small()).clicked() {
            action = Some(UpdateAction::CheckNow);
        }
    });
    action
}

/// Asks before using plain NTP. `Some(true)` = accepted, `Some(false)` = cancelled.
fn ntp_dialog(ctx: &egui::Context, choice: &NtpChoice, dont_show_again: &mut bool) -> Option<bool> {
    let (title, intro) = match choice {
        NtpChoice::Listed(s) => (
            "Unauthenticated time source".to_string(),
            format!("{} ({}) uses plain NTP.", s.name, s.host),
        ),
        NtpChoice::Custom(host) => (
            "This server only supports NTP".to_string(),
            format!("{host} answered plain NTP, but not NTS."),
        ),
    };
    let mut answer = None;
    let modal = egui::Modal::new(egui::Id::unique("confirm-ntp")).show(ctx, |ui| {
        ui.set_width(340.0);
        ui.spacing_mut().item_spacing.y = 8.0;
        ui.horizontal(|ui| {
            ui.label(icon(Icon::TriangleAlert).size(20.0).color(WARN));
            ui.label(RichText::new(title).size(18.0).strong());
        });
        ui.label(format!(
            "{intro} Its replies aren't signed, so anyone between you and the server \
             (your Wi-Fi, your ISP, or a hijacked route) could send a fake time, and \
             the service would set your clock to it."
        ));
        ui.label(
            RichText::new(
                "A wrong clock can break HTTPS certificate checks, two-factor codes and \
                 file timestamps. NTS servers sign every reply to prevent this.",
            )
            .weak(),
        );
        ui.checkbox(dont_show_again, "Don't show this again");
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            let use_it = egui::Button::new(RichText::new("Use it anyway").color(Color32::WHITE))
                .fill(WARN)
                .corner_radius(CornerRadius::same(6));
            if ui.add(use_it).clicked() {
                answer = Some(true);
            }
            if ui.button("Cancel").clicked() {
                answer = Some(false);
            }
        });
    });
    if answer.is_none() && modal.should_close() {
        answer = Some(false); // Escape or a click outside
    }
    answer
}

/// A rounded panel
fn card<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    let v = ui.visuals();
    egui::Frame::new()
        .fill(v.faint_bg_color)
        .stroke(Stroke::new(1.0, v.widgets.noninteractive.bg_stroke.color))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(16))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

fn accent_button(text: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(text).color(Color32::WHITE))
        .fill(ACCENT)
        .corner_radius(CornerRadius::same(6))
}

fn caption(ui: &mut egui::Ui, text: &str) {
    ui.label(RichText::new(text.to_uppercase()).small().weak());
}

fn clock(ui: &mut egui::Ui) {
    let local = system_time(GetLocalTime);
    let utc = system_time(GetSystemTime);
    let to_min = |t: &SYSTEMTIME| t.wHour as i32 * 60 + t.wMinute as i32;
    let mut diff = to_min(&local) - to_min(&utc);
    if diff > 14 * 60 {
        diff -= 24 * 60;
    } else if diff < -12 * 60 {
        diff += 24 * 60;
    }
    ui.vertical_centered(|ui| {
        ui.label(
            RichText::new(format!(
                "{:02}:{:02}:{:02}",
                local.wHour, local.wMinute, local.wSecond
            ))
            .family(light_family(ui))
            .size(54.0),
        );
        ui.label(
            RichText::new(format!(
                "{}, {} {} {}",
                WEEKDAYS[local.wDayOfWeek as usize % 7],
                local.wDay,
                MONTHS[(local.wMonth as usize).saturating_sub(1) % 12],
                local.wYear
            ))
            .size(15.0),
        );
        ui.label(
            RichText::new(format!(
                "UTC {:02}:{:02}:{:02}  ·  UTC{}{:02}:{:02}",
                utc.wHour,
                utc.wMinute,
                utc.wSecond,
                if diff < 0 { '−' } else { '+' },
                diff.abs() / 60,
                diff.abs() % 60
            ))
            .weak(),
        );
    });
}

const WEEKDAYS: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];
const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

fn system_time(get: unsafe extern "system" fn(*mut SYSTEMTIME)) -> SYSTEMTIME {
    let mut st: SYSTEMTIME = unsafe { std::mem::zeroed() };
    unsafe { get(&mut st) };
    st
}

/// Display limits keep long IDs, hostnames and reasons from overflowing.
const ID_DISPLAY_CHARS: usize = 28;
const HOST_DISPLAY_CHARS: usize = 48;
const REASON_DISPLAY_CHARS: usize = 120;
const BADGE_DISPLAY_CHARS: usize = 48;
/// The default poll is 64 s. Older than three poll intervals without a fresh
/// applied measurement is not presented as currently healthy authentication.
const FRESH_AGE_LIMIT_S: f64 = 192.0;

/// Tone maps directly to the four existing status colours plus two distinct
/// states, so searching/fallback/holdover/error cannot collapse into "good".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tone {
    Good,
    Warn,
    Hold,
    Bad,
    Search,
    Neutral,
}

impl Tone {
    fn color(self) -> Color32 {
        match self {
            Tone::Good => GOOD,
            Tone::Warn => WARN,
            Tone::Hold => HOLD,
            Tone::Bad => BAD,
            Tone::Search => ACCENT,
            Tone::Neutral => Color32::GRAY,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SelectionKind {
    Searching,
    Synchronized,
    Fallback,
    Holdover,
    Error,
    Unknown,
}

impl SelectionKind {
    fn parse(raw: Option<&str>) -> Self {
        match raw {
            Some("searching") => Self::Searching,
            Some("synchronized") => Self::Synchronized,
            Some("fallback") => Self::Fallback,
            Some("holdover") => Self::Holdover,
            Some("error") => Self::Error,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
struct BadgeModel {
    text: String,
    nts: bool,
    tone: Tone,
}

/// Pure presentation of one status reply, independent of egui layout.
#[derive(Debug, Clone, PartialEq)]
struct StatusModel {
    tone: Tone,
    title: String,
    badge: Option<BadgeModel>,
    /// Reply came from an older service without structured selection fields.
    limited: bool,
    /// Last valid measurement is older than [`FRESH_AGE_LIMIT_S`].
    stale: bool,
    host: Option<String>,
    favorite: Option<String>,
    active: Option<String>,
    last_success: Option<String>,
    reason: Option<String>,
    reason_tone: Tone,
    offset: Option<String>,
    rtt: Option<String>,
    stratum: Option<String>,
    drift: Option<String>,
    age: Option<String>,
    next_check: Option<String>,
    legacy_last_sync: Option<f64>,
}

/// Managed when either the compatibility flag or the mode field says so.
fn is_managed_reply(reply: &Reply) -> bool {
    reply.managed || reply.status.mode.as_deref() == Some("managed")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SourceGate {
    Managed,
    Disconnected,
    Pending,
    Allowed,
}

/// Decides whether manual source actions are available at all.
fn source_gate(reply: Option<&Reply>, connected: bool, pending: bool) -> SourceGate {
    if reply.is_some_and(is_managed_reply) {
        SourceGate::Managed
    } else if !connected || reply.is_none() {
        SourceGate::Disconnected
    } else if pending {
        SourceGate::Pending
    } else {
        SourceGate::Allowed
    }
}

fn selection_allowed(gate: SourceGate) -> bool {
    gate == SourceGate::Allowed
}

fn custom_probe_allowed(gate: SourceGate) -> bool {
    gate == SourceGate::Allowed
}

fn elide(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn format_offset(value: Option<f64>) -> Option<String> {
    value
        .filter(|v| v.is_finite())
        .map(|v| format!("{v:+.2} ms"))
}

fn format_rtt(value: Option<f64>) -> Option<String> {
    value
        .filter(|v| v.is_finite() && *v >= 0.0)
        .map(|v| format!("{v:.1} ms"))
}

fn format_drift(value: Option<f64>) -> Option<String> {
    value
        .filter(|v| v.is_finite())
        .map(|v| format!("{v:+.2} ppm"))
}

fn format_stratum(value: Option<u8>) -> Option<String> {
    value.map(|v| v.to_string())
}

fn format_age(age_s: Option<f64>) -> Option<String> {
    let a = age_s.filter(|a| a.is_finite() && *a >= 0.0)?;
    Some(if a < 1.0 {
        "<1 s ago".into()
    } else if a < 60.0 {
        format!("{a:.0} s ago")
    } else if a < 3600.0 {
        format!("{:.0} min ago", a / 60.0)
    } else if a < 86_400.0 {
        format!("{:.1} h ago", a / 3600.0)
    } else {
        format!("{:.1} d ago", a / 86_400.0)
    })
}

fn format_next_check(seconds: Option<f64>) -> Option<String> {
    let s = seconds.filter(|v| v.is_finite() && *v >= 0.0)?;
    Some(if s < 1.0 {
        "now".into()
    } else if s < 60.0 {
        format!("in {s:.0} s")
    } else if s < 3600.0 {
        format!("in {:.0} min", s / 60.0)
    } else {
        format!("in {:.1} h", s / 3600.0)
    })
}

fn format_switch_reason(reason: Option<&str>) -> Option<String> {
    let raw = reason?.trim();
    if raw.is_empty() {
        return None;
    }
    let human = match raw {
        "initial" => "Initial source selection",
        "timeout-failover" => "Preferred source timed out",
        "authentication-failover" => "Preferred source failed authentication",
        "rate-limited-failover" => "Preferred source rate-limited the client",
        "higher-priority-recovered" => "Higher-priority source recovered",
        "all-sources-unavailable" => "All sources unavailable; holding frequency",
        "reconfigured" => "Configuration changed",
        "network-changed" => "Network changed",
        _ => return Some(elide(raw, REASON_DISPLAY_CHARS)),
    };
    Some(elide(&format!("{human} ({raw})"), REASON_DISPLAY_CHARS))
}

fn has_structured_status(status: &Status) -> bool {
    status.selection_state.is_some()
        || status.favorite_id.is_some()
        || status.active_id.is_some()
        || status.last_success_id.is_some()
        || status.last_valid_age_s.is_some()
        || status.stratum.is_some()
        || status.correction_state.is_some()
}

fn auth_badge(
    protocol: Option<Protocol>,
    healthy: bool,
    fresh_fallback: bool,
    error: bool,
    age: Option<f64>,
    legacy: bool,
) -> Option<BadgeModel> {
    match protocol? {
        Protocol::Nts => {
            let (text, tone) = if healthy {
                ("NTS · authenticated".to_string(), Tone::Good)
            } else if fresh_fallback {
                ("NTS · authenticated fallback".to_string(), Tone::Warn)
            } else if let Some(label) = format_age(age) {
                (
                    format!("NTS · last valid {label}"),
                    if error { Tone::Bad } else { Tone::Warn },
                )
            } else if legacy {
                ("NTS · no fresh measurement".to_string(), Tone::Warn)
            } else if error {
                ("NTS · no valid measurement".to_string(), Tone::Bad)
            } else {
                (
                    "NTS · awaiting authenticated measurement".to_string(),
                    Tone::Neutral,
                )
            };
            Some(BadgeModel {
                text: elide(&text, BADGE_DISPLAY_CHARS),
                nts: true,
                tone,
            })
        }
        Protocol::Ntp => Some(BadgeModel {
            text: "NTP · unauthenticated".into(),
            nts: false,
            tone: Tone::Warn,
        }),
    }
}

fn status_model(status: &Status) -> StatusModel {
    let legacy_state_healthy = matches!(
        status.state.as_str(),
        "Synced" | "Measuring drift" | "Stepped the clock"
    );
    let host = (!status.host.is_empty()).then(|| elide(&status.host, HOST_DISPLAY_CHARS));
    let offset = format_offset(status.offset_ms);
    let delay = format_rtt(status.delay_ms);
    let drift = format_drift(status.freq_ppm);

    if !has_structured_status(status) {
        let legacy_healthy = legacy_state_healthy
            && status.protocol == Some(Protocol::Nts)
            && status.last_sync.is_some();
        let tone = if legacy_healthy {
            Tone::Good
        } else {
            Tone::Warn
        };
        return StatusModel {
            tone,
            title: elide(&status.state, 64),
            badge: auth_badge(
                status.protocol,
                legacy_healthy,
                false,
                false,
                None,
                true,
            ),
            limited: true,
            stale: false,
            host,
            favorite: None,
            active: None,
            last_success: None,
            reason: None,
            reason_tone: Tone::Neutral,
            offset,
            rtt: delay,
            stratum: None,
            drift,
            age: None,
            next_check: None,
            legacy_last_sync: status.last_sync,
        };
    }

    let kind = SelectionKind::parse(status.selection_state.as_deref());
    let age = format_age(status.last_valid_age_s);
    let stale = status
        .last_valid_age_s
        .is_some_and(|a| a.is_finite() && a > FRESH_AGE_LIMIT_S);
    let fresh_age = status
        .last_valid_age_s
        .is_some_and(|a| a.is_finite() && (0.0..=FRESH_AGE_LIMIT_S).contains(&a));
    let correction = status.correction_state.as_deref();
    let correction_pending = correction == Some("pending-large-correction");
    let correction_manual = correction == Some("manual-needed");
    let correction_measuring = correction == Some("measuring");
    let confirmed = legacy_state_healthy
        && fresh_age
        && !correction_pending
        && !correction_manual
        && !correction_measuring
        && correction.is_none_or(|value| value == "synchronized");
    let healthy = kind == SelectionKind::Synchronized
        && confirmed
        && status.protocol == Some(Protocol::Nts);
    let (tone, title, reason_tone) = if correction_manual {
        (
            Tone::Bad,
            "Manual correction needed".to_string(),
            Tone::Bad,
        )
    } else if correction_pending {
        (Tone::Warn, "Large correction pending".to_string(), Tone::Warn)
    } else if correction_measuring && kind == SelectionKind::Synchronized {
        (Tone::Warn, "Measuring clock drift".to_string(), Tone::Warn)
    } else {
        match kind {
            SelectionKind::Synchronized if healthy => {
                (Tone::Good, "Synchronized".to_string(), Tone::Neutral)
            }
            SelectionKind::Synchronized if confirmed => (
                Tone::Warn,
                "Synchronized · authentication unconfirmed".to_string(),
                Tone::Warn,
            ),
            SelectionKind::Synchronized => (
                Tone::Warn,
                if stale {
                    "Synchronized · status stale".to_string()
                } else {
                    "Synchronization unconfirmed".to_string()
                },
                Tone::Warn,
            ),
            SelectionKind::Fallback => (Tone::Warn, "Fallback source active".to_string(), Tone::Warn),
            SelectionKind::Holdover => (
                Tone::Hold,
                "Holdover · no fresh measurement".to_string(),
                Tone::Hold,
            ),
            SelectionKind::Error => (Tone::Bad, "Source selection error".to_string(), Tone::Bad),
            SelectionKind::Searching => (
                Tone::Search,
                "Searching for a source".to_string(),
                Tone::Search,
            ),
            SelectionKind::Unknown => (
                if status.selection_state.is_none() {
                    Tone::Neutral
                } else {
                    Tone::Warn
                },
                if status.selection_state.is_none() {
                    "Waiting for selection status".to_string()
                } else {
                    "Unknown selection state".to_string()
                },
                Tone::Neutral,
            ),
        }
    };
    let mut reason = format_switch_reason(status.switch_reason.as_deref());
    let correction_reason = if correction_pending {
        Some("Large offset awaiting consistent measurements of this source; not applied")
    } else if correction_manual {
        Some("Offset is too large for an automatic step; correct the clock manually.")
    } else {
        None
    };
    if let Some(correction_reason) = correction_reason {
        reason = Some(match reason {
            Some(switch_reason) => format!("{correction_reason}; {switch_reason}"),
            None => correction_reason.to_string(),
        });
    }
    if reason.is_none() && kind == SelectionKind::Fallback {
        reason = Some("Fallback active; no switch reason reported".into());
    }
    let badge = auth_badge(
        status.protocol,
        healthy,
        kind == SelectionKind::Fallback && confirmed,
        kind == SelectionKind::Error,
        status.last_valid_age_s,
        false,
    );
    StatusModel {
        tone,
        title,
        badge,
        limited: false,
        stale,
        host,
        favorite: status
            .favorite_id
            .as_deref()
            .map(|s| elide(s, ID_DISPLAY_CHARS)),
        active: status
            .active_id
            .as_deref()
            .map(|s| elide(s, ID_DISPLAY_CHARS)),
        last_success: status
            .last_success_id
            .as_deref()
            .map(|s| elide(s, ID_DISPLAY_CHARS)),
        reason,
        reason_tone,
        offset,
        rtt: delay,
        stratum: format_stratum(status.stratum),
        drift,
        age,
        next_check: format_next_check(status.next_check_in_s),
        legacy_last_sync: None,
    }
}

/// The service's state
fn status(
    ui: &mut egui::Ui,
    reply: Option<&Reply>,
    unreachable: Option<&str>,
    svc: Option<&Result<Option<ServiceState>, String>>,
    helper: &Helper,
    w32time_disabled: Option<bool>,
) -> Option<ServiceAction> {
    let Some(reply) = reply.filter(|_| unreachable.is_none()) else {
        return service_down(ui, unreachable, svc, helper);
    };

    let model = status_model(&reply.status);
    ui.horizontal(|ui| {
        dot(ui, model.tone.color());
        ui.label(RichText::new(&model.title).size(16.0).strong());
    });
    ui.horizontal_wrapped(|ui| {
        if let Some(badge) = &model.badge {
            badge_view(ui, badge);
        }
        if let Some(host) = &model.host {
            ui.label(RichText::new(host).weak())
                .on_hover_text(&reply.status.host);
        }
    });

    if model.limited {
        ui.horizontal_wrapped(|ui| {
            ui.label(icon(Icon::TriangleAlert).small().color(WARN));
            ui.label(
                RichText::new(
                    "Limited status from an older service: selection state, source IDs, \
                     age and stratum are unavailable.",
                )
                .small()
                .color(WARN),
            );
        });
    } else {
        if model.favorite.is_some() || model.active.is_some() || model.last_success.is_some() {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!(
                        "Favorite: {}",
                        model.favorite.as_deref().unwrap_or("—")
                    ))
                    .small()
                    .weak(),
                );
                ui.label(
                    RichText::new(format!(
                        "Active: {}",
                        model.active.as_deref().unwrap_or("—")
                    ))
                    .small()
                    .weak(),
                );
                if let Some(last) = &model.last_success {
                    if Some(last.as_str()) != model.active.as_deref() {
                        ui.label(
                            RichText::new(format!("Last success: {last}"))
                                .small()
                                .weak(),
                        );
                    }
                }
            });
        }
        if let Some(reason) = &model.reason {
            let text = RichText::new(reason).small();
            if model.reason_tone == Tone::Neutral {
                ui.label(text.weak());
            } else {
                ui.label(text.color(model.reason_tone.color()));
            }
        }
    }

    ui.add_space(4.0);
    if model.limited {
        ui.columns(3, |cols| {
            stat(&mut cols[0], "Offset", model.offset.clone());
            stat(&mut cols[1], "Delay", model.rtt.clone());
            stat(&mut cols[2], "Drift", model.drift.clone());
        });
        if let Some(t) = model.legacy_last_sync {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs_f64())
                .unwrap_or(t);
            ui.label(
                RichText::new(format!("Last checked {:.0} s ago", (now - t).max(0.0)))
                    .small()
                    .weak(),
            );
        }
    } else {
        ui.columns(3, |cols| {
            stat(&mut cols[0], "Offset", model.offset.clone());
            stat(&mut cols[1], "RTT", model.rtt.clone());
            stat(&mut cols[2], "Stratum", model.stratum.clone());
        });
        ui.horizontal_wrapped(|ui| {
            match &model.age {
                Some(age) => {
                    let text = RichText::new(format!("Last valid {age}")).small();
                    if model.stale {
                        ui.label(text.color(WARN));
                    } else {
                        ui.label(text.weak());
                    }
                }
                None => {
                    ui.label(
                        RichText::new("No valid measurement since service start")
                            .small()
                            .weak(),
                    );
                }
            }
            if let Some(drift) = &model.drift {
                ui.label(RichText::new(format!("Drift {drift}")).small().weak());
            }
            if let Some(next) = &model.next_check {
                ui.label(RichText::new(format!("Next check {next}")).small().weak());
            }
        });
    }
    if w32time_disabled == Some(false) {
        return w32time_warning(ui, helper);
    }
    None
}

/// Windows Time can be started again by Windows and would clash
fn w32time_warning(ui: &mut egui::Ui, helper: &Helper) -> Option<ServiceAction> {
    let why = "Windows can start the default Windows Time Service again (via \"Sync now\" in Settings or a weekly task), and it would clash with this service regarding the clock. Disabling the service needs administrator permissions.";
    let mut pressed = None;
    ui.horizontal(|ui| {
        ui.label(icon(Icon::TriangleAlert).color(WARN))
            .on_hover_text(why);
        ui.label(RichText::new("Windows Time Service isn't disabled").color(WARN))
            .on_hover_text(why);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if *helper == Helper::Running {
                ui.spinner()
                    .on_hover_text("Approve the Windows prompt to continue");
            } else if ui
                .add(accent_button("Disable"))
                .on_hover_text(why)
                .clicked()
            {
                pressed = Some(ServiceAction::DisableW32Time);
            }
        });
    });
    if let Helper::Failed(e) = helper {
        ui.colored_label(BAD, e);
    }
    pressed
}

/// Why the service can't be reached
fn service_down(
    ui: &mut egui::Ui,
    unreachable: Option<&str>,
    svc: Option<&Result<Option<ServiceState>, String>>,
    helper: &Helper,
) -> Option<ServiceAction> {
    let Some(unreachable) = unreachable else {
        ui.horizontal(|ui| {
            dot(ui, Color32::GRAY);
            ui.label(RichText::new("Connecting...").size(16.0).strong());
        });
        return None;
    };

    let (title, detail, action) = match svc {
        Some(Ok(None)) => (
            "Service not installed",
            "The NTS Client service keeps your clock in sync in the background.".to_string(),
            Some((ServiceAction::InstallAndStart, "Install and start")),
        ),
        Some(Ok(Some(ServiceState::Stopped))) => (
            "Service stopped",
            "Your clock isn't being kept in sync.".to_string(),
            Some((ServiceAction::Start, "Start service")),
        ),
        Some(Ok(Some(ServiceState::StartPending))) => (
            "Service starting",
            "Waiting for it to answer...".to_string(),
            None,
        ),
        Some(Ok(Some(ServiceState::StopPending))) => (
            "Service stopping",
            "Waiting for it to stop...".to_string(),
            None,
        ),
        Some(Ok(Some(_))) => (
            "Service not answering",
            format!("It's running, but the connection failed: {unreachable}"),
            None,
        ),
        Some(Err(e)) => ("Service unavailable", e.clone(), None),
        None => ("Service unavailable", unreachable.to_string(), None),
    };

    ui.horizontal(|ui| {
        dot(ui, BAD);
        ui.label(RichText::new(title).size(16.0).strong());
    });
    ui.label(RichText::new(detail).weak());

    let mut pressed = None;
    match helper {
        Helper::Running => {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(RichText::new("Approve the Windows prompt to continue...").weak());
            });
        }
        _ => {
            if let Some((action, label)) = action {
                ui.add_space(2.0);
                if ui.add(accent_button(label)).clicked() {
                    pressed = Some(action);
                }
                ui.label(
                    RichText::new("Needs administrator permission")
                        .small()
                        .weak(),
                );
            }
            if let Helper::Failed(e) = helper {
                ui.colored_label(BAD, e);
            }
        }
    }
    pressed
}

/// Opens an https:// link in the default browser. eframe can do this itself,
/// but only with its `links` feature, which pulls in another crate.
fn open_in_browser(url: &str) {
    if !url.starts_with("https://") {
        return;
    }
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let (verb, file) = (wide("open"), wide(url));
    unsafe {
        let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
        info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.nShow = SW_SHOWNORMAL;
        ShellExecuteExW(&mut info);
    }
}

/// Runs nts-client.exe from next to this exe, elevated, and waits for it
fn run_elevated(args: &str) -> Result<(), String> {
    let exe = std::env::current_exe()
        .map_err(|e| e.to_string())?
        .with_file_name("nts-client.exe");
    if !exe.exists() {
        return Err(format!("{} not found", exe.display()));
    }
    let error_file = std::env::temp_dir().join(format!("nts-tray-{}.txt", std::process::id()));
    let _ = fs::remove_file(&error_file);
    let params = format!("{args} --error-file \"{}\"", error_file.display());

    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let (verb, file, params) = (wide("runas"), wide(&exe.to_string_lossy()), wide(&params));
    let code = unsafe {
        let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
        info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = params.as_ptr();
        info.nShow = SW_HIDE;
        if ShellExecuteExW(&mut info) == 0 {
            let e = std::io::Error::last_os_error();
            return Err(if e.raw_os_error() == Some(ERROR_CANCELLED as i32) {
                "Cancelled at the Windows prompt.".into()
            } else {
                e.to_string()
            });
        }
        WaitForSingleObject(info.hProcess, INFINITE);
        let mut code = 1u32;
        GetExitCodeProcess(info.hProcess, &mut code);
        CloseHandle(info.hProcess);
        code
    };
    if code == 0 {
        return Ok(());
    }
    let message = fs::read_to_string(&error_file).unwrap_or_default();
    let _ = fs::remove_file(&error_file);
    match message.trim() {
        "" => Err(format!("nts-client exited with code {code}")),
        m => Err(m.to_string()),
    }
}

fn stat(ui: &mut egui::Ui, name: &str, value: Option<String>) {
    caption(ui, name);
    ui.label(
        RichText::new(value.unwrap_or_else(|| "—".into()))
            .size(17.0)
            .strong(),
    );
}

fn dot(ui: &mut egui::Ui, colour: Color32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
    ui.painter().circle_filled(rect.center(), 5.0, colour);
}

fn badge_view(ui: &mut egui::Ui, badge: &BadgeModel) {
    let glyph = if badge.nts {
        Icon::ShieldCheck
    } else {
        Icon::ShieldAlert
    };
    let colour = badge.tone.color();
    egui::Frame::new()
        .fill(colour.gamma_multiply(0.18))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(8, 2))
        .show(ui, |ui| {
            let mut job = egui::text::LayoutJob::default();
            let format = |family: FontFamily, size: f32| egui::TextFormat {
                font_id: egui::FontId::new(size, family),
                color: colour,
                valign: egui::Align::Center,
                ..Default::default()
            };
            job.append(
                &glyph.unicode().to_string(),
                0.0,
                format(FontFamily::Name("icons".into()), 13.0),
            );
            job.append(&badge.text, 5.0, format(FontFamily::Proportional, 12.0));
            ui.label(job);
        });
}

enum Pick {
    Listed(&'static Server),
    /// The saved custom server, picked again
    SavedCustom(String, Protocol),
    /// "Custom server..."
    NewCustom,
}

fn selected_protocol(reply: &Reply) -> Option<Protocol> {
    if reply.server_id == CUSTOM_ID {
        reply.custom.as_ref().map(|custom| custom.protocol)
    } else {
        servers::find(&reply.server_id).map(|server| server.protocol)
    }
}

fn server_picker(
    ui: &mut egui::Ui,
    reply: Option<&Reply>,
    connected: bool,
    pending: Option<&str>,
) -> Option<Pick> {
    caption(ui, "Time server");
    if reply.is_some_and(is_managed_reply) {
        ui.horizontal(|ui| {
            ui.label(icon(Icon::Lock).color(ACCENT));
            ui.label(RichText::new("Managed by your administrator").strong());
        });
        ui.label(
            RichText::new(
                "The service uses the ordered NTS-only sources from policy.json and rejects \
                 server changes. Manual server selection and custom/NTP checks are disabled \
                 in the tray.",
            )
            .small()
            .weak(),
        );
        return None;
    }

    let current_id = reply.map(|r| r.server_id.as_str());
    let custom = reply.and_then(|r| r.custom.clone());
    let selected_text = match (current_id, &custom) {
        (Some(CUSTOM_ID), Some(c)) => format!("Custom: {}", c.host),
        (Some(id), _) => servers::find(id).map_or(id.to_string(), |s| s.name.to_string()),
        (None, _) => "—".into(),
    };
    let gate = source_gate(reply, connected, pending.is_some());

    let mut pick = None;
    ui.add_enabled_ui(selection_allowed(gate), |ui| {
        egui::ComboBox::from_id_salt("server")
            .width(ui.available_width())
            .height(400.0)
            .selected_text(RichText::new(selected_text).size(15.0))
            .show_ui(ui, |ui| {
                for (protocol, heading) in [
                    (Protocol::Nts, "Authenticated (NTS)"),
                    (Protocol::Ntp, "Unauthenticated (NTP)"),
                ] {
                    ui.add_space(4.0);
                    caption(ui, heading);
                    for s in servers::SERVERS.iter().filter(|s| s.protocol == protocol) {
                        let selected = current_id == Some(s.id);
                        let text = format!("{}  ·  {}", s.name, s.host);
                        if ui.selectable_label(selected, text).clicked() && !selected {
                            pick = Some(Pick::Listed(s));
                        }
                    }
                }
                ui.add_space(4.0);
                caption(ui, "Custom");
                if let Some(c) = &custom {
                    let selected = current_id == Some(CUSTOM_ID);
                    let text = format!("{}  ·  {}", c.host, c.protocol.label());
                    if ui.selectable_label(selected, text).clicked() && !selected {
                        pick = Some(Pick::SavedCustom(c.host.clone(), c.protocol));
                    }
                }
                if custom_probe_allowed(gate)
                    && ui.selectable_label(false, "Custom server...").clicked()
                {
                    pick = Some(Pick::NewCustom);
                }
            });
    });

    if pending.is_some() {
        ui.horizontal(|ui| {
            ui.spinner();
            ui.label(RichText::new("Switching...").weak());
        });
    } else {
        // The last applied measurement can predate the current selection.
        let note = match reply.and_then(selected_protocol) {
            Some(Protocol::Ntp) => RichText::new(
                "Plain NTP: replies aren't signed, so the time could be faked on the way.",
            )
            .color(WARN),
            Some(Protocol::Nts) => {
                RichText::new("NTS signs every reply, so nobody on the network can fake the time.")
                    .weak()
            }
            None => return pick,
        };
        ui.label(note.small());
    }
    pick
}

fn style(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let windows_fonts =
        PathBuf::from(std::env::var_os("WINDIR").unwrap_or_else(|| "C:\\Windows".into()))
            .join("Fonts");
    let load = |file: &str| fs::read(windows_fonts.join(file)).ok();
    if let Some(regular) = load("segoeui.ttf") {
        fonts
            .font_data
            .insert("segoe".into(), Arc::new(FontData::from_owned(regular)));
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, "segoe".into());
    }
    if let Some(light) = load("segoeuil.ttf") {
        fonts
            .font_data
            .insert("segoe-light".into(), Arc::new(FontData::from_owned(light)));
        let fallback = fonts.families[&FontFamily::Proportional].clone();
        fonts.families.insert(
            FontFamily::Name("light".into()),
            std::iter::once("segoe-light".to_string())
                .chain(fallback)
                .collect(),
        );
    }
    fonts.font_data.insert(
        "lucide".into(),
        Arc::new(FontData::from_static(lucide_icons::LUCIDE_FONT_BYTES)),
    );
    fonts
        .families
        .insert(FontFamily::Name("icons".into()), vec!["lucide".into()]);
    ctx.set_fonts(fonts);

    for theme in [Theme::Dark, Theme::Light] {
        let mut v = match theme {
            Theme::Dark => Visuals::dark(),
            Theme::Light => Visuals::light(),
        };
        if theme == Theme::Dark {
            v.panel_fill = Color32::from_rgb(0x16, 0x18, 0x1d);
            v.faint_bg_color = Color32::from_rgb(0x1f, 0x22, 0x29);
            v.extreme_bg_color = Color32::from_rgb(0x12, 0x14, 0x18);
            v.window_fill = Color32::from_rgb(0x23, 0x26, 0x2e);
        } else {
            v.panel_fill = Color32::from_rgb(0xf3, 0xf4, 0xf6);
            v.faint_bg_color = Color32::WHITE;
            v.window_fill = Color32::WHITE;
        }
        v.selection.bg_fill = ACCENT.gamma_multiply(0.45);
        v.selection.stroke = Stroke::new(1.0, ACCENT);
        v.hyperlink_color = ACCENT;
        v.window_corner_radius = CornerRadius::same(12);
        v.menu_corner_radius = CornerRadius::same(10);
        for w in [
            &mut v.widgets.noninteractive,
            &mut v.widgets.inactive,
            &mut v.widgets.hovered,
            &mut v.widgets.active,
            &mut v.widgets.open,
        ] {
            w.corner_radius = CornerRadius::same(6);
        }
        ctx.set_visuals_of(theme, v);
    }
    ctx.all_styles_mut(|s| {
        s.spacing.item_spacing = egui::vec2(8.0, 6.0);
        s.spacing.button_padding = egui::vec2(12.0, 6.0);
        s.spacing.interact_size.y = 28.0;
    });
}

fn icon(icon: Icon) -> RichText {
    RichText::new(icon.unicode().to_string()).family(FontFamily::Name("icons".into()))
}

fn light_family(ui: &egui::Ui) -> FontFamily {
    let light = FontFamily::Name("light".into());
    if ui.fonts(|f| f.families().contains(&light)) {
        light
    } else {
        FontFamily::Proportional
    }
}

/// The exe's own icon (resource 1, from assets/icon.ico) at the tray's size
/// for this display's scaling, so Windows picks the sharpest image in the .ico
fn tray_icon_image() -> Result<tray_icon::Icon, tray_icon::BadIcon> {
    let size = unsafe { GetSystemMetrics(SM_CXSMICON) }.max(16) as u32;
    tray_icon::Icon::from_resource(1, Some((size, size)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn structured(selection: &str) -> Status {
        Status {
            host: "nts-a.example.org".into(),
            protocol: Some(Protocol::Nts),
            state: "Synced".into(),
            last_sync: Some(1_700_000_000.0),
            offset_ms: Some(12.5),
            delay_ms: Some(8.25),
            freq_ppm: Some(-3.5),
            rate_ppm: Some(-3.0),
            mode: Some("managed".into()),
            favorite_id: Some("home".into()),
            active_id: Some("travel-a".into()),
            last_success_id: Some("travel-a".into()),
            selection_state: Some(selection.into()),
            switch_reason: Some("authentication-failover".into()),
            stratum: Some(2),
            last_valid_age_s: Some(5.5),
            next_check_in_s: Some(59.0),
            ..Status::default()
        }
    }

    fn reply(status: Status, managed: bool) -> Reply {
        Reply {
            error: None,
            server_id: "home".into(),
            custom: None,
            status,
            managed,
        }
    }

    #[test]
    fn synchronized_is_the_only_green_state() {
        let model = status_model(&structured("synchronized"));
        assert_eq!(model.tone, Tone::Good);
        assert_eq!(model.tone.color(), GOOD);
        assert!(!model.limited);
        assert!(!model.stale);
        assert_eq!(model.title, "Synchronized");
        let badge = model.badge.unwrap();
        assert_eq!(badge.tone, Tone::Good);
        assert_eq!(badge.text, "NTS · authenticated");
        assert_eq!(model.favorite.as_deref(), Some("home"));
        assert_eq!(model.active.as_deref(), Some("travel-a"));
        assert_eq!(model.offset.as_deref(), Some("+12.50 ms"));
        assert_eq!(model.rtt.as_deref(), Some("8.2 ms"));
        assert_eq!(model.stratum.as_deref(), Some("2"));
        assert_eq!(model.age.as_deref(), Some("6 s ago"));
        assert_eq!(model.next_check.as_deref(), Some("in 59 s"));
    }

    #[test]
    fn plain_ntp_never_gets_a_green_status() {
        let mut status = structured("synchronized");
        status.protocol = Some(Protocol::Ntp);
        status.mode = Some("legacy".into());
        let model = status_model(&status);
        assert_eq!(model.tone, Tone::Warn);
        assert_eq!(model.badge.unwrap().text, "NTP · unauthenticated");
        status.protocol = None;
        assert_ne!(status_model(&status).tone, Tone::Good);
        let old = Status {
            protocol: Some(Protocol::Ntp),
            state: "Synced".into(),
            last_sync: Some(1_700_000_000.0),
            ..Status::default()
        };
        assert_ne!(status_model(&old).tone, Tone::Good);
    }

    #[test]
    fn picker_warns_for_selected_ntp_before_its_first_sample() {
        let mut selected = reply(Status::default(), false);
        selected.server_id = "pool".into();
        assert_eq!(selected_protocol(&selected), Some(Protocol::Ntp));
        selected.status.protocol = Some(Protocol::Nts);
        assert_eq!(selected_protocol(&selected), Some(Protocol::Ntp));
        selected.server_id = CUSTOM_ID.into();
        selected.custom = Some(nts_client::config::CustomServer {
            host: "ntp.example.org".into(),
            protocol: Protocol::Ntp,
        });
        assert_eq!(selected_protocol(&selected), Some(Protocol::Ntp));
    }

    #[test]
    fn fallback_is_warn_with_reason_and_not_green() {
        let model = status_model(&structured("fallback"));
        assert_eq!(model.tone, Tone::Warn);
        assert_eq!(model.tone.color(), WARN);
        assert_ne!(model.tone.color(), GOOD);
        assert_eq!(model.title, "Fallback source active");
        let reason = model.reason.expect("fallback reason");
        assert!(reason.contains("failed authentication"), "{reason}");
        assert!(reason.contains("authentication-failover"), "{reason}");
        let badge = model.badge.expect("badge");
        assert_ne!(badge.tone, Tone::Good);
        assert!(badge.text.contains("fallback"), "{}", badge.text);

        let mut no_reason = structured("fallback");
        no_reason.switch_reason = None;
        let no_reason = status_model(&no_reason);
        assert!(
            no_reason
                .reason
                .as_deref()
                .unwrap()
                .contains("no switch reason")
        );
    }

    #[test]
    fn selection_states_have_distinct_tones_and_never_claim_green() {
        let mut searching = structured("searching");
        searching.state = "Connecting".into();
        searching.last_valid_age_s = None;
        searching.active_id = None;
        searching.last_success_id = None;
        searching.switch_reason = None;
        let searching = status_model(&searching);
        assert_eq!(searching.tone, Tone::Search);
        assert_eq!(searching.tone.color(), ACCENT);
        assert_ne!(searching.badge.as_ref().unwrap().tone, Tone::Good);
        assert_eq!(searching.age, None);

        let mut holdover = structured("holdover");
        holdover.state = "No replies, holding frequency".into();
        holdover.last_valid_age_s = Some(1000.0);
        holdover.switch_reason = Some("all-sources-unavailable".into());
        let holdover = status_model(&holdover);
        assert_eq!(holdover.tone, Tone::Hold);
        assert_eq!(holdover.tone.color(), HOLD);
        assert!(holdover.title.contains("Holdover"));
        assert!(holdover.stale);
        let badge = holdover.badge.unwrap();
        assert_ne!(badge.tone, Tone::Good);
        assert!(badge.text.contains("last valid"), "{}", badge.text);
        assert!(!badge.text.contains("authenticated"), "{}", badge.text);
        assert!(
            holdover
                .reason
                .as_deref()
                .unwrap()
                .contains("All sources unavailable")
        );

        let error = status_model(&structured("error"));
        assert_eq!(error.tone, Tone::Bad);
        assert_eq!(error.tone.color(), BAD);
        assert_ne!(error.badge.as_ref().unwrap().tone, Tone::Good);

        let tones = [
            Tone::Good,
            Tone::Search,
            Tone::Warn,
            Tone::Hold,
            Tone::Bad,
            Tone::Neutral,
        ];
        for (i, a) in tones.iter().enumerate() {
            for b in &tones[i + 1..] {
                assert_ne!(a.color(), b.color(), "{a:?} and {b:?} share a colour");
            }
        }
    }

    #[test]
    fn stale_or_unconfirmed_synchronized_is_not_green() {
        let mut stale = structured("synchronized");
        stale.last_valid_age_s = Some(5000.0);
        let model = status_model(&stale);
        assert_eq!(model.tone, Tone::Warn);
        assert!(model.stale);
        assert!(model.title.contains("stale"));
        let badge = model.badge.unwrap();
        assert_ne!(badge.tone, Tone::Good);
        assert!(badge.text.contains("last valid"), "{}", badge.text);

        let mut unconfirmed = structured("synchronized");
        unconfirmed.last_valid_age_s = None;
        let model = status_model(&unconfirmed);
        assert_eq!(model.tone, Tone::Warn);
        assert!(model.title.contains("unconfirmed"));
        assert_eq!(model.age, None);
        assert_ne!(model.badge.unwrap().tone, Tone::Good);

        // TLS/NTS configured with a healthy legacy string, but no confirmed
        // structured selection, must not turn green either.
        let mut configured_only = structured("searching");
        configured_only.state = "Synced".into();
        configured_only.last_valid_age_s = None;
        assert_ne!(status_model(&configured_only).tone, Tone::Good);
    }

    #[test]
    fn pending_or_manual_correction_is_never_green() {
        let mut pending = structured("synchronized");
        pending.correction_state = Some("pending-large-correction".into());
        pending.state = "Pending large correction".into();
        let model = status_model(&pending);
        assert_eq!(model.tone, Tone::Warn);
        assert_eq!(model.title, "Large correction pending");
        assert_ne!(model.badge.as_ref().unwrap().tone, Tone::Good);
        assert!(model.reason.as_deref().unwrap().contains("not applied"));

        let mut manual = structured("synchronized");
        manual.correction_state = Some("manual-needed".into());
        manual.state = "Manual correction needed".into();
        let model = status_model(&manual);
        assert_eq!(model.tone, Tone::Bad);
        assert_eq!(model.title, "Manual correction needed");
        assert_ne!(model.badge.as_ref().unwrap().tone, Tone::Good);
        assert!(model.reason.as_deref().unwrap().contains("manually"));

        let mut measuring = structured("synchronized");
        measuring.correction_state = Some("measuring".into());
        measuring.state = "Measuring drift".into();
        let model = status_model(&measuring);
        assert_eq!(model.tone, Tone::Warn);
        assert_eq!(model.title, "Measuring clock drift");
        assert_ne!(model.badge.as_ref().unwrap().tone, Tone::Good);

        // A service from before the correction-state field (H) still shows a
        // fresh applied synchronized measurement as healthy.
        let legacy_structured = structured("synchronized");
        assert_eq!(legacy_structured.correction_state, None);
        assert_eq!(status_model(&legacy_structured).tone, Tone::Good);
    }

    #[test]
    fn old_reply_without_new_fields_falls_back_to_legacy_display() {
        let old = Status {
            host: "time.cloudflare.com".into(),
            protocol: Some(Protocol::Nts),
            state: "Synced".into(),
            last_sync: Some(1_700_000_000.0),
            offset_ms: Some(4.0),
            delay_ms: Some(9.0),
            freq_ppm: Some(1.0),
            rate_ppm: Some(0.5),
            ..Status::default()
        };
        let model = status_model(&old);
        assert!(model.limited);
        assert!(!model.stale);
        assert_eq!(model.tone, Tone::Good);
        assert_eq!(model.title, "Synced");
        assert_eq!(model.offset.as_deref(), Some("+4.00 ms"));
        assert_eq!(model.rtt.as_deref(), Some("9.0 ms"));
        assert_eq!(model.drift.as_deref(), Some("+1.00 ppm"));
        assert_eq!(model.host.as_deref(), Some("time.cloudflare.com"));
        assert_eq!(model.legacy_last_sync, Some(1_700_000_000.0));
        // No invented structured values.
        assert_eq!(model.age, None);
        assert_eq!(model.stratum, None);
        assert_eq!(model.favorite, None);
        assert_eq!(model.active, None);
        assert_eq!(model.reason, None);
        assert_eq!(model.badge.as_ref().unwrap().text, "NTS · authenticated");

        let mut down = old.clone();
        down.state = "No replies, holding frequency".into();
        let down = status_model(&down);
        assert_eq!(down.tone, Tone::Warn);
        let badge = down.badge.unwrap();
        assert_eq!(badge.tone, Tone::Warn);
        assert!(!badge.text.contains("authenticated"), "{}", badge.text);
        assert!(
            badge.text.contains("no fresh measurement"),
            "{}",
            badge.text
        );
    }

    #[test]
    fn unknown_values_stay_unknown_never_zero() {
        let mut status = structured("synchronized");
        status.host = String::new();
        status.offset_ms = None;
        status.delay_ms = None;
        status.freq_ppm = None;
        status.rate_ppm = None;
        status.stratum = None;
        status.last_valid_age_s = None;
        status.next_check_in_s = None;
        status.favorite_id = None;
        status.active_id = None;
        status.last_success_id = None;
        status.switch_reason = None;
        let model = status_model(&status);
        assert_eq!(model.host, None);
        assert_eq!(model.offset, None);
        assert_eq!(model.rtt, None);
        assert_eq!(model.drift, None);
        assert_eq!(model.stratum, None);
        assert_eq!(model.age, None);
        assert_eq!(model.next_check, None);
        assert_eq!(model.favorite, None);
        assert_eq!(model.active, None);
        assert_eq!(model.reason, None);
        assert_ne!(model.tone, Tone::Good);

        assert_eq!(format_offset(None), None);
        assert_eq!(format_offset(Some(f64::NAN)), None);
        assert_eq!(format_rtt(None), None);
        assert_eq!(format_rtt(Some(-1.0)), None);
        assert_eq!(format_drift(Some(f64::INFINITY)), None);
        assert_eq!(format_age(None), None);
        assert_eq!(format_age(Some(-1.0)), None);
        assert_eq!(format_age(Some(f64::NAN)), None);
        assert_eq!(format_next_check(Some(-5.0)), None);
        assert_eq!(format_age(Some(0.0)).as_deref(), Some("<1 s ago"));
        assert_eq!(format_age(Some(5.5)).as_deref(), Some("6 s ago"));
        assert_eq!(format_age(Some(125.0)).as_deref(), Some("2 min ago"));
    }

    #[test]
    fn long_ids_hostnames_and_reasons_are_bounded() {
        let mut status = structured("fallback");
        status.host = format!("{}.example.org", "h".repeat(300));
        status.favorite_id = Some(format!("{}-favorite", "ü".repeat(200)));
        status.active_id = Some("a".repeat(250));
        status.last_success_id = Some("s".repeat(250));
        status.switch_reason = Some("r".repeat(400));
        let model = status_model(&status);
        let check = |value: &str, max: usize| {
            assert!(value.chars().count() <= max, "{value:?}");
            assert!(value.ends_with('…'), "{value:?}");
        };
        check(model.host.as_deref().unwrap(), HOST_DISPLAY_CHARS);
        check(model.favorite.as_deref().unwrap(), ID_DISPLAY_CHARS);
        check(model.active.as_deref().unwrap(), ID_DISPLAY_CHARS);
        check(model.last_success.as_deref().unwrap(), ID_DISPLAY_CHARS);
        check(model.reason.as_deref().unwrap(), REASON_DISPLAY_CHARS);

        assert_eq!(elide("short", 10), "short");
        assert_eq!(elide("ääääää", 4), "äää…");
        assert_eq!(elide("anything", 0), "");
        assert_eq!(elide("", 5), "");
    }

    #[test]
    fn switch_reasons_are_translated_and_unknown_ones_bounded() {
        let auth = format_switch_reason(Some("authentication-failover")).unwrap();
        assert!(auth.contains("failed authentication"), "{auth}");
        assert!(auth.contains("authentication-failover"), "{auth}");
        let timeout = format_switch_reason(Some("timeout-failover")).unwrap();
        assert!(timeout.contains("timed out"), "{timeout}");
        assert_eq!(format_switch_reason(None), None);
        assert_eq!(format_switch_reason(Some("   ")), None);
        let long = format_switch_reason(Some(&"x".repeat(500))).unwrap();
        assert_eq!(long.chars().count(), REASON_DISPLAY_CHARS);
    }

    #[test]
    fn managed_mode_blocks_selection_and_probe_decisions() {
        let managed = reply(structured("synchronized"), true);
        assert!(is_managed_reply(&managed));
        let gate = source_gate(Some(&managed), true, false);
        assert_eq!(gate, SourceGate::Managed);
        assert!(!selection_allowed(gate));
        assert!(!custom_probe_allowed(gate));

        // The mode field alone also enforces the lock.
        let mut mode_only = reply(structured("synchronized"), false);
        mode_only.status.mode = Some("managed".into());
        assert!(is_managed_reply(&mode_only));
        let gate = source_gate(Some(&mode_only), true, false);
        assert_eq!(gate, SourceGate::Managed);
        assert!(!selection_allowed(gate));
        assert!(!custom_probe_allowed(gate));

        // An older service with only the compatibility managed flag still
        // blocks selection and probes.
        let old_managed = Reply {
            error: None,
            server_id: "home".into(),
            custom: None,
            status: Status {
                host: "192.0.2.10".into(),
                protocol: Some(Protocol::Nts),
                state: "Synced".into(),
                ..Status::default()
            },
            managed: true,
        };
        let gate = source_gate(Some(&old_managed), true, false);
        assert_eq!(gate, SourceGate::Managed);
        assert!(!selection_allowed(gate));
        assert!(!custom_probe_allowed(gate));

        // Unmanaged connected users keep the existing picker and probe.
        let mut legacy = reply(structured("synchronized"), false);
        legacy.status.mode = Some("legacy".into());
        assert!(!is_managed_reply(&legacy));
        let gate = source_gate(Some(&legacy), true, false);
        assert_eq!(gate, SourceGate::Allowed);
        assert!(selection_allowed(gate));
        assert!(custom_probe_allowed(gate));

        // Disconnected and pending states disable both, even unmanaged.
        for gate in [
            source_gate(Some(&legacy), false, false),
            source_gate(Some(&legacy), true, true),
            source_gate(None, false, false),
            source_gate(None, true, false),
        ] {
            assert_ne!(gate, SourceGate::Allowed);
            assert!(!selection_allowed(gate));
            assert!(!custom_probe_allowed(gate));
        }
    }

    #[test]
    fn unknown_selection_string_is_not_green() {
        let model = status_model(&structured("something-new"));
        assert_eq!(model.tone, Tone::Warn);
        assert!(model.title.contains("Unknown"));
        assert_ne!(model.badge.unwrap().tone, Tone::Good);
    }
}
