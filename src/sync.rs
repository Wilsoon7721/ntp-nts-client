//! --sync: Keeps the system clock in sync until stopped

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, TryRecvError};
use std::sync::Mutex;
use std::thread::{self, sleep};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::client::{fmt_host_port, query_with, resolve, ClientError, Plain, Protection, Sample};
use crate::discipline::{
    Action as DisciplineAction, Discipline, MAX_AUTO_STEP, STEP_CONFIRM_COUNT,
};
use crate::nts::{NtsError, NtsSession};
use crate::nts_ke::{KeError, TrustContext};
use crate::selection::{
    self, Action, Event, FailureKind, MeasurementOutcome, Purpose, Selection, SelectionConfig,
};
use crate::servers::Protocol;
use crate::time::NtpDuration;
use crate::network_watch::{self, Doorbell};
use crate::{clock, nts_ke, time};

/// Where log lines go
pub type Log<'a> = &'a mut dyn FnMut(&str);

/// What to sync to: `host`, `host:port` or `[v6]:port`.
///
/// The trust context is part of the identity: the same host with different
/// anchors is a different source, so sessions, cookies and discipline history
/// are never shared across trust contexts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub host: String,
    pub protocol: Protocol,
    pub trust: TrustContext,
}

/// One ordered selection candidate: a stable id plus the concrete source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub id: String,
    pub source: Source,
}

pub struct SyncConfig {
    /// Ordered candidates, first is the configured favorite. Legacy CLI and
    /// legacy service mode pass exactly one candidate.
    pub candidates: Vec<Candidate>,
    /// Samples per poll, 2 s apart
    pub samples: u32,
    pub timeout: Duration,
    pub poll: Duration,
}

/// Longest reason/text exposed through status, in characters after sanitizing.
pub const MAX_REASON_CHARS: usize = 200;

/// Makes a switch/error reason safe and bounded for status output.
///
/// Control characters and line breaks are collapsed to single spaces,
/// path-like tokens and long secret-like tokens are redacted, and the result
/// is capped at [`MAX_REASON_CHARS`] characters. Keys, cookies, raw packets
/// and private paths must never reach this function in the first place; this
/// is the last line of defence before a reason is shown to a user.
pub fn sanitize_reason(raw: &str) -> String {
    let mut cleaned = String::new();
    let mut pending_space = false;
    for ch in raw.chars() {
        if ch.is_whitespace() || ch.is_control() {
            if !cleaned.is_empty() {
                pending_space = true;
            }
            continue;
        }
        if pending_space {
            cleaned.push(' ');
            pending_space = false;
        }
        cleaned.push(ch);
    }
    let mut out = String::new();
    for token in cleaned.split(' ') {
        if token.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        if token.contains('\\') || token.starts_with('/') {
            out.push_str("<path>");
        } else if looks_like_secret(token) {
            out.push_str("<redacted>");
        } else {
            out.push_str(token);
        }
    }
    if out.chars().count() > MAX_REASON_CHARS {
        let mut cut: String = out.chars().take(MAX_REASON_CHARS.saturating_sub(3)).collect();
        cut.push_str("...");
        cut
    } else {
        out
    }
}

fn looks_like_secret(token: &str) -> bool {
    token.len() >= 32
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
}

/// What the loop is doing, for the tray app
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Status {
    pub host: String,
    pub protocol: Option<Protocol>,
    pub state: String,
    /// Wall-clock Unix time in seconds of the last applied valid sample.
    /// Kept for the old tray age label only; authoritative age is
    /// [`Status::last_valid_age_s`] derived from a monotonic instant.
    pub last_sync: Option<f64>,
    /// Phase offset of the last applied valid measurement in milliseconds;
    /// positive means the local clock is behind the server.
    pub offset_ms: Option<f64>,
    /// NTP round-trip delay of the last applied valid measurement in ms.
    pub delay_ms: Option<f64>,
    /// Learned frequency correction in ppm; positive speeds the local clock up.
    pub freq_ppm: Option<f64>,
    /// Currently applied rate correction in ppm; positive speeds the local
    /// clock up. Absent until the first valid sample.
    pub rate_ppm: Option<f64>,
    /// Effective service mode: `managed` or `legacy`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// Configured favorite source id (policy order / legacy selection)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub favorite_id: Option<String>,
    /// Source id whose valid measurement is currently applied
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_id: Option<String>,
    /// Most recent successfully applied source id (kept across holdover)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_success_id: Option<String>,
    /// searching / synchronized / fallback / holdover / error
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection_state: Option<String>,
    /// Clock-discipline state: synchronized / measuring /
    /// pending-large-correction / manual-needed / holdover. Independent of
    /// selection so a large pending correction is never shown as synced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correction_state: Option<String>,
    /// Reason for the last selection switch (sanitized, bounded)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub switch_reason: Option<String>,
    /// NTP stratum of the last applied valid sample.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stratum: Option<u8>,
    /// Monotonic age of the last applied valid measurement in seconds; absent
    /// when no authenticated measurement was applied since startup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_valid_age_s: Option<f64>,
    /// Seconds until the next scheduled active measurement/retry, computed
    /// from the monotonic deadline; absent when none is scheduled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_check_in_s: Option<f64>,
    /// Monotonic instant of the last applied valid measurement (not sent).
    #[serde(skip)]
    pub last_valid_at: Option<Instant>,
    /// Monotonic instant of the next scheduled active check (not sent).
    #[serde(skip)]
    pub next_check_at: Option<Instant>,
}

impl Status {
    /// Recomputes the serialized monotonic time fields from `now`.
    pub fn refresh_times_at(&mut self, now: Instant) {
        self.last_valid_age_s = self
            .last_valid_at
            .map(|at| now.saturating_duration_since(at).as_secs_f64());
        self.next_check_in_s = self
            .next_check_at
            .map(|at| at.saturating_duration_since(now).as_secs_f64());
    }

    /// Returns a copy whose monotonic time fields are fresh at `now` and whose
    /// switch reason is sanitized.
    pub fn refreshed_at(&self, now: Instant) -> Self {
        let mut status = self.clone();
        status.refresh_times_at(now);
        if let Some(reason) = &status.switch_reason {
            status.switch_reason = Some(sanitize_reason(reason));
        }
        status
    }
}

pub enum Command {
    Stop,
    /// Switch to another server without restarting
    SetSource(Candidate),
    /// Coalesced suspend/resume/network-change notification; flags live in the
    /// shared doorbell and are drained by [`Control::take_system_event`].
    SystemEvent,
}

/// Lets another thread stop the loop or switch its server
pub struct Control {
    rx: Option<Receiver<Command>>,
    stopped: Cell<bool>,
    switch: RefCell<Option<Candidate>>,
    doorbell: Option<Doorbell>,
    pending_flags: Cell<u8>,
}

impl Control {
    /// Runs until the process ends (console: Ctrl+C)
    pub fn never() -> Self {
        Self::new(None, None)
    }

    pub fn on(rx: Receiver<Command>) -> Self {
        Self::new(Some(rx), None)
    }

    /// Like [`Control::on`], additionally draining system event flags from the
    /// shared doorbell set by the SCM handler and network watcher callbacks.
    pub fn on_with_doorbell(rx: Receiver<Command>, doorbell: Doorbell) -> Self {
        Self::new(Some(rx), Some(doorbell))
    }

    fn new(rx: Option<Receiver<Command>>, doorbell: Option<Doorbell>) -> Self {
        Self {
            rx,
            stopped: Cell::new(false),
            switch: RefCell::new(None),
            doorbell,
            pending_flags: Cell::new(0),
        }
    }

    fn absorb_doorbell(&self) {
        if let Some(doorbell) = &self.doorbell {
            let bits = doorbell.swap(0, Ordering::SeqCst);
            if bits != 0 {
                self.pending_flags.set(self.pending_flags.get() | bits);
            }
        }
    }

    fn accept(&self, command: Command) {
        match command {
            Command::Stop => self.stopped.set(true),
            // The service saves each change before sending it. The last
            // queued source, not the first, matches the persisted config.
            Command::SetSource(source) => *self.switch.borrow_mut() = Some(source),
            Command::SystemEvent => self.absorb_doorbell(),
        }
    }

    fn drain_queued(&self) {
        if let Some(rx) = &self.rx {
            while !self.stopped.get() {
                match rx.try_recv() {
                    Ok(command) => self.accept(command),
                    Err(TryRecvError::Disconnected) => self.stopped.set(true),
                    Err(TryRecvError::Empty) => break,
                }
            }
        }
        // A callback sets its flags before sending the wake-up.
        self.absorb_doorbell();
    }

    /// Returns the coalesced suspend/resume/network-change flags collected
    /// since the last call, if any. A burst yields one call (and one
    /// generation bump in the engine).
    pub fn take_system_event(&self) -> Option<u8> {
        self.absorb_doorbell();
        let flags = self.pending_flags.get();
        if flags == 0 {
            None
        } else {
            self.pending_flags.set(0);
            Some(flags)
        }
    }

    /// Sleeps for `d`, waking early on a command. Returns true if interrupted (stop, switch or system event).
    fn wait(&self, d: Duration) -> bool {
        let Some(rx) = &self.rx else {
            if !d.is_zero() {
                sleep(d);
            }
            return false;
        };
        let start = Instant::now();
        loop {
            if self.interrupted() {
                return true;
            }
            // A wake-up for flags drained during I/O may arrive late. It
            // must neither truncate the next burst nor restart this wait.
            let remaining = d.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                return false;
            }
            match rx.recv_timeout(remaining) {
                Ok(command) => self.accept(command),
                Err(RecvTimeoutError::Disconnected) => self.stopped.set(true),
                Err(RecvTimeoutError::Timeout) => return false,
            }
        }
    }

    fn interrupted(&self) -> bool {
        self.drain_queued();
        self.stopped.get()
            || self.switch.borrow().is_some()
            || self.pending_flags.get() != 0
    }
}

/// Puts the clock rate back to Windows' default when dropped (stop, errors, panics)
struct RateGuard;

impl Drop for RateGuard {
    fn drop(&mut self) {
        let _ = clock::reset_rate();
    }
}

/// An NTP server ready to query
enum Session {
    Nts(Box<NtsSession>, SocketAddr),
    Plain(SocketAddr),
}

/// Do not signal readiness to the SCM until both clock checks have passed.
fn finish_startup(
    w32time_running: Result<bool, String>,
    ready: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    if w32time_running? {
        return Err(
            "the Windows Time service is running and would fight over the clock. \
             Stop it first (elevated terminal): net stop w32time"
                .into(),
        );
    }
    ready()
}

/// Clock writes used by the sync engine; abstracted so deterministic tests can
/// assert exactly which measurement reaches the discipline.
pub(crate) trait ClockSink {
    fn step(&mut self, offset: NtpDuration) -> Result<(), String>;
    fn set_rate(&mut self, rate: f64) -> Result<(), String>;
}

struct RealClock;

impl ClockSink for RealClock {
    fn step(&mut self, offset: NtpDuration) -> Result<(), String> {
        clock::step(offset).map(|_| ()).map_err(|e| e.to_string())
    }

    fn set_rate(&mut self, rate: f64) -> Result<(), String> {
        clock::set_rate(rate).map_err(|e| e.to_string())
    }
}

/// Result of one full measurement cycle. Only a validated Sample is `Valid`.
#[derive(Debug, Clone)]
pub(crate) enum CycleOutcome {
    /// Sample and its monotonic measurement time, not the end of the burst.
    Valid(Sample, f64),
    Failed(FailureKind),
}

#[derive(Debug, Clone)]
pub(crate) struct CycleResult {
    pub outcome: CycleOutcome,
    /// Lines to log after the cycle; never contains keys or cookies.
    pub logs: Vec<String>,
}

/// Small measurement abstraction: the production implementation performs real
/// network I/O through the same `connect`/`burst`/`query_with` validation path.
pub(crate) trait Measurer {
    fn measure(
        &mut self,
        source: &Source,
        purpose: Purpose,
        control: &Control,
    ) -> CycleResult;
}

pub fn run(
    config: SyncConfig,
    control: &Control,
    status: &Mutex<Status>,
    log: Log,
    ready: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    if config.candidates.is_empty() {
        return Err("no source configured".into());
    }
    let w32time_running = clock::enable_privilege()
        .map_err(|e| e.to_string())
        .and_then(|()| {
            clock::w32time_running()
                .map_err(|e| format!("could not check the Windows Time service: {e}"))
        });
    finish_startup(w32time_running, ready)?;
    let _guard = RateGuard;

    let start = Instant::now();
    let mut measurer = NetMeasurer::new(&config, start);
    let (mut engine, first) = Engine::new(
        &config,
        jitter_seed(),
        0.0,
        RealClock,
        status,
        log,
    )?;
    let mut queue: VecDeque<selection::MeasureRequest> = first.into();
    let (probe_tx, probe_rx) = mpsc::channel::<ProbeDone>();

    'run: loop {
        control.drain_queued();
        if control.stopped.get() {
            engine.on_stop(start.elapsed().as_secs_f64(), status, log);
            break;
        }
        if let Some(new) = control.switch.borrow_mut().take() {
            if engine.candidates().len() == 1 {
                measurer.reset();
                // A rapid A -> B -> A switch may have cancelled an in-flight
                // request even though the final source identity is unchanged.
                queue.clear();
                let now = start.elapsed().as_secs_f64();
                queue.extend(engine.on_reconfigure(now, vec![new], status, log)?);
            } else {
                line(
                    log,
                    format_args!(
                        "ignoring SetSource in multi-source selection (the policy is managed)"
                    ),
                );
            }
        }
        handle_system_event(
            control,
            &mut engine,
            &mut measurer,
            &mut queue,
            start,
            status,
            log,
        )?;

        drain_probes(
            &probe_rx,
            &mut engine,
            &mut queue,
            start.elapsed().as_secs_f64(),
            status,
            log,
        )?;

        while let Some(req) = queue.pop_front() {
            if control.interrupted() {
                // Keep the request in case the command turns out to be ignored.
                queue.push_front(req);
                continue 'run;
            }
            if !engine.selection.is_pending(&req) {
                continue;
            }
            let Some(candidate) = engine.candidates().get(req.candidate) else {
                continue;
            };
            if req.purpose == Purpose::Active {
                let cycle = measurer.measure(&candidate.source, req.purpose, control);
                for message in cycle.logs {
                    line(log, format_args!("{message}"));
                }
                // Also check commands sent during the last blocking query,
                // when no inter-sample wait remains to observe them. The
                // result is discarded; the request is measured again only if
                // the command is ignored.
                if control.interrupted() {
                    queue.push_front(req);
                    continue 'run;
                }
                let now = start.elapsed().as_secs_f64();
                let more = engine.on_result(
                    now,
                    req.request_id,
                    req.generation,
                    req.candidate,
                    cycle.outcome,
                    status,
                    log,
                )?;
                queue.extend(more);
            } else {
                // Higher-priority probe runs in the background and never
                // blocks the active source or touches the clock.
                let tx = probe_tx.clone();
                let mut probe_measurer = NetMeasurer::new(&config, start);
                let source = candidate.source.clone();
                thread::spawn(move || {
                    let cycle = probe_measurer.measure(&source, Purpose::Probe, &Control::never());
                    let _ = tx.send(ProbeDone {
                        request_id: req.request_id,
                        generation: req.generation,
                        candidate: req.candidate,
                        outcome: cycle.outcome,
                        logs: cycle.logs,
                    });
                });
            }
        }

        let now = start.elapsed().as_secs_f64();
        let mut got_probe = false;
        while let Ok(done) = probe_rx.try_recv() {
            got_probe = true;
            for message in done.logs {
                line(log, format_args!("{message}"));
            }
            let more = engine.on_result(
                now,
                done.request_id,
                done.generation,
                done.candidate,
                done.outcome,
                status,
                log,
            )?;
            queue.extend(more);
        }
        if got_probe || !queue.is_empty() {
            continue;
        }

        let now = start.elapsed().as_secs_f64();
        if let Some(deadline) = engine.next_deadline()
            && deadline <= now
        {
            let more = engine.on_tick(now, status, log)?;
            queue.extend(more);
            continue;
        }

        let amount = match engine.next_deadline() {
            Some(deadline) => Duration::from_secs_f64((deadline - now).max(0.0)),
            None => Duration::from_secs(60),
        };
        let amount = if engine.snapshot().probe_pending {
            amount.min(Duration::from_millis(100))
        } else {
            amount
        };
        if amount.is_zero() {
            continue;
        }
        control.wait(amount);
    }
    line(log, format_args!("Stopping, clock rate handed back to Windows"));
    set_state(status, "Stopped");
    Ok(())
}

/// Handles one coalesced suspend/resume/network-change burst if pending.
/// Invalidates the cached session/cookies, drops queued pre-event work and
/// lets the engine bump the generation once and start a fresh pass.
#[allow(clippy::too_many_arguments)]
fn handle_system_event(
    control: &Control,
    engine: &mut Engine<RealClock>,
    measurer: &mut NetMeasurer,
    queue: &mut VecDeque<selection::MeasureRequest>,
    start: Instant,
    status: &Mutex<Status>,
    log: Log,
) -> Result<(), String> {
    let Some(flags) = control.take_system_event() else {
        return Ok(());
    };
    let mut labels = Vec::new();
    if flags & network_watch::SUSPEND != 0 {
        labels.push("suspend");
    }
    if flags & network_watch::RESUME != 0 {
        labels.push("resume");
    }
    if flags & network_watch::NETWORK != 0 {
        labels.push("network change");
    }
    line(
        log,
        format_args!(
            "system event ({}): discarding sessions and in-flight measurements, rechecking sources",
            labels.join(", ")
        ),
    );
    measurer.reset();
    queue.clear();
    let now = start.elapsed().as_secs_f64();
    let more = engine.on_interruption(now, status, log)?;
    queue.extend(more);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn drain_probes(
    probe_rx: &Receiver<ProbeDone>,
    engine: &mut Engine<RealClock>,
    queue: &mut VecDeque<selection::MeasureRequest>,
    now: f64,
    status: &Mutex<Status>,
    log: Log,
) -> Result<(), String> {
    while let Ok(done) = probe_rx.try_recv() {
        for message in done.logs {
            line(log, format_args!("{message}"));
        }
        let more = engine.on_result(
            now,
            done.request_id,
            done.generation,
            done.candidate,
            done.outcome,
            status,
            log,
        )?;
        queue.extend(more);
    }
    Ok(())
}

struct ProbeDone {
    request_id: u64,
    generation: u64,
    candidate: usize,
    outcome: CycleOutcome,
    logs: Vec<String>,
}

fn jitter_seed() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    nanos ^ ((std::process::id() as u64) << 32) ^ 0x9e37_79b9_7f4a_7c15
}

fn line(log: Log, msg: std::fmt::Arguments) {
    log(&format!("{}  {msg}", time::format_utc(SystemTime::now())));
}

fn set_state(status: &Mutex<Status>, state: impl Into<String>) {
    if let Ok(mut s) = status.lock() {
        s.state = state.into();
    }
}

/// Production measurer. Active measurements reuse a session for the same
/// source identity (host, protocol and trust); probes always create a fresh
/// session and keep cookies separate.
pub(crate) struct NetMeasurer {
    samples: u32,
    timeout: Duration,
    multi_source: bool,
    start: Instant,
    session: Option<(Source, Session)>,
}

impl NetMeasurer {
    fn new(config: &SyncConfig, start: Instant) -> Self {
        Self {
            samples: config.samples,
            timeout: config.timeout,
            multi_source: config.candidates.len() > 1,
            start,
            session: None,
        }
    }

    pub(crate) fn reset(&mut self) {
        self.session = None;
    }
}

impl Measurer for NetMeasurer {
    fn measure(
        &mut self,
        source: &Source,
        purpose: Purpose,
        control: &Control,
    ) -> CycleResult {
        let mut logs = Vec::new();
        if purpose == Purpose::Active {
            if self
                .session
                .as_ref()
                .is_some_and(|(cached, _)| cached != source)
            {
                self.session = None;
            }
        }
        let mut session = if purpose == Purpose::Active {
            self.session.take().map(|(_, s)| s)
        } else {
            None
        };
        if session.is_none() {
            match connect(source, self.timeout, self.multi_source, &mut logs) {
                Ok(s) => session = Some(s),
                Err(kind) => {
                    return CycleResult {
                        outcome: CycleOutcome::Failed(kind),
                        logs,
                    };
                }
            }
        }
        let Some(mut sess) = session else {
            return CycleResult {
                outcome: CycleOutcome::Failed(FailureKind::Timeout),
                logs,
            };
        };
        let burst = burst_samples(
            &mut sess,
            self.samples,
            self.timeout,
            self.multi_source,
            self.start,
            control,
            &mut logs,
        );
        if purpose == Purpose::Active && !burst.reconnect {
            self.session = Some((source.clone(), sess));
        }
        CycleResult {
            outcome: burst.outcome,
            logs,
        }
    }
}

/// Plain: resolves the server. NTS: NTS-KE, then resolves the NTP server it names.
fn connect(
    source: &Source,
    timeout: Duration,
    multi_source: bool,
    logs: &mut Vec<String>,
) -> Result<Session, FailureKind> {
    if source.protocol == Protocol::Ntp {
        return match resolve(&source.host) {
            Ok(addr) => {
                logs.push(format!(
                    "NTP server {} ({addr}), unauthenticated",
                    source.host
                ));
                Ok(Session::Plain(addr))
            }
            Err(e) => {
                logs.push(e.to_string());
                Err(FailureKind::Timeout)
            }
        };
    }

    let (host, port) = match nts_ke::split_host_port(&source.host, nts_ke::DEFAULT_KE_PORT) {
        Ok(hp) => hp,
        Err(e) => {
            logs.push(e);
            return Err(FailureKind::Authentication);
        }
    };
    // Selection owns retries in multi-source mode. Retrying a failed TLS
    // authentication here would delay failover and could mask the failure.
    let exchange = if multi_source {
        nts_ke::key_exchange(&host, port, timeout, &source.trust)
    } else {
        nts_ke::key_exchange_with_retries(&host, port, timeout, &source.trust, |n, e| {
            logs.push(format!("NTS-KE attempt {n} failed: {e}, retrying"));
        })
    };
    let keys = match exchange {
        Ok(k) => k,
        Err(e) => {
            logs.push(format!("NTS-KE with {host}:{port} failed: {e}"));
            return Err(ke_failure(&e));
        }
    };
    let ntp = fmt_host_port(&keys.ntp_server, keys.ntp_port);
    let addr = match resolve(&ntp) {
        Ok(a) => a,
        Err(e) => {
            logs.push(e.to_string());
            return Err(FailureKind::Timeout);
        }
    };
    logs.push(format!(
        "NTS-KE with {}: {} cookies, NTP server {ntp} ({addr})",
        keys.peer,
        keys.cookies.len()
    ));
    Ok(Session::Nts(Box::new(NtsSession::new(keys)), addr))
}

fn ke_failure(e: &KeError) -> FailureKind {
    match e {
        KeError::Resolve(_) | KeError::Timeout(_) => FailureKind::Timeout,
        KeError::Io(io) => match io.kind() {
            std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted => FailureKind::Timeout,
            std::io::ErrorKind::InvalidData => FailureKind::Authentication,
            _ => FailureKind::Timeout,
        },
        KeError::Tls(_)
        | KeError::InvalidName(_)
        | KeError::AlpnMismatch
        | KeError::InvalidTrust(_)
        | KeError::ServerError(_)
        | KeError::ServerWarning(_)
        | KeError::UnrecognizedCritical(_)
        | KeError::BadResponse(_) => FailureKind::Authentication,
    }
}

fn client_failure(e: &ClientError) -> FailureKind {
    match e {
        ClientError::KissOfDeath(_) => FailureKind::RateLimited,
        ClientError::Timeout | ClientError::Io(_) | ClientError::Resolve(_) => {
            FailureKind::Timeout
        }
        ClientError::Decode(_)
        | ClientError::UnexpectedMode(_)
        | ClientError::ServerUnsynchronized
        | ClientError::InvalidStratum(_)
        | ClientError::ZeroTransmitTimestamp
        | ClientError::Nts(_) => FailureKind::Authentication,
    }
}

struct BurstResult {
    outcome: CycleOutcome,
    reconnect: bool,
}

fn burst_samples(
    session: &mut Session,
    samples: u32,
    timeout: Duration,
    multi_source: bool,
    start: Instant,
    control: &Control,
    logs: &mut Vec<String>,
) -> BurstResult {
    let mut plain = Plain;
    let (addr, protection): (SocketAddr, &mut dyn ProtectionDyn) = match session {
        Session::Nts(s, addr) => (*addr, &mut **s),
        Session::Plain(addr) => (*addr, &mut plain),
    };
    let mut burst = collect_burst(
        samples,
        multi_source,
        start,
        |delay| control.wait(delay),
        || protection.query(addr, timeout),
        logs,
    );
    if matches!(session, Session::Nts(s, _) if s.cookies_left() == 0) {
        burst.reconnect = true;
    }
    burst
}

fn collect_burst(
    samples: u32,
    multi_source: bool,
    start: Instant,
    mut wait: impl FnMut(Duration) -> bool,
    mut query: impl FnMut() -> Result<Sample, ClientError>,
    logs: &mut Vec<String>,
) -> BurstResult {
    let mut best: Option<(f64, Sample)> = None;
    let mut reconnect = false;
    let mut failure = FailureKind::Timeout;
    for i in 0..samples {
        if i > 0 && wait(Duration::from_secs(2)) {
            break;
        }
        match query() {
            Ok(s) => {
                if best.as_ref().is_none_or(|(_, b)| s.delay < b.delay) {
                    let at = start.elapsed().as_secs_f64();
                    best = Some((at, s));
                }
            }
            // Running out of local cookies after packet loss is not evidence
            // of a bad peer. Re-key on the next cycle, keeping any valid sample.
            Err(ClientError::Nts(e @ NtsError::NoCookies)) => {
                logs.push(e.to_string());
                reconnect = true;
                break;
            }
            Err(e) => {
                logs.push(format!("sample failed: {e}"));
                let kind = client_failure(&e);
                if kind == FailureKind::Timeout {
                    continue;
                }
                failure = kind;
                reconnect = matches!(e, ClientError::Nts(NtsError::Nak));
                if multi_source {
                    // A previous low-delay reply cannot override a later
                    // authentication error or a request to stop sending.
                    best = None;
                    break;
                }
                if reconnect {
                    break;
                }
            }
        }
    }
    let outcome = match best {
        Some((at, sample)) => CycleOutcome::Valid(sample, at),
        None => CycleOutcome::Failed(failure),
    };
    BurstResult {
        outcome,
        reconnect,
    }
}

trait ProtectionDyn {
    fn query(&mut self, addr: SocketAddr, timeout: Duration) -> Result<Sample, ClientError>;
}

impl<P: Protection> ProtectionDyn for P {
    fn query(&mut self, addr: SocketAddr, timeout: Duration) -> Result<Sample, ClientError> {
        query_with(addr, timeout, self)
    }
}

/// Testable sync engine: owns selection, discipline and clock writes, and
/// receives deterministic measurement outcomes without doing network I/O.
pub(crate) struct Engine<C: ClockSink> {
    poll: f64,
    generation: u64,
    candidates: Vec<Candidate>,
    selection: Selection,
    discipline: Discipline,
    clock: C,
    discipline_source: Option<Source>,
    announced: Option<Source>,
    last_logged_selection: Option<(selection::State, Option<selection::SwitchReason>)>,
}

impl<C: ClockSink> Engine<C> {
    pub(crate) fn new(
        config: &SyncConfig,
        seed: u64,
        now: f64,
        clock: C,
        status: &Mutex<Status>,
        log: Log,
    ) -> Result<(Self, Vec<selection::MeasureRequest>), String> {
        let ids: Vec<String> = config.candidates.iter().map(|c| c.id.clone()).collect();
        let selection_config = SelectionConfig {
            poll_secs: config.poll.as_secs_f64(),
            seed,
        };
        let (selection, actions) = Selection::new(selection_config, 1, now, ids);
        if let Some(e) = selection.snapshot().error {
            return Err(e);
        }
        let mut engine = Self {
            poll: config.poll.as_secs_f64(),
            generation: 1,
            candidates: config.candidates.clone(),
            selection,
            discipline: Discipline::new(config.poll.as_secs_f64()),
            clock,
            discipline_source: None,
            announced: None,
            last_logged_selection: None,
        };
        if let Ok(mut st) = status.lock() {
            st.correction_state = Some("measuring".into());
        }
        let measures = engine.dispatch(actions, None, status, log)?;
        engine.update_runtime_status(now, status, log);
        Ok((engine, measures))
    }

    pub(crate) fn candidates(&self) -> &[Candidate] {
        &self.candidates
    }

    #[allow(dead_code)]
    pub(crate) fn clock(&self) -> &C {
        &self.clock
    }

    pub(crate) fn snapshot(&self) -> selection::Snapshot {
        self.selection.snapshot()
    }

    pub(crate) fn next_deadline(&self) -> Option<f64> {
        self.selection.next_deadline()
    }

    #[allow(dead_code)]
    pub(crate) fn ordering(&self) -> Vec<String> {
        self.candidates.iter().map(|c| c.id.clone()).collect()
    }

    pub(crate) fn on_result(
        &mut self,
        now: f64,
        request_id: u64,
        generation: u64,
        candidate: usize,
        outcome: CycleOutcome,
        status: &Mutex<Status>,
        log: Log,
    ) -> Result<Vec<selection::MeasureRequest>, String> {
        let (selection_outcome, sample) = match outcome {
            CycleOutcome::Valid(sample, at) => {
                (MeasurementOutcome::Valid, Some((request_id, at, sample)))
            }
            CycleOutcome::Failed(kind) => (MeasurementOutcome::Failed(kind), None),
        };
        let candidate_id = self
            .candidates
            .get(candidate)
            .map(|c| c.id.clone())
            .unwrap_or_default();
        let actions = self.selection.handle(Event::Result {
            now,
            request_id,
            generation,
            candidate,
            candidate_id,
            outcome: selection_outcome,
        });
        // A probe or stale result has no Apply action, so its sample is dropped.
        let result = self.dispatch(actions, sample, status, log);
        self.update_runtime_status(now, status, log);
        result
    }

    pub(crate) fn on_tick(
        &mut self,
        now: f64,
        status: &Mutex<Status>,
        log: Log,
    ) -> Result<Vec<selection::MeasureRequest>, String> {
        let actions = self.selection.handle(Event::Tick { now });
        let result = self.dispatch(actions, None, status, log);
        self.update_runtime_status(now, status, log);
        result
    }

    pub(crate) fn on_stop(&mut self, now: f64, status: &Mutex<Status>, log: Log) {
        self.selection.handle(Event::Stop { now });
        self.update_runtime_status(now, status, log);
    }

    pub(crate) fn on_reconfigure(
        &mut self,
        now: f64,
        candidates: Vec<Candidate>,
        status: &Mutex<Status>,
        log: Log,
    ) -> Result<Vec<selection::MeasureRequest>, String> {
        self.generation = self.generation.wrapping_add(1);
        let ids: Vec<String> = candidates.iter().map(|c| c.id.clone()).collect();
        if self.candidates.len() == 1 && candidates.len() == 1 && self.candidates != candidates {
            self.selection.forget_last_success();
        }
        self.candidates = candidates;
        let actions = self.selection.handle(Event::Reconfigure {
            now,
            generation: self.generation,
            candidates: ids,
        });
        if let Some(e) = self.selection.snapshot().error {
            return Err(e);
        }
        let result = self.dispatch(actions, None, status, log);
        self.update_runtime_status(now, status, log);
        result
    }

    /// A coalesced suspend/resume/network-change burst: bump the generation
    /// once (stale in-flight results are discarded), drop path/phase history
    /// while keeping the calibrated frequency, and let selection start one
    /// fresh pass (normal retry/backoff applies if the network is still down).
    #[allow(dead_code)]
    pub(crate) fn on_interruption(
        &mut self,
        now: f64,
        status: &Mutex<Status>,
        log: Log,
    ) -> Result<Vec<selection::MeasureRequest>, String> {
        self.generation = self.generation.wrapping_add(1);
        let rate = self.discipline.clear_history();
        self.clock.set_rate(rate)?;
        let actions = self.selection.handle(Event::NetworkChanged {
            now,
            generation: self.generation,
        });
        if let Ok(mut st) = status.lock() {
            st.freq_ppm = self.discipline.freq().map(|f| f * 1e6);
            st.rate_ppm = Some(rate * 1e6);
            if actions.is_empty() {
                // Every source is still cooling down.
                st.state = "No replies, holding frequency".into();
                st.correction_state = Some("holdover".into());
            } else {
                st.state = "Connecting".into();
                st.correction_state = Some("measuring".into());
            }
        }
        let result = self.dispatch(actions, None, status, log);
        self.update_runtime_status(now, status, log);
        result
    }

    #[allow(dead_code)]
    pub(crate) fn on_network_changed(
        &mut self,
        now: f64,
        status: &Mutex<Status>,
        log: Log,
    ) -> Result<Vec<selection::MeasureRequest>, String> {
        self.on_interruption(now, status, log)
    }

    fn dispatch(
        &mut self,
        actions: Vec<Action>,
        mut sample: Option<(u64, f64, Sample)>,
        status: &Mutex<Status>,
        log: Log,
    ) -> Result<Vec<selection::MeasureRequest>, String> {
        let mut measures = Vec::new();
        for action in actions {
            match action {
                Action::Measure(req) => {
                    if req.purpose == Purpose::Active {
                        let source = self
                            .candidates
                            .get(req.candidate)
                            .map(|c| c.source.clone())
                            .ok_or_else(|| "internal selection error: bad candidate".to_string())?;
                        let source_changed = self.discipline_source.as_ref() != Some(&source);
                        if source_changed && self.discipline_source.is_some() {
                            let rate = self.discipline.change_source();
                            self.clock.set_rate(rate)?;
                            if let Ok(mut st) = status.lock() {
                                st.rate_ppm = Some(rate * 1e6);
                                st.correction_state = Some("measuring".into());
                            }
                        }
                        if source_changed {
                            self.discipline_source = Some(source.clone());
                        }
                        if self.announced.as_ref() != Some(&source) {
                            self.announce(&source, status, log);
                            self.announced = Some(source);
                        }
                    }
                    measures.push(req);
                }
                Action::Apply {
                    request_id,
                    candidate,
                    ..
                } => {
                    let (_, at, measurement) = sample
                        .take()
                        .filter(|(id, _, _)| *id == request_id)
                        .ok_or_else(|| {
                            format!("internal selection error: missing sample for request {request_id}")
                        })?;
                    self.apply_sample(&measurement, at, candidate, status, log)?;
                }
                Action::Holdover { at } => self.holdover(at, status, log)?,
                Action::Discard { request_id, reason } => {
                    line(
                        log,
                        format_args!(
                            "discarded measurement result (request {request_id}): {}",
                            reason.as_str()
                        ),
                    );
                }
                Action::Stop => {}
            }
        }
        Ok(measures)
    }

    fn announce(&self, source: &Source, status: &Mutex<Status>, log: Log) {
        line(
            log,
            format_args!(
                "Syncing the clock to {} over {} every {} s",
                source.host,
                source.protocol.label(),
                self.poll
            ),
        );
        if let Ok(mut st) = status.lock() {
            st.state = "Connecting".into();
            if self.candidates.len() == 1 {
                // Manual switches must not attribute the previous server's
                // measurements to the new host while it is still connecting.
                st.host.clone_from(&source.host);
                st.protocol = Some(source.protocol);
                st.last_sync = None;
                st.offset_ms = None;
                st.delay_ms = None;
            }
        }
    }

    fn holdover(&mut self, at: f64, status: &Mutex<Status>, log: Log) -> Result<(), String> {
        let rate = self.discipline.holdover(at);
        self.clock.set_rate(rate)?;
        line(log, format_args!("no valid replies, holding frequency"));
        if let Ok(mut st) = status.lock() {
            st.state = "No replies, holding frequency".into();
            st.correction_state = Some("holdover".into());
            st.freq_ppm = self.discipline.freq().map(|f| f * 1e6);
            st.rate_ppm = Some(rate * 1e6);
        }
        Ok(())
    }

    fn apply_sample(
        &mut self,
        sample: &Sample,
        t: f64,
        candidate: usize,
        status: &Mutex<Status>,
        log: Log,
    ) -> Result<(), String> {
        let action = self
            .discipline
            .update(t, sample.offset.as_secs_f64());
        if let DisciplineAction::Step(_) = action {
            self.clock.step(sample.offset)?;
        }
        // Pending/manual states leave the calibrated frequency applied and
        // never apply the unconfirmed large offset as a phase correction.
        self.clock.set_rate(self.discipline.rate())?;

        let freq = match self.discipline.freq() {
            Some(f) => format!("{:+8.3} ppm", f * 1e6),
            None => "measuring".into(),
        };
        let what = match action {
            DisciplineAction::Step(_) => "stepped".to_string(),
            DisciplineAction::Slew => {
                format!("rate {:+8.3} ppm", self.discipline.rate() * 1e6)
            }
            DisciplineAction::Pending {
                confirmations, ..
            } => format!(
                "large correction pending ({confirmations}/{STEP_CONFIRM_COUNT} consistent); not applied"
            ),
            DisciplineAction::ManualNeeded { .. } => format!(
                "manual correction needed: offset exceeds +/-{MAX_AUTO_STEP:.0} s safe automatic step limit; not stepped"
            ),
        };
        line(
            log,
            format_args!(
                "offset {:>12}  delay {:>7.3} ms  freq {freq:>12}  {what}",
                sample.offset.to_string(),
                sample.delay.as_millis_f64()
            ),
        );

        if let Ok(mut st) = status.lock() {
            st.state = match action {
                DisciplineAction::Step(_) => "Stepped the clock".into(),
                DisciplineAction::Pending { .. } => "Pending large correction".into(),
                DisciplineAction::ManualNeeded { .. } => "Manual correction needed".into(),
                DisciplineAction::Slew if self.discipline.freq().is_none() => {
                    "Measuring drift".into()
                }
                DisciplineAction::Slew => "Synced".into(),
            };
            st.correction_state = Some(match action {
                DisciplineAction::Step(_) => "synchronized",
                DisciplineAction::Slew if self.discipline.freq().is_none() => "measuring",
                DisciplineAction::Slew => "synchronized",
                DisciplineAction::Pending { .. } => "pending-large-correction",
                DisciplineAction::ManualNeeded { .. } => "manual-needed",
            }
            .into());
            st.last_sync = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .map(|d| d.as_secs_f64());
            st.offset_ms = Some(sample.offset.as_millis_f64());
            st.delay_ms = Some(sample.delay.as_millis_f64());
            st.freq_ppm = self.discipline.freq().map(|f| f * 1e6);
            st.rate_ppm = Some(self.discipline.rate() * 1e6);
            st.stratum = Some(sample.response.stratum);
            st.last_valid_at = Some(Instant::now());
            if let Some(c) = self.candidates.get(candidate) {
                st.host = c.source.host.clone();
                st.protocol = Some(c.source.protocol);
            }
        }
        Ok(())
    }

    fn update_runtime_status(&mut self, now: f64, status: &Mutex<Status>, log: Log) {
        let snap = self.selection.snapshot();
        let wall_now = Instant::now();
        if let Ok(mut st) = status.lock() {
            st.favorite_id = snap.favorite_id.clone();
            st.active_id = snap.active_id.clone();
            st.last_success_id = snap.last_success_id.clone();
            st.selection_state = Some(snap.state.as_str().to_string());
            st.switch_reason = snap.switch_reason.map(|r| sanitize_reason(r.as_str()));
            st.next_check_at = snap.next_check.map(|deadline| {
                let remaining = (deadline - now).max(0.0);
                wall_now + Duration::from_secs_f64(remaining)
            });
            st.refresh_times_at(wall_now);
        }
        let key = (snap.state, snap.switch_reason);
        if self.last_logged_selection != Some(key) {
            if self.last_logged_selection.is_some() {
                let active = snap.active_id.as_deref().unwrap_or("none");
                let last = snap.last_success_id.as_deref().unwrap_or("none");
                let reason = snap.switch_reason.map(|r| r.as_str()).unwrap_or("none");
                line(
                    log,
                    format_args!(
                        "selection state {} (active {active}, last success {last}, reason {reason})",
                        snap.state.as_str()
                    ),
                );
            }
            self.last_logged_selection = Some(key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestCa;

    fn candidate(id: &str, host: &str) -> Candidate {
        Candidate {
            id: id.into(),
            source: Source {
                host: host.into(),
                protocol: Protocol::Nts,
                trust: TrustContext::System,
            },
        }
    }

    fn config(candidates: Vec<Candidate>) -> SyncConfig {
        SyncConfig {
            candidates,
            samples: 4,
            timeout: Duration::from_secs(5),
            poll: Duration::from_secs(64),
        }
    }

    fn sample(offset_ms: f64) -> Sample {
        let dur = if offset_ms >= 0.0 {
            NtpDuration::from_duration(Duration::from_secs_f64(offset_ms / 1000.0))
        } else {
            NtpDuration(-NtpDuration::from_duration(Duration::from_secs_f64(
                -offset_ms / 1000.0,
            ))
            .0)
        };
        Sample {
            response: crate::packet::NtpPacket::client_request(crate::time::NtpTimestamp::ZERO),
            t1: crate::time::NtpTimestamp::ZERO,
            t2: crate::time::NtpTimestamp::ZERO,
            t3: crate::time::NtpTimestamp::ZERO,
            t4: crate::time::NtpTimestamp::ZERO,
            offset: dur,
            delay: NtpDuration::from_duration(Duration::from_secs_f64(0.01)),
        }
    }

    #[derive(Default)]
    struct FakeClock {
        steps: Vec<f64>,
        rates: Vec<f64>,
    }

    impl ClockSink for FakeClock {
        fn step(&mut self, offset: NtpDuration) -> Result<(), String> {
            self.steps.push(offset.as_secs_f64());
            Ok(())
        }

        fn set_rate(&mut self, rate: f64) -> Result<(), String> {
            self.rates.push(rate);
            Ok(())
        }
    }

    fn new_engine(
        config: &SyncConfig,
    ) -> (Engine<FakeClock>, Vec<selection::MeasureRequest>, Mutex<Status>) {
        let status = Mutex::new(Status::default());
        let (engine, measures) = Engine::new(
            config,
            42,
            0.0,
            FakeClock::default(),
            &status,
            &mut |_| {},
        )
        .unwrap();
        (engine, measures, status)
    }

    fn result(
        engine: &mut Engine<FakeClock>,
        status: &Mutex<Status>,
        now: f64,
        req: &selection::MeasureRequest,
        outcome: CycleOutcome,
    ) -> Vec<selection::MeasureRequest> {
        engine
            .on_result(
                now,
                req.request_id,
                req.generation,
                req.candidate,
                outcome,
                status,
                &mut |_| {},
            )
            .unwrap()
    }

    #[test]
    fn service_readiness_requires_successful_clock_checks() {
        let denied = clock::ClockError::NoPrivilege.to_string();
        let premature = || -> Result<(), String> {
            panic!("must not report Running before successful clock checks")
        };
        let error = finish_startup(Err(denied.clone()), premature).unwrap_err();
        assert_eq!(error, denied);
        assert!(finish_startup(Ok(true), premature).is_err());
        let error = finish_startup(Ok(false), || Err("SCM rejected Running".into())).unwrap_err();
        assert_eq!(error, "SCM rejected Running");
    }

    #[test]
    fn managed_burst_stops_at_a_terminal_failure_even_after_a_good_sample() {
        for (error, expected) in [
            (ClientError::KissOfDeath("RATE".into()), FailureKind::RateLimited),
            (ClientError::InvalidStratum(16), FailureKind::Authentication),
            (ClientError::Nts(NtsError::AuthenticationFailed), FailureKind::Authentication),
            (ClientError::Nts(NtsError::Nak), FailureKind::Authentication),
        ] {
            let mut replies = [Ok(sample(1.0)), Err(error)].into_iter();
            let mut waits = Vec::new();
            let burst = collect_burst(
                4,
                true,
                Instant::now(),
                |d| {
                    waits.push(d);
                    false
                },
                || replies.next().expect("sent another request after a terminal error"),
                &mut Vec::new(),
            );
            assert!(matches!(burst.outcome, CycleOutcome::Failed(kind) if kind == expected));
            assert_eq!(waits, [Duration::from_secs(2)]);
        }
    }

    #[test]
    fn packet_loss_and_cookie_exhaustion_are_not_authentication_failures() {
        for valid in [false, true] {
            let first = if valid { Ok(sample(1.0)) } else { Err(ClientError::Timeout) };
            let mut replies = [first, Err(ClientError::Nts(NtsError::NoCookies))].into_iter();
            let burst = collect_burst(
                4,
                true,
                Instant::now(),
                |_| false,
                || replies.next().unwrap(),
                &mut Vec::new(),
            );
            assert!(burst.reconnect);
            if valid {
                assert!(matches!(burst.outcome, CycleOutcome::Valid(..)));
            } else {
                assert!(matches!(burst.outcome, CycleOutcome::Failed(FailureKind::Timeout)));
            }
        }
    }

    #[test]
    fn legacy_burst_keeps_valid_samples_and_spaces_all_requests() {
        let mut waits = Vec::new();
        let mut replies = [
            Ok(sample(1.0)),
            Err(ClientError::InvalidStratum(16)),
            Err(ClientError::Timeout),
            Ok(sample(2.0)),
        ]
        .into_iter();
        let burst = collect_burst(
            4,
            false,
            Instant::now(),
            |d| {
                waits.push(d);
                false
            },
            || replies.next().unwrap(),
            &mut Vec::new(),
        );
        assert_eq!(waits, [Duration::from_secs(2); 3]);
        assert!(matches!(burst.outcome, CycleOutcome::Valid(..)));
    }

    #[test]
    fn drift_uses_sample_times_even_when_bursts_finish_at_different_delays() {
        let cfg = config(vec![candidate("home", "192.0.2.10")]);
        let (mut engine, first, status) = new_engine(&cfg);
        result(&mut engine, &status, 20.0, &first[0], CycleOutcome::Valid(sample(0.0), 1.0));
        let next = engine.on_tick(64.0, &status, &mut |_| {}).unwrap();
        result(&mut engine, &status, 70.0, &next[0], CycleOutcome::Valid(sample(3.0), 65.0));
        assert!((engine.discipline.freq().unwrap() - 0.003 / 64.0).abs() < 1e-10);
        assert_eq!(engine.snapshot().next_check, Some(128.0));
    }

    #[test]
    fn manual_switch_keeps_configured_id_and_clears_previous_host_measurements() {
        let cfg = config(vec![candidate("custom", "192.0.2.10")]);
        let (mut engine, first, status) = new_engine(&cfg);
        result(&mut engine, &status, 1.0, &first[0], CycleOutcome::Valid(sample(1.0), 1.0));
        assert!(status.lock().unwrap().last_sync.is_some());

        let (tx, rx) = mpsc::channel();
        let control = Control::on(rx);
        tx.send(Command::SetSource(candidate("custom", "192.0.2.11"))).unwrap();
        assert!(control.wait(Duration::ZERO));
        let new = control.switch.borrow_mut().take().unwrap();
        let requests = engine.on_reconfigure(2.0, vec![new], &status, &mut |_| {}).unwrap();
        assert_eq!(requests[0].id, "custom");
        let st = status.lock().unwrap();
        assert_eq!(st.host, "192.0.2.11");
        assert_eq!(st.protocol, Some(Protocol::Nts));
        assert_eq!(st.favorite_id.as_deref(), Some("custom"));
        assert_eq!(st.last_success_id, None);
        assert_eq!(st.last_sync, None);
        assert_eq!(st.offset_ms, None);
        assert_eq!(st.delay_ms, None);
    }

    #[test]
    fn same_host_with_different_trust_is_a_different_source() {
        let ca = TestCa::new();
        let system = Source {
            host: "192.0.2.10".into(),
            protocol: Protocol::Nts,
            trust: TrustContext::System,
        };
        let private = Source {
            host: "192.0.2.10".into(),
            protocol: Protocol::Nts,
            trust: TrustContext::private_ca(vec![ca.cert_der.clone()]).unwrap(),
        };
        assert_ne!(system, private);
        assert_eq!(private, private.clone());
        assert_eq!(system.host, private.host);
    }

    #[test]
    fn engine_prefers_favorite_then_fails_over_and_never_applies_probe_samples() {
        let cfg = config(vec![
            candidate("home", "192.0.2.10"),
            candidate("travel", "nts.example.org"),
        ]);
        let (mut engine, first, status) = new_engine(&cfg);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].candidate, 0);
        assert_eq!(first[0].purpose, Purpose::Active);
        assert!(engine.clock().steps.is_empty());

        // Wrong private peer / authentication error: immediate alternative.
        let next = result(
            &mut engine,
            &status,
            0.0,
            &first[0],
            CycleOutcome::Failed(FailureKind::Authentication),
        );
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].candidate, 1);
        assert_eq!(next[0].purpose, Purpose::Active);
        assert!(engine.clock().steps.is_empty());

        // Valid fallback sample is applied and the favorite is probed in the
        // background.
        let after_fallback = result(
            &mut engine,
            &status,
            1.0,
            &next[0],
            CycleOutcome::Valid(sample(10.0), 1.0),
        );
        assert_eq!(after_fallback.len(), 1);
        assert_eq!(after_fallback[0].candidate, 0);
        assert_eq!(after_fallback[0].purpose, Purpose::Probe);
        let probe_req = after_fallback[0].clone();
        {
            let st = status.lock().unwrap();
            assert_eq!(st.host, "nts.example.org");
            assert_eq!(st.favorite_id.as_deref(), Some("home"));
            assert_eq!(st.active_id.as_deref(), Some("travel"));
            assert_eq!(st.last_success_id.as_deref(), Some("travel"));
            assert_eq!(st.selection_state.as_deref(), Some("fallback"));
            assert_eq!(st.switch_reason.as_deref(), Some("authentication-failover"));
        }
        assert!(engine.clock().steps.is_empty());
        let rates_after_apply = engine.clock().rates.clone();

        // Probe result #1 is evidence only, even with a huge offset.
        let more = result(
            &mut engine,
            &status,
            2.0,
            &probe_req,
            CycleOutcome::Valid(sample(500.0), 2.0),
        );
        assert!(more.is_empty());
        assert!(engine.clock().steps.is_empty());
        assert_eq!(engine.clock().rates, rates_after_apply);
        assert_eq!(
            status.lock().unwrap().active_id.as_deref(),
            Some("travel")
        );

        // Second separate probe cycle returns to the favorite, but the probe
        // itself is still not applied.
        let deadline = engine.snapshot().next_probe.unwrap();
        let probe2 = engine
            .on_tick(deadline, &status, &mut |_| {})
            .unwrap();
        assert_eq!(probe2.len(), 1);
        assert_eq!(probe2[0].purpose, Purpose::Probe);
        let recovery = result(
            &mut engine,
            &status,
            deadline,
            &probe2[0],
            CycleOutcome::Valid(sample(600.0), deadline),
        );
        assert_eq!(recovery.len(), 1);
        assert_eq!(recovery[0].purpose, Purpose::Active);
        assert_eq!(recovery[0].candidate, 0);
        assert!(engine.clock().steps.is_empty(), "probe must not step");
        assert_eq!(
            status.lock().unwrap().active_id.as_deref(),
            None,
            "active only after a valid active measurement"
        );

        // The fresh active measurement of the favorite is the one applied.
        // It is a small offset, so it is slewed and never stepped.
        let _ = result(
            &mut engine,
            &status,
            deadline,
            &recovery[0],
            CycleOutcome::Valid(sample(20.0), deadline),
        );
        assert!(engine.clock().steps.is_empty());
        let st = status.lock().unwrap();
        assert_eq!(st.host, "192.0.2.10");
        assert_eq!(st.favorite_id.as_deref(), Some("home"));
        assert_eq!(st.active_id.as_deref(), Some("home"));
        assert_eq!(st.last_success_id.as_deref(), Some("home"));
        assert_eq!(st.selection_state.as_deref(), Some("synchronized"));
        assert_eq!(st.correction_state.as_deref(), Some("measuring"));
        assert_eq!(st.switch_reason.as_deref(), Some("higher-priority-recovered"));
        assert!((st.offset_ms.unwrap() - 20.0).abs() < 0.01);
    }

    #[test]
    fn large_correction_is_deferred_and_status_never_claims_sync() {
        let cfg = config(vec![candidate("home", "192.0.2.10")]);
        let (mut engine, first, status) = new_engine(&cfg);
        let mut logs = Vec::new();
        let req = first[0].clone();
        let _ = engine
            .on_result(
                0.0,
                req.request_id,
                req.generation,
                req.candidate,
                CycleOutcome::Valid(sample(200.0), 0.0),
                &status,
                &mut |l| logs.push(l.to_string()),
            )
            .unwrap();
        assert!(engine.clock().steps.is_empty(), "not stepped on first sample");
        assert_eq!(engine.clock().rates.last().copied(), Some(0.0));
        {
            let st = status.lock().unwrap();
            assert_eq!(st.state, "Pending large correction");
            assert_eq!(
                st.correction_state.as_deref(),
                Some("pending-large-correction")
            );
            assert_eq!(st.selection_state.as_deref(), Some("synchronized"));
        }
        assert!(logs.iter().any(|l| l.contains("pending")));
        assert!(!logs.iter().any(|l| l.contains("stepped")));

        let req2 = engine.on_tick(64.0, &status, &mut |_| {}).unwrap();
        let _ = result(&mut engine, &status, 64.0, &req2[0], CycleOutcome::Valid(sample(200.0), 64.0));
        assert!(engine.clock().steps.is_empty(), "still pending after two");
        assert_eq!(
            status.lock().unwrap().correction_state.as_deref(),
            Some("pending-large-correction")
        );

        let req3 = engine.on_tick(128.0, &status, &mut |_| {}).unwrap();
        let _ = result(&mut engine, &status, 128.0, &req3[0], CycleOutcome::Valid(sample(200.0), 128.0));
        assert_eq!(engine.clock().steps.len(), 1);
        assert!((engine.clock().steps[0] - 0.2).abs() < 1e-3);
        let st = status.lock().unwrap();
        assert_eq!(st.state, "Stepped the clock");
        assert_eq!(st.correction_state.as_deref(), Some("synchronized"));
    }

    #[test]
    fn single_outlier_does_not_step_or_break_calibration() {
        let cfg = config(vec![candidate("home", "192.0.2.10")]);
        let (mut engine, first, status) = new_engine(&cfg);
        let req0 = first[0].clone();
        let _ = result(&mut engine, &status, 0.0, &req0, CycleOutcome::Valid(sample(0.0), 0.0));
        let req1 = engine.on_tick(64.0, &status, &mut |_| {}).unwrap();
        let _ = result(&mut engine, &status, 64.0, &req1[0], CycleOutcome::Valid(sample(3.0), 64.0));
        let freq = engine.discipline.freq().expect("frequency calibrated");

        let req2 = engine.on_tick(128.0, &status, &mut |_| {}).unwrap();
        let _ = result(&mut engine, &status, 128.0, &req2[0], CycleOutcome::Valid(sample(500.0), 128.0));
        assert!(engine.clock().steps.is_empty(), "outlier not stepped");
        assert_eq!(engine.discipline.freq(), Some(freq));
        assert_eq!(engine.discipline.rate(), freq, "phase correction dropped");
        assert_eq!(
            status.lock().unwrap().correction_state.as_deref(),
            Some("pending-large-correction")
        );

        let req3 = engine.on_tick(192.0, &status, &mut |_| {}).unwrap();
        let _ = result(&mut engine, &status, 192.0, &req3[0], CycleOutcome::Valid(sample(3.0), 192.0));
        assert!(engine.clock().steps.is_empty());
        let after = engine.discipline.freq().unwrap();
        assert!(
            (after - freq).abs() < 20e-6,
            "outlier damaged frequency: {freq} -> {after}"
        );
        assert_eq!(
            status.lock().unwrap().correction_state.as_deref(),
            Some("synchronized")
        );
    }

    #[test]
    fn grossly_wrong_clock_requires_manual_correction() {
        let cfg = config(vec![candidate("home", "192.0.2.10")]);
        let (mut engine, first, status) = new_engine(&cfg);
        let mut logs = Vec::new();
        let req = first[0].clone();
        let _ = engine
            .on_result(
                0.0,
                req.request_id,
                req.generation,
                req.candidate,
                CycleOutcome::Valid(sample(7_200_000.0), 0.0),
                &status,
                &mut |l| logs.push(l.to_string()),
            )
            .unwrap();
        assert!(engine.clock().steps.is_empty(), "gross clock never stepped");
        let st = status.lock().unwrap();
        assert_eq!(st.state, "Manual correction needed");
        assert_eq!(st.correction_state.as_deref(), Some("manual-needed"));
        assert!(logs.iter().any(|l| l.contains("manual correction needed")));
        assert!(logs.iter().any(|l| l.contains("safe automatic step limit")));
    }

    #[test]
    fn interruption_clears_pending_large_correction_streak() {
        let cfg = config(vec![candidate("home", "192.0.2.10")]);
        let (mut engine, first, status) = new_engine(&cfg);
        let req = first[0].clone();
        let _ = result(&mut engine, &status, 0.0, &req, CycleOutcome::Valid(sample(200.0), 0.0));
        assert!(engine.clock().steps.is_empty());

        let fresh = engine
            .on_interruption(1.0, &status, &mut |_| {})
            .unwrap();
        let _ = result(&mut engine, &status, 1.0, &fresh[0], CycleOutcome::Valid(sample(200.0), 1.0));
        let req2 = engine.on_tick(65.0, &status, &mut |_| {}).unwrap();
        let _ = result(&mut engine, &status, 65.0, &req2[0], CycleOutcome::Valid(sample(200.0), 65.0));
        assert!(
            engine.clock().steps.is_empty(),
            "streak restarted after interruption"
        );
        let req3 = engine.on_tick(129.0, &status, &mut |_| {}).unwrap();
        let _ = result(&mut engine, &status, 129.0, &req3[0], CycleOutcome::Valid(sample(200.0), 129.0));
        assert_eq!(engine.clock().steps.len(), 1);
    }

    #[test]
    fn holdover_keeps_frequency_and_drops_phase_correction() {
        let cfg = config(vec![
            candidate("home", "192.0.2.10"),
            candidate("travel", "nts.example.org"),
        ]);
        let (mut engine, first, status) = new_engine(&cfg);
        // Calibrate frequency from two valid favorite cycles (poll 64 s).
        let r1 = result(&mut engine, &status, 0.0, &first[0], CycleOutcome::Valid(sample(0.0), 0.0));
        assert!(r1.is_empty());
        let req2 = engine.on_tick(64.0, &status, &mut |_| {}).unwrap();
        assert_eq!(req2.len(), 1);
        let _ = result(
            &mut engine,
            &status,
            64.0,
            &req2[0],
            CycleOutcome::Valid(sample(3.0), 64.0),
        );
        let freq = engine.discipline.freq().expect("frequency calibrated");
        assert!(freq.abs() > 1e-9);
        assert_ne!(engine.discipline.rate(), freq, "phase correction is active");

        // All sources fail authentication: holdover with frequency only.
        let next = engine.on_tick(128.0, &status, &mut |_| {}).unwrap();
        assert_eq!(next.len(), 1);
        let fail1 = result(
            &mut engine,
            &status,
            128.0,
            &next[0],
            CycleOutcome::Failed(FailureKind::Authentication),
        );
        assert_eq!(fail1.len(), 1);
        let fail2 = result(
            &mut engine,
            &status,
            128.0,
            &fail1[0],
            CycleOutcome::Failed(FailureKind::Authentication),
        );
        assert!(fail2.is_empty());
        assert_eq!(engine.clock().rates.last().copied(), Some(freq));
        let st = status.lock().unwrap();
        assert_eq!(st.state, "No replies, holding frequency");
        assert_eq!(st.selection_state.as_deref(), Some("holdover"));
        assert_eq!(st.active_id.as_deref(), None);
        assert_eq!(st.last_success_id.as_deref(), Some("home"));
    }

    #[test]
    fn all_offline_without_history_reports_no_fabricated_success_or_age() {
        let cfg = config(vec![
            candidate("home", "192.0.2.10"),
            candidate("travel", "nts.example.org"),
        ]);
        let (mut engine, first, status) = new_engine(&cfg);
        let fail1 = result(
            &mut engine,
            &status,
            0.0,
            &first[0],
            CycleOutcome::Failed(FailureKind::Timeout),
        );
        // First timeout retries the same candidate, not a failover yet.
        assert!(fail1.is_empty());
        let retry = engine
            .on_tick(engine.snapshot().next_check.unwrap(), &status, &mut |_| {})
            .unwrap();
        assert_eq!(retry.len(), 1);
        assert_eq!(retry[0].candidate, 0);
        let fail2 = result(
            &mut engine,
            &status,
            5.0,
            &retry[0],
            CycleOutcome::Failed(FailureKind::Timeout),
        );
        assert_eq!(fail2.len(), 1);
        assert_eq!(fail2[0].candidate, 1);
        let fail3 = result(
            &mut engine,
            &status,
            5.0,
            &fail2[0],
            CycleOutcome::Failed(FailureKind::Timeout),
        );
        assert!(fail3.is_empty());
        let st = status.lock().unwrap();
        assert_eq!(st.selection_state.as_deref(), Some("holdover"));
        assert_eq!(st.active_id, None);
        assert_eq!(st.last_success_id, None);
        assert_eq!(st.last_sync, None);
        assert_eq!(st.host, "");
        assert_eq!(st.offset_ms, None);
        assert_eq!(st.delay_ms, None);
        assert_eq!(st.stratum, None);
        assert_eq!(st.last_valid_at, None);
        assert_eq!(st.last_valid_age_s, None);
        let refreshed = st.refreshed_at(Instant::now() + Duration::from_secs(60));
        assert_eq!(refreshed.last_valid_age_s, None);
    }

    #[test]
    fn applied_source_matches_measurement_and_holdover_keeps_growing_age() {
        let cfg = config(vec![
            candidate("home", "192.0.2.10"),
            candidate("travel", "nts.example.org"),
        ]);
        let (mut engine, first, status) = new_engine(&cfg);
        {
            let st = status.lock().unwrap();
            assert_eq!(st.favorite_id.as_deref(), Some("home"));
            assert_eq!(st.active_id, None);
            assert_eq!(st.host, "");
            assert_eq!(st.selection_state.as_deref(), Some("searching"));
            assert_eq!(st.offset_ms, None);
            assert_eq!(st.stratum, None);
            assert_eq!(st.last_valid_at, None);
            assert_eq!(st.last_valid_age_s, None);
        }

        // Wrong peer on the favorite: failover to the fallback candidate is
        // not an applied measurement; host/offset/age stay absent.
        let next = result(
            &mut engine,
            &status,
            0.0,
            &first[0],
            CycleOutcome::Failed(FailureKind::Authentication),
        );
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].candidate, 1);
        {
            let st = status.lock().unwrap();
            assert_eq!(st.active_id, None);
            assert_eq!(st.host, "");
            assert_eq!(st.offset_ms, None);
            assert_eq!(st.stratum, None);
            assert_eq!(st.last_valid_at, None);
            assert_eq!(st.last_success_id, None);
        }

        let mut applied = sample(10.0);
        applied.response.stratum = 2;
        let after_apply = result(
            &mut engine,
            &status,
            1.0,
            &next[0],
            CycleOutcome::Valid(applied, 1.0),
        );
        assert_eq!(after_apply.len(), 1);
        assert_eq!(after_apply[0].purpose, Purpose::Probe);
        let probe = after_apply[0].clone();
        let (valid_at, offset_before, stratum_before) = {
            let st = status.lock().unwrap();
            assert_eq!(st.host, "nts.example.org");
            assert_eq!(st.active_id.as_deref(), Some("travel"));
            assert_eq!(st.last_success_id.as_deref(), Some("travel"));
            assert_eq!(st.selection_state.as_deref(), Some("fallback"));
            assert_eq!(st.stratum, Some(2));
            assert!((st.offset_ms.unwrap() - 10.0).abs() < 0.01);
            assert!(st.last_valid_age_s.is_some());
            (
                st.last_valid_at.expect("monotonic timestamp recorded"),
                st.offset_ms,
                st.stratum,
            )
        };

        // A successful higher-priority probe is evidence only: it must not
        // change the applied source, host, offset, stratum or valid timestamp.
        let mut probe_sample = sample(500.0);
        probe_sample.response.stratum = 9;
        let more = result(
            &mut engine,
            &status,
            2.0,
            &probe,
            CycleOutcome::Valid(probe_sample, 2.0),
        );
        assert!(more.is_empty());
        assert!(engine.clock().steps.is_empty());
        {
            let st = status.lock().unwrap();
            assert_eq!(st.host, "nts.example.org");
            assert_eq!(st.active_id.as_deref(), Some("travel"));
            assert_eq!(st.last_valid_at, Some(valid_at));
            assert_eq!(st.offset_ms, offset_before);
            assert_eq!(st.stratum, stratum_before);
        }

        // The next active cycle on the fallback fails: holdover, no active
        // source, last success kept, and the monotonic age keeps growing.
        let tick = engine.on_tick(65.0, &status, &mut |_| {}).unwrap();
        let active_req = tick
            .iter()
            .find(|r| r.purpose == Purpose::Active)
            .cloned()
            .expect("active measurement scheduled");
        assert_eq!(active_req.candidate, 1);
        let hold = result(
            &mut engine,
            &status,
            65.0,
            &active_req,
            CycleOutcome::Failed(FailureKind::Timeout),
        );
        assert!(hold.is_empty());
        let (mut st, next_check_at) = {
            let st = status.lock().unwrap();
            assert_eq!(st.selection_state.as_deref(), Some("holdover"));
            assert_eq!(st.active_id, None);
            assert_eq!(st.last_success_id.as_deref(), Some("travel"));
            assert_eq!(st.host, "nts.example.org");
            assert_eq!(st.last_valid_at, Some(valid_at));
            assert_eq!(st.last_sync, Some(st.last_sync.unwrap()), "wall time kept");
            (st.clone(), st.next_check_at)
        };
        assert!(next_check_at.is_some(), "holdover schedules a retry");
        // Age is derived from the monotonic timestamp, not the wall clock.
        st.last_sync = Some(9_999_999_999.0);
        let later = st.refreshed_at(valid_at + Duration::from_secs(30));
        let age = later.last_valid_age_s.expect("age present");
        assert!((29.9..=30.1).contains(&age), "age {age}");
        assert_eq!(later.selection_state.as_deref(), Some("holdover"));
        assert!(later.next_check_in_s.unwrap() <= 10.0);
    }

    #[test]
    fn stale_and_late_results_never_reach_discipline() {
        let cfg = config(vec![candidate("home", "192.0.2.10")]);
        let (mut engine, first, status) = new_engine(&cfg);
        let req1 = first[0].clone();

        // Reconfigure to a new generation and source before req1 returns.
        let reconfigured = engine
            .on_reconfigure(
                1.0,
                vec![candidate("travel", "nts.example.org")],
                &status,
                &mut |_| {},
            )
            .unwrap();
        assert_eq!(reconfigured.len(), 1);
        assert_eq!(reconfigured[0].generation, 2);
        let req2 = reconfigured[0].clone();

        // Late result from the old generation is discarded.
        let stale = result(&mut engine, &status, 2.0, &req1, CycleOutcome::Valid(sample(900.0), 2.0));
        assert!(stale.is_empty());
        assert!(engine.clock().steps.is_empty());
        assert_eq!(status.lock().unwrap().active_id, None);

        // Out-of-order duplicate/old request id within the new generation.
        let applied = result(&mut engine, &status, 2.0, &req2, CycleOutcome::Valid(sample(20.0), 2.0));
        assert!(applied.is_empty());
        assert!(engine.clock().steps.is_empty());
        let applied_offset = status.lock().unwrap().offset_ms.unwrap();
        assert!((applied_offset - 20.0).abs() < 0.01);
        let late = result(&mut engine, &status, 3.0, &req2, CycleOutcome::Valid(sample(700.0), 3.0));
        assert!(late.is_empty());
        assert!(engine.clock().steps.is_empty(), "late reply has no effect");
        assert_eq!(status.lock().unwrap().offset_ms, Some(applied_offset));
    }

    #[test]
    fn network_change_requeries_favorite_and_discards_inflight_result() {
        let cfg = config(vec![
            candidate("home", "192.0.2.10"),
            candidate("travel", "nts.example.org"),
        ]);
        let (mut engine, first, status) = new_engine(&cfg);
        assert_eq!(engine.ordering(), vec!["home", "travel"]);
        let req0 = first[0].clone();
        let _ = result(&mut engine, &status, 0.0, &req0, CycleOutcome::Valid(sample(0.0), 0.0));
        let req1 = engine.on_tick(64.0, &status, &mut |_| {}).unwrap();
        assert_eq!(req1.len(), 1);
        let req_old = req1[0].clone();

        let changed = engine
            .on_network_changed(65.0, &status, &mut |_| {})
            .unwrap();
        assert_eq!(changed.len(), 1);
        assert_eq!(changed[0].generation, req_old.generation + 1);
        assert_eq!(changed[0].candidate, 0);
        assert_eq!(
            engine.snapshot().switch_reason,
            Some(selection::SwitchReason::NetworkChanged)
        );

        // The in-flight pre-network-change result is stale and cannot step.
        let stale = result(
            &mut engine,
            &status,
            66.0,
            &req_old,
            CycleOutcome::Valid(sample(900.0), 66.0),
        );
        assert!(stale.is_empty());
        assert!(engine.clock().steps.is_empty());

        let fresh = result(
            &mut engine,
            &status,
            66.0,
            &changed[0],
            CycleOutcome::Valid(sample(20.0), 66.0),
        );
        assert!(fresh.is_empty());
        assert!(engine.clock().steps.is_empty());
        let rate = engine.clock().rates.last().copied().unwrap();
        assert!((rate - 0.020 / (4.0 * 64.0)).abs() < 1e-7);
        let st = status.lock().unwrap();
        assert_eq!(st.active_id.as_deref(), Some("home"));
        assert!((st.offset_ms.unwrap() - 20.0).abs() < 0.01);
        assert_eq!(st.correction_state.as_deref(), Some("measuring"));
    }

    #[test]
    fn reconfiguring_same_source_identity_keeps_discipline_history() {
        let cfg = config(vec![candidate("home", "192.0.2.10")]);
        let (mut engine, first, status) = new_engine(&cfg);
        let req0 = first[0].clone();
        let _ = result(&mut engine, &status, 0.0, &req0, CycleOutcome::Valid(sample(0.0), 0.0));
        let req1 = engine.on_tick(64.0, &status, &mut |_| {}).unwrap();
        let _ = result(&mut engine, &status, 64.0, &req1[0], CycleOutcome::Valid(sample(3.0), 64.0));
        let freq = engine.discipline.freq().unwrap();
        let rate_before = engine.clock().rates.clone();

        // Same host/protocol/trust: not a genuine source change.
        let _ = engine
            .on_reconfigure(
                65.0,
                vec![candidate("home", "192.0.2.10")],
                &status,
                &mut |_| {},
            )
            .unwrap();
        assert_eq!(engine.discipline.freq(), Some(freq));
        assert_eq!(engine.discipline.rate(), engine.discipline.rate());
        // Only the selection state was reset; no change_source rate reset.
        assert_eq!(engine.clock().rates, rate_before);

        // Same host with a different trust context IS a different source.
        let ca = TestCa::new();
        let private = Candidate {
            id: "home-private".into(),
            source: Source {
                host: "192.0.2.10".into(),
                protocol: Protocol::Nts,
                trust: TrustContext::private_ca(vec![ca.cert_der.clone()]).unwrap(),
            },
        };
        let _ = engine
            .on_reconfigure(66.0, vec![private], &status, &mut |_| {})
            .unwrap();
        assert_eq!(engine.discipline.freq(), Some(freq), "frequency kept");
        assert_eq!(engine.discipline.rate(), freq, "old phase correction dropped");
        assert_eq!(engine.clock().rates.last().copied(), Some(freq));
    }

    #[test]
    fn legacy_single_source_still_holds_over_and_retries_at_poll_interval() {
        let cfg = config(vec![candidate("only", "192.0.2.10")]);
        let (mut engine, first, status) = new_engine(&cfg);
        assert_eq!(first.len(), 1);
        let failed = result(
            &mut engine,
            &status,
            0.0,
            &first[0],
            CycleOutcome::Failed(FailureKind::Timeout),
        );
        // No failover and no 4 s confirmation burst in legacy mode.
        assert!(failed.is_empty());
        // The cycle result is at t=0; next check is one full poll away.
        let snap = engine.snapshot();
        assert_eq!(snap.state, selection::State::Holdover);
        assert_eq!(snap.next_check, Some(64.0));
        assert!(engine
            .on_tick(4.0, &status, &mut |_| {})
            .unwrap()
            .is_empty());
        let retry = engine.on_tick(64.0, &status, &mut |_| {}).unwrap();
        assert_eq!(retry.len(), 1);
        assert_eq!(retry[0].candidate, 0);
        let _ = result(
            &mut engine,
            &status,
            64.0,
            &retry[0],
            CycleOutcome::Valid(sample(10.0), 64.0),
        );
        assert!(engine.clock().steps.is_empty());
        assert_eq!(status.lock().unwrap().selection_state.as_deref(), Some("synchronized"));
    }

    #[test]
    fn interruption_during_rate_limit_keeps_holdover_until_a_source_is_ready() {
        let cfg = config(vec![
            candidate("home", "192.0.2.10"),
            candidate("travel", "nts.example.org"),
        ]);
        let (mut engine, first, status) = new_engine(&cfg);
        let fallback = result(
            &mut engine,
            &status,
            0.0,
            &first[0],
            CycleOutcome::Failed(FailureKind::RateLimited),
        );
        let _ = result(
            &mut engine,
            &status,
            1.0,
            &fallback[0],
            CycleOutcome::Failed(FailureKind::RateLimited),
        );

        let fresh = engine.on_interruption(2.0, &status, &mut |_| {}).unwrap();
        assert!(fresh.is_empty());
        let st = status.lock().unwrap();
        assert_eq!(st.active_id, None);
        assert_eq!(st.selection_state.as_deref(), Some("holdover"));
        assert_eq!(st.correction_state.as_deref(), Some("holdover"));
        assert_eq!(st.state, "No replies, holding frequency");
        assert!(st.next_check_in_s.unwrap() > 0.0);
    }

    #[test]
    fn consumed_event_wake_does_not_interrupt_the_fresh_burst() {
        let (tx, rx) = mpsc::channel();
        let db = network_watch::doorbell();
        let control = Control::on_with_doorbell(rx, db.clone());
        network_watch::signal(&db, &tx, network_watch::RESUME);
        // The loop saw the flags before receiving the queued wake-up.
        assert_eq!(control.take_system_event(), Some(network_watch::RESUME));
        assert!(!control.wait(Duration::ZERO));
        assert_eq!(control.take_system_event(), None);
    }

    #[test]
    fn commands_during_final_query_interrupt_and_keep_the_latest_source() {
        let (tx, rx) = mpsc::channel();
        let db = network_watch::doorbell();
        let control = Control::on_with_doorbell(rx, db.clone());
        let first = candidate("first", "first.example.org");
        let last = candidate("last", "last.example.org");
        network_watch::signal(&db, &tx, network_watch::NETWORK);
        tx.send(Command::SetSource(first)).unwrap();
        tx.send(Command::SetSource(last.clone())).unwrap();
        assert!(control.interrupted());
        assert_eq!(control.switch.borrow_mut().take(), Some(last));
        assert_eq!(control.take_system_event(), Some(network_watch::NETWORK));
        assert!(!control.interrupted());

        tx.send(Command::Stop).unwrap();
        assert!(control.interrupted());
        assert!(control.stopped.get());
    }

    #[test]
    fn doorbell_burst_wakes_once_and_queued_stop_or_switch_is_drained() {
        let (tx, rx) = mpsc::channel();
        let db = network_watch::doorbell();
        let control = Control::on_with_doorbell(rx, db.clone());
        for bits in [
            network_watch::NETWORK,
            network_watch::NETWORK,
            network_watch::SUSPEND,
            network_watch::RESUME,
        ] {
            network_watch::signal(&db, &tx, bits);
        }
        assert!(control.wait(Duration::from_millis(50)));
        assert_eq!(
            control.take_system_event(),
            Some(network_watch::NETWORK | network_watch::SUSPEND | network_watch::RESUME)
        );
        assert_eq!(control.take_system_event(), None);
        assert!(!control.stopped.get());

        // Stop queued right after an event is drained in the same wake-up.
        network_watch::signal(&db, &tx, network_watch::RESUME);
        tx.send(Command::Stop).unwrap();
        assert!(control.wait(Duration::from_millis(50)));
        assert!(control.stopped.get());

        // SetSource queued after an event is likewise observed immediately.
        let (tx2, rx2) = mpsc::channel();
        let db2 = network_watch::doorbell();
        let control2 = Control::on_with_doorbell(rx2, db2.clone());
        network_watch::signal(&db2, &tx2, network_watch::NETWORK);
        let source = candidate("new", "new.example.org");
        tx2.send(Command::SetSource(source.clone())).unwrap();
        assert!(control2.wait(Duration::from_millis(50)));
        assert_eq!(control2.switch.borrow().as_ref(), Some(&source));
        assert_eq!(
            control2.take_system_event(),
            Some(network_watch::NETWORK)
        );
    }

    #[test]
    fn suspend_resume_with_late_network_backs_off_keeps_frequency_and_discards_stale() {
        let cfg = config(vec![
            candidate("home", "192.0.2.10"),
            candidate("travel", "nts.example.org"),
        ]);
        let (mut engine, first, status) = new_engine(&cfg);
        let _ = result(&mut engine, &status, 0.0, &first[0], CycleOutcome::Valid(sample(0.0), 0.0));
        let req2 = engine.on_tick(64.0, &status, &mut |_| {}).unwrap();
        assert_eq!(req2.len(), 1);
        let _ = result(&mut engine, &status, 64.0, &req2[0], CycleOutcome::Valid(sample(3.0), 64.0));
        let freq = engine.discipline.freq().expect("frequency calibrated");
        let old = engine.on_tick(128.0, &status, &mut |_| {}).unwrap();
        assert_eq!(old.len(), 1);
        let old_gen = old[0].generation;

        // Suspend + Resume + network change are drained as one coalesced burst.
        let fresh = engine.on_interruption(130.0, &status, &mut |_| {}).unwrap();
        assert_eq!(fresh.len(), 1);
        assert_eq!(fresh[0].purpose, Purpose::Active);
        assert_eq!(fresh[0].candidate, 0);
        assert_eq!(fresh[0].generation, old_gen + 1);
        assert_eq!(engine.discipline.freq(), Some(freq), "frequency preserved");
        assert_eq!(engine.discipline.rate(), freq, "phase correction dropped");
        assert_eq!(engine.clock().rates.last().copied(), Some(freq));
        assert!(engine.clock().steps.is_empty());
        {
            let st = status.lock().unwrap();
            assert_eq!(st.active_id, None);
            assert_eq!(st.state, "Connecting");
            assert_eq!(st.correction_state.as_deref(), Some("measuring"));
        }

        // A pre-event measurement never applies, even with a huge offset.
        let stale = result(&mut engine, &status, 131.0, &old[0], CycleOutcome::Valid(sample(900.0), 131.0));
        assert!(stale.is_empty());
        assert!(engine.clock().steps.is_empty());
        assert_eq!(engine.discipline.freq(), Some(freq));

        // Network still down: one reconnect attempt, then F's normal backoff
        // (no immediate retry and no KE storm).
        let failed = result(
            &mut engine,
            &status,
            131.0,
            &fresh[0],
            CycleOutcome::Failed(FailureKind::Timeout),
        );
        assert!(failed.is_empty());
        assert!(engine.on_tick(132.0, &status, &mut |_| {}).unwrap().is_empty());
        let retry_at = engine.snapshot().next_check.expect("retry scheduled");
        assert!(retry_at > 132.0, "backoff, not immediate hammering");
        let retry = engine.on_tick(retry_at, &status, &mut |_| {}).unwrap();
        assert_eq!(retry.len(), 1);
        assert_eq!(retry[0].candidate, 0);

        // Network becomes available late: only the post-event sample applies
        // and drift is measured from post-event points only.
        let _ = result(&mut engine, &status, retry_at + 5.0, &retry[0], CycleOutcome::Valid(sample(5.0), retry_at + 5.0));
        assert!(engine.clock().steps.is_empty());
        assert_eq!(engine.discipline.freq(), Some(freq));
        assert!((engine.discipline.rate() - (freq + 0.005 / (4.0 * 64.0))).abs() < 1e-11);
        assert_eq!(status.lock().unwrap().active_id.as_deref(), Some("home"));
    }

    #[test]
    fn network_change_sequences_isolate_history_and_keep_failover() {
        let cfg = config(vec![
            candidate("home", "192.0.2.10"),
            candidate("travel", "nts.example.org"),
        ]);
        let (mut engine, first, status) = new_engine(&cfg);
        let _ = result(&mut engine, &status, 0.0, &first[0], CycleOutcome::Valid(sample(0.0), 0.0));
        let req2 = engine.on_tick(64.0, &status, &mut |_| {}).unwrap();
        let _ = result(&mut engine, &status, 64.0, &req2[0], CycleOutcome::Valid(sample(3.0), 64.0));
        let freq = engine.discipline.freq().expect("frequency calibrated");

        // Fail over to travel (two timeout cycles on home).
        let home = engine.on_tick(128.0, &status, &mut |_| {}).unwrap();
        let _ = result(
            &mut engine,
            &status,
            128.0,
            &home[0],
            CycleOutcome::Failed(FailureKind::Timeout),
        );
        let retry_at = engine.snapshot().next_check.unwrap();
        let home2 = engine.on_tick(retry_at, &status, &mut |_| {}).unwrap();
        let travel = result(
            &mut engine,
            &status,
            retry_at,
            &home2[0],
            CycleOutcome::Failed(FailureKind::Timeout),
        );
        assert_eq!(travel.len(), 1);
        assert_eq!(travel[0].candidate, 1);
        let probe_home = result(&mut engine, &status, retry_at, &travel[0], CycleOutcome::Valid(sample(4.0), retry_at));
        assert_eq!(probe_home.len(), 1);
        assert_eq!(probe_home[0].purpose, Purpose::Probe);
        assert_eq!(status.lock().unwrap().active_id.as_deref(), Some("travel"));

        // WLAN -> Hotspot -> LAN change while a probe is in flight.
        let after_net = engine
            .on_interruption(retry_at + 1.0, &status, &mut |_| {})
            .unwrap();
        assert_eq!(after_net.len(), 1);
        assert_eq!(after_net[0].candidate, 0);
        assert_eq!(after_net[0].purpose, Purpose::Active);
        assert_eq!(after_net[0].generation, probe_home[0].generation + 1);
        assert_eq!(engine.discipline.freq(), Some(freq));
        assert_eq!(engine.discipline.rate(), freq);
        assert_eq!(
            engine.snapshot().switch_reason,
            Some(selection::SwitchReason::NetworkChanged)
        );
        // Pre-change probe evidence is stale and cannot trigger recovery/step.
        let stale_probe = result(&mut engine, &status, retry_at + 2.0, &probe_home[0], CycleOutcome::Valid(sample(800.0), retry_at + 2.0));
        assert!(stale_probe.is_empty());
        assert!(engine.clock().steps.is_empty());

        // First post-change active measurement is applied with clean history.
        let _ = result(&mut engine, &status, retry_at + 2.0, &after_net[0], CycleOutcome::Valid(sample(2.0), retry_at + 2.0));
        assert!(engine.clock().steps.is_empty());
        assert_eq!(engine.discipline.freq(), Some(freq));
        assert!(
            (engine.discipline.rate() - (freq + 0.002 / (4.0 * 64.0))).abs() < 1e-11,
            "path bias from the old network is not mixed in"
        );
        assert_eq!(status.lock().unwrap().active_id.as_deref(), Some("home"));

        // VPN change while a measurement is in flight: stale result discarded.
        let pending = engine
            .on_tick(retry_at + 66.0, &status, &mut |_| {})
            .unwrap();
        assert_eq!(pending.len(), 1);
        let vpn = engine
            .on_interruption(retry_at + 67.0, &status, &mut |_| {})
            .unwrap();
        assert_eq!(vpn.len(), 1);
        assert_eq!(vpn[0].candidate, 0);
        assert_eq!(vpn[0].generation, pending[0].generation + 1);
        let stale = result(&mut engine, &status, retry_at + 68.0, &pending[0], CycleOutcome::Valid(sample(700.0), retry_at + 68.0));
        assert!(stale.is_empty());
        assert!(engine.clock().steps.is_empty());
        let _ = result(&mut engine, &status, retry_at + 68.0, &vpn[0], CycleOutcome::Valid(sample(1.0), retry_at + 68.0));
        assert_eq!(engine.discipline.freq(), Some(freq));

        // Failover selection still works after the network events.
        let fail_after = retry_at + 140.0;
        let p = engine
            .on_tick(fail_after, &status, &mut |_| {})
            .unwrap();
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].candidate, 0);
        let _ = result(
            &mut engine,
            &status,
            fail_after,
            &p[0],
            CycleOutcome::Failed(FailureKind::Timeout),
        );
        let retry2 = engine.snapshot().next_check.unwrap();
        let p2 = engine.on_tick(retry2, &status, &mut |_| {}).unwrap();
        let failover = result(
            &mut engine,
            &status,
            retry2,
            &p2[0],
            CycleOutcome::Failed(FailureKind::Timeout),
        );
        assert_eq!(failover.len(), 1);
        assert_eq!(failover[0].candidate, 1);
        assert_eq!(failover[0].purpose, Purpose::Active);
    }

    #[test]
    fn stop_during_backoff_is_terminal_and_discards_late_results() {
        let cfg = config(vec![candidate("only", "192.0.2.10")]);
        let (mut engine, first, status) = new_engine(&cfg);
        let _ = result(
            &mut engine,
            &status,
            0.0,
            &first[0],
            CycleOutcome::Failed(FailureKind::Timeout),
        );
        assert_eq!(engine.snapshot().state, selection::State::Holdover);
        engine.on_stop(1.0, &status, &mut |_| {});
        assert!(engine.snapshot().stopped);
        assert!(engine.on_tick(64.0, &status, &mut |_| {}).unwrap().is_empty());
        let late = result(&mut engine, &status, 65.0, &first[0], CycleOutcome::Valid(sample(500.0), 65.0));
        assert!(late.is_empty());
        assert!(engine.clock().steps.is_empty());
    }

}
