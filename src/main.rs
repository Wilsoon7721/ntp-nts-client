use std::process::ExitCode;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use nts_client::check::{check_nts, CheckPhase, CheckReport};
use nts_client::client::{fmt_host_port, query_with, resolve, Plain, Protection, Sample};
use nts_client::ipc::{self, Reply, Request};
use nts_client::nts_ke::TrustContext;
use nts_client::packet::LeapIndicator;
use nts_client::servers::Protocol;
use nts_client::{clock, nts, nts_ke, policy, service, sync, time};

const USAGE: &str = "\
Usage: nts-client [SERVER] [-n SAMPLES] [-t TIMEOUT_SECS] [--nts [--set] | --nts-ke | --sync [-p POLL_SECS]]
       nts-client --check-nts HOST [-t TIMEOUT_SECS]
       nts-client --check-policy ID [-t TIMEOUT_SECS]
       nts-client --status
       nts-client [--install] [--start] | --stop | --uninstall | --auto-timezone on|off

  SERVER   host, host:port, ip or [ipv6]:port (default: time.cloudflare.com)
  -n       number of samples, 2 s apart       (default: 4)
  -t       per-request timeout in seconds     (default: 5)
  --nts    authenticate with NTS: key establishment on SERVER port 4460,
           then NTS-protected NTP to the server it names
  --nts-ke only run NTS key establishment against SERVER (port 4460) and
           show what was negotiated
  --check-nts HOST
           read-only end-to-end NTS check: NTS key exchange with HOST (port
           4460), then one NTS-authenticated NTP query to the negotiated
           target. Never changes the clock, service, registry or config and
           never falls back to plain NTP.
           Exit codes: 0 ok, 2 usage, 3 DNS, 4 TCP/TLS, 5 NTS-KE,
           6 UDP/network, 7 NTS authentication, 8 NTP packet validation.
  --check-policy ID
           read-only end-to-end NTS check for the source with ID in the
           administrator-managed policy.json, using that source's host and
           trust anchors (system or its ca_file). It fails without a check
           when the policy is absent, invalid or has no such ID. Never changes
           the clock, service, registry or config and never falls back to
           plain NTP.
           Exit codes: 0 ok, 2 usage, 3-8 as for --check-nts,
           9 policy/CA configuration error (absent, invalid or unknown ID).
  --status read-only report of the running service over the existing local
           pipe: mode (managed/legacy), favorite, active and last successful
           source IDs, selection state (searching/synchronized/fallback/
           holdover/error), correction state (synchronized/measuring/
           pending-large-correction/manual-needed/holdover), age of the last
           applied valid measurement, phase offset, RTT, stratum, frequency
           correction, last switch reason and time to the next check. Never changes the clock, service, registry
           or configuration and needs no administrator rights.
           Units/signs: age and next check in seconds; phase offset in ms,
           positive = local clock behind server; RTT in ms; frequency
           correction in ppm, positive = correction speeds the local clock up.
           Never-measured or unknown values print as \"unknown\", never 0.
           Exit codes: 0 report printed (an older service without these fields
           is reported clearly with unknown fields), 1 service/pipe unreachable
           or reply invalid, 2 usage.
  --set    with --nts: step the system clock to the measured time
           (needs an elevated/administrator terminal)
  --sync   keep the system clock in sync over NTS until Ctrl+C: steps
           consistent big offsets, then slews and learns the clock's drift
           (needs an elevated terminal and the Windows Time service stopped)
  -p       with --sync: seconds between polls (default: 64, min: 16)
  --install    register --sync as a Windows service (\"NTS Client\") that
               starts at boot. Pick its server with nts-tray.
               Logs to %ProgramData%\\nts-client\\sync.log
  --start      stop and disable Windows Time so nothing restarts it, then
               start the service; rolls back a failed start once NTS is
               confirmed stopped (nts-tray runs this after an admin prompt)
  --stop       stop the service (the installer runs this before upgrading);
               keeps Windows Time and its saved original state untouched
  --uninstall  stop and remove the service, and restore Windows Time to the
               state saved before takeover (or manual if it was disabled by
               an older version without a saved state)
  --auto-timezone on|off
               switch Windows' \"Set time zone automatically\" (nts-tray
               runs this after an admin prompt)
  (these need an elevated terminal)

Measures how far this machine's clock is from SERVER using plain NTP, or NTS with --nts.
--check-nts reports the offset as positive when this machine's clock is behind the server.
The system clock is only changed with --set or --sync.";

#[derive(Debug)]
struct Args {
    server: String,
    samples: u32,
    timeout: Duration,
    nts: bool,
    nts_ke: bool,
    check_nts: Option<String>,
    check_policy: Option<String>,
    status: bool,
    set: bool,
    sync: bool,
    poll: Duration,
    install: bool,
    start: bool,
    stop: bool,
    auto_timezone: Option<bool>,
    error_file: Option<String>,
    uninstall: bool,
    service: bool,
}

fn parse_args() -> Result<Args, String> {
    parse_args_from(std::env::args().skip(1))
}

fn parse_args_from<I>(raw: I) -> Result<Args, String>
where
    I: IntoIterator<Item = String>,
{
    let mut args = Args {
        server: "time.cloudflare.com".into(),
        samples: 4,
        timeout: Duration::from_secs(5),
        nts: false,
        nts_ke: false,
        check_nts: None,
        check_policy: None,
        status: false,
        set: false,
        sync: false,
        poll: Duration::from_secs(64),
        install: false,
        start: false,
        stop: false,
        auto_timezone: None,
        error_file: None,
        uninstall: false,
        service: false,
    };
    let mut it = raw.into_iter();
    let mut server_set = false;
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return Err(String::new()),
            "--nts" => args.nts = true,
            "--nts-ke" => args.nts_ke = true,
            "--status" => args.status = true,
            "--check-nts" => {
                let host = it.next().ok_or("--check-nts needs a host")?;
                if host.is_empty() || host.starts_with('-') {
                    return Err("--check-nts needs a host".into());
                }
                if args.check_nts.replace(host).is_some() {
                    return Err("--check-nts accepts only one host".into());
                }
            }
            "--check-policy" => {
                let id = it.next().ok_or("--check-policy needs a source id")?;
                if id.is_empty() || id.starts_with('-') {
                    return Err("--check-policy needs a source id".into());
                }
                if args.check_policy.replace(id).is_some() {
                    return Err("--check-policy accepts only one source id".into());
                }
            }
            "--set" => args.set = true,
            "--sync" => args.sync = true,
            "--install" => args.install = true,
            "--start" => args.start = true,
            "--stop" => args.stop = true,
            "--auto-timezone" => {
                args.auto_timezone = match it.next().as_deref() {
                    Some("on") => Some(true),
                    Some("off") => Some(false),
                    _ => return Err("--auto-timezone needs on or off".into()),
                }
            }
            "--error-file" => args.error_file = Some(it.next().ok_or("--error-file needs a path")?),
            "--uninstall" => args.uninstall = true,
            "--service" => args.service = true,
            "-n" => {
                let v = it.next().ok_or("-n needs a value")?;
                args.samples = v.parse().ok().filter(|&n| n > 0).ok_or("-n must be >= 1")?;
            }
            "-t" => {
                let v = it.next().ok_or("-t needs a value")?;
                args.timeout = v
                    .parse::<f64>()
                    .ok()
                    .and_then(|secs| Duration::try_from_secs_f64(secs).ok())
                    .filter(|t| !t.is_zero() && std::time::Instant::now().checked_add(*t).is_some())
                    .ok_or("-t must be a positive, representable timeout")?;
            }
            "-p" => {
                let v = it.next().ok_or("-p needs a value")?;
                let secs: u64 = v
                    .parse()
                    .ok()
                    .filter(|&s| s >= 16)
                    .ok_or("-p must be >= 16")?;
                args.poll = Duration::from_secs(secs);
            }
            s if s.starts_with('-') => return Err(format!("unknown option {s}")),
            s => {
                args.server = s.into();
                server_set = true;
            }
        }
    }
    if server_set && (args.check_nts.is_some() || args.check_policy.is_some()) {
        return Err("a read-only check accepts only one target".into());
    }
    if args.status
        && (args.nts
            || args.nts_ke
            || args.check_nts.is_some()
            || args.check_policy.is_some()
            || args.set
            || args.sync
            || args.install
            || args.start
            || args.stop
            || args.uninstall
            || args.service
            || args.auto_timezone.is_some()
            || server_set)
    {
        return Err("--status cannot be combined with other modes or a server".into());
    }
    if args.check_nts.is_some() && args.check_policy.is_some() {
        return Err("--check-nts and --check-policy cannot be combined".into());
    }
    if (args.check_nts.is_some() || args.check_policy.is_some())
        && (args.nts
            || args.nts_ke
            || args.status
            || args.set
            || args.sync
            || args.install
            || args.start
            || args.stop
            || args.uninstall
            || args.service
            || args.auto_timezone.is_some())
    {
        return Err("--check-nts and --check-policy cannot be combined with other modes".into());
    }
    if args.set && !args.nts {
        return Err("--set needs --nts: only authenticated time is used to set the clock".into());
    }
    Ok(args)
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(msg) => {
            if !msg.is_empty() {
                eprintln!("error: {msg}\n");
            }
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };

    // When nts-tray runs us elevated it can't see our console, so errors also go to a file
    let fail = |e: String| {
        eprintln!("error: {e}");
        if let Some(path) = &args.error_file {
            let _ = std::fs::write(path, &e);
        }
        ExitCode::FAILURE
    };
    if args.status {
        return run_status();
    }
    if args.check_nts.is_some() {
        return run_check_nts(&args);
    }
    if args.check_policy.is_some() {
        return run_check_policy(&args);
    }
    if args.install {
        if let Err(e) = service::install() {
            return fail(e);
        }
        if !args.start {
            println!(
                "Installed the {:?} service. Start it with: nts-client --start",
                service::SERVICE_NAME
            );
            return ExitCode::SUCCESS;
        }
    }
    if args.start {
        return match service::start() {
            Ok(()) => {
                println!("The {:?} service is running", service::SERVICE_NAME);
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        };
    }
    if let Some(on) = args.auto_timezone {
        return match service::set_auto_time_zone(on) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail(e),
        };
    }
    if args.stop {
        return match service::stop() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail(e),
        };
    }
    if args.uninstall {
        return match service::uninstall() {
            Ok(()) => {
                println!("Removed the {:?} service", service::SERVICE_NAME);
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        };
    }
    if args.service {
        return service::dispatch();
    }
    if args.sync {
        return run_sync(&args);
    }
    if args.nts_ke {
        return run_nts_ke(&args);
    }
    if args.nts {
        return run_nts(&args);
    }

    let addr = match resolve(&args.server) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    println!(
        "Querying {} ({addr}), {} sample(s)
",
        args.server, args.samples
    );
    let Some(best) = run_samples(addr, &args, &mut Plain) else {
        return ExitCode::FAILURE;
    };
    print_summary(&best);
    println!("  Authentication    : none (plain NTP)");
    ExitCode::SUCCESS
}

/// Read-only status report for `--status`: queries the existing pipe only.
fn run_status() -> ExitCode {
    let reply = match ipc::request(ipc::PIPE_NAME, &Request::Status) {
        Ok(reply) => reply,
        Err(e) => {
            eprintln!(
                "error: could not query the NTS Client service status over the local pipe: {}",
                sync::sanitize_reason(&e.to_string())
            );
            return ExitCode::from(1);
        }
    };
    print!("{}", format_status_reply(&reply));
    ExitCode::SUCCESS
}

/// Formats a status reply. Missing/newer fields are printed as `unknown`,
/// never as a fabricated zero.
fn format_status_reply(reply: &Reply) -> String {
    use std::fmt::Write as _;

    let s = &reply.status;
    let unknown = "unknown";
    let mut out = String::new();
    let mode = match s.mode.as_deref() {
        Some(m) => sync::sanitize_reason(m),
        // Older services still carry the managed flag from policy D.
        None => if reply.managed { "managed" } else { "legacy" }.to_string(),
    };
    let text = |v: &Option<String>| match v.as_deref() {
        Some(v) if !v.trim().is_empty() => clean_status_text(v, 260),
        _ => unknown.to_string(),
    };
    let reason = |v: &Option<String>| match v.as_deref() {
        Some(v) if !v.trim().is_empty() => sync::sanitize_reason(v),
        _ => unknown.to_string(),
    };
    let _ = writeln!(out, "NTS Client service status");
    let _ = writeln!(out, "  Mode                    : {mode}");
    let _ = writeln!(out, "  Server ID               : {}", text(&Some(reply.server_id.clone())));
    let _ = writeln!(out, "  Favorite source         : {}", text(&s.favorite_id));
    let _ = writeln!(out, "  Active source           : {}", text(&s.active_id));
    let _ = writeln!(out, "  Last successful source  : {}", text(&s.last_success_id));
    let _ = writeln!(out, "  Selection state         : {}", text(&s.selection_state));
    let _ = writeln!(out, "  Correction state        : {}", text(&s.correction_state));
    let _ = writeln!(out, "  Host                    : {}", text(&Some(s.host.clone())));
    let _ = writeln!(
        out,
        "  Protocol                : {}",
        match s.protocol {
            Some(p) => p.label().to_string(),
            None => unknown.to_string(),
        }
    );
    let _ = writeln!(
        out,
        "  Last valid age          : {}",
        match s.last_valid_age_s {
            Some(age) => format!("{:.1} s", age.max(0.0)),
            None => unknown.to_string(),
        }
    );
    let _ = writeln!(
        out,
        "  Phase offset            : {}",
        match s.offset_ms {
            Some(v) => format!("{v:+.3} ms (positive = local clock behind server)"),
            None => unknown.to_string(),
        }
    );
    let _ = writeln!(
        out,
        "  RTT                     : {}",
        match s.delay_ms {
            Some(v) => format!("{v:.3} ms (NTP round-trip delay)"),
            None => unknown.to_string(),
        }
    );
    let _ = writeln!(
        out,
        "  Stratum                 : {}",
        match s.stratum {
            Some(v) => v.to_string(),
            None => unknown.to_string(),
        }
    );
    let _ = writeln!(
        out,
        "  Frequency correction    : {}",
        match s.freq_ppm {
            Some(v) => format!("{v:+.3} ppm (positive = correction speeds local clock up)"),
            None => unknown.to_string(),
        }
    );
    let _ = writeln!(out, "  Last switch reason      : {}", reason(&s.switch_reason));
    let _ = writeln!(
        out,
        "  Next check in           : {}",
        match s.next_check_in_s {
            Some(v) => format!("{:.1} s", v.max(0.0)),
            None => unknown.to_string(),
        }
    );
    let _ = writeln!(out, "  Legacy sync state       : {}", text(&Some(s.state.clone())));
    if s.mode.is_none() && s.selection_state.is_none() {
        let _ = writeln!(
            out,
            "  Note: the running service is an older version without authenticated \
             source-selection fields; selection/age/stratum values are reported as unknown."
        );
    }
    out
}

/// Cleans a non-reason status field (ID, host, state) for one-line output.
fn clean_status_text(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut pending_space = false;
    for ch in raw.chars() {
        if ch.is_whitespace() || ch.is_control() {
            if !out.is_empty() {
                pending_space = true;
            }
            continue;
        }
        if pending_space {
            out.push(' ');
            pending_space = false;
        }
        out.push(ch);
    }
    if out.chars().count() > max_chars {
        let mut cut: String = out.chars().take(max_chars.saturating_sub(3)).collect();
        cut.push_str("...");
        cut
    } else {
        out
    }
}

/// Read-only end-to-end NTS check used by `--check-nts` (system trust only).
fn run_check_nts(args: &Args) -> ExitCode {
    let host = args.check_nts.as_deref().unwrap_or_default();
    let report = match check_nts(host, args.timeout, &TrustContext::System) {
        Ok(r) => r,
        Err(e) => {
            eprintln!(
                "error: NTS check for {host} failed in phase {}: {}",
                e.phase.label(),
                e.message
            );
            return ExitCode::from(e.exit_code());
        }
    };
    print_check_report(&report, None);
    ExitCode::SUCCESS
}

/// Read-only end-to-end NTS check of a concrete managed policy source,
/// using exactly the host and trust context the service derives from it.
fn run_check_policy(args: &Args) -> ExitCode {
    let id = args.check_policy.as_deref().unwrap_or_default();
    let policy_path = policy::policy_path();
    let policy = match policy::PolicyState::load_default() {
        policy::PolicyState::Absent => {
            eprintln!(
                "error: no administrator-managed policy at {}; \
                 --check-policy needs a valid policy with source ID {id:?}",
                policy_path.display()
            );
            return ExitCode::from(CheckPhase::Policy.exit_code());
        }
        policy::PolicyState::Invalid(reason) => {
            eprintln!(
                "error: {} is invalid: {reason}; refusing to check any source",
                policy_path.display()
            );
            return ExitCode::from(CheckPhase::Policy.exit_code());
        }
        policy::PolicyState::Valid(policy) => policy,
    };
    let source = match policy.source_for_id(id) {
        Ok(source) => source,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(CheckPhase::Policy.exit_code());
        }
    };
    let report = match check_nts(&source.host, args.timeout, &source.trust) {
        Ok(report) => report,
        Err(e) => {
            eprintln!(
                "error: policy check for {id:?} on {} failed in phase {}: {}",
                source.host,
                e.phase.label(),
                e.message
            );
            return ExitCode::from(e.exit_code());
        }
    };
    let trust = if source.trust.is_system() {
        "Windows system trust"
    } else {
        "private CA bundle"
    };
    print_check_report(&report, Some((id, trust)));
    ExitCode::SUCCESS
}

fn print_check_report(report: &CheckReport, policy: Option<(&str, &str)>) {
    let s = &report.sample;
    let offset_ms = s.offset.as_millis_f64();
    println!("NTS check for {}", report.host);
    if let Some((id, trust)) = policy {
        println!("  Policy source     : {id} ({trust})");
    }
    println!("  Host              : {}", report.host);
    println!(
        "  Negotiated target : {} ({})",
        report.target, report.target_addr
    );
    println!(
        "  Phase             : ok (NTS-KE at {}, authenticated NTP)",
        report.ke_peer
    );
    println!(
        "  Phase offset      : {} ({offset_ms:+.3} ms; positive = local clock behind server)",
        s.offset
    );
    println!(
        "  RTT               : {:.3} ms (NTP round-trip delay)",
        s.delay.as_millis_f64()
    );
    println!("  Stratum           : {}", s.response.stratum);
    println!(
        "  Authentication    : NTS (AEAD_AES_SIV_CMAC_256), {} cookies left",
        report.cookies_left
    );
}

/// Takes `args.samples` samples and returns the one with the lowest delay
fn run_samples(
    addr: std::net::SocketAddr,
    args: &Args,
    protection: &mut impl Protection,
) -> Option<Sample> {
    println!("  #      offset        delay   stratum");
    let mut samples = Vec::new();
    for i in 1..=args.samples {
        if i > 1 {
            // Prevent spamming
            std::thread::sleep(Duration::from_secs(2));
        }
        match query_with(addr, args.timeout, protection) {
            Ok(s) => {
                println!(
                    "{i:>3} {:>14} {:>12.3} ms {:>5}",
                    s.offset.to_string(),
                    s.delay.as_millis_f64(),
                    s.response.stratum
                );
                samples.push(s);
            }
            Err(e) => println!("{i:>3}   failed: {e}"),
        }
    }
    let best = samples.into_iter().min_by_key(|s| s.delay);
    if best.is_none() {
        eprintln!("
error: no valid replies");
    }
    best
}

fn run_nts(args: &Args) -> ExitCode {
    // A policy file (valid or invalid) makes the installed service the only
    // authority for clock changes. Check before touching privileges or the clock.
    if args.set && let Err(e) = policy::refuse_clock_change("--nts --set") {
        eprintln!("error: {e}");
        return ExitCode::FAILURE;
    }
    // Fail before any network work if we won't be allowed to set the clock
    if args.set
        && let Err(e) = clock::enable_privilege()
    {
        eprintln!("error: {e}");
        return ExitCode::FAILURE;
    }
    let (host, port) = match nts_ke::split_host_port(&args.server, nts_ke::DEFAULT_KE_PORT) {
        Ok(hp) => hp,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let keys = match nts_ke::key_exchange_with_retries(
        &host,
        port,
        args.timeout,
        &TrustContext::System,
        |n, e| {
            eprintln!("NTS-KE attempt {n} failed: {e}, retrying");
        },
    ) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("error: NTS-KE with {host}:{port} failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    let ntp = fmt_host_port(&keys.ntp_server, keys.ntp_port);
    println!(
        "NTS-KE with {}: {} cookies, NTP server {ntp}",
        keys.peer,
        keys.cookies.len()
    );

    let addr = match resolve(&ntp) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    println!("Querying {ntp} ({addr}) with NTS, {} sample(s)
", args.samples);

    let mut session = nts::NtsSession::new(keys);
    let Some(best) = run_samples(addr, args, &mut session) else {
        return ExitCode::FAILURE;
    };
    print_summary(&best);
    println!(
        "  Authentication    : NTS (AEAD_AES_SIV_CMAC_256), {} cookies left",
        session.cookies_left()
    );
    if args.set {
        return set_clock(&best, addr, args, &mut session);
    }
    ExitCode::SUCCESS
}

fn run_sync(args: &Args) -> ExitCode {
    if let Err(e) = policy::refuse_clock_change("--sync") {
        eprintln!("error: {e}");
        return ExitCode::FAILURE;
    }
    let config = sync::SyncConfig {
        candidates: vec![sync::Candidate {
            id: args.server.clone(),
            source: sync::Source {
                host: args.server.clone(),
                protocol: Protocol::Nts,
                trust: TrustContext::System,
            },
        }],
        samples: args.samples,
        timeout: args.timeout,
        poll: args.poll,
    };
    let status = Mutex::new(sync::Status::default());
    match sync::run(
        config,
        &sync::Control::never(),
        &status,
        &mut |line| println!("{line}"),
        // Ctrl+C ends the process without unwinding, so reset the rate from the handler.
        || clock::reset_rate_on_console_exit().map_err(|e| e.to_string()),
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Steps the clock by the best sample's offset, then re-measures to confirm
fn set_clock(
    best: &Sample,
    addr: std::net::SocketAddr,
    args: &Args,
    session: &mut nts::NtsSession,
) -> ExitCode {
    // SetSystemTime only has millisecond resolution
    if best.offset.as_millis_f64().abs() < 1.0 {
        println!("
Clock is already within 1 ms, not changing it");
        return ExitCode::SUCCESS;
    }
    match clock::step(best.offset) {
        Ok(t) => println!(
            "
Stepped clock by {} to {}",
            best.offset,
            time::format_utc(t)
        ),
        Err(e) => {
            eprintln!("
error: {e}");
            return ExitCode::FAILURE;
        }
    }
    match query_with(addr, args.timeout, session) {
        Ok(s) => println!(
            "Re-check: offset now {} (delay {:.3} ms)",
            s.offset,
            s.delay.as_millis_f64()
        ),
        Err(e) => println!("Re-check failed: {e}"),
    }
    ExitCode::SUCCESS
}

fn print_summary(s: &Sample) {
    let r = &s.response;
    let now = SystemTime::now();

    let reference = match r.stratum {
        1 => format!("{:?} (primary reference clock)", r.reference_id.ascii()),
        _ => {
            let [a, b, c, d] = r.reference_id.0;
            format!("{a}.{b}.{c}.{d} (upstream's IPv4 or a hash of its IPv6)")
        }
    };
    let leap = match r.leap {
        LeapIndicator::NoWarning => "none",
        LeapIndicator::LastMinute61 => "leap second will be inserted at end of day",
        LeapIndicator::LastMinute59 => "leap second will be deleted at end of day",
        LeapIndicator::Unsynchronized => "server unsynchronized",
    };
    let precision_ns = 2f64.powi(r.precision as i32) * 1e9;

    let offset_ms = s.offset.as_millis_f64();
    let verdict = if offset_ms.abs() < 1.0 {
        "your clock is in sync (< 1 ms)".to_string()
    } else if offset_ms > 0.0 {
        format!("your clock is {:.3} ms behind", offset_ms)
    } else {
        format!("your clock is {:.3} ms ahead", -offset_ms)
    };

    println!("\nBest sample (lowest delay):");
    println!("  Version / stratum : NTPv{} / {}", r.version, r.stratum);
    println!("  Reference ID      : {reference}");
    println!("  Leap indicator    : {leap}");
    println!(
        "  Precision         : 2^{} s (~{precision_ns:.0} ns)",
        r.precision
    );
    println!(
        "  Root delay / disp : {:.3} ms / {:.3} ms",
        r.root_delay.as_secs_f64() * 1e3,
        r.root_dispersion.as_secs_f64() * 1e3
    );
    let fmt = |t: time::NtpTimestamp| time::format_utc(t.to_system_time(now));
    println!("  T1 we sent        : {}   (our clock)", fmt(s.t1));
    println!("  T2 server got     : {}   (server clock)", fmt(s.t2));
    println!("  T3 server sent    : {}   (server clock)", fmt(s.t3));
    println!("  T4 we got         : {}   (our clock)", fmt(s.t4));
    println!("  Round-trip delay  : {:.3} ms", s.delay.as_millis_f64());
    println!("  Offset            : {}  -> {verdict}", s.offset);
    println!(
        "  Uncertainty       : ±{:.3} ms (delay / 2)",
        s.delay.as_millis_f64() / 2.0
    );
}

fn run_nts_ke(args: &Args) -> ExitCode {
    let (host, port) = match nts_ke::split_host_port(&args.server, nts_ke::DEFAULT_KE_PORT) {
        Ok(hp) => hp,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    println!(
        "NTS-KE with {host}:{port} (TLS 1.3, ALPN ntske/1)
"
    );

    let start = std::time::Instant::now();
    let keys = match nts_ke::key_exchange(&host, port, args.timeout, &TrustContext::System) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let elapsed = start.elapsed();

    let aead = match keys.aead {
        nts_ke::AEAD_AES_SIV_CMAC_256 => "AEAD_AES_SIV_CMAC_256",
        _ => "unknown",
    };
    let sizes: Vec<String> = keys.cookies.iter().map(|c| c.len().to_string()).collect();

    println!(
        "  TLS               : {} / {}",
        keys.tls_version, keys.cipher_suite
    );
    println!("  Next protocol     : NTPv4");
    println!("  AEAD              : {aead} ({})", keys.aead);
    println!(
        "  NTP server        : {}",
        fmt_host_port(&keys.ntp_server, keys.ntp_port)
    );
    println!(
        "  Cookies           : {} (sizes: {} bytes)",
        keys.cookies.len(),
        sizes.join(", ")
    );
    println!(
        "  Exported keys     : c2s {} bytes, s2c {} bytes (not shown)",
        keys.c2s.len(),
        keys.s2c.len()
    );
    let t = keys.timings;
    let ms = |d: Duration| d.as_secs_f64() * 1e3;
    println!("  Connected to      : {}", keys.peer);
    println!(
        "  Took              : {:.1} ms (connect {:.1}, TLS {:.1}, records {:.1})",
        ms(elapsed),
        ms(t.connect),
        ms(t.handshake),
        ms(t.exchange)
    );
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Args, String> {
        parse_args_from(args.iter().map(|s| s.to_string()))
    }

    #[test]
    fn help_is_usage_exit() {
        assert_eq!(parse(&["--help"]).unwrap_err(), "");
        assert_eq!(parse(&["-h"]).unwrap_err(), "");
    }

    #[test]
    fn check_rejects_unrepresentable_timeouts() {
        for timeout in ["inf", "1e100", "1e-20", "NaN", "0"] {
            assert!(parse(&["--check-nts", "example.org", "-t", timeout]).is_err());
        }
    }

    #[test]
    fn usage_documents_status_command_and_semantics() {
        assert!(USAGE.contains("--status"));
        assert!(USAGE.contains("unknown"));
        assert!(USAGE.contains("positive = local clock behind server"));
        assert!(USAGE.contains("1 service/pipe unreachable"));
    }

    #[test]
    fn status_parses_alone_and_rejects_other_modes() {
        let a = parse(&["--status"]).unwrap();
        assert!(a.status && !a.nts && !a.sync && a.check_nts.is_none());
        for args in [
            &["--status", "--nts"][..],
            &["--status", "--sync"][..],
            &["--status", "--check-nts", "example.org"][..],
            &["--status", "example.org"][..],
            &["--check-nts", "example.org", "--status"][..],
        ] {
            let e = parse(args).unwrap_err();
            assert!(e.contains("cannot be combined") || e.contains("status"), "{args:?}: {e}");
        }
    }

    #[test]
    fn status_format_old_reply_prints_unknown_never_zero() {
        let old_json = r#"{"error":null,"server_id":"cloudflare","custom":null,"status":{
            "host":"time.cloudflare.com","protocol":"nts","state":"Synced",
            "last_sync":1700000000.0,"offset_ms":null,"delay_ms":null,
            "freq_ppm":null,"rate_ppm":null}}"#;
        let reply: Reply = serde_json::from_str(old_json).unwrap();
        let out = format_status_reply(&reply);
        assert!(out.contains("Mode                    : legacy"), "{out}");
        assert!(out.contains("Favorite source         : unknown"), "{out}");
        assert!(out.contains("Active source           : unknown"), "{out}");
        assert!(out.contains("Last successful source  : unknown"), "{out}");
        assert!(out.contains("Selection state         : unknown"), "{out}");
        assert!(out.contains("Last valid age          : unknown"), "{out}");
        assert!(out.contains("Phase offset            : unknown"), "{out}");
        assert!(out.contains("RTT                     : unknown"), "{out}");
        assert!(out.contains("Stratum                 : unknown"), "{out}");
        assert!(out.contains("Frequency correction    : unknown"), "{out}");
        assert!(out.contains("Last switch reason      : unknown"), "{out}");
        assert!(out.contains("Next check in           : unknown"), "{out}");
        assert!(out.contains("older version"), "{out}");
        // No fabricated zero values for absent measurements.
        assert!(!out.contains("+0.000 ms"), "{out}");
        assert!(!out.contains("0.0 s"), "{out}");
        assert!(!out.contains("Stratum                 : 0"), "{out}");
    }

    #[test]
    fn status_format_new_reply_shows_all_fields_with_units_and_signs() {
        let reply = Reply {
            error: None,
            server_id: "home".into(),
            custom: None,
            status: sync::Status {
                host: "nts-a.example.org".into(),
                protocol: Some(Protocol::Nts),
                state: "Synced".into(),
                last_sync: Some(1_700_000_000.0),
                offset_ms: Some(4.25),
                delay_ms: Some(8.5),
                freq_ppm: Some(-1.5),
                rate_ppm: Some(-1.0),
                mode: Some("managed".into()),
                favorite_id: Some("home".into()),
                active_id: Some("travel-a".into()),
                last_success_id: Some("travel-a".into()),
                selection_state: Some("fallback".into()),
                correction_state: Some("synchronized".into()),
                switch_reason: Some("timeout-failover".into()),
                stratum: Some(2),
                last_valid_age_s: Some(12.5),
                next_check_in_s: Some(42.0),
                last_valid_at: None,
                next_check_at: None,
            },
            managed: true,
        };
        let out = format_status_reply(&reply);
        assert!(out.contains("Mode                    : managed"), "{out}");
        assert!(out.contains("Favorite source         : home"), "{out}");
        assert!(out.contains("Active source           : travel-a"), "{out}");
        assert!(out.contains("Last successful source  : travel-a"), "{out}");
        assert!(out.contains("Selection state         : fallback"), "{out}");
        assert!(out.contains("Correction state        : synchronized"), "{out}");
        assert!(out.contains("Last valid age          : 12.5 s"), "{out}");
        assert!(out.contains("+4.250 ms (positive = local clock behind server)"), "{out}");
        assert!(out.contains("8.500 ms (NTP round-trip delay)"), "{out}");
        assert!(out.contains("Stratum                 : 2"), "{out}");
        assert!(out.contains("-1.500 ppm"), "{out}");
        assert!(out.contains("Last switch reason      : timeout-failover"), "{out}");
        assert!(out.contains("Next check in           : 42.0 s"), "{out}");
        assert!(!out.contains("older version"), "{out}");
    }

    #[test]
    fn status_reason_sanitizer_hides_paths_and_secrets_and_bounds_length() {
        let raw = format!(
            "open \\\\server\\share\\key.pem token=ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789\n{}",
            "x".repeat(1000)
        );
        let clean = sync::sanitize_reason(&raw);
        assert!(clean.chars().count() <= sync::MAX_REASON_CHARS);
        assert!(!clean.contains("key.pem"), "{clean}");
        assert!(!clean.contains("ABCDEFGHIJKLMNOP"), "{clean}");
        assert!(!clean.contains('\n'), "{clean}");
        assert!(!clean.contains("\\\\"), "{clean}");
    }

    #[test]
    fn check_nts_parses_host_and_timeout() {
        let a = parse(&["--check-nts", "example.org", "-t", "2"]).unwrap();
        assert_eq!(a.check_nts.as_deref(), Some("example.org"));
        assert_eq!(a.timeout, Duration::from_secs(2));
        assert!(!a.nts && !a.set && !a.sync);
    }

    #[test]
    fn check_nts_requires_host() {
        assert!(parse(&["--check-nts"]).unwrap_err().contains("host"));
        assert!(parse(&["--check-nts", "--nts"]).unwrap_err().contains("host"));
    }

    #[test]
    fn check_rejects_ambiguous_targets() {
        assert!(parse(&["a.example", "--check-nts", "b.example"]).is_err());
        assert!(parse(&["--check-nts", "a.example", "b.example"]).is_err());
        assert!(parse(&["--check-nts", "a.example", "--check-nts", "b.example"]).is_err());
        assert!(parse(&["--check-policy", "a", "b.example"]).is_err());
        assert!(parse(&["--check-policy", "a", "--check-policy", "b"]).is_err());
    }

    #[test]
    fn check_nts_rejects_conflicting_modes() {
        for flag in ["--nts", "--nts-ke", "--set", "--sync", "--install", "--start", "--stop", "--uninstall", "--service"] {
            let e = parse(&["--check-nts", "example.org", flag]).unwrap_err();
            assert!(e.contains("cannot be combined"), "{flag}: {e}");
        }
        assert!(parse(&["--check-nts", "example.org", "--check-policy", "home"]).is_err());
    }

    #[test]
    fn check_policy_parses_id_and_timeout() {
        let a = parse(&["--check-policy", "home", "-t", "2"]).unwrap();
        assert_eq!(a.check_policy.as_deref(), Some("home"));
        assert_eq!(a.timeout, Duration::from_secs(2));
        assert!(a.check_nts.is_none() && !a.nts && !a.set && !a.sync);
    }

    #[test]
    fn check_policy_requires_id_and_rejects_other_modes() {
        assert!(parse(&["--check-policy"]).unwrap_err().contains("source id"));
        assert!(
            parse(&["--check-policy", "--nts"])
                .unwrap_err()
                .contains("source id")
        );
        for flag in ["--nts", "--nts-ke", "--set", "--sync", "--install", "--start", "--stop", "--uninstall", "--service"] {
            let e = parse(&["--check-policy", "home", flag]).unwrap_err();
            assert!(e.contains("cannot be combined"), "{flag}: {e}");
        }
    }

    #[test]
    fn policy_check_resolves_each_ordered_source_like_the_service() {
        let policy = policy::Policy {
            version: 1,
            sources: vec![
                policy::PolicySource {
                    id: "home".into(),
                    host: "192.0.2.10".into(),
                    ca_file: None,
                    trust: TrustContext::System,
                },
                policy::PolicySource {
                    id: "travel-a".into(),
                    host: "nts-a.example.org".into(),
                    ca_file: None,
                    trust: TrustContext::System,
                },
                policy::PolicySource {
                    id: "travel-b".into(),
                    host: "nts-b.example.org".into(),
                    ca_file: None,
                    trust: TrustContext::System,
                },
            ],
        };
        assert_eq!(policy.active().id, "home");
        for source in &policy.sources {
            let check_source = policy.source_for_id(&source.id).unwrap();
            assert_eq!(source.source(), check_source);
        }
        assert!(policy.source_for_id("other").is_err());
    }
}
