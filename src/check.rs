//! Read-only end-to-end NTS check, shared by the CLI and future policy checks.
//!
//! This uses the same NTS path as the service: NTS-KE via
//! [`nts_ke::key_exchange`], then one NTS-protected NTP query via
//! [`NtsSession`] and [`client::query_with`]. It never falls back to plain NTP
//! and never changes the clock, service, registry or configuration.

use std::net::SocketAddr;
use std::time::Duration;

use crate::client::{ClientError, Sample, fmt_host_port, query_with, resolve};
use crate::nts::NtsSession;
use crate::nts_ke::{self, KeError, TrustContext};

/// Stage of a check that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckPhase {
    /// Invalid host argument (exit 2)
    Usage,
    /// Resolving the configured host or the negotiated NTP target (exit 3)
    Dns,
    /// TCP connect, TLS handshake or ALPN negotiation with the KE server (exit 4)
    TcpTls,
    /// NTS-KE records, negotiation or response (exit 5)
    NtsKe,
    /// UDP send/receive timeout or socket error, or resolving the target (exit 6)
    Udp,
    /// NTS Unique ID, authenticator, AEAD or cookie handling (exit 7)
    Authentication,
    /// NTP header checks: mode, stratum, leap indicator, timestamps, decoding (exit 8)
    PacketValidation,
    /// Policy or CA configuration could not be loaded for `--check-policy` (exit 9)
    Policy,
}

impl CheckPhase {
    pub fn exit_code(self) -> u8 {
        match self {
            Self::Usage => 2,
            Self::Dns => 3,
            Self::TcpTls => 4,
            Self::NtsKe => 5,
            Self::Udp => 6,
            Self::Authentication => 7,
            Self::PacketValidation => 8,
            Self::Policy => 9,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Usage => "usage",
            Self::Dns => "DNS",
            Self::TcpTls => "TCP/TLS",
            Self::NtsKe => "NTS-KE",
            Self::Udp => "UDP/network",
            Self::Authentication => "NTS authentication",
            Self::PacketValidation => "NTP packet validation",
            Self::Policy => "policy configuration",
        }
    }
}

/// A failed check with the phase it failed in. Messages never contain keys,
/// cookies, raw packets or certificate contents.
#[derive(Debug)]
pub struct CheckError {
    pub phase: CheckPhase,
    pub message: String,
}

impl CheckError {
    fn new(phase: CheckPhase, message: String) -> Self {
        Self { phase, message }
    }

    pub fn exit_code(&self) -> u8 {
        self.phase.exit_code()
    }
}

impl std::fmt::Display for CheckError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.phase.label(), self.message)
    }
}

impl std::error::Error for CheckError {}

/// Successful, authenticated NTS check result.
#[derive(Debug, Clone)]
pub struct CheckReport {
    /// Host passed to the check (host, host:port, ip or [ipv6]:port)
    pub host: String,
    /// Address the NTS-KE TLS connection was made to
    pub ke_peer: SocketAddr,
    /// Negotiated NTP target host:port
    pub target: String,
    /// Resolved address of the negotiated NTP target
    pub target_addr: SocketAddr,
    pub tls_version: String,
    pub cipher_suite: String,
    pub aead: u16,
    pub cookies_left: usize,
    /// Authenticated sample. `sample.offset` is positive when the local clock
    /// is behind the server; `sample.delay` is the NTP round-trip delay.
    pub sample: Sample,
}

fn classify_ke(e: &KeError) -> CheckPhase {
    match e {
        KeError::Resolve(_) => CheckPhase::Dns,
        KeError::InvalidName(_) => CheckPhase::NtsKe,
        KeError::Io(_) | KeError::Tls(_) | KeError::InvalidTrust(_) => CheckPhase::TcpTls,
        KeError::AlpnMismatch => CheckPhase::TcpTls,
        KeError::Timeout("TCP connect" | "TLS handshake") => CheckPhase::TcpTls,
        KeError::Timeout(_)
        | KeError::ServerError(_)
        | KeError::ServerWarning(_)
        | KeError::UnrecognizedCritical(_)
        | KeError::BadResponse(_) => CheckPhase::NtsKe,
    }
}

fn classify_ntp(e: &ClientError) -> CheckPhase {
    match e {
        ClientError::Resolve(_) => CheckPhase::Dns,
        ClientError::Io(_) | ClientError::Timeout => CheckPhase::Udp,
        ClientError::Nts(_) => CheckPhase::Authentication,
        ClientError::Decode(_)
        | ClientError::UnexpectedMode(_)
        | ClientError::KissOfDeath(_)
        | ClientError::ServerUnsynchronized
        | ClientError::InvalidStratum(_)
        | ClientError::ZeroTransmitTimestamp => CheckPhase::PacketValidation,
    }
}

/// Runs a bounded read-only NTS check against `server`.
///
/// `timeout` is applied to the NTS-KE connection/handshake/records and to the
/// single authenticated NTP query. NTS-KE is attempted once so the worst-case
/// runtime stays bounded. No plain NTP fallback is attempted.
pub fn check_nts(
    server: &str,
    timeout: Duration,
    trust: &TrustContext,
) -> Result<CheckReport, CheckError> {
    let (host, port) = nts_ke::split_host_port(server, nts_ke::DEFAULT_KE_PORT)
        .map_err(|e| CheckError::new(CheckPhase::Usage, e))?;

    let keys = nts_ke::key_exchange(&host, port, timeout, trust).map_err(|e| {
        CheckError::new(
            classify_ke(&e),
            format!("NTS-KE with {} failed: {e}", fmt_host_port(&host, port)),
        )
    })?;

    let ke_peer = keys.peer;
    let tls_version = keys.tls_version.clone();
    let cipher_suite = keys.cipher_suite.clone();
    let aead = keys.aead;
    let target = fmt_host_port(&keys.ntp_server, keys.ntp_port);
    let target_addr = resolve(&target).map_err(|e| {
        CheckError::new(
            CheckPhase::Dns,
            format!("could not resolve negotiated NTP target {target}: {e}"),
        )
    })?;

    let mut session = NtsSession::new(keys);
    let sample = query_with(target_addr, timeout, &mut session).map_err(|e| {
        CheckError::new(
            classify_ntp(&e),
            format!("NTP query to {target} ({target_addr}) failed: {e}"),
        )
    })?;
    let cookies_left = session.cookies_left();

    Ok(CheckReport {
        host: server.to_owned(),
        ke_peer,
        target,
        target_addr,
        tls_version,
        cipher_suite,
        aead,
        cookies_left,
        sample,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nts::NtsError;
    use crate::packet::{DecodeError, Mode};
    use crate::test_support::{TestCa, spawn_ke_server};
    use std::net::TcpListener;

    #[test]
    fn exit_codes_and_labels_are_stable() {
        assert_eq!(CheckPhase::Usage.exit_code(), 2);
        assert_eq!(CheckPhase::Dns.exit_code(), 3);
        assert_eq!(CheckPhase::TcpTls.exit_code(), 4);
        assert_eq!(CheckPhase::NtsKe.exit_code(), 5);
        assert_eq!(CheckPhase::Udp.exit_code(), 6);
        assert_eq!(CheckPhase::Authentication.exit_code(), 7);
        assert_eq!(CheckPhase::PacketValidation.exit_code(), 8);
        assert_eq!(CheckPhase::Policy.exit_code(), 9);
        assert_eq!(CheckPhase::TcpTls.label(), "TCP/TLS");
    }

    #[test]
    fn ke_errors_map_to_failure_phases() {
        assert_eq!(classify_ke(&KeError::Resolve("x".into())), CheckPhase::Dns);
        assert_eq!(
            classify_ke(&KeError::InvalidName("x".into())),
            CheckPhase::NtsKe
        );
        assert_eq!(
            classify_ke(&KeError::Io(std::io::Error::other("refused"))),
            CheckPhase::TcpTls
        );
        assert_eq!(
            classify_ke(&KeError::Tls(rustls::Error::General("bad cert".into()))),
            CheckPhase::TcpTls
        );
        assert_eq!(classify_ke(&KeError::AlpnMismatch), CheckPhase::TcpTls);
        assert_eq!(
            classify_ke(&KeError::InvalidTrust("bad".into())),
            CheckPhase::TcpTls
        );
        assert_eq!(
            classify_ke(&KeError::Timeout("TCP connect")),
            CheckPhase::TcpTls
        );
        assert_eq!(
            classify_ke(&KeError::Timeout("TLS handshake")),
            CheckPhase::TcpTls
        );
        assert_eq!(
            classify_ke(&KeError::Timeout("waiting for response")),
            CheckPhase::NtsKe
        );
        assert_eq!(classify_ke(&KeError::ServerError(1)), CheckPhase::NtsKe);
        assert_eq!(classify_ke(&KeError::ServerWarning(9)), CheckPhase::NtsKe);
        assert_eq!(
            classify_ke(&KeError::UnrecognizedCritical(99)),
            CheckPhase::NtsKe
        );
        assert_eq!(
            classify_ke(&KeError::BadResponse("missing AEAD")),
            CheckPhase::NtsKe
        );
    }

    #[test]
    fn ntp_errors_map_to_failure_phases() {
        assert_eq!(
            classify_ntp(&ClientError::Resolve("x".into())),
            CheckPhase::Dns
        );
        assert_eq!(
            classify_ntp(&ClientError::Io(std::io::Error::other("refused"))),
            CheckPhase::Udp
        );
        assert_eq!(classify_ntp(&ClientError::Timeout), CheckPhase::Udp);
        for e in [
            NtsError::Malformed("truncated"),
            NtsError::UniqueIdMismatch,
            NtsError::MissingAuthenticator,
            NtsError::AuthenticationFailed,
            NtsError::Nak,
            NtsError::NoCookies,
            NtsError::BadKey,
            NtsError::Rng,
        ] {
            assert_eq!(
                classify_ntp(&ClientError::Nts(e)),
                CheckPhase::Authentication
            );
        }
        assert_eq!(
            classify_ntp(&ClientError::Decode(DecodeError::TooShort(0))),
            CheckPhase::PacketValidation
        );
        assert_eq!(
            classify_ntp(&ClientError::UnexpectedMode(Mode::Client)),
            CheckPhase::PacketValidation
        );
        assert_eq!(
            classify_ntp(&ClientError::KissOfDeath("RATE".into())),
            CheckPhase::PacketValidation
        );
        assert_eq!(
            classify_ntp(&ClientError::ServerUnsynchronized),
            CheckPhase::PacketValidation
        );
        assert_eq!(
            classify_ntp(&ClientError::InvalidStratum(16)),
            CheckPhase::PacketValidation
        );
        assert_eq!(
            classify_ntp(&ClientError::ZeroTransmitTimestamp),
            CheckPhase::PacketValidation
        );
    }

    #[test]
    fn invalid_port_is_a_usage_error() {
        let e = check_nts(
            "127.0.0.1:notaport",
            Duration::from_millis(500),
            &TrustContext::System,
        )
        .unwrap_err();
        assert_eq!(e.phase, CheckPhase::Usage);
        assert_eq!(e.exit_code(), 2);
    }

    #[test]
    fn invalid_tls_name_is_an_nts_ke_error() {
        let e = check_nts(
            "bad name",
            Duration::from_millis(500),
            &TrustContext::System,
        )
        .unwrap_err();
        assert_eq!(e.phase, CheckPhase::NtsKe);
        assert_eq!(e.exit_code(), 5);
    }

    #[test]
    fn unresolvable_host_is_a_dns_error() {
        let e = check_nts(
            "no-such-host.invalid",
            Duration::from_millis(500),
            &TrustContext::System,
        )
        .unwrap_err();
        assert_eq!(e.phase, CheckPhase::Dns);
        assert_eq!(e.exit_code(), 3);
    }

    #[test]
    fn check_uses_the_supplied_trust_context() {
        let ca = TestCa::new();
        let leaf = ca.issue_default(&["localhost"]);

        let (port, server) = spawn_ke_server(&leaf);
        let ok = check_nts(
            &format!("localhost:{port}"),
            Duration::from_millis(500),
            &ca.trust(),
        );
        server.join().unwrap();
        // TLS and NTS-KE succeeded; only the UDP query to the negotiated
        // localhost NTP endpoint has nobody listening.
        let err = ok.expect_err("no local NTP server is running");
        assert!(
            matches!(err.phase, CheckPhase::Dns | CheckPhase::Udp),
            "{err:?}"
        );

        let other = TestCa::new();
        let (port, server) = spawn_ke_server(&leaf);
        let err = check_nts(
            &format!("localhost:{port}"),
            Duration::from_millis(500),
            &other.trust(),
        )
        .unwrap_err();
        server.join().unwrap();
        assert_eq!(err.phase, CheckPhase::TcpTls);
    }

    #[test]
    fn refused_ke_endpoint_is_a_tcp_tls_error() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let e = check_nts(
            &addr.to_string(),
            Duration::from_millis(500),
            &TrustContext::System,
        )
        .unwrap_err();
        assert_eq!(e.phase, CheckPhase::TcpTls);
        assert_eq!(e.exit_code(), 4);
        assert!(!e.message.contains("cookie"));
    }
}
