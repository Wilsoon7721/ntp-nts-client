//! Administrator-managed NTS policy in `%ProgramData%\nts-client\policy.json`.
//!
//! The policy file is optional. Only the real absence of the file restores the
//! legacy behaviour; every other failure (read error, malformed JSON, unknown
//! fields, unsupported versions or shapes) is reported as [`PolicyState::Invalid`]
//! so callers never fall back to defaults silently.

#[cfg(test)]
use std::fs::OpenOptions;
use std::fs::{self, File};
use std::io::{self, Read};
use std::net::IpAddr;
use std::os::windows::fs::MetadataExt;
#[cfg(test)]
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer};
use serde_json::Value;
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

use crate::config;
use crate::servers::Protocol;
use crate::sync::Source;

pub const FILE_NAME: &str = "policy.json";
pub const TRUST_DIR_NAME: &str = "trust";
pub const VERSION: u32 = 1;
/// Sanity limit for a small administrator-managed policy file.
pub const MAX_POLICY_BYTES: u64 = 64 * 1024;
/// Longest accepted source id.
pub const MAX_ID_LEN: usize = 32;
/// Longest accepted DNS name.
pub const MAX_HOST_LEN: usize = 253;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub version: u32,
    pub sources: Vec<PolicySource>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySource {
    pub id: String,
    pub host: String,
    /// Reserved for a later package (isolated private CA trust).
    /// Package D only supports system trust and rejects any `ca_file` field.
    pub ca_file: Option<String>,
}

impl PolicySource {
    /// The NTS source this policy entry selects. The host is always used as
    /// the TLS identity and NTS-KE endpoint (default port 4460).
    pub fn source(&self) -> Source {
        Source {
            host: self.host.clone(),
            protocol: Protocol::Nts,
        }
    }
}

impl Policy {
    /// Package D permits exactly one source, so this is always present.
    pub fn active(&self) -> &PolicySource {
        &self.sources[0]
    }

    pub fn source(&self) -> Source {
        self.active().source()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyState {
    /// `policy.json` does not exist (true `ERROR_FILE_NOT_FOUND` /
    /// `ERROR_PATH_NOT_FOUND`). Legacy configuration remains in charge.
    Absent,
    Valid(Policy),
    Invalid(String),
}

impl PolicyState {
    /// Loads `<dir>/policy.json`. Never falls back to [`config::Config`].
    pub fn load(dir: &Path) -> Self {
        let path = dir.join(FILE_NAME);
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if is_not_found(&e) => return PolicyState::Absent,
            Err(e) => {
                return PolicyState::Invalid(format!("could not inspect {}: {e}", path.display()));
            }
        };
        if is_reparse(&meta) || meta.file_type().is_symlink() {
            return PolicyState::Invalid(format!(
                "{} must be a regular file, not a link or reparse point",
                path.display()
            ));
        }
        if !meta.is_file() {
            return PolicyState::Invalid(format!("{} is not a regular file", path.display()));
        }
        if meta.len() > MAX_POLICY_BYTES {
            return PolicyState::Invalid(format!(
                "{} is too large ({} bytes, limit {} bytes)",
                path.display(),
                meta.len(),
                MAX_POLICY_BYTES
            ));
        }

        let file = match File::open(&path) {
            Ok(f) => f,
            Err(e) if is_not_found(&e) => return PolicyState::Absent,
            Err(e) => {
                return PolicyState::Invalid(format!("could not read {}: {e}", path.display()));
            }
        };
        let mut bytes = Vec::new();
        if let Err(e) = file.take(MAX_POLICY_BYTES + 1).read_to_end(&mut bytes) {
            return PolicyState::Invalid(format!("could not read {}: {e}", path.display()));
        }
        if bytes.len() as u64 > MAX_POLICY_BYTES {
            return PolicyState::Invalid(format!(
                "{} is too large (limit {} bytes)",
                path.display(),
                MAX_POLICY_BYTES
            ));
        }
        let text = match String::from_utf8(bytes) {
            Ok(s) => s,
            Err(_) => {
                return PolicyState::Invalid(format!("{} is not valid UTF-8", path.display()));
            }
        };
        parse(&text)
    }

    /// Loads the machine policy from `%ProgramData%\nts-client`.
    pub fn load_default() -> Self {
        Self::load(&config::data_dir())
    }

    pub fn policy(&self) -> Option<&Policy> {
        match self {
            PolicyState::Valid(p) => Some(p),
            _ => None,
        }
    }
}

/// `%ProgramData%\nts-client\policy.json`
pub fn policy_path() -> PathBuf {
    config::data_dir().join(FILE_NAME)
}

/// `%ProgramData%\nts-client\trust`, the only directory allowed for CA files.
pub fn trust_dir() -> PathBuf {
    config::data_dir().join(TRUST_DIR_NAME)
}

/// Refuses a clock-changing CLI action when a policy file exists, regardless
/// of whether it is valid or invalid. Read-only checks are not blocked.
pub fn refuse_clock_change(action: &str) -> Result<(), String> {
    refuse_clock_change_in(&config::data_dir(), action)
}

pub fn refuse_clock_change_in(dir: &Path, action: &str) -> Result<(), String> {
    match PolicyState::load(dir) {
        PolicyState::Absent => Ok(()),
        PolicyState::Valid(p) => Err(format!(
            "{action} is disabled because an administrator-managed policy exists at {} \
             (source {:?}); use the installed NTS Client service instead",
            dir.join(FILE_NAME).display(),
            p.active().id
        )),
        PolicyState::Invalid(reason) => Err(format!(
            "{action} is disabled because {} exists but is invalid: {reason}; \
             ask an administrator to fix or remove it",
            dir.join(FILE_NAME).display()
        )),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicy {
    version: u32,
    sources: Vec<RawSource>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSource {
    id: String,
    host: String,
    #[serde(default, deserialize_with = "present_value")]
    ca_file: Option<Value>,
}

/// Keeps field presence distinct from a JSON `null` value so `"ca_file": null`
/// is still rejected as unsupported rather than treated as absent.
fn present_value<'de, D>(deserializer: D) -> Result<Option<Value>, D::Error>
where
    D: Deserializer<'de>,
{
    Value::deserialize(deserializer).map(Some)
}

fn parse(text: &str) -> PolicyState {
    let raw: RawPolicy = match serde_json::from_str(text) {
        Ok(r) => r,
        Err(e) => return PolicyState::Invalid(format!("malformed policy: {e}")),
    };
    match validate(raw) {
        Ok(p) => PolicyState::Valid(p),
        Err(e) => PolicyState::Invalid(e),
    }
}

fn validate(raw: RawPolicy) -> Result<Policy, String> {
    if raw.version != VERSION {
        return Err(format!(
            "unsupported policy version {}; expected {VERSION}",
            raw.version
        ));
    }
    if raw.sources.is_empty() {
        return Err("sources must not be empty".into());
    }

    let mut sources = Vec::with_capacity(raw.sources.len());
    let mut seen_ids = Vec::new();
    let mut seen_targets = Vec::new();
    for raw_source in raw.sources {
        validate_id(&raw_source.id)?;
        validate_host(&raw_source.host)?;
        if raw_source.ca_file.is_some() {
            return Err(format!(
                "source {:?}: ca_file is not supported in this version; \
                 only Windows system trust is available",
                raw_source.id
            ));
        }
        let id_key = raw_source.id.to_ascii_lowercase();
        if seen_ids.contains(&id_key) {
            return Err(format!("duplicate source id {:?}", raw_source.id));
        }
        seen_ids.push(id_key);

        let target_key = target_key(&raw_source.host);
        if seen_targets.contains(&target_key) {
            return Err(format!(
                "duplicate source target {:?} (ids are compared case-insensitively)",
                raw_source.host
            ));
        }
        seen_targets.push(target_key);

        sources.push(PolicySource {
            id: raw_source.id,
            host: raw_source.host,
            ca_file: None,
        });
    }

    if sources.len() > 1 {
        return Err(format!(
            "only one source is supported in this version (found {})",
            sources.len()
        ));
    }
    Ok(Policy {
        version: raw.version,
        sources,
    })
}

fn validate_id(id: &str) -> Result<(), String> {
    if id.is_empty() {
        return Err("source id must not be empty".into());
    }
    if id.len() > MAX_ID_LEN {
        return Err(format!(
            "source id {id:?} is too long (limit {MAX_ID_LEN} characters)"
        ));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!(
            "source id {id:?} may only contain ASCII letters, digits, '-' and '_'"
        ));
    }
    if id.starts_with('-') || id.ends_with('-') {
        return Err(format!("source id {id:?} must not start or end with '-'"));
    }
    Ok(())
}

/// Validates a managed-mode host: a DNS name or IP literal without a URL,
/// path, port, brackets or whitespace.
pub fn validate_host(host: &str) -> Result<(), String> {
    if host.is_empty() {
        return Err("host must not be empty".into());
    }
    if host.len() > MAX_HOST_LEN {
        return Err(format!(
            "host {host:?} is too long (limit {MAX_HOST_LEN} characters)"
        ));
    }
    if host != host.trim() {
        return Err(format!(
            "host {host:?} must not have leading or trailing whitespace"
        ));
    }
    if host.contains("://") {
        return Err(format!(
            "host {host:?} must be a DNS name or IP literal, not a URL"
        ));
    }
    if host.contains('/') || host.contains('\\') {
        return Err(format!("host {host:?} must not contain a path"));
    }
    if host.contains('[') || host.contains(']') {
        return Err(format!(
            "host {host:?} must not use brackets; use a bare IPv6 literal or DNS name"
        ));
    }

    if let Ok(ip) = host.parse::<IpAddr>() {
        // Parsed IP literals are accepted; ports/brackets/zone ids were
        // already rejected or make the parse fail.
        let _ = ip;
        return Ok(());
    }

    if host.contains(':') {
        return Err(format!(
            "host {host:?} must not include a port or invalid IPv6 literal"
        ));
    }
    if !host.is_ascii() {
        return Err(format!("host {host:?} must be ASCII"));
    }
    if host.ends_with('.') {
        return Err(format!(
            "host {host:?} must not end with a dot; use the DNS name without the root dot"
        ));
    }
    if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return Err(format!("host {host:?} looks like an invalid IPv4 address"));
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.is_empty() {
        return Err(format!("host {host:?} is not a valid DNS name"));
    }
    for label in labels {
        if label.is_empty() {
            return Err(format!("host {host:?} contains an empty DNS label"));
        }
        if label.len() > 63 {
            return Err(format!(
                "host {host:?} contains a DNS label longer than 63 characters"
            ));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!(
                "host {host:?} contains a DNS label starting or ending with '-'"
            ));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(format!(
                "host {host:?} contains characters not allowed in a DNS name"
            ));
        }
    }
    Ok(())
}

fn target_key(host: &str) -> String {
    match host.parse::<IpAddr>() {
        Ok(ip) => format!("ip:{ip}"),
        Err(_) => format!("dns:{}", host.to_ascii_lowercase()),
    }
}

fn is_reparse(meta: &fs::Metadata) -> bool {
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

fn is_not_found(e: &io::Error) -> bool {
    // Only true absence allows legacy mode. Windows error 2 is
    // ERROR_FILE_NOT_FOUND, 3 is ERROR_PATH_NOT_FOUND.
    matches!(e.raw_os_error(), Some(2) | Some(3))
}

/// Convenience used by tests and tooling that need an exclusive read lock.
#[cfg(test)]
fn hold_exclusive(path: &Path) -> File {
    OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(path)
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let n = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("nts-client-policy-test-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn load_str(json: &str) -> PolicyState {
        let dir = TempDir::new();
        fs::write(dir.0.join(FILE_NAME), json).unwrap();
        PolicyState::load(&dir.0)
    }

    #[test]
    fn missing_file_is_absent() {
        let dir = TempDir::new();
        assert_eq!(PolicyState::load(&dir.0), PolicyState::Absent);
    }

    #[test]
    fn valid_single_source_loads() {
        let state = load_str(r#"{"version":1,"sources":[{"id":"home","host":"nts.example.org"}]}"#);
        let PolicyState::Valid(p) = state else {
            panic!("expected valid policy, got {state:?}");
        };
        assert_eq!(p.version, 1);
        assert_eq!(p.active().id, "home");
        assert_eq!(p.active().host, "nts.example.org");
        assert_eq!(p.active().ca_file, None);
        assert_eq!(p.source().protocol, Protocol::Nts);
        assert_eq!(p.source().host, "nts.example.org");
    }

    #[test]
    fn ip_literals_are_valid_hosts() {
        for host in ["192.0.2.10", "2606:4700:f1::1"] {
            assert!(validate_host(host).is_ok(), "{host} should be valid");
        }
        let state = load_str(r#"{"version":1,"sources":[{"id":"v6","host":"2606:4700:f1::1"}]}"#);
        assert!(matches!(state, PolicyState::Valid(_)));
    }

    #[test]
    fn host_validation_rejects_non_managed_forms() {
        for host in [
            "",
            " nts.example.org",
            "nts.example.org ",
            "https://nts.example.org",
            "nts.example.org/path",
            "nts.example.org\\path",
            "nts.example.org:4460",
            "192.0.2.10:123",
            "[2606:4700:f1::1]",
            "[2606:4700:f1::1]:4460",
            "2606:4700:f1::1%eth0",
            "nts_example.org",
            "-bad.example.org",
            "bad-.example.org",
            "bad..example.org",
            "bad.example.org.",
            "999.999.999.999",
            "nts example.org",
            "nts.example.org;cmd",
        ] {
            assert!(validate_host(host).is_err(), "{host:?} should be rejected");
        }
    }

    #[test]
    fn id_validation() {
        assert!(validate_id("home").is_ok());
        assert!(validate_id("travel-a_1").is_ok());
        assert!(validate_id("").is_err());
        assert!(validate_id("has space").is_err());
        assert!(validate_id("a/b").is_err());
        assert!(validate_id("-leading").is_err());
        assert!(validate_id("trailing-").is_err());
        assert!(validate_id(&"a".repeat(MAX_ID_LEN + 1)).is_err());
    }

    #[test]
    fn malformed_and_unknown_shapes_are_invalid() {
        let cases = [
            ("not json", "malformed"),
            ("{}", "missing fields"),
            (r#"{"version":1}"#, "missing sources"),
            (r#"{"version":1,"sources":[]}"#, "empty sources"),
            (
                r#"{"version":2,"sources":[{"id":"a","host":"a.example"}]}"#,
                "version",
            ),
            (
                r#"{"version":"1","sources":[{"id":"a","host":"a.example"}]}"#,
                "type",
            ),
            (
                r#"{"version":1,"sources":[{"id":"a","host":"a.example"}],"extra":true}"#,
                "unknown top-level field",
            ),
            (
                r#"{"version":1,"sources":[{"id":"a","host":"a.example","port":4460}]}"#,
                "unknown source field",
            ),
            (
                r#"{"version":1,"sources":[{"id":"a","host":"a.example","ca_file":"a.pem"}]}"#,
                "ca_file",
            ),
            (
                r#"{"version":1,"sources":[{"id":"a","host":"a.example","ca_file":null}]}"#,
                "ca_file null",
            ),
            (
                r#"{"version":1,"sources":[{"id":"a","host":"https://a.example"}]}"#,
                "invalid host",
            ),
            (
                r#"{"version":1,"sources":[{"id":"a","host":"a.example:4460"}]}"#,
                "port in host",
            ),
            (
                r#"{"version":1,"sources":[{"id":"a","host":"a.example"},{"id":"b","host":"b.example"}]}"#,
                "multiple sources",
            ),
            (
                r#"{"version":1,"sources":[{"id":"a","host":"a.example"},{"id":"A","host":"b.example"}]}"#,
                "duplicate id",
            ),
            (
                r#"{"version":1,"sources":[{"id":"a","host":"a.example"},{"id":"b","host":"A.EXAMPLE"}]}"#,
                "duplicate target",
            ),
            (
                r#"{"version":1,"sources":[{"id":"a","host":"192.0.2.10"},{"id":"b","host":"192.0.2.10"}]}"#,
                "duplicate ip target",
            ),
        ];
        for (json, what) in cases {
            let state = load_str(json);
            assert!(
                matches!(state, PolicyState::Invalid(_)),
                "{what}: expected invalid, got {state:?}"
            );
            assert!(
                state.policy().is_none(),
                "{what}: invalid policy yields no source"
            );
        }
    }

    #[test]
    fn errors_are_specific() {
        let state = load_str(
            r#"{"version":1,"sources":[{"id":"a","host":"a.example","ca_file":"a.pem"}]}"#,
        );
        let PolicyState::Invalid(e) = state else {
            panic!()
        };
        assert!(e.contains("ca_file"), "{e}");

        let state = load_str(
            r#"{"version":1,"sources":[{"id":"a","host":"a.example"},{"id":"b","host":"b.example"}]}"#,
        );
        let PolicyState::Invalid(e) = state else {
            panic!()
        };
        assert!(e.contains("only one source"), "{e}");
    }

    #[test]
    fn size_limit_and_encoding_are_invalid() {
        let big = format!(r#"{{"version":1,"sources":[{{"id":"a","host":"a.example"}}]}}"#);
        let mut padded = big;
        while padded.len() as u64 <= MAX_POLICY_BYTES {
            padded.push(' ');
        }
        assert!(matches!(load_str(&padded), PolicyState::Invalid(_)));

        let dir = TempDir::new();
        fs::write(dir.0.join(FILE_NAME), [0xff, 0xfe, 0xfd]).unwrap();
        assert!(matches!(PolicyState::load(&dir.0), PolicyState::Invalid(_)));
    }

    #[test]
    fn unreadable_and_directory_paths_are_invalid() {
        let dir = TempDir::new();
        let path = dir.0.join(FILE_NAME);
        fs::write(
            &path,
            r#"{"version":1,"sources":[{"id":"a","host":"a.example"}]}"#,
        )
        .unwrap();
        let _lock = hold_exclusive(&path);
        let state = PolicyState::load(&dir.0);
        assert!(
            matches!(state, PolicyState::Invalid(_)),
            "sharing violation must be invalid: {state:?}"
        );
        assert!(state.policy().is_none());

        let dir2 = TempDir::new();
        fs::create_dir(dir2.0.join(FILE_NAME)).unwrap();
        assert!(matches!(
            PolicyState::load(&dir2.0),
            PolicyState::Invalid(_)
        ));
    }

    #[test]
    fn clock_change_guard_refuses_valid_and_invalid_policies() {
        let dir = TempDir::new();
        assert!(refuse_clock_change_in(&dir.0, "--sync").is_ok());

        fs::write(
            dir.0.join(FILE_NAME),
            r#"{"version":1,"sources":[{"id":"a","host":"a.example"}]}"#,
        )
        .unwrap();
        let err = refuse_clock_change_in(&dir.0, "--sync").unwrap_err();
        assert!(err.contains("disabled"), "{err}");

        fs::write(dir.0.join(FILE_NAME), "broken").unwrap();
        let err = refuse_clock_change_in(&dir.0, "--nts --set").unwrap_err();
        assert!(err.contains("invalid"), "{err}");
    }

    #[test]
    fn legacy_config_remains_independent_when_policy_is_absent() {
        let dir = TempDir::new();
        assert_eq!(PolicyState::load(&dir.0), PolicyState::Absent);
        let c: config::Config = serde_json::from_str(r#"{"server":"ptb"}"#).unwrap();
        assert_eq!(c.source().host, "ptbtime1.ptb.de");
        assert_eq!(c.source().protocol, Protocol::Nts);
    }

    #[test]
    fn policy_and_trust_paths() {
        assert_eq!(policy_path(), config::data_dir().join(FILE_NAME));
        assert_eq!(trust_dir(), config::data_dir().join(TRUST_DIR_NAME));
    }
}
