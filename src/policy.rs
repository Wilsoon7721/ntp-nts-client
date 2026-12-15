//! Administrator-managed NTS policy in `%ProgramData%\nts-client\policy.json`.
//!
//! The policy file is optional. Only the real absence of the file restores the
//! legacy behaviour; every other failure (read error, malformed JSON, unknown
//! fields, unsupported versions or shapes) is reported as [`PolicyState::Invalid`]
//! so callers never fall back to defaults silently.
//!
//! Version 1 accepts one or more `sources`. Their order is priority: the first
//! entry is the configured favorite, later entries are fallbacks only. Every
//! entry is still validated exactly like a single-source policy (unique IDs
//! and targets, valid host, valid CA file/trust context).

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
use crate::nts_ke::TrustContext;
use crate::servers::Protocol;
use crate::sync::Source;

pub const FILE_NAME: &str = "policy.json";
pub const TRUST_DIR_NAME: &str = "trust";
pub const VERSION: u32 = 1;
/// Sanity limit for a small administrator-managed policy file.
pub const MAX_POLICY_BYTES: u64 = 64 * 1024;
/// Sanity limit for a CA file (PEM bundle or one DER certificate).
pub const MAX_CA_FILE_BYTES: u64 = 256 * 1024;
/// Longest accepted CA filename.
pub const MAX_CA_FILENAME_LEN: usize = 255;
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
    /// Bare filename under [`trust_dir`], or `None` for Windows system trust.
    ///
    /// Only the validated public certificates are kept separately in
    /// [`PolicySource::trust`]; the file is re-read at every policy load.
    pub ca_file: Option<String>,
    /// Trust anchors loaded from `ca_file`, or [`TrustContext::System`].
    pub trust: TrustContext,
}

impl PolicySource {
    /// The NTS source this policy entry selects. The host is always used as
    /// the TLS identity and NTS-KE endpoint (default port 4460).
    pub fn source(&self) -> Source {
        Source {
            host: self.host.clone(),
            protocol: Protocol::Nts,
            trust: self.trust.clone(),
        }
    }
}

impl Policy {
    /// The configured favorite: the first source in priority order.
    pub fn active(&self) -> &PolicySource {
        &self.sources[0]
    }

    pub fn source(&self) -> Source {
        self.active().source()
    }

    fn find_source(&self, id: &str) -> Option<&PolicySource> {
        self.sources.iter().find(|source| source.id == id)
    }

    /// Resolves a concrete policy id exactly as the service resolves its
    /// active source. Shared by read-only `--check-policy` and tests so the
    /// service and CLI cannot disagree about host or trust context.
    pub fn source_for_id(&self, id: &str) -> Result<Source, String> {
        match self.find_source(id) {
            Some(source) => Ok(source.source()),
            None => {
                let available = self
                    .sources
                    .iter()
                    .map(|source| source.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                Err(format!(
                    "policy has no source with id {id:?} (available: {available})"
                ))
            }
        }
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
        match crate::acl::has_trusted_owner(&path) {
            Ok(true) => {}
            Ok(false) => {
                return PolicyState::Invalid(format!(
                    "{} is not owned by SYSTEM, Administrators or this account",
                    path.display()
                ));
            }
            Err(e) => return PolicyState::Invalid(e),
        }

        let file = match File::open(&path) {
            Ok(f) => f,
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
        parse(&text, dir)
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

// Serde's derived struct deserializer also accepts positional arrays. Policy
// objects must have named fields; keep the original map so duplicate fields
// are still rejected by the derived deserializer.
#[derive(Debug)]
struct JsonObject<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for JsonObject<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(std::marker::PhantomData<T>);

        impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for ObjectVisitor<T> {
            type Value = JsonObject<T>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<M: serde::de::MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                T::deserialize(serde::de::value::MapAccessDeserializer::new(map)).map(JsonObject)
            }
        }

        deserializer.deserialize_map(ObjectVisitor(std::marker::PhantomData))
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicy {
    version: u32,
    sources: Vec<JsonObject<RawSource>>,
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

fn parse(text: &str, dir: &Path) -> PolicyState {
    let JsonObject(raw): JsonObject<RawPolicy> = match serde_json::from_str(text) {
        Ok(r) => r,
        Err(e) => return PolicyState::Invalid(format!("malformed policy: {e}")),
    };
    match validate(raw, dir) {
        Ok(p) => PolicyState::Valid(p),
        Err(e) => PolicyState::Invalid(e),
    }
}

fn validate(raw: RawPolicy, dir: &Path) -> Result<Policy, String> {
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
    for JsonObject(raw_source) in raw.sources {
        validate_id(&raw_source.id)?;
        validate_host(&raw_source.host)?;
        let ca_file = match raw_source.ca_file {
            None => None,
            Some(Value::String(name)) => {
                validate_ca_filename(&name).map_err(|e| {
                    format!("source {:?}: invalid ca_file {name:?}: {e}", raw_source.id)
                })?;
                Some(name)
            }
            Some(_) => {
                return Err(format!(
                    "source {:?}: ca_file must be a filename string",
                    raw_source.id
                ));
            }
        };
        let trust = match &ca_file {
            None => TrustContext::System,
            Some(name) => load_ca_trust(&dir.join(TRUST_DIR_NAME), name)
                .map_err(|e| format!("source {:?}: ca_file: {e}", raw_source.id))?,
        };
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
            ca_file,
            trust,
        });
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
    for label in host.split('.') {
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
    rustls::pki_types::DnsName::try_from(host)
        .map(|_| ())
        .map_err(|_| format!("host {host:?} is not a valid TLS DNS name"))
}

fn target_key(host: &str) -> String {
    match host.parse::<IpAddr>() {
        Ok(ip) => format!("ip:{ip}"),
        Err(_) => format!("dns:{}", host.to_ascii_lowercase()),
    }
}

/// Validates the bare filename of a `ca_file` entry. The name must stay a
/// direct child of the trust directory: no separators, drive/device/UNC/ADS
/// syntax, traversal, trailing dots or spaces, control characters or Windows
/// reserved device names.
pub fn validate_ca_filename(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("filename must not be empty".into());
    }
    if name.len() > MAX_CA_FILENAME_LEN {
        return Err(format!(
            "filename is too long ({} bytes, limit {MAX_CA_FILENAME_LEN})",
            name.len()
        ));
    }
    if name != name.trim() {
        return Err("filename must not start or end with whitespace".into());
    }
    if name.starts_with('.') || name.ends_with('.') {
        return Err("filename must not start or end with a dot".into());
    }
    if name.contains("..") {
        return Err("filename must not contain '..'".into());
    }
    if name
        .chars()
        .any(|c| c == '/' || c == '\\' || c == ':' || c.is_control())
    {
        return Err(
            "filename must not contain path separators, a drive/ADS colon or control characters"
                .into(),
        );
    }
    if name
        .chars()
        .any(|c| matches!(c, '<' | '>' | '"' | '|' | '?' | '*'))
    {
        return Err("filename contains a character Windows does not allow".into());
    }
    if !name.is_ascii() {
        return Err("filename must be ASCII".into());
    }
    if is_windows_device_name(name) {
        return Err("filename is a reserved Windows device name".into());
    }
    Ok(())
}

fn is_windows_device_name(name: &str) -> bool {
    // Win32 also recognizes device names followed by spaces before an extension.
    let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    if matches!(upper.as_str(), "CON" | "CONIN$" | "CONOUT$" | "PRN" | "AUX" | "NUL") {
        return true;
    }
    for prefix in ["COM", "LPT"] {
        if let Some(digit) = upper.strip_prefix(prefix)
            && digit.len() == 1
            && matches!(digit.as_bytes()[0], b'1'..=b'9')
        {
            return true;
        }
    }
    false
}

/// Loads and validates `<trust_dir>/<filename>` for one policy source.
///
/// The trust directory and the file must be regular, non-reparse entries and
/// the resolved file must stay directly inside the trust directory. Missing,
/// unreadable, empty, oversized or syntactically invalid CA data is an error;
/// callers never fall back to system trust.
pub fn load_ca_trust(trust_dir: &Path, filename: &str) -> Result<TrustContext, String> {
    validate_ca_filename(filename)?;

    let dir_meta = match fs::symlink_metadata(trust_dir) {
        Ok(meta) => meta,
        Err(e) if is_not_found(&e) => {
            return Err(format!(
                "CA file {filename:?} cannot be used because the trust directory {} does not exist",
                trust_dir.display()
            ));
        }
        Err(e) => {
            return Err(format!(
                "could not inspect trust directory {}: {e}",
                trust_dir.display()
            ));
        }
    };
    if is_reparse(&dir_meta) || dir_meta.file_type().is_symlink() {
        return Err(format!(
            "trust directory {} must not be a link or reparse point",
            trust_dir.display()
        ));
    }
    if !dir_meta.is_dir() {
        return Err(format!(
            "{} is not a directory",
            trust_dir.display()
        ));
    }

    let path = trust_dir.join(filename);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if is_not_found(&e) => {
            return Err(format!("CA file {filename:?} does not exist"));
        }
        Err(e) => return Err(format!("could not inspect CA file {filename:?}: {e}")),
    };
    if is_reparse(&meta) || meta.file_type().is_symlink() {
        return Err(format!(
            "CA file {filename:?} must not be a link or reparse point"
        ));
    }
    if !meta.is_file() {
        return Err(format!("CA file {filename:?} is not a regular file"));
    }
    if meta.len() > MAX_CA_FILE_BYTES {
        return Err(format!(
            "CA file {filename:?} is too large ({} bytes, limit {MAX_CA_FILE_BYTES})",
            meta.len()
        ));
    }
    if !crate::acl::has_trusted_owner(&path)? {
        return Err(format!(
            "CA file {filename:?} is not owned by SYSTEM, Administrators or this account"
        ));
    }

    let canonical_dir = fs::canonicalize(trust_dir).map_err(|e| {
        format!(
            "could not resolve trust directory {}: {e}",
            trust_dir.display()
        )
    })?;
    let canonical_path = fs::canonicalize(&path)
        .map_err(|e| format!("could not resolve CA file {filename:?}: {e}"))?;
    if canonical_path.parent() != Some(canonical_dir.as_path()) {
        return Err(format!(
            "CA file {filename:?} does not resolve directly inside {}",
            trust_dir.display()
        ));
    }

    let file = File::open(&path)
        .map_err(|e| format!("could not read CA file {filename:?}: {e}"))?;
    let mut bytes = Vec::new();
    file.take(MAX_CA_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("could not read CA file {filename:?}: {e}"))?;
    if bytes.len() as u64 > MAX_CA_FILE_BYTES {
        return Err(format!(
            "CA file {filename:?} is too large (limit {MAX_CA_FILE_BYTES} bytes)"
        ));
    }
    if bytes.is_empty() {
        return Err(format!("CA file {filename:?} is empty"));
    }

    let certificates = parse_ca_material(&bytes)
        .map_err(|e| format!("CA file {filename:?} is malformed: {e}"))?;
    TrustContext::private_ca(certificates)
        .map_err(|e| format!("CA file {filename:?} is invalid: {e}"))
}

/// Parses a strict PEM certificate bundle or a single raw DER certificate.
/// Other PEM block types, truncated base64 and trailing text are rejected.
pub fn parse_ca_material(bytes: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    if bytes.is_empty() {
        return Err("file is empty".into());
    }
    // An X.509 DER certificate starts with SEQUENCE. Its subject or another
    // binary field can legitimately contain a PEM delimiter.
    if bytes[0] == 0x30 {
        return Ok(vec![bytes.to_vec()]);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "PEM file is not valid UTF-8".to_string())?;
    parse_pem_certificates(text)
}

fn parse_pem_certificates(text: &str) -> Result<Vec<Vec<u8>>, String> {
    let mut certificates = Vec::new();
    let mut current: Option<String> = None;
    for (index, raw_line) in text.split('\n').enumerate() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line == "-----BEGIN CERTIFICATE-----" {
            if current.is_some() {
                return Err(format!("line {}: nested PEM certificate block", index + 1));
            }
            current = Some(String::new());
            continue;
        }
        if line == "-----END CERTIFICATE-----" {
            let body = current.take().ok_or_else(|| {
                format!("line {}: END CERTIFICATE without BEGIN", index + 1)
            })?;
            if body.is_empty() {
                return Err(format!("line {}: empty PEM certificate", index + 1));
            }
            certificates.push(decode_base64(&body)?);
            continue;
        }
        if line.starts_with("-----BEGIN ") || line.starts_with("-----END ") {
            return Err(format!(
                "line {}: unsupported PEM block; only CERTIFICATE blocks are accepted",
                index + 1
            ));
        }
        let Some(body) = current.as_mut() else {
            return Err(format!(
                "line {}: unexpected text outside a CERTIFICATE block",
                index + 1
            ));
        };
        if !line.bytes().all(is_base64_byte) {
            return Err(format!(
                "line {}: invalid base64 in PEM certificate",
                index + 1
            ));
        }
        body.push_str(line);
    }
    if current.is_some() {
        return Err("PEM certificate block is missing END CERTIFICATE".into());
    }
    if certificates.is_empty() {
        return Err("PEM file contains no CERTIFICATE block".into());
    }
    Ok(certificates)
}

fn is_base64_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=')
}

fn decode_base64(text: &str) -> Result<Vec<u8>, String> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 != 0 {
        return Err("PEM base64 length must be a non-zero multiple of 4".into());
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (chunk_index, chunk) in bytes.chunks_exact(4).enumerate() {
        let mut values = [0u8; 4];
        let mut padding = 0;
        for (i, &byte) in chunk.iter().enumerate() {
            if byte == b'=' {
                if i < 2 {
                    return Err("invalid '=' padding in PEM base64".into());
                }
                padding += 1;
                values[i] = 0;
            } else {
                if padding > 0 {
                    return Err("invalid data after '=' padding in PEM base64".into());
                }
                values[i] = base64_value(byte).ok_or_else(|| {
                    format!("invalid character in PEM base64 (block {})", chunk_index + 1)
                })?;
            }
        }
        if padding > 2 {
            return Err("too much '=' padding in PEM base64".into());
        }
        // Padding must only occur in the final quad.
        if padding > 0 && chunk_index + 1 != bytes.len() / 4 {
            return Err("'=' padding before the end of PEM base64".into());
        }
        out.push((values[0] << 2) | (values[1] >> 4));
        if padding < 2 {
            out.push((values[1] << 4) | (values[2] >> 2));
        } else if values[1] & 0x0f != 0 {
            return Err("non-zero trailing bits in PEM base64".into());
        }
        if padding < 1 {
            out.push((values[2] << 6) | values[3]);
        } else if values[2] & 0x03 != 0 {
            return Err("non-zero trailing bits in PEM base64".into());
        }
    }
    Ok(out)
}

fn base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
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
    use crate::nts_ke::TrustContext;
    use crate::test_support::TestCa;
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

    fn ca_policy(ca_file: Option<&str>) -> String {
        let source = match ca_file {
            Some(name) => serde_json::json!({
                "id": "home", "host": "nts.example.org", "ca_file": name
            }),
            None => serde_json::json!({"id": "home", "host": "nts.example.org"}),
        };
        serde_json::json!({"version": 1, "sources": [source]}).to_string()
    }

    fn write_ca(dir: &Path, name: &str, data: &[u8]) {
        let trust = dir.join(TRUST_DIR_NAME);
        fs::create_dir_all(&trust).unwrap();
        fs::write(trust.join(name), data).unwrap();
    }

    fn load_in(dir: &Path, json: &str) -> PolicyState {
        fs::write(dir.join(FILE_NAME), json).unwrap();
        PolicyState::load(dir)
    }

    #[test]
    fn private_ca_pem_and_der_are_loaded() {
        for use_pem in [true, false] {
            let ca = TestCa::new();
            let dir = TempDir::new();
            if use_pem {
                write_ca(&dir.0, "root.pem", ca.pem.as_bytes());
            } else {
                write_ca(&dir.0, "root.der", &ca.cert_der);
            }
            let name = if use_pem { "root.pem" } else { "root.der" };
            let state = load_in(&dir.0, &ca_policy(Some(name)));
            let PolicyState::Valid(policy) = state else {
                panic!("expected valid policy, got {state:?}");
            };
            assert_eq!(policy.active().ca_file.as_deref(), Some(name));
            assert!(matches!(policy.active().trust, TrustContext::PrivateCa(_)));
            assert!(matches!(policy.source().trust, TrustContext::PrivateCa(_)));
            assert_eq!(policy.source(), policy.source_for_id("home").unwrap());
        }
    }

    #[test]
    fn der_subject_can_contain_a_pem_marker() {
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.distinguished_name.push(rcgen::DnType::CommonName, "-----BEGIN test CA");
        let cert = params.self_signed(&rcgen::KeyPair::generate().unwrap()).unwrap();
        let dir = TempDir::new();
        write_ca(&dir.0, "root.der", cert.der());
        assert!(matches!(
            load_in(&dir.0, &ca_policy(Some("root.der"))),
            PolicyState::Valid(_)
        ));
    }

    #[test]
    fn ca_filename_traversal_and_device_forms_are_rejected() {
        for name in [
            "../root.pem",
            "..\\root.pem",
            "a/b.pem",
            "a\\b.pem",
            "C:\\root.pem",
            "C:root.pem",
            "\\\\server\\share\\root.pem",
            "root.pem:ads",
            ".",
            "..",
            "a..b.pem",
            ".hidden.pem",
            "trailing.",
            "leading ",
            "con",
            "CON.pem",
            "CONIN$",
            "CONOUT$",
            "NUL .pem",
            "com1  .pem",
            "prn.txt",
            "aux",
            "NUL.pem",
            "COM1",
            "com9.pem",
            "LPT1",
            "lpt9.pem",
            "bad\u{0}name.pem",
            "bad\nname.pem",
            "bad<name>.pem",
            "non-ascii-é.pem",
            "",
        ] {
            assert!(validate_ca_filename(name).is_err(), "{name:?}");
            let state = load_str(&ca_policy(Some(name)));
            let PolicyState::Invalid(reason) = state else {
                panic!("{name:?} should be rejected, got {state:?}");
            };
            assert!(
                reason.contains("ca_file"),
                "{name:?}: error should name ca_file: {reason}"
            );
        }
    }

    #[test]
    fn missing_unreadable_empty_and_invalid_ca_files_are_invalid() {
        let ca = TestCa::new();

        let dir = TempDir::new();
        let state = load_in(&dir.0, &ca_policy(Some("root.pem")));
        assert!(matches!(state, PolicyState::Invalid(_)), "{state:?}");

        let dir = TempDir::new();
        fs::create_dir(dir.0.join(TRUST_DIR_NAME)).unwrap();
        let state = load_in(&dir.0, &ca_policy(Some("root.pem")));
        assert!(matches!(state, PolicyState::Invalid(_)), "{state:?}");

        let dir = TempDir::new();
        write_ca(&dir.0, "root.pem", b"");
        assert!(matches!(
            load_in(&dir.0, &ca_policy(Some("root.pem"))),
            PolicyState::Invalid(_)
        ));

        let dir = TempDir::new();
        write_ca(&dir.0, "root.pem", b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
        assert!(matches!(
            load_in(&dir.0, &ca_policy(Some("root.pem"))),
            PolicyState::Invalid(_)
        ));

        let dir = TempDir::new();
        write_ca(&dir.0, "root.der", &ca.cert_der[..ca.cert_der.len() - 8]);
        assert!(matches!(
            load_in(&dir.0, &ca_policy(Some("root.der"))),
            PolicyState::Invalid(_)
        ));

        let dir = TempDir::new();
        write_ca(&dir.0, "root.pem", b"not a certificate");
        assert!(matches!(
            load_in(&dir.0, &ca_policy(Some("root.pem"))),
            PolicyState::Invalid(_)
        ));

        let dir = TempDir::new();
        write_ca(&dir.0, "root.pem", b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n");
        assert!(matches!(
            load_in(&dir.0, &ca_policy(Some("root.pem"))),
            PolicyState::Invalid(_)
        ));

        let dir = TempDir::new();
        write_ca(&dir.0, "root.pem", b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n");
        assert!(matches!(
            load_in(&dir.0, &ca_policy(Some("root.pem"))),
            PolicyState::Invalid(_)
        ));

        let dir = TempDir::new();
        let trust = dir.0.join(TRUST_DIR_NAME);
        fs::create_dir_all(trust.join("root.pem")).unwrap();
        assert!(matches!(
            load_in(&dir.0, &ca_policy(Some("root.pem"))),
            PolicyState::Invalid(_)
        ));

        let dir = TempDir::new();
        write_ca(&dir.0, "root.pem", &vec![b'x'; (MAX_CA_FILE_BYTES + 1) as usize]);
        assert!(matches!(
            load_in(&dir.0, &ca_policy(Some("root.pem"))),
            PolicyState::Invalid(_)
        ));

        let dir = TempDir::new();
        write_ca(&dir.0, "root.pem", ca.pem.as_bytes());
        let _lock = hold_exclusive(&dir.0.join(TRUST_DIR_NAME).join("root.pem"));
        assert!(matches!(
            load_in(&dir.0, &ca_policy(Some("root.pem"))),
            PolicyState::Invalid(_)
        ));
    }

    #[test]
    fn reparse_trust_dir_and_ca_file_are_rejected() {
        // Directory junctions can be created without elevation on Windows.
        let dir = TempDir::new();
        let real = dir.0.join("real-trust");
        fs::create_dir(&real).unwrap();
        fs::write(real.join("root.pem"), TestCa::new().pem.as_bytes()).unwrap();
        let link = dir.0.join(TRUST_DIR_NAME);
        let created = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&real)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if created {
            assert!(matches!(
                load_in(&dir.0, &ca_policy(Some("root.pem"))),
                PolicyState::Invalid(_)
            ));
        }

        // File symlinks need Developer Mode or elevation; skip if unavailable.
        let dir = TempDir::new();
        let outside = dir.0.join("outside.pem");
        let ca = TestCa::new();
        fs::write(&outside, ca.pem.as_bytes()).unwrap();
        let trust = dir.0.join(TRUST_DIR_NAME);
        fs::create_dir(&trust).unwrap();
        let link = trust.join("root.pem");
        if std::os::windows::fs::symlink_file(&outside, &link).is_ok() {
            assert!(matches!(
                load_in(&dir.0, &ca_policy(Some("root.pem"))),
                PolicyState::Invalid(_)
            ));
        }
    }

    #[test]
    fn system_source_needs_no_trust_directory() {
        let dir = TempDir::new();
        let state = load_in(&dir.0, &ca_policy(None));
        let PolicyState::Valid(policy) = state else {
            panic!("expected valid policy, got {state:?}");
        };
        assert_eq!(policy.active().ca_file, None);
        assert_eq!(policy.active().trust, TrustContext::System);
        assert_eq!(policy.source().trust, TrustContext::System);
        assert_eq!(policy.source_for_id("home").unwrap(), policy.source());
        let err = policy.source_for_id("travel").unwrap_err();
        assert!(err.contains("travel"), "{err}");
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
            "clock.123",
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
            (r#"[1,[{"id":"a","host":"a.example"}]]"#, "positional policy"),
            (r#"{"version":1,"sources":[["a","a.example"]]}"#, "positional source"),
            (
                r#"{"version":1,"sources":[{"id":"a","host":"a.example","host":"b.example"}]}"#,
                "duplicate source field",
            ),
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
            r#"{"version":1,"sources":[{"id":"a","host":"a.example"},{"id":"b","host":"A.EXAMPLE"}]}"#,
        );
        let PolicyState::Invalid(e) = state else {
            panic!()
        };
        assert!(e.contains("duplicate source target"), "{e}");
    }

    #[test]
    fn multiple_sources_keep_priority_order_and_resolve_each_id() {
        let ca = TestCa::new();
        let dir = TempDir::new();
        write_ca(&dir.0, "home-root.pem", ca.pem.as_bytes());
        let json = serde_json::json!({
            "version": 1,
            "sources": [
                {"id": "home", "host": "192.0.2.10", "ca_file": "home-root.pem"},
                {"id": "travel-a", "host": "nts-a.example.org"},
                {"id": "travel-b", "host": "nts-b.example.org"}
            ]
        })
        .to_string();
        let state = load_in(&dir.0, &json);
        let PolicyState::Valid(policy) = state else {
            panic!("expected valid multi-source policy, got {state:?}");
        };
        let ids: Vec<&str> = policy.sources.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, ["home", "travel-a", "travel-b"]);
        assert_eq!(policy.active().id, "home");
        assert!(matches!(policy.active().trust, TrustContext::PrivateCa(_)));
        assert_eq!(policy.sources[1].trust, TrustContext::System);
        assert_eq!(policy.sources[2].trust, TrustContext::System);

        let home = policy.source_for_id("home").unwrap();
        let a = policy.source_for_id("travel-a").unwrap();
        let b = policy.source_for_id("travel-b").unwrap();
        assert_eq!(home, policy.sources[0].source());
        assert_eq!(a, policy.sources[1].source());
        assert_eq!(b, policy.sources[2].source());
        assert_eq!(home.host, "192.0.2.10");
        assert_eq!(a.host, "nts-a.example.org");
        assert_eq!(b.host, "nts-b.example.org");
        assert!(matches!(home.trust, TrustContext::PrivateCa(_)));
        assert_eq!(a.trust, TrustContext::System);
        assert_eq!(b.trust, TrustContext::System);
        assert!(policy.source_for_id("missing").is_err());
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
