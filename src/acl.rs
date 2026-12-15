//! Windows DACL hardening for the policy directory, trust directory and
//! administrator-managed policy file.
//!
//! Protection is based on explicit, protected DACLs (`D:P`) applied with
//! `SetNamedSecurityInfoW`. The parent `%ProgramData%\nts-client` directory
//! never grants LocalService or normal interactive users `DELETE`,
//! `FILE_DELETE_CHILD`, `WRITE_DAC` or `WRITE_OWNER`, so policy files and CA
//! files cannot be deleted or replaced through parent directory rights.
//! This does not protect against local administrators or SYSTEM.

use std::fs;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1,
    SE_FILE_OBJECT, SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACL, CheckTokenMembership, CreateWellKnownSid, DACL_SECURITY_INFORMATION, EqualSid,
    GetSecurityDescriptorDacl, GetTokenInformation, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_MAX_SID_SIZE,
    TOKEN_QUERY, TOKEN_USER, TokenUser, WELL_KNOWN_SID_TYPE, WinBuiltinAdministratorsSid,
    WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::policy;

#[cfg(test)]
const FORBIDDEN_DELETE_CONTROL: u32 = {
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_DELETE_CHILD, WRITE_DAC, WRITE_OWNER,
    };
    DELETE | FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER
};

/// `%ProgramData%\nts-client`: SYSTEM and Administrators full; LocalService
/// and interactive users read/execute only. Service-writable files get their
/// own explicit ACLs, so the directory never grants create/write/delete or
/// delete-child rights. Protected DACL (no inherited ACEs).
pub const DATA_DIR_SDDL: &str =
    "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;IU)(A;OICI;0x1200a9;;;LS)";

/// `%ProgramData%\nts-client\trust`: SYSTEM/Administrators full, LocalService
/// and interactive users read/execute only (CA certificates are public).
/// Protected DACL, inheritable to CA files.
pub const TRUST_DIR_SDDL: &str =
    "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;LS)(A;OICI;0x1200a9;;;IU)";

/// `policy.json` and CA files: SYSTEM/Administrators full, LocalService and
/// interactive users read only, so `--check-policy` works without elevation.
/// Protected DACL.
pub const POLICY_FILE_SDDL: &str =
    "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;LS)(A;;0x1200a9;;;IU)";

/// Existing or newly created `config.json` / `sync.log`: SYSTEM/Administrators
/// full, LocalService write/append without delete, interactive users read.
pub const SERVICE_DATA_SDDL: &str =
    "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1201bf;;;LS)(A;;0x1200a9;;;IU)";

/// Applies policy/trust/service ACLs to `<dir>`, including pre-created
/// directories and files. Called by `service::install` on new installs and
/// upgrades. Returns a human-readable error breakable to the installer/admin.
pub fn harden_data_dir(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("could not create {}: {e}", dir.display()))?;
    ensure_regular_dir(dir)?;

    // The trust directory must exist before the data directory itself is
    // locked down, so an elevated installer can create it reliably.
    let trust = dir.join(policy::TRUST_DIR_NAME);
    match fs::symlink_metadata(&trust) {
        Ok(meta) => {
            if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
                || meta.file_type().is_symlink()
            {
                return Err(format!(
                    "{} must be a directory, not a link or reparse point",
                    trust.display()
                ));
            }
            if !meta.is_dir() {
                return Err(format!("{} exists but is not a directory", trust.display()));
            }
        }
        Err(e) if is_not_found(&e) => {
            fs::create_dir(&trust)
                .map_err(|e| format!("could not create {}: {e}", trust.display()))?;
        }
        Err(e) => return Err(format!("could not inspect {}: {e}", trust.display())),
    }

    // Existing service files keep working for LocalService and stay readable.
    // The data directory itself is read-only for LocalService, so these files
    // are created with explicit writable ACLs here if they do not exist yet.
    ensure_service_file(&dir.join("config.json"), default_config().as_bytes())?;
    ensure_service_file(&dir.join("sync.log"), b"")?;
    ensure_service_file(&dir.join("sync.log.old"), b"")?;

    // Only protect an existing policy; never create or modify its contents.
    let policy_path = dir.join(policy::FILE_NAME);
    match fs::symlink_metadata(&policy_path) {
        Ok(meta) => {
            if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
                || meta.file_type().is_symlink()
            {
                return Err(format!(
                    "{} must be a regular file, not a link or reparse point",
                    policy_path.display()
                ));
            }
            if !meta.is_file() {
                return Err(format!(
                    "{} exists but is not a regular file",
                    policy_path.display()
                ));
            }
            refuse_untrusted_owner(&policy_path)?;
            apply_dacl(&policy_path, POLICY_FILE_SDDL)?;
        }
        Err(e) if is_not_found(&e) => {}
        Err(e) => {
            return Err(format!("could not inspect {}: {e}", policy_path.display()));
        }
    }

    // The trust directory and any pre-created CA files are read-only for
    // LocalService and inaccessible to normal users. Protect children before
    // tightening the parent so a non-elevated caller can still traverse them.
    protect_tree(&trust)?;
    apply_dacl(&trust, TRUST_DIR_SDDL)?;

    // Finally lock down the directory itself. It grants LocalService and
    // interactive users read/execute only: no create/write, delete or
    // delete-child rights. Newly created files therefore inherit read-only
    // access for LocalService; service-writable files got explicit ACLs above.
    apply_dacl(dir, DATA_DIR_SDDL)?;
    Ok(())
}

fn default_config() -> String {
    serde_json::to_string_pretty(&crate::config::Config::default())
        .expect("default config serializes")
}

fn ensure_service_file(path: &Path, initial: &[u8]) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
                || meta.file_type().is_symlink()
            {
                return Err(format!(
                    "{} must be a regular file, not a link or reparse point",
                    path.display()
                ));
            }
            if !meta.is_file() {
                return Err(format!(
                    "{} exists but is not a regular file",
                    path.display()
                ));
            }
        }
        Err(e) if is_not_found(&e) => {
            fs::write(path, initial)
                .map_err(|e| format!("could not create {}: {e}", path.display()))?;
        }
        Err(e) => return Err(format!("could not inspect {}: {e}", path.display())),
    }
    apply_dacl(path, SERVICE_DATA_SDDL)
}

fn protect_tree(dir: &Path) -> Result<(), String> {
    let entries =
        fs::read_dir(dir).map_err(|e| format!("could not read {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("could not read {}: {e}", dir.display()))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("could not inspect {}: {e}", path.display()))?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || meta.file_type().is_symlink()
        {
            return Err(format!(
                "{} is a link or reparse point; refusing to protect it",
                path.display()
            ));
        }
        if meta.is_dir() {
            protect_tree(&path)?;
            apply_dacl(&path, TRUST_DIR_SDDL)?;
        } else if meta.is_file() {
            refuse_untrusted_owner(&path)?;
            apply_dacl(&path, POLICY_FILE_SDDL)?;
        } else {
            return Err(format!(
                "{} is not a regular file or directory",
                path.display()
            ));
        }
    }
    Ok(())
}

fn ensure_regular_dir(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("could not inspect {}: {e}", path.display()))?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || meta.file_type().is_symlink() {
        return Err(format!(
            "{} must be a directory, not a link or reparse point",
            path.display()
        ));
    }
    if !meta.is_dir() {
        return Err(format!("{} exists but is not a directory", path.display()));
    }
    Ok(())
}

fn apply_dacl(path: &Path, sddl: &str) -> Result<(), String> {
    let wide_path = wide(path);
    let wide_sddl: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
    unsafe {
        // An elevated installer must also move ownership to Administrators so
        // a normal user who pre-created a file cannot rewrite its DACL as owner.
        if is_elevated_admin() {
            let mut admin_sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
            let mut size = SECURITY_MAX_SID_SIZE;
            if CreateWellKnownSid(
                WinBuiltinAdministratorsSid,
                ptr::null_mut(),
                admin_sid.as_mut_ptr().cast(),
                &mut size,
            ) == 0
            {
                return Err(format!(
                    "could not build Administrators SID: {}",
                    io::Error::last_os_error()
                ));
            }
            let status = SetNamedSecurityInfoW(
                wide_path.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                admin_sid.as_mut_ptr().cast(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
            );
            if status != ERROR_SUCCESS {
                return Err(format!(
                    "could not set owner on {} (run elevated): {}",
                    path.display(),
                    io::Error::from_raw_os_error(status as i32)
                ));
            }
        }
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide_sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            ptr::null_mut(),
        ) == 0
        {
            return Err(format!(
                "could not parse SDDL for {}: {}",
                path.display(),
                io::Error::last_os_error()
            ));
        }
        let mut present = 0;
        let mut dacl: *mut ACL = ptr::null_mut();
        let mut defaulted = 0;
        let ok = GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted);
        if ok == 0 || present == 0 || dacl.is_null() {
            let err = io::Error::last_os_error();
            LocalFree(sd);
            return Err(format!(
                "could not obtain DACL for {}: {err}",
                path.display()
            ));
        }
        let status = SetNamedSecurityInfoW(
            wide_path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null_mut(),
        );
        LocalFree(sd);
        if status != ERROR_SUCCESS {
            return Err(format!(
                "could not set ACL on {} (run elevated): {}",
                path.display(),
                io::Error::from_raw_os_error(status as i32)
            ));
        }
    }
    Ok(())
}

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}

/// A policy or CA file pre-created by another, unprivileged account must not
/// be adopted: hardening would otherwise turn its content into trusted
/// administrator policy. Checked before ownership is moved to Administrators.
fn refuse_untrusted_owner(path: &Path) -> Result<(), String> {
    if has_trusted_owner(path)? {
        return Ok(());
    }
    Err(format!(
        "{} is owned by an untrusted account; an administrator must inspect and recreate it",
        path.display()
    ))
}

/// Whether `path` is owned by SYSTEM, Administrators or the account running
/// this process (the elevated installer, the service, or the user running a
/// read-only check). Any other owner could have planted the file.
pub fn has_trusted_owner(path: &Path) -> Result<bool, String> {
    let wide_path = wide(path);
    unsafe {
        let mut owner: PSID = ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let status = GetNamedSecurityInfoW(
            wide_path.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut sd,
        );
        if status != ERROR_SUCCESS {
            return Err(format!(
                "could not read the owner of {}: {}",
                path.display(),
                io::Error::from_raw_os_error(status as i32)
            ));
        }
        let trusted = !owner.is_null()
            && (sid_is(owner, WinLocalSystemSid)
                || sid_is(owner, WinBuiltinAdministratorsSid)
                || is_process_user(owner));
        LocalFree(sd);
        Ok(trusted)
    }
}

unsafe fn sid_is(sid: PSID, kind: WELL_KNOWN_SID_TYPE) -> bool {
    let mut buf = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut size = SECURITY_MAX_SID_SIZE;
    unsafe {
        CreateWellKnownSid(kind, ptr::null_mut(), buf.as_mut_ptr().cast(), &mut size) != 0
            && EqualSid(sid, buf.as_mut_ptr().cast()) != 0
    }
}

unsafe fn is_process_user(sid: PSID) -> bool {
    unsafe {
        let mut token: HANDLE = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        // TOKEN_USER is followed by its SID; u64 storage keeps it aligned.
        let mut buf = [0u64; 64];
        let mut len = 0;
        let ok = GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            size_of_val(&buf) as u32,
            &mut len,
        ) != 0;
        CloseHandle(token);
        ok && EqualSid(sid, (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid) != 0
    }
}

fn is_elevated_admin() -> bool {
    unsafe {
        let mut admin_sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
        let mut size = SECURITY_MAX_SID_SIZE;
        if CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            ptr::null_mut(),
            admin_sid.as_mut_ptr().cast(),
            &mut size,
        ) == 0
        {
            return false;
        }
        let mut member = 0;
        CheckTokenMembership(ptr::null_mut(), admin_sid.as_mut_ptr().cast(), &mut member) != 0
            && member != 0
    }
}

fn is_not_found(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(2) | Some(3))
}

/// Names of access rights that must never be granted to an unprivileged SID.
#[cfg(test)]
const FORBIDDEN_UNPRIVILEGED: u32 = {
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_APPEND_DATA, FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
        FILE_WRITE_EA, WRITE_DAC, WRITE_OWNER,
    };
    DELETE
        | FILE_DELETE_CHILD
        | WRITE_DAC
        | WRITE_OWNER
        | FILE_WRITE_DATA
        | FILE_APPEND_DATA
        | FILE_WRITE_EA
        | FILE_WRITE_ATTRIBUTES
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::c_void;
    use std::os::windows::io::FromRawHandle;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::Authorization::GetNamedSecurityInfoW;
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL_SIZE_INFORMATION, AccessCheck, AclSizeInformation,
        CreateRestrictedToken, CreateWellKnownSid, DISABLE_MAX_PRIVILEGE, EqualSid,
        GENERIC_MAPPING, GetAce, GetAclInformation, GetSecurityDescriptorControl, MapGenericMask,
        PRIVILEGE_SET, SE_DACL_PROTECTED, SECURITY_MAX_SID_SIZE, SID_AND_ATTRIBUTES,
        TOKEN_DUPLICATE, TOKEN_QUERY, WinBuiltinAdministratorsSid, WinInteractiveSid,
        WinLocalServiceSid, WinLocalSystemSid,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_ADD_FILE, FILE_ALL_ACCESS, FILE_APPEND_DATA, FILE_DELETE_CHILD,
        FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_DATA,
        FILE_WRITE_DATA, WRITE_DAC,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new() -> Self {
            let n = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "nts-client-acl-test-{}-{nanos}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            // The hardened DACL still gives Administrators full access; if the
            // test user is not an admin, cleanup may fail and is best effort.
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn well_known_sid(kind: i32) -> [u8; SECURITY_MAX_SID_SIZE as usize] {
        let mut buf = [0u8; SECURITY_MAX_SID_SIZE as usize];
        let mut size = SECURITY_MAX_SID_SIZE;
        unsafe {
            assert_ne!(
                CreateWellKnownSid(kind, ptr::null_mut(), buf.as_mut_ptr().cast(), &mut size),
                0
            );
        }
        buf
    }

    fn dacl_aces(path: &Path) -> (bool, Vec<([u8; SECURITY_MAX_SID_SIZE as usize], u32)>) {
        unsafe {
            let wide = wide(path);
            let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
            let err = GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut sd,
            );
            assert_eq!(
                err,
                ERROR_SUCCESS,
                "GetNamedSecurityInfoW failed for {}",
                path.display()
            );
            let mut control = 0u16;
            let mut revision = 0u32;
            assert_ne!(
                GetSecurityDescriptorControl(sd, &mut control, &mut revision),
                0
            );
            let protected = control & SE_DACL_PROTECTED != 0;

            let mut present = 0;
            let mut dacl: *mut ACL = ptr::null_mut();
            let mut defaulted = 0;
            assert_ne!(
                GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted),
                0
            );
            assert_ne!(present, 0);
            let mut info: ACL_SIZE_INFORMATION = std::mem::zeroed();
            assert_ne!(
                GetAclInformation(
                    dacl,
                    (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
                    std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                    AclSizeInformation,
                ),
                0
            );
            let mut aces = Vec::new();
            for i in 0..info.AceCount {
                let mut ace: *mut c_void = ptr::null_mut();
                assert_ne!(GetAce(dacl, i, &mut ace), 0);
                let header = &*(ace as *const ACE_HEADER);
                if header.AceType == 0 {
                    let allowed = &*(ace as *const ACCESS_ALLOWED_ACE);
                    let sid = &allowed.SidStart as *const u32 as *const u8;
                    let sid_len = windows_sys::Win32::Security::GetLengthSid(sid as _) as usize;
                    let mut copy = [0u8; SECURITY_MAX_SID_SIZE as usize];
                    copy[..sid_len].copy_from_slice(std::slice::from_raw_parts(sid, sid_len));
                    aces.push((copy, allowed.Mask));
                }
            }
            LocalFree(sd);
            (protected, aces)
        }
    }

    fn mask_for(
        aces: &[([u8; SECURITY_MAX_SID_SIZE as usize], u32)],
        sid: &[u8; SECURITY_MAX_SID_SIZE as usize],
    ) -> Option<u32> {
        aces.iter().find_map(|(candidate, mask)| unsafe {
            (EqualSid(
                candidate.as_ptr() as *mut c_void,
                sid.as_ptr() as *mut c_void,
            ) != 0)
                .then_some(*mask)
        })
    }

    #[test]
    fn hardens_preexisting_dir_files_and_trust_tree() {
        let tmp = TempDir::new();
        let dir = tmp.0.join("nts-client");
        fs::create_dir_all(dir.join("trust").join("nested")).unwrap();
        assert!(!dir.join("config.json").exists());
        assert!(!dir.join("sync.log").exists());
        fs::write(
            dir.join("policy.json"),
            r#"{"version":1,"sources":[{"id":"home","host":"192.0.2.10"}]}"#,
        )
        .unwrap();
        fs::write(dir.join("config.json"), r#"{"server":"ptb"}"#).unwrap();
        fs::write(dir.join("sync.log"), "old log\n").unwrap();
        fs::write(dir.join("trust").join("root.pem"), "ca").unwrap();
        fs::write(dir.join("trust").join("nested").join("ca.pem"), "ca").unwrap();

        harden_data_dir(&dir).unwrap();

        let sy = well_known_sid(WinLocalSystemSid);
        let ba = well_known_sid(WinBuiltinAdministratorsSid);
        let ls = well_known_sid(WinLocalServiceSid);
        let iu = well_known_sid(WinInteractiveSid);

        let (protected, aces) = dacl_aces(&dir);
        assert!(protected, "data dir DACL must be protected");
        assert_eq!(mask_for(&aces, &sy), Some(FILE_ALL_ACCESS));
        assert_eq!(mask_for(&aces, &ba), Some(FILE_ALL_ACCESS));
        let ls_mask = mask_for(&aces, &ls).expect("LocalService ACE");
        assert_eq!(
            ls_mask & FORBIDDEN_UNPRIVILEGED,
            0,
            "data directory grants LocalService read-only access"
        );
        assert_eq!(
            ls_mask & FORBIDDEN_DELETE_CONTROL,
            0,
            "LocalService has no delete/delete-child/write-dac"
        );
        let iu_mask = mask_for(&aces, &iu).expect("Interactive users ACE");
        assert_ne!(
            iu_mask & FILE_READ_DATA,
            0,
            "interactive users can read log"
        );
        assert_eq!(
            iu_mask & FORBIDDEN_UNPRIVILEGED,
            0,
            "interactive users are read-only"
        );

        for file in [
            dir.join("policy.json"),
            dir.join("trust").join("root.pem"),
            dir.join("trust").join("nested").join("ca.pem"),
        ] {
            let (protected, aces) = dacl_aces(&file);
            assert!(protected, "{} DACL must be protected", file.display());
            assert_eq!(mask_for(&aces, &sy), Some(FILE_ALL_ACCESS));
            assert_eq!(mask_for(&aces, &ba), Some(FILE_ALL_ACCESS));
            let ls_mask = mask_for(&aces, &ls).expect("LocalService read ACE");
            assert_eq!(
                ls_mask & FORBIDDEN_UNPRIVILEGED,
                0,
                "{} must be read-only for LocalService",
                file.display()
            );
            let iu_mask = mask_for(&aces, &iu).expect("interactive read ACE");
            assert_ne!(iu_mask & FILE_READ_DATA, 0, "{} readable for checks", file.display());
            assert_eq!(
                iu_mask & FORBIDDEN_UNPRIVILEGED,
                0,
                "{} must be read-only for interactive users",
                file.display()
            );
        }

        for path in [
            dir.join("config.json"),
            dir.join("sync.log"),
            dir.join("sync.log.old"),
        ] {
            assert!(path.exists(), "{} should be pre-created", path.display());
            let (protected, aces) = dacl_aces(&path);
            assert!(protected);
            let ls_mask = mask_for(&aces, &ls).expect("LocalService write ACE");
            assert_ne!(ls_mask & FILE_WRITE_DATA, 0);
            assert_ne!(ls_mask & FILE_APPEND_DATA, 0);
            assert_eq!(ls_mask & FORBIDDEN_DELETE_CONTROL, 0);
        }

        let trust = dir.join("trust");
        let (protected, aces) = dacl_aces(&trust);
        assert!(protected);
        let iu_trust = mask_for(&aces, &iu).expect("interactive read ACE on trust");
        assert_eq!(iu_trust & FORBIDDEN_UNPRIVILEGED, 0);
        let ls_mask = mask_for(&aces, &ls).expect("LocalService ACE on trust");
        assert_ne!(ls_mask & FILE_READ_DATA, 0);
        assert_eq!(ls_mask & FORBIDDEN_UNPRIVILEGED, 0);

        // LocalService did not get delete/replace through parent directory
        // rights, and interactive users have no write/delete on the parent.
        assert_eq!(ls_mask & FILE_DELETE_CHILD, 0);
        assert_eq!(iu_mask & FILE_DELETE_CHILD, 0);
    }

    #[test]
    fn rejects_unprotectable_shapes() {
        let tmp = TempDir::new();
        let dir = tmp.0.join("nts-client");
        fs::create_dir_all(&dir).unwrap();
        fs::create_dir(dir.join("policy.json")).unwrap();
        assert!(harden_data_dir(&dir).is_err());

        let tmp = TempDir::new();
        let dir = tmp.0.join("nts-client");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("trust"), "not a dir").unwrap();
        assert!(harden_data_dir(&dir).is_err());
    }

    /// Rough standard-user check: disable the Administrators SID in a
    /// restricted copy of our own token and ask Windows' AccessCheck whether
    /// it could write/delete the policy or delete/replace entries through the
    /// data directory. Runs as any user; local admins remain trusted by design.
    #[test]
    fn standard_user_like_token_cannot_write_or_delete_policy() {
        let tmp = TempDir::new();
        let dir = tmp.0.join("nts-client");
        fs::create_dir_all(&dir).unwrap();
        let policy = dir.join("policy.json");
        fs::write(
            &policy,
            r#"{"version":1,"sources":[{"id":"a","host":"a.example"}]}"#,
        )
        .unwrap();
        harden_data_dir(&dir).unwrap();

        let admin_sid = well_known_sid(WinBuiltinAdministratorsSid);
        unsafe {
            let mut token: HANDLE = ptr::null_mut();
            assert_ne!(
                OpenProcessToken(
                    GetCurrentProcess(),
                    TOKEN_QUERY | TOKEN_DUPLICATE,
                    &mut token
                ),
                0
            );
            let disable = SID_AND_ATTRIBUTES {
                Sid: admin_sid.as_ptr() as *mut c_void,
                Attributes: 0,
            };
            let mut restricted: HANDLE = ptr::null_mut();
            assert_ne!(
                CreateRestrictedToken(
                    token,
                    DISABLE_MAX_PRIVILEGE,
                    1,
                    &disable,
                    0,
                    ptr::null(),
                    0,
                    ptr::null(),
                    &mut restricted,
                ),
                0
            );
            CloseHandle(token);

            // Policy file: no write, delete or permission change.
            for (path, desired) in [
                (&policy, FILE_WRITE_DATA),
                (&policy, DELETE),
                (&policy, WRITE_DAC),
                (&dir, FILE_DELETE_CHILD),
                (&dir, DELETE),
                (&dir, FILE_ADD_FILE),
            ] {
                assert!(
                    !access_check(path, restricted, desired),
                    "standard-user-like token must be denied {desired:#x} on {}",
                    path.display()
                );
            }

            let restricted_file = std::fs::File::from_raw_handle(restricted as _);
            drop(restricted_file);
        }
    }

    unsafe fn access_check(path: &Path, token: HANDLE, desired: u32) -> bool {
        unsafe {
            let wide = wide(path);
            let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
            let err = GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut sd,
            );
            assert_eq!(err, ERROR_SUCCESS);
            let mapping = GENERIC_MAPPING {
                GenericRead: FILE_GENERIC_READ,
                GenericWrite: FILE_GENERIC_WRITE,
                GenericExecute: FILE_GENERIC_EXECUTE,
                GenericAll: FILE_ALL_ACCESS,
            };
            let mut desired = desired;
            MapGenericMask(&mut desired, &mapping);
            let mut privileges = [0u64; 16];
            let mut privileges_len = (privileges.len() * 8) as u32;
            let mut granted = 0u32;
            let mut status = 0;
            let ok = AccessCheck(
                sd,
                token,
                desired,
                &mapping,
                privileges.as_mut_ptr() as *mut PRIVILEGE_SET,
                &mut privileges_len,
                &mut granted,
                &mut status,
            );
            LocalFree(sd);
            ok != 0 && status != 0 && granted == desired
        }
    }
}
