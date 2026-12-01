//! Owns the access boundary for Nah-managed state: the state directory under
//! the user's home and the owned-path check of root-owned managed state.

use std::fs::File;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::path::Path;
use std::path::PathBuf;

use nah_proto::ctx::{AbsolutePath, Platform};

/// `<home>/.nah/<file_name>`, spelled with the target platform's separator
/// rather than the host's.
pub(crate) fn nah_state_file_path(
    home: &AbsolutePath,
    platform: Platform,
    file_name: &str,
) -> PathBuf {
    let separator = if platform == Platform::Windows {
        '\\'
    } else {
        '/'
    };
    PathBuf::from(format!(
        "{}{separator}.nah{separator}{file_name}",
        home.as_str().trim_end_matches(['/', '\\'])
    ))
}

pub(crate) fn ensure_nah_state_directory(
    home: &AbsolutePath,
    _platform: Platform,
) -> Result<(), StateProtectionError> {
    let directory = PathBuf::from(home.as_str()).join(".nah");
    std::fs::create_dir_all(&directory).map_err(|_| StateProtectionError)?;
    #[cfg(windows)]
    windows::protect_directory(&directory)?;
    Ok(())
}

/// Validates the file owner and DACL on Windows; a no-op on non-Windows builds.
/// Unix permission validation belongs to the caller (see `nap.rs`).
pub(crate) fn validate_private_file(file: &File) -> Result<(), StateProtectionError> {
    #[cfg(not(windows))]
    let _ = file;
    #[cfg(windows)]
    windows::validate_private_file(file)?;
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct StateProtectionError;

/// Why a path fails [`check_owned_path`], naming the entry that failed.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum OwnedPathError {
    /// The entry, or a link on the way to it, is owned by another account.
    ForeignOwner(PathBuf),
    /// The entry is group- or world-writable.
    Writable(PathBuf),
    /// The entry cannot be examined: it is missing or unreadable, or the
    /// path runs through too many links.
    Unexamined(PathBuf),
    /// The entry is safe but not the regular file its reader needs.
    NotRegularFile(PathBuf),
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl std::fmt::Display for OwnedPathError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ForeignOwner(path) => {
                write!(formatter, "{} is owned by another account", path.display())
            }
            Self::Writable(path) => {
                write!(formatter, "{} is group- or world-writable", path.display())
            }
            Self::Unexamined(path) => write!(formatter, "{} cannot be examined", path.display()),
            Self::NotRegularFile(path) => {
                write!(formatter, "{} is not a regular file", path.display())
            }
        }
    }
}

/// The owned-path check: `path` is safe from every account but `owner` and
/// root when its real path and every ancestor of it are owned by `owner` or
/// root and not group- or world-writable, and each link on the way is owned
/// by `owner` or root. A link's own mode is not checked; only its owner can
/// change it. Returns the real path and the metadata of the entry it names.
///
/// Managed mode checks `managed.json` with it, `owner` root; tests pass their
/// own uid.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) fn check_owned_path(
    path: &Path,
    owner: u32,
) -> Result<(PathBuf, std::fs::Metadata), OwnedPathError> {
    use std::ffi::OsString;
    use std::os::unix::fs::MetadataExt;
    use std::path::Component;

    /// Links followed before the path counts as a loop, as Linux's
    /// `MAXSYMLINKS`.
    const MAX_LINKS: usize = 40;
    let trusted = |metadata: &std::fs::Metadata| metadata.uid() == owner || metadata.uid() == 0;
    // Components still to walk, the next one last.
    let push_components = |pending: &mut Vec<OsString>, path: &Path| {
        let names = path.components().filter_map(|component| match component {
            Component::Normal(name) => Some(name.to_owned()),
            Component::ParentDir => Some(OsString::from("..")),
            Component::RootDir | Component::CurDir | Component::Prefix(_) => None,
        });
        let at = pending.len();
        pending.extend(names);
        pending[at..].reverse();
    };
    if !path.is_absolute() {
        return Err(OwnedPathError::Unexamined(path.to_owned()));
    }
    let mut real = PathBuf::from("/");
    let mut metadata =
        std::fs::symlink_metadata(&real).map_err(|_| OwnedPathError::Unexamined(real.clone()))?;
    if !trusted(&metadata) {
        return Err(OwnedPathError::ForeignOwner(real));
    }
    if metadata.mode() & 0o022 != 0 {
        return Err(OwnedPathError::Writable(real));
    }
    let mut pending = Vec::new();
    push_components(&mut pending, path);
    let mut links = 0;
    while let Some(name) = pending.pop() {
        if name == ".." {
            // `real` holds no link, so its parent is the real parent, whose
            // entries were already checked.
            real.pop();
            metadata = std::fs::symlink_metadata(&real)
                .map_err(|_| OwnedPathError::Unexamined(real.clone()))?;
            continue;
        }
        let entry = real.join(&name);
        let entry_metadata = std::fs::symlink_metadata(&entry)
            .map_err(|_| OwnedPathError::Unexamined(entry.clone()))?;
        if !trusted(&entry_metadata) {
            return Err(OwnedPathError::ForeignOwner(entry));
        }
        if entry_metadata.file_type().is_symlink() {
            links += 1;
            let target = std::fs::read_link(&entry)
                .ok()
                .filter(|_| links <= MAX_LINKS)
                .ok_or_else(|| OwnedPathError::Unexamined(entry.clone()))?;
            if target.is_absolute() {
                real = PathBuf::from("/");
            }
            push_components(&mut pending, &target);
            continue;
        }
        if entry_metadata.mode() & 0o022 != 0 {
            return Err(OwnedPathError::Writable(entry));
        }
        real = entry;
        metadata = entry_metadata;
    }
    Ok((real, metadata))
}

#[cfg(windows)]
mod windows {
    use std::fs::File;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        EXPLICIT_ACCESS_W, GRANT_ACCESS, GetSecurityInfo, SE_FILE_OBJECT, SetEntriesInAclW,
        SetNamedSecurityInfoW, TRUSTEE_IS_GROUP, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACL_SIZE_INFORMATION, AclSizeInformation, DACL_SECURITY_INFORMATION,
        EqualSid, GetAce, GetAclInformation, GetLengthSid, GetTokenInformation, OBJECT_INHERIT_ACE,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSID, TOKEN_QUERY,
        TOKEN_USER, TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ALL_ACCESS, FILE_ATTRIBUTE_REPARSE_POINT, GetFileAttributesW,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use super::StateProtectionError;

    const INHERIT_TO_DESCENDANTS: u32 =
        windows_sys::Win32::Security::CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE;

    pub(super) fn protect_directory(path: &Path) -> Result<(), StateProtectionError> {
        if is_reparse_point(path)? {
            return Err(StateProtectionError);
        }
        let mut user = current_user_sid()?;
        let mut system = well_known_sid(WinLocalSystemSid)?;
        let mut administrators = well_known_sid(WinBuiltinAdministratorsSid)?;
        let entries = [
            grant_access(&mut user, TRUSTEE_IS_USER),
            grant_access(&mut system, TRUSTEE_IS_USER),
            grant_access(&mut administrators, TRUSTEE_IS_GROUP),
        ];
        let mut dacl = null_mut();
        if unsafe { SetEntriesInAclW(entries.len() as u32, entries.as_ptr(), null(), &mut dacl) }
            != 0
        {
            return Err(StateProtectionError);
        }
        let path = wide_path(path)?;
        let result = if unsafe {
            SetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION
                    | DACL_SECURITY_INFORMATION
                    | PROTECTED_DACL_SECURITY_INFORMATION,
                user.as_mut_ptr().cast(),
                null_mut(),
                dacl,
                null(),
            )
        } == 0
        {
            Ok(())
        } else {
            Err(StateProtectionError)
        };
        unsafe {
            LocalFree(dacl.cast());
        }
        result
    }

    pub(super) fn validate_private_file(file: &File) -> Result<(), StateProtectionError> {
        let user = current_user_sid()?;
        let system = well_known_sid(WinLocalSystemSid)?;
        let administrators = well_known_sid(WinBuiltinAdministratorsSid)?;
        let mut owner = null_mut();
        let mut dacl = null_mut();
        let mut descriptor = null_mut();
        if unsafe {
            GetSecurityInfo(
                file.as_raw_handle().cast(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut descriptor,
            )
        } != 0
        {
            return Err(StateProtectionError);
        }
        let result = validate_owner_and_dacl(owner, dacl, &user, &system, &administrators);
        unsafe {
            LocalFree(descriptor);
        }
        result
    }

    fn validate_owner_and_dacl(
        owner: PSID,
        dacl: *mut windows_sys::Win32::Security::ACL,
        user: &[u8],
        system: &[u8],
        administrators: &[u8],
    ) -> Result<(), StateProtectionError> {
        if owner.is_null()
            || [user, system, administrators]
                .iter()
                .all(|expected| unsafe {
                    EqualSid(owner, expected.as_ptr().cast_mut().cast()) == 0
                })
        {
            return Err(StateProtectionError);
        }
        if dacl.is_null() {
            return Err(StateProtectionError);
        }
        let mut information = ACL_SIZE_INFORMATION::default();
        if unsafe {
            GetAclInformation(
                dacl,
                (&mut information as *mut ACL_SIZE_INFORMATION).cast(),
                size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        } == 0
        {
            return Err(StateProtectionError);
        }
        for index in 0..information.AceCount {
            let mut ace = null_mut();
            if unsafe { GetAce(dacl, index, &mut ace) } == 0 {
                return Err(StateProtectionError);
            }
            let header = unsafe { &*ace.cast::<windows_sys::Win32::Security::ACE_HEADER>() };
            if header.AceType != 0 {
                return Err(StateProtectionError);
            }
            let allowed = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
            let sid = (&allowed.SidStart as *const u32).cast_mut().cast();
            if [user, system, administrators]
                .iter()
                .all(|expected| unsafe { EqualSid(sid, expected.as_ptr().cast_mut().cast()) } == 0)
            {
                return Err(StateProtectionError);
            }
        }
        Ok(())
    }

    fn grant_access(sid: &mut [u8], trustee_type: i32) -> EXPLICIT_ACCESS_W {
        EXPLICIT_ACCESS_W {
            grfAccessPermissions: FILE_ALL_ACCESS,
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: INHERIT_TO_DESCENDANTS,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: null_mut(),
                MultipleTrusteeOperation: 0,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: trustee_type,
                ptstrName: sid.as_mut_ptr().cast(),
            },
        }
    }

    fn current_user_sid() -> Result<Vec<u8>, StateProtectionError> {
        let mut token: HANDLE = null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(StateProtectionError);
        }
        let result = (|| {
            let mut length: u32 = 0;
            unsafe {
                GetTokenInformation(token, TokenUser, null_mut(), 0, &mut length);
            }
            if length == 0 {
                return Err(StateProtectionError);
            }
            let mut buffer = vec![0usize; (length as usize).div_ceil(size_of::<usize>())];
            if unsafe {
                GetTokenInformation(
                    token,
                    TokenUser,
                    buffer.as_mut_ptr().cast(),
                    length,
                    &mut length,
                )
            } == 0
            {
                return Err(StateProtectionError);
            }
            let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid };
            sid_bytes(sid)
        })();
        unsafe {
            CloseHandle(token);
        }
        result
    }

    fn well_known_sid(kind: i32) -> Result<Vec<u8>, StateProtectionError> {
        let mut length = 0;
        unsafe {
            windows_sys::Win32::Security::CreateWellKnownSid(
                kind,
                null_mut(),
                null_mut(),
                &mut length,
            );
        }
        if length == 0 {
            return Err(StateProtectionError);
        }
        let mut sid = vec![0; length as usize];
        if unsafe {
            windows_sys::Win32::Security::CreateWellKnownSid(
                kind,
                null_mut(),
                sid.as_mut_ptr().cast(),
                &mut length,
            )
        } == 0
        {
            return Err(StateProtectionError);
        }
        Ok(sid)
    }

    fn sid_bytes(sid: PSID) -> Result<Vec<u8>, StateProtectionError> {
        if sid.is_null() {
            return Err(StateProtectionError);
        }
        let length = unsafe { GetLengthSid(sid) } as usize;
        if length == 0 {
            return Err(StateProtectionError);
        }
        Ok(unsafe { std::slice::from_raw_parts(sid.cast::<u8>(), length) }.to_vec())
    }

    fn is_reparse_point(path: &Path) -> Result<bool, StateProtectionError> {
        let path = wide_path(path)?;
        let attributes = unsafe { GetFileAttributesW(path.as_ptr()) };
        if attributes == u32::MAX {
            return Err(StateProtectionError);
        }
        Ok(attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }

    fn wide_path(path: &Path) -> Result<Vec<u16>, StateProtectionError> {
        let mut path = path.as_os_str().encode_wide().collect::<Vec<_>>();
        if path.contains(&0) {
            return Err(StateProtectionError);
        }
        path.push(0);
        Ok(path)
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn state_directory_dacl_is_inherited_by_private_files() {
        let temporary = tempfile::tempdir().unwrap();
        let home =
            AbsolutePath::new(Platform::Windows, temporary.path().to_str().unwrap()).unwrap();
        ensure_nah_state_directory(&home, Platform::Windows).unwrap();
        let file = File::create(temporary.path().join(".nah/nap.key")).unwrap();
        validate_private_file(&file).unwrap();
    }
}
