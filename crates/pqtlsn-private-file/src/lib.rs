//! Files and directories only their owner can open: the seeds, registrations, pairings, secrets and
//! journals pqtlsn writes, and the directories that hold them.
//!
//! - **Unix**: mode 0600 (a directory 0700), given as the file is created and set again on one
//!   that already existed.
//! - **Windows**: a protected DACL of one entry, full control for the user this process runs as.
//!   Protected: no entry is inherited from the directory, so neither `Users`, `Authenticated Users`
//!   nor anyone else the directory admits can open the file. A file is opened first with no
//!   sharing (no other handle to its data can be opened meanwhile), given that DACL through the
//!   same handle, closed, and opened again as asked: its data is never open to anyone else. (A file
//!   another process holds open already existed, under its old DACL; it is narrowed all the same.)
//!   A directory's entry is inherited by everything made in it.
//!
//! As root can on Unix, `SYSTEM` and the Administrators can still take such a file on Windows (by
//! taking ownership or with the backup privilege): that is the platform's, as it is root's.
//!
//! [`others_may_read`] is the check a reader of a seed makes: any group or other mode bit on Unix;
//! on Windows a DACL entry that lets anyone but this user, `SYSTEM` or the Administrators read
//! the file, or no DACL at all (everyone may).
//!
//! On a target with neither (wasm32), [`open`] and [`create_dir_all`] refuse with
//! [`io::ErrorKind::Unsupported`]: there is no owner to restrict a file to.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

/// What [`open`] does when the file exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Create {
    /// Refuse with [`io::ErrorKind::AlreadyExists`]: only a new file.
    New,
    /// Empty it, and narrow who may open it.
    Truncate,
    /// Keep its contents, and narrow who may open it.
    Keep,
}

/// How the opened file is used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Written from the start.
    Write,
    /// Read, and written at its end.
    ReadAppend,
}

/// Open `path` as `access` says, creating it as `create` says, readable and writable by its owner
/// only (module documentation).
pub fn open(path: &Path, create: Create, access: Access) -> io::Result<File> {
    imp::open(path, create, access)
}

/// `std::fs::create_dir_all`, then `path` (the last directory) made its owner's only: mode 0700 on
/// Unix; on Windows a protected DACL whose one entry everything made in it inherits.
pub fn create_dir_all(path: &Path) -> io::Result<()> {
    std::fs::create_dir_all(path)?;
    imp::restrict_dir(path)
}

/// Whether someone besides the owner may read the file at `path`, and if so who and how to stop
/// it (`mode 644; chmod 600 it`), for a message; `None`: its owner's only.
pub fn others_may_read(path: &Path) -> io::Result<Option<String>> {
    imp::others_may_read(path)
}

fn options(create: Create, access: Access) -> OpenOptions {
    let mut o = OpenOptions::new();
    match access {
        Access::Write => o.write(true),
        Access::ReadAppend => o.read(true).append(true),
    };
    match create {
        Create::New => o.create_new(true),
        Create::Truncate => o.create(true).truncate(true),
        Create::Keep => o.create(true),
    };
    o
}

#[cfg(unix)]
mod imp {
    use super::{options, Access, Create};
    use std::fs::{File, Permissions};
    use std::io;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::path::Path;

    pub fn open(path: &Path, create: Create, access: Access) -> io::Result<File> {
        let mut o = options(create, access);
        o.mode(0o600);
        let f = o.open(path)?;
        if create != Create::New {
            // One that existed keeps its mode through open(2): narrowed here.
            f.set_permissions(Permissions::from_mode(0o600))?;
        }
        Ok(f)
    }

    pub fn restrict_dir(path: &Path) -> io::Result<()> {
        std::fs::set_permissions(path, Permissions::from_mode(0o700))
    }

    pub fn others_may_read(path: &Path) -> io::Result<Option<String>> {
        let mode = std::fs::metadata(path)?.permissions().mode();
        Ok((mode & 0o077 != 0).then(|| format!("mode {:o}; chmod 600 it", mode & 0o777)))
    }
}

#[cfg(windows)]
mod imp {
    use super::{options, Access, Create};
    use std::ffi::c_void;
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_SHARING_VIOLATION, ERROR_SUCCESS, GENERIC_ALL, GENERIC_READ, HANDLE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, GetNamedSecurityInfoW, SetNamedSecurityInfoW, SetSecurityInfo, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        AddAccessAllowedAceEx, EqualSid, GetAce, GetLengthSid, GetTokenInformation, InitializeAcl, IsWellKnownSid, TokenUser,
        WinBuiltinAdministratorsSid, WinCreatorOwnerRightsSid, WinLocalSystemSid, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_REVISION,
        CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, INHERIT_ONLY_ACE, OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ALL_ACCESS, FILE_GENERIC_WRITE, FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL, WRITE_DAC,
    };
    use windows_sys::Win32::System::SystemServices::{
        ACCESS_ALLOWED_ACE_TYPE, ACCESS_ALLOWED_CALLBACK_ACE_TYPE, ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE, ACCESS_ALLOWED_OBJECT_ACE_TYPE,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    pub fn open(path: &Path, create: Create, access: Access) -> io::Result<File> {
        // First with no sharing, so no other handle to the data opens before the DACL is set, and
        // with WRITE_DAC to set it through this handle.
        let first = |share: u32| {
            let mut o = options(create, Access::Write);
            o.share_mode(share).access_mode(FILE_GENERIC_WRITE | WRITE_DAC | READ_CONTROL);
            o.open(path)
        };
        let f = match first(0) {
            // Open elsewhere (a reader of a journal), so it existed before this call, under the DACL
            // it had: there is nothing new to keep from others while this one is set.
            Err(e) if create != Create::New && e.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) => {
                first(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)?
            }
            r => r?,
        };
        let restricted = owner_only_acl(false).and_then(|acl| {
            // SAFETY: `f` is an open file handle; `acl` is a valid ACL that outlives the call;
            // the owner, group and SACL pointers may be null as only the DACL is set.
            let r = unsafe {
                SetSecurityInfo(
                    f.as_raw_handle() as HANDLE,
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    acl.as_ptr().cast::<ACL>(),
                    null(),
                )
            };
            win32(r)
        });
        drop(f);
        if let Err(e) = restricted {
            if create == Create::New {
                let _ = std::fs::remove_file(path);
            }
            return Err(e);
        }
        let mut again = OpenOptions::new();
        match access {
            Access::Write => again.write(true),
            Access::ReadAppend => again.read(true).append(true),
        };
        again.open(path)
    }

    pub fn restrict_dir(path: &Path) -> io::Result<()> {
        let acl = owner_only_acl(true)?;
        let name = wide(path);
        // SAFETY: `name` is a NUL-terminated UTF-16 path and `acl` a valid ACL, both alive for the
        // call; only the DACL is set.
        let r = unsafe {
            SetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                acl.as_ptr().cast::<ACL>(),
                null(),
            )
        };
        win32(r)
    }

    pub fn others_may_read(path: &Path) -> io::Result<Option<String>> {
        let name = wide(path);
        let (mut owner, mut dacl, mut sd): (PSID, *mut ACL, PSECURITY_DESCRIPTOR) = (null_mut(), null_mut(), null_mut());
        // SAFETY: `name` is a NUL-terminated UTF-16 path; the out-pointers are this frame's. On
        // success `owner` and `dacl` point into `sd`, which is freed (LocalFree) when `_sd` drops.
        let r = unsafe {
            GetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut sd,
            )
        };
        win32(r)?;
        let _sd = Local(sd);
        let fix = format!("icacls \"{}\" /inheritance:r /grant:r \"%USERNAME%:F\" makes it yours only", path.display());
        if dacl.is_null() {
            return Ok(Some(format!("it has no DACL, so everyone may open it; {fix}")));
        }
        let user = User::current()?;
        // SAFETY: both are valid SIDs (the file's owner from its descriptor, this process's user).
        let owner_is_user = !owner.is_null() && unsafe { EqualSid(owner, user.sid()) } != 0;
        // SAFETY: `dacl` is a valid ACL inside `sd`.
        let count = unsafe { (*dacl).AceCount };
        for i in 0..count {
            let mut ace: *mut c_void = null_mut();
            // SAFETY: `i` is below the ACL's entry count; `ace` receives a pointer into the ACL.
            if unsafe { GetAce(dacl, u32::from(i), &mut ace) } == 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: every entry starts with an ACE_HEADER.
            let header = unsafe { *ace.cast::<ACE_HEADER>() };
            if u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0 {
                // Only a template for what is made inside: not an entry of this file.
                continue;
            }
            match u32::from(header.AceType) {
                ACCESS_ALLOWED_ACE_TYPE => {
                    let allowed = ace.cast::<ACCESS_ALLOWED_ACE>();
                    // SAFETY: an ACCESS_ALLOWED_ACE: its mask, then its SID starting at SidStart.
                    let (mask, sid) = unsafe { ((*allowed).Mask, std::ptr::addr_of_mut!((*allowed).SidStart).cast::<c_void>()) };
                    if mask & (FILE_READ_DATA | GENERIC_READ | GENERIC_ALL) == 0 {
                        continue;
                    }
                    // SAFETY: `sid` and the user's are valid SIDs.
                    let fine = unsafe {
                        EqualSid(sid, user.sid()) != 0
                            || IsWellKnownSid(sid, WinLocalSystemSid) != 0
                            || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
                            || (owner_is_user && IsWellKnownSid(sid, WinCreatorOwnerRightsSid) != 0)
                    };
                    if !fine {
                        return Ok(Some(format!("its DACL lets {} read it; {fix}", sid_text(sid))));
                    }
                }
                ACCESS_ALLOWED_CALLBACK_ACE_TYPE | ACCESS_ALLOWED_OBJECT_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE => {
                    return Ok(Some(format!("its DACL has a conditional or object entry that may let others open it; {fix}")));
                }
                // Deny and audit entries let nobody in.
                _ => {}
            }
        }
        Ok(None)
    }

    /// A Win32 status as an `io::Result`.
    fn win32(r: u32) -> io::Result<()> {
        if r == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(r as i32))
        }
    }

    fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
    }

    /// Memory the system allocated with LocalAlloc, freed on drop.
    struct Local(*mut c_void);

    impl Drop for Local {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: allocated by the system call that returned it, freed once.
                unsafe { LocalFree(self.0) };
            }
        }
    }

    /// The user this process runs as: its token's TOKEN_USER, in a buffer aligned for it.
    struct User(Vec<u64>);

    impl User {
        fn current() -> io::Result<Self> {
            let mut token: HANDLE = null_mut();
            // SAFETY: the current-process pseudo-handle, and an out-pointer of this frame.
            if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut len = 0u32;
            // SAFETY: a size query (null buffer of length 0); it fails and writes the size needed.
            unsafe { GetTokenInformation(token, TokenUser, null_mut(), 0, &mut len) };
            let mut buf = vec![0u64; (len as usize).div_ceil(8).max(1)];
            // SAFETY: `buf` holds `len` bytes, aligned for TOKEN_USER.
            let ok = unsafe { GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), len, &mut len) };
            let err = io::Error::last_os_error();
            // SAFETY: `token` was opened above and is closed once.
            unsafe { CloseHandle(token) };
            if ok == 0 {
                return Err(err);
            }
            Ok(Self(buf))
        }

        fn sid(&self) -> PSID {
            // SAFETY: the buffer holds a TOKEN_USER written by GetTokenInformation; its SID points
            // into the same buffer, which lives as long as `self`.
            unsafe { (*self.0.as_ptr().cast::<TOKEN_USER>()).User.Sid }
        }
    }

    /// An ACL of one entry: full control for this process's user, inherited by files and
    /// directories made inside when `inherit`.
    fn owner_only_acl(inherit: bool) -> io::Result<Vec<u64>> {
        let user = User::current()?;
        // SAFETY: a valid SID.
        let sid_len = unsafe { GetLengthSid(user.sid()) } as usize;
        let size =
            (std::mem::size_of::<ACL>() + std::mem::size_of::<ACCESS_ALLOWED_ACE>() - std::mem::size_of::<u32>() + sid_len).next_multiple_of(4);
        let mut buf = vec![0u64; size.div_ceil(8)];
        let acl = buf.as_mut_ptr().cast::<ACL>();
        // SAFETY: `buf` holds at least `size` bytes, aligned for an ACL.
        if unsafe { InitializeAcl(acl, size as u32, ACL_REVISION) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let flags = if inherit { OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE } else { 0 };
        // SAFETY: `acl` was initialised with room for this one entry; the SID is valid.
        if unsafe { AddAccessAllowedAceEx(acl, ACL_REVISION, flags, FILE_ALL_ACCESS, user.sid()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(buf)
    }

    /// A SID as text (`S-1-5-32-545`).
    fn sid_text(sid: PSID) -> String {
        let mut text: *mut u16 = null_mut();
        // SAFETY: a valid SID; on success `text` is a NUL-terminated string the system allocated.
        if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 || text.is_null() {
            return "another account".into();
        }
        let _free = Local(text.cast());
        // SAFETY: NUL-terminated: count up to the NUL, then read that many units.
        let units = unsafe {
            let mut n = 0;
            while *text.add(n) != 0 {
                n += 1;
            }
            std::slice::from_raw_parts(text, n)
        };
        String::from_utf16_lossy(units)
    }

    /// What the tests read back: whether the DACL of `path` is protected (inherits nothing), and
    /// each of its entries as (type, flags, mask, SID as text). Read by GetNamedSecurityInfoW, not
    /// by the code that set it.
    #[cfg(test)]
    pub fn dacl(path: &Path) -> io::Result<(bool, Vec<(u8, u8, u32, String)>)> {
        use windows_sys::Win32::Security::{GetSecurityDescriptorControl, SE_DACL_PROTECTED};
        let name = wide(path);
        let (mut dacl, mut sd): (*mut ACL, PSECURITY_DESCRIPTOR) = (null_mut(), null_mut());
        // SAFETY: as in `others_may_read`.
        let r = unsafe {
            GetNamedSecurityInfoW(name.as_ptr(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, null_mut(), null_mut(), &mut dacl, null_mut(), &mut sd)
        };
        win32(r)?;
        let _sd = Local(sd);
        let (mut control, mut revision) = (0u16, 0u32);
        // SAFETY: `sd` is the descriptor just returned; the out-pointers are this frame's.
        if unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut revision) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut entries = Vec::new();
        if !dacl.is_null() {
            // SAFETY: a valid ACL inside `sd`; each entry read as in `others_may_read`.
            for i in 0..unsafe { (*dacl).AceCount } {
                let mut ace: *mut c_void = null_mut();
                if unsafe { GetAce(dacl, u32::from(i), &mut ace) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                let a = ace.cast::<ACCESS_ALLOWED_ACE>();
                let (header, mask, sid) = unsafe { ((*a).Header, (*a).Mask, std::ptr::addr_of_mut!((*a).SidStart).cast::<c_void>()) };
                entries.push((header.AceType, header.AceFlags, mask, sid_text(sid)));
            }
        }
        Ok((control & SE_DACL_PROTECTED != 0, entries))
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    use super::{Access, Create};
    use std::fs::File;
    use std::io;
    use std::path::Path;

    fn unsupported() -> io::Error {
        io::Error::new(io::ErrorKind::Unsupported, "no file only its owner can open on this platform")
    }

    pub fn open(_: &Path, _: Create, _: Access) -> io::Result<File> {
        Err(unsupported())
    }

    pub fn restrict_dir(_: &Path) -> io::Result<()> {
        Err(unsupported())
    }

    pub fn others_may_read(_: &Path) -> io::Result<Option<String>> {
        Err(unsupported())
    }
}

#[cfg(test)]
mod tests {
    use super::{open, others_may_read, Access, Create};
    use std::io::{Read, Write};

    fn dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("pqtlsn-private-file-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        super::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_new_file_is_its_owners_only_and_never_made_twice() {
        let d = dir("new");
        let p = d.join("seed");
        open(&p, Create::New, Access::Write).unwrap().write_all(b"one").unwrap();
        assert_eq!(others_may_read(&p).unwrap(), None);
        assert_eq!(open(&p, Create::New, Access::Write).unwrap_err().kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&p).unwrap(), b"one", "a refused New leaves the file as it was");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn keep_appends_after_what_is_there_and_truncate_empties() {
        let d = dir("keep");
        let p = d.join("journal");
        open(&p, Create::Keep, Access::ReadAppend).unwrap().write_all(b"a\n").unwrap();
        let mut f = open(&p, Create::Keep, Access::ReadAppend).unwrap();
        let mut text = String::new();
        f.read_to_string(&mut text).unwrap();
        assert_eq!(text, "a\n");
        f.write_all(b"b\n").unwrap();
        drop(f);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "a\nb\n");
        open(&p, Create::Truncate, Access::Write).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"");
        assert_eq!(others_may_read(&p).unwrap(), None);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_file_others_may_read_is_named_and_narrowed_when_kept() {
        use std::os::unix::fs::PermissionsExt;
        let d = dir("narrow");
        let p = d.join("old");
        std::fs::write(&p, b"x").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(others_may_read(&p).unwrap().as_deref(), Some("mode 644; chmod 600 it"));
        open(&p, Create::Keep, Access::ReadAppend).unwrap();
        assert_eq!(others_may_read(&p).unwrap(), None);
        assert_eq!(std::fs::metadata(&d).unwrap().permissions().mode() & 0o777, 0o700);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Windows: what the files and directories carry, read back from the system, against the
    /// user `whoami` names (not the token this crate reads), and against what `icacls` grants.
    #[cfg(windows)]
    mod windows {
        use super::super::{create_dir_all, imp::dacl, open, others_may_read, Access, Create};
        use super::dir;
        use std::path::Path;

        /// The SID of the user running the tests, as `whoami /user` prints it.
        fn whoami() -> String {
            let o = std::process::Command::new("whoami").args(["/user", "/fo", "csv", "/nh"]).output().unwrap();
            let text = String::from_utf8_lossy(&o.stdout);
            let sid = text.trim().rsplit(',').next().unwrap().trim_matches('"').to_string();
            assert!(sid.starts_with("S-1-"), "whoami printed {text:?}");
            sid
        }

        fn grant(path: &Path, sid: &str) {
            let s = std::process::Command::new("icacls").arg(path).args(["/grant", &format!("*{sid}:(R)")]).status().unwrap();
            assert!(s.success(), "icacls /grant {sid} on {}", path.display());
        }

        const ALLOWED: u8 = 0; // ACCESS_ALLOWED_ACE_TYPE
        const INHERIT: u8 = 0x1 | 0x2; // OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
        const INHERITED: u8 = 0x10; // INHERITED_ACE
        const FILE_ALL_ACCESS: u32 = 0x001f_01ff;

        #[test]
        fn a_new_file_grants_this_user_alone_and_inherits_nothing() {
            let d = dir("acl-new");
            let p = d.join("seed");
            open(&p, Create::New, Access::Write).unwrap();
            assert_eq!(dacl(&p).unwrap(), (true, vec![(ALLOWED, 0, FILE_ALL_ACCESS, whoami())]));
            std::fs::remove_dir_all(&d).unwrap();
        }

        #[test]
        fn what_is_made_in_an_owner_only_directory_inherits_this_user_alone() {
            let d = dir("acl-dir");
            assert_eq!(dacl(&d).unwrap(), (true, vec![(ALLOWED, INHERIT, FILE_ALL_ACCESS, whoami())]));
            // Made by the standard library, with no DACL of its own: the directory's is inherited.
            let p = d.join("journal");
            std::fs::write(&p, b"x").unwrap();
            let (protected, entries) = dacl(&p).unwrap();
            assert!(!protected);
            assert_eq!(entries, vec![(ALLOWED, INHERITED, FILE_ALL_ACCESS, whoami())]);
            assert_eq!(others_may_read(&p).unwrap(), None);
            std::fs::remove_dir_all(&d).unwrap();
        }

        #[test]
        fn a_file_users_or_everyone_may_read_is_named_and_narrowed_when_kept() {
            // A directory of the standard library's: what it inherits from the temporary directory.
            let d = std::env::temp_dir().join(format!("pqtlsn-private-file-acl-wide-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            for (name, sid) in [("users", "S-1-5-32-545"), ("everyone", "S-1-1-0")] {
                let p = d.join(name);
                std::fs::write(&p, b"kept").unwrap();
                grant(&p, sid);
                let why = others_may_read(&p).unwrap().unwrap_or_else(|| panic!("{sid} may read {}", p.display()));
                assert!(why.contains(sid) && why.contains("icacls"), "{why}");
                drop(open(&p, Create::Keep, Access::ReadAppend).unwrap());
                assert_eq!(others_may_read(&p).unwrap(), None);
                assert_eq!(dacl(&p).unwrap(), (true, vec![(ALLOWED, 0, FILE_ALL_ACCESS, whoami())]));
                assert_eq!(std::fs::read(&p).unwrap(), b"kept");
            }
            std::fs::remove_dir_all(&d).unwrap();
        }

        #[test]
        fn a_file_held_open_elsewhere_is_still_narrowed() {
            let d = std::env::temp_dir().join(format!("pqtlsn-private-file-acl-held-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            create_dir_all(&d).unwrap();
            let p = d.join("journal");
            std::fs::write(&p, b"a\n").unwrap();
            grant(&p, "S-1-5-32-545");
            // A reader's handle (the standard library shares read, write and delete).
            let reader = std::fs::File::open(&p).unwrap();
            drop(open(&p, Create::Keep, Access::ReadAppend).unwrap());
            drop(reader);
            assert_eq!(dacl(&p).unwrap(), (true, vec![(ALLOWED, 0, FILE_ALL_ACCESS, whoami())]));
            std::fs::remove_dir_all(&d).unwrap();
        }
    }
}
