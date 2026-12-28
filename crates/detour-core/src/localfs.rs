//! Files and folders on this computer that only this user may read: the data folder,
//! exported keys, recovery keys, copies of a server's files.

use std::io::Write;
use std::path::Path;

use crate::Result;

/// Creates `dir` (and what is missing above it), readable only by this user (0700 on Unix;
/// on Windows by this user, the system and administrators, whatever the folder above passes on:
/// other programs add groups of their own to a user's folders). One that is already there and
/// belongs to this user loses what group and others could do in it.
pub fn private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        match std::fs::DirBuilder::new().mode(0o700).create(dir) {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
        let meta = std::fs::symlink_metadata(dir)?;
        // SAFETY: getuid has no preconditions and cannot fail.
        let me = unsafe { libc::getuid() };
        if meta.is_dir() && meta.uid() == me && meta.permissions().mode() & 0o077 != 0 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(meta.permissions().mode() & !0o077))?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)?;
        // A drive without permissions (FAT) has none to set, and the folder is used all the same.
        #[cfg(windows)]
        let _ = crate::keys::owner_only_folder(dir);
        Ok(())
    }
}

/// Creates a new folder only this user may enter; fails if something is there already.
pub fn new_private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    return std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700).create(dir);
    #[cfg(not(unix))]
    std::fs::create_dir(dir)
}

/// Writes a file only this user may read (0600 on Unix, an owner-only ACL on Windows). It is
/// written beside its place first and then put there, so it replaces what was there (a file
/// or a link, never what a link points to) and keeps none of its permissions.
pub fn write_private(path: &Path, contents: &[u8]) -> Result<()> {
    let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let tmp = path.with_file_name(format!(".{name}.{}.tmp", crate::new_id()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let written = (|| -> Result<()> {
        let mut f = opts.open(&tmp)?;
        #[cfg(windows)]
        crate::keys::owner_only(&tmp)?;
        f.write_all(contents)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp() -> std::path::PathBuf {
        std::env::temp_dir().join(format!("detour-localfs-{}", crate::new_id()))
    }

    #[test]
    fn a_private_file_replaces_what_was_there() {
        let dir = temp();
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("key");
        std::fs::write(&path, "old").unwrap();
        write_private(&path, b"new").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        // Nothing is left beside it.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_link_is_replaced_not_followed() {
        let dir = temp();
        std::fs::create_dir_all(&dir).unwrap();
        let elsewhere = dir.join("elsewhere");
        std::fs::write(&elsewhere, "keep").unwrap();
        let path = dir.join("key");
        std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
        write_private(&path, b"secret").unwrap();
        assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), "keep");
        assert!(!std::fs::symlink_metadata(&path).unwrap().file_type().is_symlink());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn the_data_folder_takes_nobody_else_from_the_folder_above() {
        let above = temp();
        let dir = above.join("data");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("identity.age"), "x").unwrap();
        let icacls = |args: &[&std::ffi::OsStr]| String::from_utf8_lossy(&std::process::Command::new("icacls").args(args).output().unwrap().stdout).to_string();
        // Everyone (S-1-1-0) may read what is in the folder above.
        icacls(&[above.as_os_str(), "/grant".as_ref(), "*S-1-1-0:(OI)(CI)R".as_ref()]);
        let entries = |p: &Path| icacls(&[p.as_os_str()]).lines().filter(|l| l.contains(":(")).count();
        let file = dir.join("identity.age");
        let before = entries(&file);
        private_dir(&dir).unwrap();
        assert_eq!((entries(&dir), entries(&file)), (3, 3), "this user, the system, administrators (was {before})");
        std::fs::write(&file, "still writable").unwrap();
        std::fs::write(dir.join("later"), "x").unwrap();
        assert_eq!(entries(&dir.join("later")), 3);
        std::fs::remove_dir_all(above).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn the_data_folder_is_only_this_users() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        private_dir(&dir).unwrap();
        assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        let inner = dir.join("a");
        private_dir(&inner).unwrap();
        assert_eq!(std::fs::metadata(&inner).unwrap().permissions().mode() & 0o777, 0o700);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
