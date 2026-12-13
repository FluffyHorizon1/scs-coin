//! Writing and reading keystore files.
//!
//! - Writes go to a new temporary file in the destination directory, are
//!   flushed to disk, and are then moved into place, so a crash leaves
//!   either the old file or the new one, never half of either.
//! - On Unix the file is created with mode `0600`, and a keystore whose
//!   mode lets group or others read or write it is refused, as OpenSSH
//!   refuses a private key with loose permissions.
//! - Symlinks and other non-regular files are refused, and so is any file
//!   larger than a keystore.
//!
//! A backup copied to removable media may not keep Unix permissions. Read a
//! backup with [`crate::backup`], which takes bytes, not with
//! [`read_keystore`].

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::keystore::{Keystore, KEYSTORE_LEN};
use crate::WalletError;

/// Whether [`write_keystore`] may replace an existing file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Overwrite {
    /// Fail with [`WalletError::AlreadyExists`] if the file exists. The
    /// check and the write are one atomic step (a hard link), so a second
    /// writer cannot slip in between.
    Refuse,
    /// Replace the file atomically, for example after a passphrase change.
    Replace,
}

/// Write `keystore` to `path`.
///
/// # Errors
///
/// [`WalletError::AlreadyExists`] under [`Overwrite::Refuse`] when `path`
/// exists, and [`WalletError::Io`] for filesystem errors. The temporary file
/// is removed on every error path.
pub fn write_keystore(
    path: &Path,
    keystore: &Keystore,
    overwrite: Overwrite,
) -> Result<(), WalletError> {
    write_atomic(path, &keystore.to_bytes(), overwrite)
}

/// Read and parse the keystore at `path`.
///
/// # Errors
///
/// [`WalletError::NotARegularFile`], [`WalletError::InsecurePermissions`],
/// [`WalletError::TooLarge`], [`WalletError::Io`], or any parse error from
/// [`Keystore::from_bytes`].
pub fn read_keystore(path: &Path) -> Result<Keystore, WalletError> {
    let link_meta = fs::symlink_metadata(path)?;
    if !link_meta.file_type().is_file() {
        return Err(WalletError::NotARegularFile);
    }
    let file = File::open(path)?;
    // Check the file actually opened, not the path: if the path was swapped
    // for a symlink between the two calls, the inode differs.
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || !same_file(&link_meta, &meta) {
        return Err(WalletError::NotARegularFile);
    }
    check_permissions(&meta)?;
    if meta.len() > KEYSTORE_LEN as u64 {
        return Err(WalletError::TooLarge);
    }
    let mut bytes = Vec::with_capacity(KEYSTORE_LEN);
    file.take(KEYSTORE_LEN as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > KEYSTORE_LEN {
        return Err(WalletError::TooLarge);
    }
    Keystore::from_bytes(&bytes)
}

#[cfg(unix)]
fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
fn same_file(_a: &fs::Metadata, _b: &fs::Metadata) -> bool {
    true
}

#[cfg(unix)]
fn check_permissions(meta: &fs::Metadata) -> Result<(), WalletError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(WalletError::InsecurePermissions(mode));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_permissions(_meta: &fs::Metadata) -> Result<(), WalletError> {
    // No portable owner-only check. Windows ACLs are not inspected.
    Ok(())
}

fn write_atomic(path: &Path, bytes: &[u8], overwrite: Overwrite) -> Result<(), WalletError> {
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let name = path
        .file_name()
        .ok_or(WalletError::Io(std::io::ErrorKind::InvalidInput))?;

    let mut suffix = [0u8; 8];
    getrandom::fill(&mut suffix).map_err(|_| WalletError::Rng)?;
    let suffix: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(format!(".{suffix}.tmp"));
    let tmp = dir.join(tmp_name);

    let result = write_tmp_then_move(&tmp, path, bytes, overwrite);
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result?;
    sync_dir(&dir)
}

fn write_tmp_then_move(
    tmp: &Path,
    path: &Path,
    bytes: &[u8],
    overwrite: Overwrite,
) -> Result<(), WalletError> {
    let mut file = owner_only_create_new(tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    match overwrite {
        Overwrite::Replace => fs::rename(tmp, path)?,
        Overwrite::Refuse => {
            fs::hard_link(tmp, path).map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    WalletError::AlreadyExists
                } else {
                    WalletError::from(e)
                }
            })?;
            fs::remove_file(tmp)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn owner_only_create_new(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn owner_only_create_new(path: &Path) -> std::io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

/// Flush the directory entry, so the rename survives a crash.
#[cfg(unix)]
fn sync_dir(dir: &Path) -> Result<(), WalletError> {
    File::open(dir)?.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> Result<(), WalletError> {
    Ok(())
}
