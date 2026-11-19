//! libhardline's file-backed key vault and blob store, for desktops with no
//! platform key store. Unix only.
//!
//! [`FileVault`] and [`FileBlobStore`] share one directory in the layout
//! flankr's `FileKeyStore` wrote before libhardline existed, so a directory
//! written then is read unchanged:
//!
//! | Name | File |
//! | --- | --- |
//! | key `noise.static` | `key` |
//! | key `noise.static.<id>` (`<id>` of `[A-Za-z0-9_-]`) | `key.<id>` |
//! | blob `remotes` | `remotes.toml` |
//! | blob `server` (the record from before the remotes list) | `server.toml` |
//! | any other blob `<name>` | `<name>.blob` |
//!
//! A key file holds the 32-byte X25519 private key in standard base64 and a
//! newline. Every file is written with mode 0600 through a temporary file
//! renamed into place, in a directory created with mode 0700. A key file
//! that anyone but its owner has any permission on is refused.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use libhardline_core::vault::{BlobStore, KeyVault, NoiseKey, NoiseSecret, VaultError, check_name};
use zeroize::Zeroizing;

/// The name of the key kept in the file `key`; `<KEY_NAME>.<id>` is kept in
/// `key.<id>`.
pub const KEY_NAME: &str = "noise.static";

/// Keys in files under one directory (see the crate's table).
#[derive(Clone, Debug)]
pub struct FileVault {
    dir: PathBuf,
}

impl FileVault {
    /// The vault in `dir`, created on the first write.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Its directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The file of the key `name`: only [`KEY_NAME`] and
    /// `noise.static.<id>` are kept; any other name is
    /// [`VaultError::InvalidName`].
    pub fn key_path(&self, name: &str) -> Result<PathBuf, VaultError> {
        check_name(name)?;
        if name == KEY_NAME {
            return Ok(self.dir.join("key"));
        }
        match name
            .strip_prefix(KEY_NAME)
            .and_then(|s| s.strip_prefix('.'))
        {
            Some(id)
                if !id.is_empty()
                    && id
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')) =>
            {
                Ok(self.dir.join(format!("key.{id}")))
            }
            _ => Err(VaultError::InvalidName),
        }
    }

    /// The private key under `name`.
    fn read(&self, name: &str) -> Result<NoiseSecret, VaultError> {
        let path = self.key_path(name)?;
        let meta = match fs::metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == ErrorKind::NotFound => return Err(VaultError::NotFound),
            Err(e) => return Err(platform(&path, e)),
        };
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(VaultError::Platform(format!(
                "{} has mode {mode:04o}; only its owner may have access (chmod 600)",
                path.display()
            )));
        }
        let text = match fs::read_to_string(&path) {
            Ok(text) => Zeroizing::new(text),
            Err(e) if e.kind() == ErrorKind::NotFound => return Err(VaultError::NotFound),
            Err(e) => return Err(platform(&path, e)),
        };
        let bytes =
            Zeroizing::new(STANDARD.decode(text.trim()).map_err(|e| {
                VaultError::Corrupt(format!("{} is not base64: {e}", path.display()))
            })?);
        NoiseSecret::from_slice(&bytes)
            .map_err(|e| VaultError::Corrupt(format!("{}: {e}", path.display())))
    }
}

impl KeyVault for FileVault {
    fn generate(&self, name: &str) -> Result<[u8; 32], VaultError> {
        let path = self.key_path(name)?;
        let key = NoiseSecret::generate()?;
        let mut text = Zeroizing::new(STANDARD.encode(key.expose_bytes()));
        text.push('\n');
        write_private(&self.dir, &path, text.as_bytes())?;
        Ok(key.public())
    }

    fn public(&self, name: &str) -> Result<[u8; 32], VaultError> {
        Ok(self.read(name)?.public())
    }

    fn with_secret(&self, name: &str, f: &mut dyn FnMut(&dyn NoiseKey)) -> Result<(), VaultError> {
        let key = self.read(name)?;
        f(&key);
        Ok(())
    }

    fn delete(&self, name: &str) -> Result<bool, VaultError> {
        remove(&self.key_path(name)?)
    }
}

/// Blobs in files under one directory (see the crate's table); usually the
/// same directory as the [`FileVault`].
#[derive(Clone, Debug)]
pub struct FileBlobStore {
    dir: PathBuf,
}

impl FileBlobStore {
    /// The store in `dir`, created on the first write.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Its directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The file of the blob `name`.
    pub fn blob_path(&self, name: &str) -> Result<PathBuf, VaultError> {
        check_name(name)?;
        Ok(self.dir.join(match name {
            "remotes" => "remotes.toml".to_string(),
            "server" => "server.toml".to_string(),
            _ => format!("{name}.blob"),
        }))
    }
}

impl BlobStore for FileBlobStore {
    fn get(&self, name: &str) -> Result<Option<Vec<u8>>, VaultError> {
        let path = self.blob_path(name)?;
        match fs::read(&path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(platform(&path, e)),
        }
    }

    fn put(&self, name: &str, bytes: &[u8]) -> Result<(), VaultError> {
        write_private(&self.dir, &self.blob_path(name)?, bytes)
    }

    fn delete(&self, name: &str) -> Result<bool, VaultError> {
        remove(&self.blob_path(name)?)
    }
}

fn platform(path: &Path, e: std::io::Error) -> VaultError {
    VaultError::Platform(format!("{}: {e}", path.display()))
}

/// Writes `contents` to `path` with mode 0600, through a temporary file
/// renamed into place, creating `dir` with mode 0700.
fn write_private(dir: &Path, path: &Path, contents: &[u8]) -> Result<(), VaultError> {
    fs::create_dir_all(dir).map_err(|e| platform(dir, e))?;
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let write = || -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(contents)?;
        file.sync_all()?;
        fs::rename(&tmp, path)
    };
    write().map_err(|e| platform(path, e))
}

/// Deletes a file; `false` if it did not exist.
fn remove(path: &Path) -> Result<bool, VaultError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(platform(path, e)),
    }
}
