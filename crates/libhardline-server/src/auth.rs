//! The authorized-keys file: the clients paired with this server.
//!
//! ```toml
//! # <the header the app chose>
//!
//! [[client]]
//! name = "s23"
//! key = "x25519:<public key, base64>"
//! paired = "2026-10-22T11:30:00-04:00"
//! protocols = ["companion"]       # the roles it was paired with
//! agents = ["claude", "codex"]    # any other keys are the app's own
//! ```
//!
//! In the API an entry's `protocols` are its [`AuthEntry::roles`]: free
//! text the app gives when it accepts a pairing. libhardline knows no
//! roles. Keys it does not know are kept in [`AuthEntry::extra`] and
//! written back as they were.
//!
//! Read the file again for every new connection, so editing it takes
//! effect without a restart. A file that cannot be read, does not parse,
//! repeats a name or a key, or is writable by group or others authorizes
//! nobody.

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};

use libhardline_proto::KEY_LEN;

/// The prefix of a key in the file.
pub const KEY_PREFIX: &str = "x25519:";

/// One paired client.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuthEntry {
    /// Its name, unique in the file.
    pub name: String,
    /// `x25519:<public key, base64>`, unique in the file.
    pub key: String,
    /// When it was paired, RFC 3339 in local time.
    pub paired: String,
    /// The roles it was paired with, as the app named them. Stored as
    /// `protocols`.
    #[serde(rename = "protocols", default)]
    pub roles: Vec<String>,
    /// The entry's other keys, the app's own (for example what the client
    /// may reach), read and written back unchanged.
    #[serde(flatten)]
    pub extra: toml::Table,
}

/// A key as the file writes it.
pub fn format_key(key: &[u8; KEY_LEN]) -> String {
    format!("{KEY_PREFIX}{}", STANDARD.encode(key))
}

impl AuthEntry {
    /// A new entry, paired now, with no other keys.
    pub fn new(name: &str, key: &[u8; KEY_LEN], roles: Vec<String>) -> Self {
        AuthEntry {
            name: name.to_string(),
            key: format_key(key),
            paired: now_rfc3339(),
            roles,
            extra: toml::Table::new(),
        }
    }

    /// The public key, or `None` if the entry's key is malformed.
    pub fn public_key(&self) -> Option<[u8; KEY_LEN]> {
        let b64 = self.key.trim().strip_prefix(KEY_PREFIX)?;
        STANDARD.decode(b64).ok()?.try_into().ok()
    }

    /// Whether `role` is among its roles, ignoring ASCII case.
    pub fn has_role(&self, role: &str) -> bool {
        self.roles.iter().any(|r| r.eq_ignore_ascii_case(role))
    }
}

/// The whole file.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AuthFile {
    /// The entries, in file order. Stored as `[[client]]`.
    #[serde(rename = "client", default)]
    pub clients: Vec<AuthEntry>,
}

impl AuthFile {
    /// Read `path`. A missing file is empty.
    pub fn load(path: &Path) -> Result<AuthFile, String> {
        let meta = match std::fs::metadata(path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(AuthFile::default()),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o022 != 0 {
            return Err(format!(
                "{} has mode {mode:04o}; it must not be writable by group or others (chmod 600 {})",
                path.display(),
                path.display()
            ));
        }
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Parse and check: unique names, unique well-formed keys.
    pub fn parse(text: &str) -> Result<AuthFile, String> {
        let file: AuthFile = toml::from_str(text).map_err(|e| e.to_string())?;
        let mut names = std::collections::HashSet::new();
        let mut keys = std::collections::HashSet::new();
        for entry in &file.clients {
            if !names.insert(entry.name.as_str()) {
                return Err(format!("the name '{}' is used twice", entry.name));
            }
            let key = entry
                .public_key()
                .ok_or_else(|| format!("'{}' has a malformed key", entry.name))?;
            if !keys.insert(key) {
                return Err(format!("the key of '{}' is used twice", entry.name));
            }
        }
        Ok(file)
    }

    /// The entry with this public key.
    pub fn find_key(&self, key: &[u8; KEY_LEN]) -> Option<&AuthEntry> {
        self.clients
            .iter()
            .find(|c| c.public_key().as_ref() == Some(key))
    }

    /// The entry with this name.
    pub fn find_name(&self, name: &str) -> Option<&AuthEntry> {
        self.clients.iter().find(|c| c.name == name)
    }
}

/// Why `add` refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddError {
    /// The name is in the file, and `replace` was not asked for.
    NameInUse(String),
    /// The key is already paired, under another name.
    KeyInUse(String),
    /// The file could not be read or written.
    File(String),
}

impl std::error::Error for AddError {}

impl std::fmt::Display for AddError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AddError::NameInUse(name) => write!(f, "the name '{name}' is already paired"),
            AddError::KeyInUse(name) => write!(f, "this key is already paired as '{name}'"),
            AddError::File(e) => f.write_str(e),
        }
    }
}

/// Add `entry` to the file at `path`, creating it (mode 0600, its
/// directory 0700) with `header` as its first lines when it is missing or
/// empty. `header` is comment lines, each starting with `#` and ending with
/// a newline.
///
/// A new name is appended, leaving the rest of the file as it is. With
/// `replace`, an entry of the same name is replaced: its key, `paired` and
/// roles are the new entry's, and its [`AuthEntry::extra`] keys are kept,
/// so re-pairing never widens what the app let a device do. The file is
/// then rewritten under `header` (other comments are not kept). Returns the
/// entry replaced.
pub fn add(
    path: &Path,
    header: &str,
    entry: AuthEntry,
    replace: bool,
) -> Result<Option<AuthEntry>, AddError> {
    let mut file = AuthFile::load(path).map_err(AddError::File)?;
    let key = entry
        .public_key()
        .ok_or_else(|| AddError::File("malformed key".to_string()))?;
    if let Some(other) = file.find_key(&key)
        && (other.name != entry.name || !replace)
    {
        return Err(AddError::KeyInUse(other.name.clone()));
    }
    let Some(index) = file.clients.iter().position(|c| c.name == entry.name) else {
        append(path, header, &entry).map_err(AddError::File)?;
        return Ok(None);
    };
    if !replace {
        return Err(AddError::NameInUse(entry.name));
    }
    let old = file.clients[index].clone();
    file.clients[index] = AuthEntry {
        extra: old.extra.clone(),
        ..entry
    };
    rewrite(path, header, &file).map_err(AddError::File)?;
    Ok(Some(old))
}

/// Remove the entry whose key is `key` from the file at `path`. The file
/// is rewritten under `header`, as by a replace in [`add`]. Returns the
/// entry removed, or `None` when no entry has the key (the file is then
/// left as it is).
pub fn remove(path: &Path, header: &str, key: &[u8; KEY_LEN]) -> Result<Option<AuthEntry>, String> {
    let mut file = AuthFile::load(path)?;
    let Some(index) = file
        .clients
        .iter()
        .position(|c| c.public_key().as_ref() == Some(key))
    else {
        return Ok(None);
    };
    let old = file.clients.remove(index);
    rewrite(path, header, &file)?;
    Ok(Some(old))
}

fn open_private(path: &Path, append: bool) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).mode(0o600);
    if append {
        options.append(true);
    } else {
        options.truncate(true);
    }
    options.open(path)
}

fn ensure_dir(path: &Path) -> Result<(), String> {
    if let Some(dir) = path.parent()
        && !dir.as_os_str().is_empty()
        && !dir.exists()
    {
        std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn entry_toml(entry: &AuthEntry) -> Result<String, String> {
    toml::to_string(&AuthFile {
        clients: vec![entry.clone()],
    })
    .map_err(|e| e.to_string())
}

fn append(path: &Path, header: &str, entry: &AuthEntry) -> Result<(), String> {
    ensure_dir(path)?;
    let existing = std::fs::read_to_string(path).unwrap_or_default();
    let mut text = String::new();
    if existing.is_empty() {
        text.push_str(header);
    }
    if !existing.is_empty() && !existing.ends_with("\n\n") {
        text.push_str(if existing.ends_with('\n') {
            "\n"
        } else {
            "\n\n"
        });
    } else if existing.is_empty() {
        text.push('\n');
    }
    text.push_str(&entry_toml(entry)?);
    let mut file = open_private(path, true).map_err(|e| format!("{}: {e}", path.display()))?;
    file.write_all(text.as_bytes())
        .map_err(|e| format!("write {}: {e}", path.display()))
}

fn rewrite(path: &Path, header: &str, file: &AuthFile) -> Result<(), String> {
    ensure_dir(path)?;
    let mut text = String::from(header);
    for entry in &file.clients {
        text.push('\n');
        text.push_str(&entry_toml(entry)?);
    }
    let tmp = path.with_extension("toml.tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut out = open_private(&tmp, false).map_err(|e| format!("{}: {e}", tmp.display()))?;
    out.write_all(text.as_bytes())
        .and_then(|_| out.sync_all())
        .map_err(|e| format!("write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("rename to {}: {e}", path.display()))
}

/// Now, as RFC 3339 in local time: `2026-10-22T11:30:00-04:00`.
pub fn now_rfc3339() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as libc::time_t)
        .unwrap_or(0);
    // SAFETY: localtime_r writes only into `tm`, which is a valid, owned
    // value; `now` is a valid time_t.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&now, &mut tm) }.is_null() {
        return format!("@{now}");
    }
    let offset = tm.tm_gmtoff / 60;
    let sign = if offset < 0 { '-' } else { '+' };
    let offset = offset.abs();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{sign}{:02}:{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec,
        offset / 60,
        offset % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str = "# Paired devices. Delete an entry to revoke it.\n";

    fn key(n: u8) -> [u8; KEY_LEN] {
        [n; KEY_LEN]
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn entries_append_and_names_are_unique() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auth.toml");
        assert_eq!(AuthFile::load(&path).unwrap(), AuthFile::default());

        add(
            &path,
            HEADER,
            AuthEntry::new("s23", &key(1), vec!["phone".into()]),
            false,
        )
        .unwrap();
        add(
            &path,
            HEADER,
            AuthEntry::new("t3", &key(2), vec!["tool".into()]),
            false,
        )
        .unwrap();
        assert_eq!(mode(&path), 0o600);
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .starts_with(&format!("{HEADER}\n[[client]]\n"))
        );

        let file = AuthFile::load(&path).unwrap();
        assert_eq!(file.clients.len(), 2);
        assert_eq!(file.find_key(&key(2)).unwrap().name, "t3");
        assert_eq!(file.find_name("s23").unwrap().public_key(), Some(key(1)));
        assert!(file.find_key(&key(9)).is_none());

        // The same name again is refused, and the file is unchanged.
        let before = std::fs::read_to_string(&path).unwrap();
        let err = add(&path, HEADER, AuthEntry::new("s23", &key(3), vec![]), false).unwrap_err();
        assert_eq!(err, AddError::NameInUse("s23".to_string()));
        // So is a key already paired under another name.
        let err = add(&path, HEADER, AuthEntry::new("new", &key(2), vec![]), false).unwrap_err();
        assert_eq!(err, AddError::KeyInUse("t3".to_string()));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
    }

    #[test]
    fn replace_swaps_the_key_and_keeps_the_app_s_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auth.toml");
        add(
            &path,
            HEADER,
            AuthEntry::new("s23", &key(1), vec!["phone".into()]),
            false,
        )
        .unwrap();
        // The owner narrows the entry by hand, with keys only the app knows.
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(
            &path,
            text.replace(
                "protocols = [\"phone\"]",
                "protocols = [\"phone\"]\nagents = [\"claude\"]\napprove = false",
            ),
        )
        .unwrap();
        add(
            &path,
            HEADER,
            AuthEntry::new("t3", &key(2), vec!["tool".into()]),
            false,
        )
        .unwrap();

        let old = add(
            &path,
            HEADER,
            AuthEntry::new("s23", &key(5), vec!["phone".into()]),
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(old.public_key(), Some(key(1)));
        let file = AuthFile::load(&path).unwrap();
        assert_eq!(file.clients.len(), 2);
        let s23 = file.find_name("s23").unwrap();
        assert_eq!(s23.public_key(), Some(key(5)));
        assert_eq!(
            s23.extra.get("agents"),
            Some(&toml::Value::Array(vec!["claude".into()]))
        );
        assert_eq!(s23.extra.get("approve"), Some(&toml::Value::Boolean(false)));
        assert!(file.find_key(&key(1)).is_none());
        assert_eq!(file.find_name("t3").unwrap().public_key(), Some(key(2)));
        assert_eq!(mode(&path), 0o600);

        // Replacing a name not in the file adds it.
        assert_eq!(
            add(&path, HEADER, AuthEntry::new("new", &key(6), vec![]), true).unwrap(),
            None
        );
        assert_eq!(AuthFile::load(&path).unwrap().clients.len(), 3);
    }

    #[test]
    fn remove_takes_out_one_entry_by_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auth.toml");
        for (name, n) in [("s23", 1), ("t3", 2)] {
            add(
                &path,
                HEADER,
                AuthEntry::new(name, &key(n), vec!["phone".into()]),
                false,
            )
            .unwrap();
        }
        let removed = remove(&path, HEADER, &key(1)).unwrap().unwrap();
        assert_eq!(removed.name, "s23");
        let file = AuthFile::load(&path).unwrap();
        assert_eq!(file.clients.len(), 1);
        assert!(file.find_key(&key(1)).is_none());
        assert_eq!(file.find_name("t3").unwrap().public_key(), Some(key(2)));
        assert_eq!(mode(&path), 0o600);

        // A key not in the file changes nothing.
        let before = std::fs::read_to_string(&path).unwrap();
        assert_eq!(remove(&path, HEADER, &key(9)).unwrap(), None);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
    }

    #[test]
    fn a_file_with_repeats_or_open_to_writes_authorizes_nobody() {
        let k1 = format_key(&key(1));
        let k2 = format_key(&key(2));
        let twice_name = format!(
            "[[client]]\nname = \"a\"\nkey = \"{k1}\"\npaired = \"x\"\n\n[[client]]\nname = \"a\"\nkey = \"{k2}\"\npaired = \"x\"\n"
        );
        assert!(AuthFile::parse(&twice_name).unwrap_err().contains("twice"));
        let twice_key = format!(
            "[[client]]\nname = \"a\"\nkey = \"{k1}\"\npaired = \"x\"\n\n[[client]]\nname = \"b\"\nkey = \"{k1}\"\npaired = \"x\"\n"
        );
        assert!(AuthFile::parse(&twice_key).unwrap_err().contains("twice"));
        let bad_key = "[[client]]\nname = \"a\"\nkey = \"rsa:nope\"\npaired = \"x\"\n";
        assert!(AuthFile::parse(bad_key).unwrap_err().contains("malformed"));

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auth.toml");
        add(&path, HEADER, AuthEntry::new("a", &key(1), vec![]), false).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o622)).unwrap();
        assert!(AuthFile::load(&path).unwrap_err().contains("writable"));
        // Readable by others is fine: it holds public keys only.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(AuthFile::load(&path).is_ok());
    }

    #[test]
    fn roles_are_free_text_matched_without_case() {
        let entry = AuthEntry::new("t3", &key(1), vec!["Tool".into()]);
        assert!(entry.has_role("tool"));
        assert!(!entry.has_role("phone"));
        // A missing `protocols` key is no roles.
        let k1 = format_key(&key(1));
        let file = AuthFile::parse(&format!(
            "[[client]]\nname = \"a\"\nkey = \"{k1}\"\npaired = \"x\"\n"
        ))
        .unwrap();
        assert!(file.clients[0].roles.is_empty());
        assert!(file.clients[0].extra.is_empty());
    }

    #[test]
    fn timestamps_are_rfc3339() {
        let t = now_rfc3339();
        assert_eq!(t.len(), 25, "{t}");
        assert_eq!(&t[10..11], "T");
        assert!(matches!(&t[19..20], "+" | "-"), "{t}");
    }
}
