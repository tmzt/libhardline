//! The list of paired remotes, and [`RemotesStore`], which keeps it and
//! each remote's static key in a [`KeyVault`] and a [`BlobStore`].
//!
//! A **remote** is one paired server, identified by its link static public
//! key; its [`RemoteId`] is the first 8 bytes of BLAKE2s-256 over that key.
//! The client keeps one [`ServerRecord`] per remote in a [`Remotes`] list,
//! written whole as the `remotes` blob, and a separate Noise static key per
//! remote, named by the record's `key_name`: [`LEGACY_KEY_NAME`] for the
//! pairing made before the list, [`RemoteId::key_name`]
//! (`noise.static.<id>`) for every other.
//!
//! The `remotes` blob's TOML is byte for byte what flankr's companion wrote
//! before this crate, so a list stored by it is read unchanged; so is its
//! `server` blob, the single record of before the list, which
//! [`RemotesStore::remotes`] migrates.

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use libhardline_proto::{REMOTE_ID_LEN, fingerprint, fingerprint_words_text};
use serde::{Deserialize, Serialize};

use crate::vault::{BlobStore, KeyVault, VaultError};

/// The key name of the one static key a client had before the list: the
/// pairing migrated from the `server` record keeps it.
pub const LEGACY_KEY_NAME: &str = "noise.static";

/// The most remotes a client keeps.
pub const MAX_REMOTES: usize = 8;

/// The blob holding the list, [`encode_remotes`]'s TOML.
pub const REMOTES_BLOB: &str = "remotes";

/// The blob holding the single record of before the list
/// ([`decode_legacy_server`]); migrated into [`REMOTES_BLOB`] and deleted.
pub const SERVER_BLOB: &str = "server";

/// A remote's id: the first 8 bytes of BLAKE2s-256 over its link static
/// public key ([`libhardline_proto::fingerprint`]). Displayed as 16
/// lower-case hex digits; it names the remote's key in the vault, and is
/// never shown whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RemoteId(pub [u8; REMOTE_ID_LEN]);

impl RemoteId {
    /// The id of the remote whose static public key is `public_key`.
    pub fn of(public_key: &[u8; 32]) -> Self {
        let digest = fingerprint(public_key);
        let mut id = [0u8; REMOTE_ID_LEN];
        id.copy_from_slice(&digest[..REMOTE_ID_LEN]);
        RemoteId(id)
    }

    /// The short fingerprint: the first 8 hex digits in two groups,
    /// `3f9a 12c4` (as [`libhardline_proto::fingerprint_text`]).
    pub fn fingerprint(&self) -> String {
        let digits = self.to_string();
        format!("{} {}", &digits[..4], &digits[4..8])
    }

    /// The vault name of a new remote's client key, `noise.static.<id>`.
    pub fn key_name(&self) -> String {
        format!("{LEGACY_KEY_NAME}.{self}")
    }
}

impl fmt::Display for RemoteId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl FromStr for RemoteId {
    type Err = String;

    /// 16 lower-case hex digits.
    fn from_str(text: &str) -> Result<Self, String> {
        let bad = || format!("'{text}' is not a remote id (16 lower-case hex digits)");
        if text.len() != REMOTE_ID_LEN * 2
            || !text.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(bad());
        }
        let mut id = [0u8; REMOTE_ID_LEN];
        for (i, b) in id.iter_mut().enumerate() {
            *b = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).map_err(|_| bad())?;
        }
        Ok(RemoteId(id))
    }
}

/// A paired remote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerRecord {
    /// Its name: the host's first DNS label, not unique.
    pub name: String,
    /// The server's link static public key.
    pub public_key: [u8; 32],
    /// Where to reach it, `host:port`, in order of preference.
    pub addresses: Vec<String>,
    /// The app's session id on it, kept as given.
    pub session_id: Option<String>,
    /// [`RemoteId::of`] its `public_key`.
    pub id: RemoteId,
    /// When it was paired, Unix seconds; `None` for the pairing migrated
    /// from before the list.
    pub paired_at: Option<u64>,
    /// The vault name of this remote's client key.
    pub key_name: String,
    /// Reserved, base64; this crate never sets it, and keeps it as read.
    pub signing_key: Option<String>,
    /// The owner's name for it; `None`: the default
    /// ([`Remotes::display_names`]). Kept as [`nickname`] makes it.
    pub nickname: Option<String>,
}

impl ServerRecord {
    /// A new remote's record: its id from `public_key`, its key named
    /// [`RemoteId::key_name`], no session and no pairing time.
    pub fn new(name: impl Into<String>, public_key: [u8; 32], addresses: Vec<String>) -> Self {
        let id = RemoteId::of(&public_key);
        ServerRecord {
            name: name.into(),
            public_key,
            addresses,
            session_id: None,
            id,
            paired_at: None,
            key_name: id.key_name(),
            signing_key: None,
            nickname: None,
        }
    }

    /// Its first address, `host:port`, or "" with none.
    pub fn host(&self) -> &str {
        self.addresses.first().map_or("", String::as_str)
    }

    /// The name shown when it has no nickname and no other listed remote
    /// shows the same: [`base_hostname`] of its first address, or its
    /// `name` with no address.
    fn default_name(&self) -> String {
        match self.addresses.first() {
            Some(address) => base_hostname(address),
            None => self.name.clone(),
        }
    }
}

/// The longest nickname kept, in characters.
pub const NICKNAME_MAX: usize = 40;

/// A nickname as it is kept: control characters dropped, trimmed, and cut
/// to [`NICKNAME_MAX`] characters; empty is `None` (the default).
pub fn nickname(text: Option<&str>) -> Option<String> {
    let cleaned: String = text?.chars().filter(|c| !c.is_control()).collect();
    let cut: String = cleaned.trim().chars().take(NICKNAME_MAX).collect();
    let cut = cut.trim_end();
    (!cut.is_empty()).then(|| cut.to_string())
}

/// `host:port` split at the port: the host (an IPv6 address keeps its
/// brackets) and the port, if there is one.
fn split_port(address: &str) -> (&str, Option<&str>) {
    match address.rsplit_once(':') {
        Some((host, port))
            if !port.is_empty()
                && port.bytes().all(|b| b.is_ascii_digit())
                && (!host.contains(':') || host.ends_with(']')) =>
        {
            (host, Some(port))
        }
        _ => (address, None),
    }
}

/// The base hostname of `host:port`: the host's first DNS label, `m4` for
/// `m4.tail1a2b3c.ts.net:7347`; an IP address whole, `127.0.0.1`.
pub fn base_hostname(address: &str) -> String {
    let (host, _) = split_port(address.trim());
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare.parse::<std::net::IpAddr>().is_ok() {
        return host.to_string();
    }
    host.split('.').next().unwrap_or(host).to_string()
}

/// BLAKE2s-256 of `public_key`, the whole fingerprint, as 64 lower-case
/// hex digits.
pub fn fingerprint_hex(public_key: &[u8; 32]) -> String {
    fingerprint(public_key)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The paired remotes, in pairing order (oldest first), and the one
/// connected to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Remotes {
    /// The remote connected to; `None`: none.
    pub active: Option<RemoteId>,
    /// The records, oldest first.
    pub list: Vec<ServerRecord>,
}

impl Remotes {
    /// The record of `id`.
    pub fn get(&self, id: RemoteId) -> Option<&ServerRecord> {
        self.list.iter().find(|r| r.id == id)
    }

    /// The record of `id`, to change.
    pub fn get_mut(&mut self, id: RemoteId) -> Option<&mut ServerRecord> {
        self.list.iter_mut().find(|r| r.id == id)
    }

    /// The active remote's record.
    pub fn active_record(&self) -> Option<&ServerRecord> {
        self.active.and_then(|id| self.get(id))
    }

    /// Sets `id`'s nickname, as [`nickname`] keeps it. Whether it changed.
    pub fn set_nickname(&mut self, id: RemoteId, text: Option<&str>) -> bool {
        let kept = nickname(text);
        match self.get_mut(id) {
            Some(r) if r.nickname != kept => {
                r.nickname = kept;
                true
            }
            _ => false,
        }
    }

    /// The name each listed remote shows, in list order: its nickname if
    /// it has one; otherwise its base hostname, with `:port` added only
    /// when two or more listed remotes would otherwise show the same; and
    /// when two defaults are still the same with it (the same host and
    /// port: two servers reached through different networks), each adds a
    /// space and the first group of its fingerprint, `m4:7347 3f9a`.
    pub fn display_names(&self) -> Vec<String> {
        let plain: Vec<String> = self
            .list
            .iter()
            .map(|r| r.nickname.clone().unwrap_or_else(|| r.default_name()))
            .collect();
        let ported: Vec<String> = self
            .list
            .iter()
            .zip(&plain)
            .map(|(r, name)| {
                let clash = plain.iter().filter(|n| *n == name).count() > 1;
                match (&r.nickname, clash, split_port(r.host()).1) {
                    (None, true, Some(port)) => format!("{name}:{port}"),
                    _ => name.clone(),
                }
            })
            .collect();
        self.list
            .iter()
            .zip(&ported)
            .map(|(r, name)| {
                let same = self
                    .list
                    .iter()
                    .zip(&ported)
                    .filter(|(o, n)| o.nickname.is_none() && *n == name)
                    .count();
                if r.nickname.is_none() && same > 1 {
                    let print = r.id.fingerprint();
                    let group = print.split(' ').next().unwrap_or_default();
                    format!("{name} {group}")
                } else {
                    name.clone()
                }
            })
            .collect()
    }

    /// The most recently paired remote, by `paired_at` and then list
    /// order, leaving out `except` (the next active remote).
    pub fn most_recent(&self, except: &[RemoteId]) -> Option<RemoteId> {
        self.list
            .iter()
            .enumerate()
            .filter(|(_, r)| !except.contains(&r.id))
            .max_by_key(|(i, r)| (r.paired_at.unwrap_or(0), *i))
            .map(|(_, r)| r.id)
    }
}

/// One row of a list of remotes, as an app shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteInfo {
    /// The remote's id.
    pub id: RemoteId,
    /// Its record's `name`.
    pub name: String,
    /// Its first address, `host:port`.
    pub host: String,
    /// `3f9a 12c4`.
    pub fingerprint: String,
    /// Unix seconds; `None`: paired before the list.
    pub paired_at: Option<u64>,
    /// The remote in use.
    pub active: bool,
    /// Whether its link is up, as the caller says.
    pub online: bool,
    /// The whole fingerprint, BLAKE2s-256 of the server's key, as 64
    /// lower-case hex digits ([`fingerprint_hex`]).
    pub fingerprint_hex: String,
    /// The server's fingerprint as six words
    /// ([`libhardline_proto::fingerprint_words_text`]).
    pub fingerprint_words: String,
    /// The owner's nickname for it; `None`: the default.
    pub nickname: Option<String>,
    /// The name shown ([`Remotes::display_names`]).
    pub display_name: String,
}

impl Remotes {
    /// The rows, in pairing order; `online` says whether the active
    /// remote's connection is up.
    pub fn info(&self, online: bool) -> Vec<RemoteInfo> {
        let active = self.active;
        self.info_with(|id| online && active == Some(id))
    }

    /// The rows, each remote's `online` from `online(id)`.
    pub fn info_with(&self, online: impl Fn(RemoteId) -> bool) -> Vec<RemoteInfo> {
        self.list
            .iter()
            .zip(self.display_names())
            .map(|(r, display_name)| {
                let active = self.active == Some(r.id);
                RemoteInfo {
                    id: r.id,
                    name: r.name.clone(),
                    host: r.host().to_string(),
                    fingerprint: r.id.fingerprint(),
                    paired_at: r.paired_at,
                    active,
                    online: online(r.id),
                    fingerprint_hex: fingerprint_hex(&r.public_key),
                    fingerprint_words: fingerprint_words_text(&r.public_key),
                    nickname: r.nickname.clone(),
                    display_name,
                }
            })
            .collect()
    }
}

/// The `remotes` blob's layout (`remotes.toml`).
#[derive(Serialize, Deserialize)]
struct RemotesFile {
    version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    active: Option<String>,
    #[serde(default, rename = "remote")]
    remotes: Vec<RemoteFile>,
}

#[derive(Serialize, Deserialize)]
struct RemoteFile {
    id: String,
    name: String,
    public_key: String,
    #[serde(default)]
    addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    paired_at: Option<u64>,
    key_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signing_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    nickname: Option<String>,
}

/// The layout version of the `remotes` blob.
const REMOTES_VERSION: u32 = 1;

/// The `remotes` blob, as TOML.
pub fn encode_remotes(remotes: &Remotes) -> Result<String, String> {
    let file = RemotesFile {
        version: REMOTES_VERSION,
        active: remotes.active.map(|id| id.to_string()),
        remotes: remotes
            .list
            .iter()
            .map(|r| RemoteFile {
                id: r.id.to_string(),
                name: r.name.clone(),
                public_key: STANDARD.encode(r.public_key),
                addresses: r.addresses.clone(),
                session_id: r.session_id.clone(),
                paired_at: r.paired_at,
                key_name: r.key_name.clone(),
                signing_key: r.signing_key.clone(),
                nickname: r.nickname.clone(),
            })
            .collect(),
    };
    toml::to_string(&file).map_err(|e| format!("the remotes list: {e}"))
}

/// Reads the `remotes` blob. A record whose `id` is not its key's is
/// refused, as is an `active` naming no record.
pub fn decode_remotes(text: &str) -> Result<Remotes, String> {
    let file: RemotesFile = toml::from_str(text).map_err(|e| format!("the remotes list: {e}"))?;
    if file.version != REMOTES_VERSION {
        return Err(format!(
            "the remotes list is version {}, not {REMOTES_VERSION}",
            file.version
        ));
    }
    let mut list = Vec::with_capacity(file.remotes.len());
    for r in file.remotes {
        let public_key = decode_key(&r.public_key, "a remote's public key")?;
        let id: RemoteId = r.id.parse()?;
        if id != RemoteId::of(&public_key) {
            return Err(format!("the remote {id}'s id is not its key's"));
        }
        list.push(ServerRecord {
            name: r.name,
            public_key,
            addresses: r.addresses,
            session_id: r.session_id,
            id,
            paired_at: r.paired_at,
            key_name: r.key_name,
            signing_key: r.signing_key,
            nickname: nickname(r.nickname.as_deref()),
        });
    }
    let active = file.active.map(|a| a.parse::<RemoteId>()).transpose()?;
    if let Some(id) = active
        && !list.iter().any(|r| r.id == id)
    {
        return Err(format!("the active remote {id} is not in the list"));
    }
    Ok(Remotes { active, list })
}

/// The single server record of before the list (`server.toml`, the
/// `server` blob): the public key in base64.
#[derive(Serialize, Deserialize)]
struct ServerFile {
    name: String,
    public_key: String,
    #[serde(default)]
    addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session_id: Option<String>,
}

/// Reads the single server record of before the list (the `server` blob)
/// as the remote it migrates to: its key [`LEGACY_KEY_NAME`], no pairing
/// time.
pub fn decode_legacy_server(text: &str) -> Result<ServerRecord, String> {
    let file: ServerFile = toml::from_str(text).map_err(|e| format!("the server record: {e}"))?;
    let public_key = decode_key(&file.public_key, "the server's public key")?;
    let mut record = ServerRecord::new(file.name, public_key, file.addresses);
    record.session_id = file.session_id;
    record.key_name = LEGACY_KEY_NAME.to_string();
    Ok(record)
}

/// The list a store migrates to when it has no `remotes` blob yet: the
/// old record, if there was one, as the one remote and the active one;
/// otherwise empty. The caller writes it, then deletes the old record;
/// with none, it deletes the [`LEGACY_KEY_NAME`] key.
pub fn migrated(server: Option<ServerRecord>) -> Remotes {
    match server {
        Some(record) => {
            log::info!(
                "keys: moved the paired server {} ({}) into the remotes list",
                record.name,
                record.id.fingerprint()
            );
            Remotes {
                active: Some(record.id),
                list: vec![record],
            }
        }
        None => Remotes::default(),
    }
}

fn decode_key(text: &str, what: &str) -> Result<[u8; 32], String> {
    let bytes = STANDARD
        .decode(text.trim())
        .map_err(|e| format!("{what} is not base64: {e}"))?;
    bytes
        .try_into()
        .map_err(|b: Vec<u8>| format!("{what} is {} bytes, not 32", b.len()))
}

/// The remotes list and each remote's static key, kept in a [`KeyVault`]
/// and a [`BlobStore`]: the list as the [`REMOTES_BLOB`] blob, each key
/// under its record's `key_name`.
///
/// Both are held as `Arc<dyn …>` rather than as type parameters, so the
/// store is one plain type an app can keep, and the vault can be handed on
/// as it is ([`RemotesStore::vault`]) to whatever lends the key to a
/// handshake. Keys are never read here: [`static_key`](Self::static_key)
/// and [`generate`](Self::generate) give the vault name's public key, and
/// the link side wraps the vault, the name and the public key in its
/// static-key type, whose Diffie-Hellman goes through the vault.
///
/// Errors reading or writing the list are text, as they are shown or
/// logged; errors from the vault's keys are its [`VaultError`].
#[derive(Clone)]
pub struct RemotesStore {
    vault: Arc<dyn KeyVault>,
    blobs: Arc<dyn BlobStore>,
}

impl fmt::Debug for RemotesStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemotesStore").finish_non_exhaustive()
    }
}

impl RemotesStore {
    /// A store over `vault` (the keys) and `blobs` (the list), which may
    /// be the same object.
    pub fn new(vault: Arc<dyn KeyVault>, blobs: Arc<dyn BlobStore>) -> Self {
        RemotesStore { vault, blobs }
    }

    /// The vault the keys are in, to lend a key to a handshake.
    pub fn vault(&self) -> &Arc<dyn KeyVault> {
        &self.vault
    }

    /// The blob store the list is in.
    pub fn blobs(&self) -> &Arc<dyn BlobStore> {
        &self.blobs
    }

    /// The paired remotes. On a store with no [`REMOTES_BLOB`] yet, the
    /// [`SERVER_BLOB`] record of before the list is migrated into it: the
    /// list is written first, and the `server` blob deleted only after; with
    /// no `server` blob, the [`LEGACY_KEY_NAME`] key (a pairing never
    /// stored) is deleted. A migration that stopped between its writes is
    /// finished on the next call.
    pub fn remotes(&self) -> Result<Remotes, String> {
        if let Some(bytes) = self.blobs.get(REMOTES_BLOB).map_err(|e| e.to_string())? {
            let text = std::str::from_utf8(&bytes).map_err(|e| format!("the remotes blob: {e}"))?;
            let remotes = decode_remotes(text)?;
            // A migration that stopped between its two writes.
            self.blobs
                .delete(SERVER_BLOB)
                .map_err(|e| format!("the server blob: {e}"))?;
            return Ok(remotes);
        }
        let server = match self.blobs.get(SERVER_BLOB).map_err(|e| e.to_string())? {
            Some(bytes) => Some(decode_server(&bytes)?),
            None => None,
        };
        let had_server = server.is_some();
        let remotes = migrated(server);
        // The new list first; the old record only once it is written.
        self.save_remotes(&remotes)?;
        if had_server {
            self.blobs
                .delete(SERVER_BLOB)
                .map_err(|e| format!("the server blob: {e}"))?;
        } else {
            // A key with no server: a pairing never stored.
            self.remove_key(LEGACY_KEY_NAME)
                .map_err(|e| format!("the static key: {e}"))?;
        }
        Ok(remotes)
    }

    /// Writes the whole list.
    pub fn save_remotes(&self, remotes: &Remotes) -> Result<(), String> {
        let text = encode_remotes(remotes)?;
        self.blobs
            .put(REMOTES_BLOB, text.as_bytes())
            .map_err(|e| e.to_string())
    }

    /// The public key of the static key named `key_name`, or `None` if
    /// there is none. Any other error is the vault's, for the caller to
    /// decide on (a key that cannot be read may mean pairing again).
    pub fn static_key(&self, key_name: &str) -> Result<Option<[u8; 32]>, VaultError> {
        match self.vault.public(key_name) {
            Ok(public) => Ok(Some(public)),
            Err(VaultError::NotFound) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Makes and stores a new static key named `key_name` (for a new
    /// remote, [`RemoteId::key_name`]), replacing any there was; returns
    /// its public key.
    pub fn generate(&self, key_name: &str) -> Result<[u8; 32], VaultError> {
        self.vault.generate(key_name)
    }

    /// Deletes the static key named `key_name`. Nothing stored is not an
    /// error.
    pub fn remove_key(&self, key_name: &str) -> Result<(), VaultError> {
        self.vault.delete(key_name).map(|_| ())
    }
}

/// The `server` blob: [`decode_legacy_server`]'s TOML, in UTF-8.
fn decode_server(bytes: &[u8]) -> Result<ServerRecord, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| format!("the server blob: {e}"))?;
    decode_legacy_server(text).map_err(|e| format!("the server blob: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{MemoryVault, NoiseKey, with_key};
    use libhardline_proto::{fingerprint_text, remote_id};

    /// A store over one [`MemoryVault`], which it also returns.
    fn store() -> (Arc<MemoryVault>, RemotesStore) {
        let vault = Arc::new(MemoryVault::new());
        let keys = RemotesStore::new(vault.clone(), vault.clone());
        (vault, keys)
    }

    fn record(n: u8, paired_at: Option<u64>) -> ServerRecord {
        let mut r = ServerRecord::new(
            format!("m{n}"),
            [n; 32],
            vec![format!("m{n}.tail.ts.net:7347"), "127.0.0.1:7347".into()],
        );
        r.paired_at = paired_at;
        r
    }

    /// The layout of before the list: the `server` blob and the legacy
    /// key, as the old store wrote them. Returns the key's public half.
    fn legacy(vault: &MemoryVault, server: &[u8; 32]) -> [u8; 32] {
        let public = KeyVault::generate(vault, LEGACY_KEY_NAME).unwrap();
        let toml = format!(
            "name = \"m4\"\npublic_key = \"{}\"\naddresses = [\"m4.tail.ts.net:7347\"]\nsession_id = \"companion:s23\"\n",
            STANDARD.encode(server)
        );
        vault.put(SERVER_BLOB, toml.as_bytes()).unwrap();
        public
    }

    fn blob(vault: &MemoryVault, name: &str) -> Option<String> {
        vault
            .get(name)
            .unwrap()
            .map(|b| String::from_utf8(b).unwrap())
    }

    #[test]
    fn ids_and_fingerprints_follow_the_proto_crate() {
        let key = [0u8; 32];
        let id = RemoteId::of(&key);
        assert_eq!(id.to_string(), remote_id(&key));
        assert_eq!(id.to_string(), "320b5ea99e653bc2");
        assert_eq!(id.fingerprint(), fingerprint_text(&key));
        assert_eq!(id.key_name(), "noise.static.320b5ea99e653bc2");
        assert_eq!("320b5ea99e653bc2".parse::<RemoteId>(), Ok(id));
        assert!("320B5EA99E653BC2".parse::<RemoteId>().is_err());
        assert!("320b5e".parse::<RemoteId>().is_err());
    }

    #[test]
    fn an_empty_store_reads_as_an_empty_list() {
        let (vault, keys) = store();
        assert_eq!(keys.remotes().unwrap(), Remotes::default());
        assert_eq!(keys.static_key(LEGACY_KEY_NAME).unwrap(), None);
        // And says so again, from the list it wrote.
        assert!(blob(&vault, REMOTES_BLOB).is_some());
        assert_eq!(keys.remotes().unwrap(), Remotes::default());
    }

    #[test]
    fn a_list_of_three_round_trips_with_active() {
        let (vault, keys) = store();
        let mut first = record(1, None);
        first.key_name = LEGACY_KEY_NAME.into();
        first.session_id = Some("companion:s23".into());
        let mut third = record(3, Some(1_793_212_400));
        third.signing_key = Some("c2lnbmluZw==".into());
        let remotes = Remotes {
            active: Some(record(2, None).id),
            list: vec![first, record(2, Some(1_793_212_345)), third],
        };
        keys.save_remotes(&remotes).unwrap();
        assert_eq!(keys.remotes().unwrap(), remotes);
        let text = blob(&vault, REMOTES_BLOB).unwrap();
        assert!(text.starts_with("version = 1\n"), "{text}");
        assert!(text.contains("[[remote]]"), "{text}");
    }

    /// `remotes.toml` as flankr's `FileKeyStore` wrote it, shared with
    /// libhardline-files' tests.
    const FIXTURE: &str =
        include_str!("../../libhardline-files/tests/fixtures/filekeystore/remotes.toml");

    #[test]
    fn a_list_written_before_the_split_round_trips_byte_for_byte() {
        let remotes = decode_remotes(FIXTURE).unwrap();
        assert_eq!(remotes.list.len(), 1);
        let r = &remotes.list[0];
        assert_eq!(r.public_key, [0x11; 32]);
        assert_eq!(remotes.active, Some(r.id));
        assert_eq!(r.key_name, r.id.key_name());
        assert_eq!(encode_remotes(&remotes).unwrap(), FIXTURE);
        // Through the store too.
        let (vault, keys) = store();
        vault.put(REMOTES_BLOB, FIXTURE.as_bytes()).unwrap();
        let read = keys.remotes().unwrap();
        keys.save_remotes(&read).unwrap();
        assert_eq!(blob(&vault, REMOTES_BLOB).as_deref(), Some(FIXTURE));
    }

    #[test]
    fn a_bad_list_is_refused() {
        let mut r = record(1, None);
        r.id = record(2, None).id;
        let text = encode_remotes(&Remotes {
            active: None,
            list: vec![r],
        })
        .unwrap();
        assert!(decode_remotes(&text).unwrap_err().contains("not its key's"));
        let text = encode_remotes(&Remotes {
            active: Some(record(2, None).id),
            list: vec![record(1, None)],
        })
        .unwrap();
        assert!(
            decode_remotes(&text)
                .unwrap_err()
                .contains("not in the list")
        );
        let (vault, keys) = store();
        vault.put(REMOTES_BLOB, b"version = 2\n").unwrap();
        assert!(keys.remotes().unwrap_err().contains("version 2"));
        vault.put(REMOTES_BLOB, &[0xff, 0xfe]).unwrap();
        assert!(keys.remotes().unwrap_err().contains("the remotes blob"));
    }

    #[test]
    fn the_pairing_of_before_migrates_to_one_active_remote() {
        let (vault, keys) = store();
        let server = [9u8; 32];
        let phone = legacy(&vault, &server);
        let remotes = keys.remotes().unwrap();
        let id = RemoteId::of(&server);
        assert_eq!(remotes.active, Some(id));
        assert_eq!(remotes.list.len(), 1);
        let r = &remotes.list[0];
        assert_eq!(r.public_key, server);
        assert_eq!(r.name, "m4");
        assert_eq!(r.addresses, ["m4.tail.ts.net:7347"]);
        assert_eq!(r.session_id.as_deref(), Some("companion:s23"));
        assert_eq!(r.paired_at, None);
        assert_eq!(r.key_name, LEGACY_KEY_NAME);
        // The old key is kept, under its old name.
        assert_eq!(keys.static_key(&r.key_name).unwrap(), Some(phone));
        assert_eq!(blob(&vault, SERVER_BLOB), None, "the server blob is gone");
        assert_eq!(keys.remotes().unwrap(), remotes);
    }

    #[test]
    fn both_blobs_read_the_list_and_delete_the_old_record() {
        // A migration that stopped between its writes: the list is
        // written, the `server` blob is still there.
        let (vault, keys) = store();
        let remotes = Remotes {
            active: Some(record(1, None).id),
            list: vec![record(1, None), record(2, Some(5))],
        };
        keys.save_remotes(&remotes).unwrap();
        legacy(&vault, &[9u8; 32]);
        assert_eq!(keys.remotes().unwrap(), remotes);
        assert_eq!(blob(&vault, SERVER_BLOB), None);
        // The key of the pairing in the list is not touched.
        assert!(keys.static_key(LEGACY_KEY_NAME).unwrap().is_some());
    }

    /// A blob store whose `delete` of the `server` blob fails once, as a
    /// migration stopped between its two writes.
    struct FailOnce {
        inner: MemoryVault,
        failed: std::sync::Mutex<bool>,
    }

    impl BlobStore for FailOnce {
        fn get(&self, name: &str) -> Result<Option<Vec<u8>>, VaultError> {
            self.inner.get(name)
        }
        fn put(&self, name: &str, bytes: &[u8]) -> Result<(), VaultError> {
            self.inner.put(name, bytes)
        }
        fn delete(&self, name: &str) -> Result<bool, VaultError> {
            let mut failed = self.failed.lock().unwrap();
            if name == SERVER_BLOB && !*failed {
                *failed = true;
                return Err(VaultError::Platform("stopped".into()));
            }
            BlobStore::delete(&self.inner, name)
        }
    }

    #[test]
    fn a_migration_stopped_between_its_writes_is_finished_on_the_next_read() {
        let keys_vault = Arc::new(MemoryVault::new());
        let blobs = Arc::new(FailOnce {
            inner: MemoryVault::new(),
            failed: Default::default(),
        });
        let keys = RemotesStore::new(keys_vault.clone(), blobs.clone());
        legacy(&blobs.inner, &[9u8; 32]);
        assert!(keys.remotes().is_err(), "stopped after writing the list");
        assert!(blob(&blobs.inner, REMOTES_BLOB).is_some(), "written first");
        assert!(blob(&blobs.inner, SERVER_BLOB).is_some());
        let remotes = keys.remotes().unwrap();
        assert_eq!(remotes.active, Some(RemoteId::of(&[9u8; 32])));
        assert_eq!(blob(&blobs.inner, SERVER_BLOB), None);
    }

    #[test]
    fn a_key_with_no_server_is_deleted_at_migration() {
        let (_vault, keys) = store();
        keys.generate(LEGACY_KEY_NAME).unwrap();
        assert_eq!(keys.remotes().unwrap(), Remotes::default());
        assert_eq!(keys.static_key(LEGACY_KEY_NAME).unwrap(), None);
    }

    #[test]
    fn a_bad_server_blob_is_refused() {
        let text = b"name = \"m4\"\npublic_key = \"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=\"\naddresses = [\"m4.tail.ts.net:7347\"]\nsession_id = \"companion:phone\"\n";
        let record = decode_server(text).unwrap();
        assert_eq!(record.name, "m4");
        assert_eq!(record.public_key, [7u8; 32]);
        assert_eq!(record.key_name, LEGACY_KEY_NAME);
        assert!(decode_server(b"name = \"m4\"\npublic_key = \"AAAA\"\n").is_err());
        let (vault, keys) = store();
        vault
            .put(SERVER_BLOB, b"name = \"m4\"\npublic_key = \"AAAA\"\n")
            .unwrap();
        assert!(keys.remotes().unwrap_err().contains("the server blob"));
        assert!(blob(&vault, SERVER_BLOB).is_some(), "kept as it was");
    }

    #[test]
    fn each_remote_has_its_own_key() {
        let (vault, keys) = store();
        let a = record(1, None);
        let b = record(2, None);
        let ka = keys.generate(&a.key_name).unwrap();
        let kb = keys.generate(&b.key_name).unwrap();
        assert_ne!(ka, kb);
        assert_eq!(
            with_key(&*vault, &a.key_name, |k: &dyn NoiseKey| k.public()).unwrap(),
            ka
        );
        keys.remove_key(&a.key_name).unwrap();
        assert_eq!(keys.static_key(&a.key_name).unwrap(), None);
        assert_eq!(keys.static_key(&b.key_name).unwrap(), Some(kb));
        // A name the vault does not take is its error.
        assert_eq!(keys.static_key("../server"), Err(VaultError::InvalidName));
        assert_eq!(keys.generate(".x"), Err(VaultError::InvalidName));
    }

    #[test]
    fn deleting_a_missing_key_is_not_an_error() {
        let (_vault, keys) = store();
        keys.remove_key(LEGACY_KEY_NAME).unwrap();
        keys.remove_key(&record(1, None).key_name).unwrap();
    }

    /// A remote at `address`, its key `[n; 32]`.
    fn at(n: u8, address: &str) -> ServerRecord {
        ServerRecord::new(format!("m{n}"), [n; 32], vec![address.into()])
    }

    #[test]
    fn the_base_hostname_is_the_first_label_or_the_whole_ip() {
        assert_eq!(base_hostname("m4.tail1a2b3c.ts.net:7347"), "m4");
        assert_eq!(base_hostname("m4:7347"), "m4");
        assert_eq!(base_hostname("m4.local"), "m4");
        assert_eq!(base_hostname("127.0.0.1:7347"), "127.0.0.1");
        assert_eq!(base_hostname("100.64.0.7"), "100.64.0.7");
        assert_eq!(base_hostname("[fd7a::1]:7347"), "[fd7a::1]");
    }

    #[test]
    fn a_default_name_adds_the_port_only_on_a_conflict() {
        let mut remotes = Remotes {
            active: None,
            list: vec![at(1, "m4.tail.ts.net:7347"), at(2, "mini.tail.ts.net:7348")],
        };
        // Not the default port, but no conflict: the base hostname alone.
        assert_eq!(remotes.display_names(), ["m4", "mini"]);
        // Two that would both show m4: each shows host:port, whatever the
        // port; the other is left alone.
        remotes.list.push(at(3, "m4.lan:7347"));
        let group = |r: &ServerRecord| r.id.fingerprint()[..4].to_string();
        let (g1, g3) = (group(&remotes.list[0]), group(&remotes.list[2]));
        assert_eq!(
            remotes.display_names(),
            [
                format!("m4:7347 {g1}"),
                "mini".into(),
                format!("m4:7347 {g3}")
            ],
            "the same host and port: each adds its fingerprint's first group"
        );
        remotes.list[2].addresses = vec!["m4.lan:7400".into()];
        assert_eq!(remotes.display_names(), ["m4:7347", "mini", "m4:7400"]);
        // A nickname is shown as set, and ends the conflict it was in.
        assert!(remotes.set_nickname(remotes.list[2].id, Some("  Studio  ")));
        assert_eq!(remotes.display_names(), ["m4", "mini", "Studio"]);
        // A nickname equal to another's default: the default takes the
        // port, the nickname does not.
        assert!(remotes.set_nickname(remotes.list[2].id, Some("mini")));
        assert_eq!(remotes.display_names(), ["m4", "mini:7348", "mini"]);
        // Cleared (empty is the default): back to the conflict.
        assert!(remotes.set_nickname(remotes.list[2].id, Some("   ")));
        assert_eq!(remotes.list[2].nickname, None);
        assert_eq!(remotes.display_names(), ["m4:7347", "mini", "m4:7400"]);
        assert!(!remotes.set_nickname(remotes.list[2].id, None), "unchanged");
        // With no address, its name.
        let bare = Remotes {
            active: None,
            list: vec![ServerRecord::new("m9", [9; 32], Vec::new())],
        };
        assert_eq!(bare.display_names(), ["m9"]);
    }

    #[test]
    fn the_same_host_and_port_add_the_fingerprints_first_group() {
        let mut remotes = Remotes {
            active: None,
            list: vec![
                at(1, "m4.tail1.ts.net:7347"),
                at(2, "m4.tail2.ts.net:7347"),
                at(3, "mini.tail1.ts.net:7347"),
            ],
        };
        let group = |r: &ServerRecord| r.id.fingerprint()[..4].to_string();
        let (g1, g2) = (group(&remotes.list[0]), group(&remotes.list[1]));
        assert_ne!(g1, g2, "two servers, two keys");
        assert_eq!(
            remotes.display_names(),
            [
                format!("m4:7347 {g1}"),
                format!("m4:7347 {g2}"),
                "mini".to_string()
            ]
        );
        // A set nickname is shown as set, and the other is left alone.
        assert!(remotes.set_nickname(remotes.list[1].id, Some("Work")));
        assert_eq!(remotes.display_names(), ["m4", "Work", "mini"]);
        // Through the rows.
        assert!(remotes.set_nickname(remotes.list[1].id, None));
        let rows = remotes.info_with(|_| false);
        assert_eq!(rows[0].display_name, format!("m4:7347 {g1}"));
        assert_eq!(rows[1].display_name, format!("m4:7347 {g2}"));
    }

    #[test]
    fn a_nickname_is_trimmed_cut_and_without_control_characters() {
        assert_eq!(nickname(None), None);
        assert_eq!(nickname(Some("")), None);
        assert_eq!(nickname(Some(" \t ")), None);
        assert_eq!(nickname(Some(" Mac\nmini ")).as_deref(), Some("Macmini"));
        let long = "x".repeat(NICKNAME_MAX + 10);
        assert_eq!(
            nickname(Some(&long)).map(|n| n.chars().count()),
            Some(NICKNAME_MAX)
        );
    }

    #[test]
    fn info_carries_the_whole_fingerprint_and_the_display_name() {
        let mut remotes = Remotes {
            active: Some(at(1, "m4.tail.ts.net:7347").id),
            list: vec![at(1, "m4.tail.ts.net:7347"), at(2, "m4.lan:7350")],
        };
        remotes.list[1].nickname = Some("Office".into());
        let info = remotes.info(true);
        let key = [1u8; 32];
        assert_eq!(info[0].fingerprint_hex, fingerprint_hex(&key));
        assert_eq!(info[0].fingerprint_hex.len(), 64);
        assert!(info[0].fingerprint_hex.starts_with(&remote_id(&key)));
        assert_eq!(info[0].fingerprint_words, fingerprint_words_text(&key));
        assert_eq!(info[0].nickname, None);
        assert_eq!(info[0].display_name, "m4");
        assert_eq!(info[1].nickname.as_deref(), Some("Office"));
        assert_eq!(info[1].display_name, "Office");
        assert!(info[0].active && info[0].online && !info[1].active);
    }

    #[test]
    fn a_nickname_round_trips_and_an_old_list_reads_without_one() {
        let (vault, keys) = store();
        let mut named = record(1, Some(5));
        named.nickname = Some("Studio".into());
        let remotes = Remotes {
            active: Some(named.id),
            list: vec![named, record(2, None)],
        };
        keys.save_remotes(&remotes).unwrap();
        let text = blob(&vault, REMOTES_BLOB).unwrap();
        assert_eq!(text.matches("nickname = ").count(), 1, "{text}");
        assert_eq!(keys.remotes().unwrap(), remotes);
        // A list written before nicknames: none.
        let old = text.replace("nickname = \"Studio\"\n", "");
        let read = decode_remotes(&old).unwrap();
        assert!(read.list.iter().all(|r| r.nickname.is_none()));
    }

    #[test]
    fn the_next_active_is_the_most_recently_paired() {
        let remotes = Remotes {
            active: Some(record(1, None).id),
            list: vec![record(1, None), record(2, Some(20)), record(3, Some(10))],
        };
        let one = record(1, None).id;
        assert_eq!(remotes.most_recent(&[one]), Some(record(2, None).id));
        assert_eq!(
            remotes.most_recent(&[one, record(2, None).id]),
            Some(record(3, None).id)
        );
        // Undated ones: the later in the list.
        let undated = Remotes {
            active: None,
            list: vec![record(1, None), record(2, None)],
        };
        assert_eq!(undated.most_recent(&[]), Some(record(2, None).id));
        assert_eq!(undated.most_recent(&[one, record(2, None).id]), None);
    }
}
