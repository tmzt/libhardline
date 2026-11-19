//! Compatibility: files written by flankr's daemon before the split are
//! read, and written, unchanged.
//!
//! The fixtures were written by hand from flankr's own writers at commit
//! 7755c9f (`src/server/link/auth.rs`'s `add` and `remove`,
//! `src/server/link/keyfile.rs`'s `create`): the header line, a blank line
//! before each `[[client]]` table, the keys in its struct's order; and the
//! private key in padded standard base64 and a newline.

use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use libhardline_core::NoiseKey;
use libhardline_server::auth::{self, AuthEntry, AuthFile};
use libhardline_server::keyfile;

/// flankr's header, as its `auth.rs` writes it.
const FLANKR_HEADER: &str =
    "# Paired flankr clients (`flankr pair`). Delete an entry to revoke it.\n";

const TWO: &str = include_str!("fixtures/flankr_auth_two.toml");
const THREE: &str = include_str!("fixtures/flankr_auth_three.toml");
const LINK_KEY: &str = include_str!("fixtures/flankr_link_key");

/// RFC 7748 section 6.1: Alice's public key, for the private key in the
/// `flankr_link_key` fixture.
const LINK_KEY_PUBLIC: &str = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";

fn private_file(dir: &Path, name: &str, text: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, text).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    path
}

fn key(n: u8) -> [u8; 32] {
    [n; 32]
}

#[test]
fn the_authorized_keys_file_reads_with_protocols_as_roles() {
    let file = AuthFile::parse(THREE).unwrap();
    assert_eq!(file.clients.len(), 3);
    let s23 = file.find_name("s23").unwrap();
    assert_eq!(s23.public_key(), Some(key(1)));
    assert_eq!(s23.paired, "2026-10-22T11:30:00-04:00");
    assert_eq!(s23.roles, vec!["companion".to_string()]);
    assert_eq!(
        s23.extra.get("agents"),
        Some(&toml::Value::Array(vec!["claude".into(), "codex".into()]))
    );
    assert_eq!(s23.extra.get("approve"), Some(&toml::Value::Boolean(false)));
    let laptop = file.find_key(&key(3)).unwrap();
    assert_eq!(laptop.name, "mini-laptop");
    assert!(laptop.has_role("harness") && laptop.has_role("companion"));
    assert!(file.find_name("t3").unwrap().extra.is_empty());
}

#[test]
fn appending_writes_the_file_flankr_wrote() {
    let dir = tempfile::tempdir().unwrap();
    let path = private_file(dir.path(), "auth.toml", TWO);
    let entry = AuthEntry {
        paired: "2026-11-02T23:53:07-05:00".to_string(),
        ..AuthEntry::new(
            "mini-laptop",
            &key(3),
            vec!["companion".into(), "harness".into()],
        )
    };
    assert_eq!(auth::add(&path, FLANKR_HEADER, entry, false), Ok(None));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), THREE);
}

#[test]
fn rewriting_writes_the_file_flankr_wrote() {
    let dir = tempfile::tempdir().unwrap();
    let path = private_file(dir.path(), "auth.toml", THREE);
    let removed = auth::remove(&path, FLANKR_HEADER, &key(3))
        .unwrap()
        .unwrap();
    assert_eq!(removed.name, "mini-laptop");
    // `protocols` and the app's own keys survive a rewrite, in place.
    assert_eq!(std::fs::read_to_string(&path).unwrap(), TWO);

    // A first pairing into a missing file: the header, then the entry.
    let fresh = dir.path().join("sub").join("auth.toml");
    for entry in AuthFile::parse(TWO).unwrap().clients {
        auth::add(&fresh, FLANKR_HEADER, entry, false).unwrap();
    }
    assert_eq!(std::fs::read_to_string(&fresh).unwrap(), TWO);
}

#[test]
fn the_key_file_reads_to_the_same_public_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("link_key");
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .and_then(|mut f| std::io::Write::write_all(&mut f, LINK_KEY.as_bytes()))
        .unwrap();
    let key = keyfile::load_or_create(&path).unwrap();
    let public: String = key.public().iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(public, LINK_KEY_PUBLIC);
    // Loading leaves the file as it was.
    assert_eq!(std::fs::read_to_string(&path).unwrap(), LINK_KEY);
}

#[test]
fn a_created_key_file_is_in_flankr_s_format() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("link_key");
    let key = keyfile::load_or_create(&path).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    // 44 characters of padded base64, then one newline.
    assert_eq!(text.len(), 45);
    assert!(text.ends_with("=\n"));
    assert_eq!(keyfile::decode_key(text.trim()), Some(*key.expose_bytes()));
}
