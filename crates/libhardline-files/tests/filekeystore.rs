//! `FileVault` and `FileBlobStore` against a key directory written by
//! flankr's `FileKeyStore` before libhardline existed.
//!
//! `tests/fixtures/filekeystore/` was written by flankr-companion 0.8.16's
//! real `FileKeyStore` (flankr commit 349ed92) from a throwaway program:
//! `generate_static_key("noise.static")`, then
//! `generate_static_key(RemoteId::of(&[0x11; 32]).key_name())`, then
//! `set_remotes` with that one remote active. It holds test keys only.
//! `tests/fixtures/filekeystore.public` is what `FileKeyStore` reported:
//! each key's name and public key in hex. Git keeps no file modes, so the
//! tests copy the directory and set the modes `FileKeyStore` gave it.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use libhardline_core::vault::{BlobStore, KeyVault, NoiseKey, NoiseSecret, VaultError, with_key};
use libhardline_files::{FileBlobStore, FileVault};

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// The fixture directory copied to `<tmp>/keys`, 0700 with 0600 files.
fn copied(tmp: &tempfile::TempDir) -> PathBuf {
    let dir = tmp.path().join("keys");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    for entry in fs::read_dir(fixture().join("filekeystore")).unwrap() {
        let entry = entry.unwrap();
        let to = dir.join(entry.file_name());
        fs::copy(entry.path(), &to).unwrap();
        fs::set_permissions(&to, fs::Permissions::from_mode(0o600)).unwrap();
    }
    dir
}

fn reported() -> Vec<(String, [u8; 32])> {
    let text = fs::read_to_string(fixture().join("filekeystore.public")).unwrap();
    text.lines()
        .map(|line| {
            let (name, hex) = line.split_once(' ').unwrap();
            let mut public = [0u8; 32];
            for (i, b) in public.iter_mut().enumerate() {
                *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
            }
            (name.to_string(), public)
        })
        .collect()
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn a_file_key_store_directory_reads_unchanged() {
    let tmp = tempfile::tempdir().unwrap();
    let vault = FileVault::new(copied(&tmp));
    let keys = reported();
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0].0, "noise.static");
    assert_eq!(keys[1].0, "noise.static.8b054142add429be");

    let peer = NoiseSecret::generate().unwrap();
    for (name, public) in &keys {
        assert_eq!(vault.public(name), Ok(*public), "{name}");
        // A DH through the vault agrees with the peer's.
        let ours = with_key(&vault, name, |key| key.dh(&peer.public())).unwrap();
        assert_eq!(ours, peer.dh(public), "{name}");
    }

    let blobs = FileBlobStore::new(vault.dir());
    let remotes = blobs.get("remotes").unwrap().unwrap();
    assert_eq!(
        remotes,
        fs::read(fixture().join("filekeystore/remotes.toml")).unwrap()
    );
    let text = String::from_utf8(remotes).unwrap();
    assert!(text.contains("key_name = \"noise.static.8b054142add429be\""));
    assert_eq!(blobs.get("server"), Ok(None));
}

#[test]
fn a_key_is_written_as_file_key_store_wrote_it() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("keys");
    let vault = FileVault::new(&dir);
    let public = vault.generate("noise.static.0123abcd").unwrap();

    assert_eq!(mode(&dir), 0o700);
    let path = dir.join("key.0123abcd");
    assert_eq!(mode(&path), 0o600);
    let text = fs::read_to_string(&path).unwrap();
    assert!(text.ends_with('\n'));
    assert_eq!(text.trim().len(), 44); // 32 bytes in padded base64

    let legacy = vault.generate("noise.static").unwrap();
    assert_eq!(mode(&dir.join("key")), 0o600);
    assert_ne!(legacy, public);
    assert_eq!(vault.public("noise.static.0123abcd"), Ok(public));
    assert_eq!(vault.public("noise.static"), Ok(legacy));
    // No temporary file is left behind.
    let mut names: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["key", "key.0123abcd"]);

    assert_eq!(KeyVault::delete(&vault, "noise.static"), Ok(true));
    assert_eq!(KeyVault::delete(&vault, "noise.static"), Ok(false));
    assert_eq!(vault.public("noise.static"), Err(VaultError::NotFound));
    assert_eq!(
        with_key(&vault, "noise.static", |_| ()),
        Err(VaultError::NotFound)
    );
}

#[test]
fn only_todays_key_names_are_kept() {
    let tmp = tempfile::tempdir().unwrap();
    let vault = FileVault::new(tmp.path());
    for bad in [
        "other",
        "noise.static.",
        "noise.static.a.b",
        "noise.staticx",
        ".key",
        "a/b",
    ] {
        assert_eq!(vault.generate(bad), Err(VaultError::InvalidName), "{bad}");
    }
}

#[test]
fn a_key_file_others_can_read_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = copied(&tmp);
    fs::set_permissions(dir.join("key"), fs::Permissions::from_mode(0o644)).unwrap();
    let vault = FileVault::new(&dir);
    assert!(
        matches!(vault.public("noise.static"), Err(VaultError::Platform(e)) if e.contains("0644"))
    );
    assert!(matches!(
        with_key(&vault, "noise.static", |_| ()),
        Err(VaultError::Platform(_))
    ));
}

#[test]
fn a_damaged_key_file_is_corrupt() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = copied(&tmp);
    let vault = FileVault::new(&dir);
    fs::write(dir.join("key"), "not base64!\n").unwrap();
    assert!(matches!(
        vault.public("noise.static"),
        Err(VaultError::Corrupt(_))
    ));
    fs::write(dir.join("key"), "AAAA\n").unwrap();
    assert!(matches!(
        vault.public("noise.static"),
        Err(VaultError::Corrupt(_))
    ));
}

#[test]
fn blobs_put_get_and_delete() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("keys");
    let blobs = FileBlobStore::new(&dir);
    assert_eq!(blobs.get("remotes"), Ok(None));
    assert_eq!(BlobStore::delete(&blobs, "remotes"), Ok(false));

    blobs.put("remotes", b"version = 1\n").unwrap();
    blobs.put("server", b"old\n").unwrap();
    blobs.put("other", b"\x00\x01").unwrap();
    assert_eq!(mode(&dir), 0o700);
    for file in ["remotes.toml", "server.toml", "other.blob"] {
        assert_eq!(mode(&dir.join(file)), 0o600, "{file}");
    }
    assert_eq!(blobs.get("remotes"), Ok(Some(b"version = 1\n".to_vec())));
    assert_eq!(blobs.get("server"), Ok(Some(b"old\n".to_vec())));
    assert_eq!(blobs.get("other"), Ok(Some(vec![0, 1])));

    blobs
        .put("remotes", b"version = 1\nactive = \"x\"\n")
        .unwrap();
    assert_eq!(
        blobs.get("remotes"),
        Ok(Some(b"version = 1\nactive = \"x\"\n".to_vec()))
    );
    assert_eq!(BlobStore::delete(&blobs, "server"), Ok(true));
    assert_eq!(blobs.get("server"), Ok(None));
    assert_eq!(blobs.put(".hidden", b""), Err(VaultError::InvalidName));
}
