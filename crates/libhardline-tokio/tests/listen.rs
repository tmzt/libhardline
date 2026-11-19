//! A libhardline-server `Server` on a tokio listener over loopback: a
//! client pairs (the owner accepts) and reconnects through
//! `Listener::accept`; a deny; an offer that expires; a link from a key
//! that was never paired.

use std::sync::Arc;
use std::time::{Duration, Instant};

use libhardline_core::proto::{PairRefusal, PairResult, Profile};
use libhardline_core::{Client, KeyVault, MemoryVault};
use libhardline_server::{AddressPolicy, OfferEnd, OfferEvent, Server, VpnOffer};
use libhardline_tokio::{Listener, PairAnswer, ThisMachine, connect, listen, request_pairing};

const KEY_NAME: &str = "noise.static.test";

fn hltest() -> Profile {
    Profile::builder().url_scheme("hltest").build().unwrap()
}

async fn server(dir: &tempfile::TempDir) -> Listener {
    let server = Server::builder()
        .profile(hltest())
        .key_file(dir.path().join("link.key"))
        .authorized_keys(dir.path().join("authorized.toml"))
        .auth_header("# Paired devices.\n")
        .addresses(AddressPolicy::LoopbackOnly)
        .build()
        .unwrap();
    listen(Arc::new(server), "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap()
}

fn offer(listener: &Listener, timeout: Duration) -> libhardline_server::Offer {
    let server = listener.server();
    let addresses = server
        .offer_addresses(
            &[listener.local_addr().to_string()],
            VpnOffer::None,
            &ThisMachine,
        )
        .unwrap();
    assert_eq!(addresses, vec![listener.local_addr().to_string()]);
    server
        .offer_pairing(timeout, addresses, Instant::now())
        .unwrap()
}

fn client() -> (Client, Arc<MemoryVault>) {
    let vault = Arc::new(MemoryVault::new());
    let client = Client::builder()
        .profile(hltest())
        .vault(vault.clone())
        .blobs(vault.clone())
        .device_name("pixel-8")
        .connect_timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    (client, vault)
}

#[tokio::test]
async fn a_client_pairs_through_the_listener_then_reconnects() {
    let dir = tempfile::tempdir().unwrap();
    let mut listener = server(&dir).await;
    let run = listener.pair(offer(&listener, Duration::from_secs(30)));
    assert!(run.url().unwrap().starts_with("hltest://"));

    let (client, vault) = client();
    let device_key = vault.generate(KEY_NAME).unwrap();
    let payload = run.payload().clone();
    let device = tokio::spawn(async move {
        let PairAnswer::Accepted(mut pending) = request_pairing(&client, &payload, &device_key)
            .await
            .unwrap()
        else {
            panic!("refused")
        };
        let words = pending.words();
        (client, words, pending.wait().await.unwrap())
    });

    let Some(OfferEvent::Request {
        words,
        device: name,
        ..
    }) = run.next_event().await
    else {
        panic!("no request")
    };
    assert_eq!(name, "pixel-8");
    let added = run.accept(None, vec!["companion".into()], false).unwrap();
    assert_eq!(added.entry.name, "pixel-8");
    assert_eq!(added.entry.roles, vec!["companion".to_string()]);
    assert!(run.next_event().await.is_none());

    let (client, device_words, result) = device.await.unwrap();
    assert_eq!(device_words, words);
    assert_eq!(result, PairResult::Added);

    let server_key = listener.server().public_key();
    let addresses = vec![listener.local_addr().to_string()];
    let device = tokio::spawn(async move {
        let mut stream = connect(&client, &server_key, &addresses, KEY_NAME, Some(b"hello"))
            .await
            .unwrap();
        stream.send_message(b"ping").await.unwrap();
        stream.recv_message().await.unwrap()
    });
    let (mut stream, entry, first) = listener.accept().await.unwrap();
    assert_eq!(entry.name, "pixel-8");
    assert_eq!(first.as_deref(), Some(&b"hello"[..]));
    assert_eq!(stream.recv_message().await.unwrap(), b"ping");
    stream.send_message(b"pong").await.unwrap();
    assert_eq!(device.await.unwrap(), b"pong");
}

#[tokio::test]
async fn the_owner_denies_and_the_run_is_over() {
    let dir = tempfile::tempdir().unwrap();
    let listener = server(&dir).await;
    let run = listener.pair(offer(&listener, Duration::from_secs(30)));
    let (client, vault) = client();
    let device_key = vault.generate(KEY_NAME).unwrap();
    let payload = run.payload().clone();
    let device = tokio::spawn(async move {
        let PairAnswer::Accepted(mut pending) = request_pairing(&client, &payload, &device_key)
            .await
            .unwrap()
        else {
            panic!("refused")
        };
        let result = pending.wait().await.unwrap();
        // The run had its one attempt.
        let again = request_pairing(&client, &payload, &device_key)
            .await
            .unwrap();
        (
            result,
            matches!(again, PairAnswer::Refused(PairRefusal::Busy)),
        )
    });
    assert!(matches!(
        run.next_event().await,
        Some(OfferEvent::Request { .. })
    ));
    run.deny().unwrap();
    assert_eq!(device.await.unwrap(), (PairResult::Refused, true));
    assert!(listener.server().authorized().unwrap().clients.is_empty());
}

#[tokio::test]
async fn an_offer_expires_and_tells_the_held_device() {
    let dir = tempfile::tempdir().unwrap();
    let listener = server(&dir).await;
    let run = listener.pair(offer(&listener, Duration::from_secs(1)));
    let (client, vault) = client();
    let device_key = vault.generate(KEY_NAME).unwrap();
    let payload = run.payload().clone();
    let device = tokio::spawn(async move {
        let PairAnswer::Accepted(mut pending) = request_pairing(&client, &payload, &device_key)
            .await
            .unwrap()
        else {
            panic!("refused")
        };
        pending.wait().await.unwrap()
    });
    assert!(matches!(
        run.next_event().await,
        Some(OfferEvent::Request { .. })
    ));
    let ended = tokio::time::timeout(Duration::from_secs(5), run.next_event())
        .await
        .unwrap();
    assert_eq!(ended, Some(OfferEvent::Ended(OfferEnd::Expired)));
    assert_eq!(device.await.unwrap(), PairResult::Expired);
    assert!(run.accept(None, vec![], false).is_err());
}

#[tokio::test]
async fn a_dropped_run_and_an_unpaired_key_get_no_reply() {
    let dir = tempfile::tempdir().unwrap();
    let listener = server(&dir).await;
    let run = listener.pair(offer(&listener, Duration::from_secs(30)));
    let payload = run.payload().clone();
    drop(run);

    let (client, vault) = client();
    let device_key = vault.generate(KEY_NAME).unwrap();
    assert!(
        request_pairing(&client, &payload, &device_key)
            .await
            .is_err()
    );
    let addresses = vec![listener.local_addr().to_string()];
    let server_key = listener.server().public_key();
    assert!(
        connect(&client, &server_key, &addresses, KEY_NAME, None)
            .await
            .is_err()
    );
}
