//! A [`Client`] over real loopback TCP: pairing then reconnecting, a dial
//! plan whose first addresses fail, the address check and the revoke.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use libhardline_core::proto::{PairAck, PairRefusal, PairResult, PairingPayload, Profile};
use libhardline_core::{
    Client, CloseReason, KeyVault, MemoryVault, StaticKeypair, generate_keypair, generate_offer,
};
use libhardline_tokio::{
    Incoming, PairAnswer, accept_incoming, check, connect, request_pairing, revoke, wait_for,
};
use tokio::net::TcpListener;

fn hltest() -> Profile {
    Profile::builder().url_scheme("hltest").build().unwrap()
}

fn client(timeout: Duration) -> (Client, Arc<MemoryVault>) {
    let vault = Arc::new(MemoryVault::new());
    let client = Client::builder()
        .profile(hltest())
        .vault(vault.clone())
        .blobs(vault.clone())
        .device_name("pixel-8")
        .connect_timeout(timeout)
        .build()
        .unwrap();
    (client, vault)
}

/// A port nothing listens on.
async fn closed_port() -> String {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    drop(l);
    addr
}

/// A server on loopback: pairs with a fixed answer, then answers each
/// link's first message with `ok:<first>` and each later message with its
/// echo; `forget` removes the device's key.
struct TestServer {
    address: String,
    key: StaticKeypair,
    offer: [u8; 16],
    authorized: Arc<Mutex<HashSet<[u8; 32]>>>,
}

impl TestServer {
    async fn start(result: Option<PairResult>) -> TestServer {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let key = generate_keypair().unwrap();
        let offer = generate_offer().unwrap();
        let authorized = Arc::new(Mutex::new(HashSet::new()));
        let (k, a) = (key.clone(), authorized.clone());
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let (k, a) = (k.clone(), a.clone());
                tokio::spawn(serve(tcp, k, a, offer, result));
            }
        });
        TestServer {
            address,
            key,
            offer,
            authorized,
        }
    }

    fn payload(&self, addresses: Vec<String>) -> PairingPayload {
        PairingPayload {
            server_key: self.key.public,
            addresses,
            offer: Some(self.offer),
        }
    }
}

async fn serve(
    tcp: tokio::net::TcpStream,
    key: StaticKeypair,
    authorized: Arc<Mutex<HashSet<[u8; 32]>>>,
    offer: [u8; 16],
    result: Option<PairResult>,
) {
    let allowed = authorized.clone();
    let incoming = accept_incoming(tcp, &hltest(), key, move |k| {
        allowed.lock().unwrap().contains(k)
    })
    .await;
    match incoming {
        Ok(Incoming::Pair(incoming)) => {
            let Ok(requested) = incoming.request.clone() else {
                return;
            };
            if requested.offer != offer {
                let _ = incoming
                    .respond(PairAck::Refused(PairRefusal::WrongOffer))
                    .await;
                return;
            }
            let Ok(Some(held)) = incoming
                .respond(PairAck::Accepted {
                    expires_in_secs: 30,
                })
                .await
            else {
                return;
            };
            let result = result.unwrap_or(PairResult::Added);
            if result == PairResult::Added {
                authorized.lock().unwrap().insert(requested.key);
            }
            let _ = held.send_result(result).await;
        }
        Ok(Incoming::Link(accepted)) => {
            let peer = accepted.peer;
            let mut stream = accepted.stream;
            let first = accepted.first_message.unwrap_or_default();
            let mut answer = b"ok:".to_vec();
            answer.extend_from_slice(&first);
            if stream.send_message(&answer).await.is_err() {
                return;
            }
            while let Ok((protocol, bytes)) = stream.recv().await {
                if bytes == b"forget" {
                    authorized.lock().unwrap().remove(&peer);
                    let _ = stream.send_message(b"forgot").await;
                } else if stream.send(protocol, &bytes).await.is_err() {
                    return;
                }
            }
        }
        Err(_) => {}
    }
}

#[tokio::test]
async fn pairing_then_reconnecting_over_loopback_tcp() {
    let server = TestServer::start(None).await;
    let (client, vault) = client(Duration::from_secs(5));
    let device_key = vault.generate("noise.static.test").unwrap();

    let payload = server.payload(vec![server.address.clone()]);
    let PairAnswer::Accepted(mut pending) = request_pairing(&client, &payload, &device_key)
        .await
        .unwrap()
    else {
        panic!("refused")
    };
    assert_eq!(pending.address(), Some(server.address.as_str()));
    assert_eq!(pending.expires_in_secs(), 30);
    assert_eq!(pending.device_key(), device_key);
    assert_eq!(pending.server_key(), server.key.public);
    assert_eq!(pending.wait().await.unwrap(), PairResult::Added);

    let addresses = vec![server.address.clone()];
    let mut stream = connect(
        &client,
        &server.key.public,
        &addresses,
        "noise.static.test",
        Some(b"hello"),
    )
    .await
    .unwrap();
    assert_eq!(stream.peer(), &server.key.public);
    assert_eq!(stream.recv_message().await.unwrap(), b"ok:hello");
    stream.send(2, b"blob").await.unwrap();
    assert_eq!(stream.recv().await.unwrap(), (2, b"blob".to_vec()));
    stream.close().await.unwrap();
}

#[tokio::test]
async fn a_refused_result_and_a_wrong_offer() {
    let server = TestServer::start(Some(PairResult::Refused)).await;
    let (client, vault) = client(Duration::from_secs(5));
    let device_key = vault.generate("noise.static.test").unwrap();
    let payload = server.payload(vec![server.address.clone()]);
    let PairAnswer::Accepted(mut pending) = request_pairing(&client, &payload, &device_key)
        .await
        .unwrap()
    else {
        panic!("refused")
    };
    assert_eq!(pending.wait().await.unwrap(), PairResult::Refused);

    let mut payload = server.payload(vec![server.address.clone()]);
    payload.offer = Some([0; 16]);
    let answer = request_pairing(&client, &payload, &device_key)
        .await
        .unwrap();
    assert!(matches!(
        answer,
        PairAnswer::Refused(PairRefusal::WrongOffer)
    ));
}

#[tokio::test]
async fn a_dial_plan_moves_past_addresses_that_fail() {
    let server = TestServer::start(None).await;
    let (client, vault) = client(Duration::from_millis(500));
    let device_key = vault.generate("noise.static.test").unwrap();

    // An address that refuses, then one that takes TCP and never answers,
    // then the server.
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent_address = silent.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            let (tcp, _) = silent.accept().await.unwrap();
            held.push(tcp);
        }
    });
    let addresses = vec![
        closed_port().await,
        silent_address.clone(),
        server.address.clone(),
    ];

    let payload = server.payload(addresses.clone());
    let PairAnswer::Accepted(mut pending) = request_pairing(&client, &payload, &device_key)
        .await
        .unwrap()
    else {
        panic!("refused")
    };
    assert_eq!(pending.address(), Some(server.address.as_str()));
    assert_eq!(pending.wait().await.unwrap(), PairResult::Added);

    let started = std::time::Instant::now();
    let mut stream = connect(
        &client,
        &server.key.public,
        &addresses,
        "noise.static.test",
        Some(b"hi"),
    )
    .await
    .unwrap();
    assert!(started.elapsed() >= Duration::from_millis(500));
    assert_eq!(
        stream.get_ref().peer_addr().unwrap().to_string(),
        server.address
    );
    assert_eq!(stream.recv_message().await.unwrap(), b"ok:hi");

    // Nothing there at all, and something there that never answers.
    let err = connect(
        &client,
        &server.key.public,
        &[closed_port().await],
        "noise.static.test",
        None,
    )
    .await
    .err()
    .unwrap();
    assert!(!err.opened);
    assert!(matches!(err.reason, CloseReason::Unreachable { .. }));
    let err = connect(
        &client,
        &server.key.public,
        &[closed_port().await, silent_address],
        "noise.static.test",
        None,
    )
    .await
    .err()
    .unwrap();
    assert!(err.opened);
    assert!(matches!(err.reason, CloseReason::Unreachable { .. }));
}

#[tokio::test]
async fn check_and_revoke() {
    let server = TestServer::start(None).await;
    let (client, vault) = client(Duration::from_secs(5));
    let device_key = vault.generate("noise.static.test").unwrap();
    let payload = server.payload(vec![server.address.clone()]);
    let PairAnswer::Accepted(mut pending) = request_pairing(&client, &payload, &device_key)
        .await
        .unwrap()
    else {
        panic!("refused")
    };
    assert_eq!(pending.wait().await.unwrap(), PairResult::Added);
    let addresses = vec![server.address.clone()];
    let ok = |_: u16, bytes: &[u8]| Some(bytes == b"ok:hello");

    assert!(
        check(
            &client,
            &server.key.public,
            &addresses,
            "noise.static.test",
            Some(b"hello"),
            ok
        )
        .await
    );

    let forgot = revoke(
        &client,
        &server.key.public,
        &addresses,
        "noise.static.test",
        Some(b"hello"),
        Duration::from_secs(5),
        async |stream| {
            if wait_for(stream, Duration::from_secs(5), |_, b| Some(b.to_vec()))
                .await
                .is_none()
            {
                return false;
            }
            if stream.send_message(b"forget").await.is_err() {
                return false;
            }
            wait_for(stream, Duration::from_secs(5), |_, b| Some(b == b"forgot"))
                .await
                .unwrap_or(false)
        },
    )
    .await;
    assert!(forgot);
    assert!(server.authorized.lock().unwrap().is_empty());

    // Forgotten: the check fails, and so does a revoke.
    assert!(
        !check(
            &client,
            &server.key.public,
            &addresses,
            "noise.static.test",
            Some(b"hello"),
            ok
        )
        .await
    );
    assert!(
        !revoke(
            &client,
            &server.key.public,
            &addresses,
            "noise.static.test",
            None,
            Duration::from_secs(5),
            async |_| true,
        )
        .await
    );
}

#[test]
fn the_link_types_can_move_between_tasks() {
    fn send<T: Send + 'static>() {}
    type Tcp = tokio::net::TcpStream;
    send::<libhardline_tokio::LinkStream<Tcp>>();
    send::<libhardline_tokio::LinkReader<tokio::io::ReadHalf<Tcp>>>();
    send::<libhardline_tokio::LinkWriter<tokio::io::WriteHalf<Tcp>>>();
    send::<libhardline_tokio::PairPending<Tcp>>();
    send::<libhardline_tokio::PairIncoming<Tcp>>();
    send::<libhardline_tokio::PairHeld<Tcp>>();
}
