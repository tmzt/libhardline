//! The link and the pairing request through the futures-io adapter, over
//! in-memory pipes on futures-lite's small executor, and once from tokio
//! code through async-compat.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use futures_io::{AsyncRead, AsyncWrite};
use futures_lite::future::{block_on, zip};
use libhardline_async::{
    Incoming, LinkStream, PairAnswer, accept, accept_incoming, accept_pair, connect, reconnect,
    request_pairing,
};
use libhardline_core::proto::{
    KEY_LEN, MAX_CHUNK, PairAck, PairRefusal, PairResult, PairingPayload, Profile, remote_id,
};
use libhardline_core::{
    Client, CloseReason, LinkError, MemoryVault, StaticKeypair, generate_keypair, generate_offer,
};

fn hltest() -> Profile {
    Profile::builder().url_scheme("hltest").build().unwrap()
}

/// One end of an in-memory duplex: two pipes.
struct Duplex {
    r: piper::Reader,
    w: piper::Writer,
}

fn duplex() -> (Duplex, Duplex) {
    let (ar, bw) = piper::pipe(64 * 1024);
    let (br, aw) = piper::pipe(64 * 1024);
    (Duplex { r: ar, w: aw }, Duplex { r: br, w: bw })
}

impl AsyncRead for Duplex {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.r).poll_read(cx, buf)
    }
}

impl AsyncWrite for Duplex {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.w).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.w).poll_flush(cx)
    }
    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.w).poll_close(cx)
    }
}

fn addrs(names: &[&str]) -> Vec<String> {
    names
        .iter()
        .map(|n| format!("{n}.example.test:7347"))
        .collect()
}

fn client(device: &str) -> Client {
    let vault = Arc::new(MemoryVault::new());
    Client::builder()
        .profile(hltest())
        .vault(vault.clone())
        .blobs(vault)
        .device_name(device)
        .build()
        .unwrap()
}

/// A link over a duplex: the client's stream, the server's, and the
/// client's key.
fn linked(first: Option<&[u8]>) -> (LinkStream<Duplex>, LinkStream<Duplex>, [u8; KEY_LEN]) {
    let p = hltest();
    let server = Arc::new(generate_keypair().unwrap());
    let device = generate_keypair().unwrap();
    let device_key = device.public;
    let (a, b) = duplex();
    let (c, s) = block_on(zip(
        reconnect(a, &p, device, &server.public, first),
        accept(b, &p, server.clone(), |peer| *peer == device_key),
    ));
    let s = s.unwrap();
    assert_eq!(s.peer, device_key);
    assert_eq!(s.first_message.as_deref(), first);
    let c = c.unwrap();
    assert_eq!(c.peer(), &server.public);
    assert_eq!(s.stream.peer(), &device_key);
    (c, s.stream, device_key)
}

#[test]
fn a_client_pairs_and_reconnects_on_a_small_executor() {
    let p = hltest();
    let client = client("pixel-8");
    let server = Arc::new(generate_keypair().unwrap());
    let offer = generate_offer().unwrap();
    let payload = PairingPayload {
        server_key: server.public,
        addresses: addrs(&["far", "near"]),
        offer: Some(offer),
    };
    let key_name = format!("noise.static.{}", remote_id(&server.public));
    let d = client.vault().generate(&key_name).unwrap();

    // Pair: the far address fails to dial; the near one is the duplex.
    let (a, b) = duplex();
    let mut a = Some(a);
    let near = payload.addresses[1].clone();
    let mut dialed = Vec::new();
    let dial = |address: String| {
        dialed.push(address.clone());
        let io = if address == near { a.take() } else { None };
        async move { io.ok_or_else(|| io::Error::from(io::ErrorKind::HostUnreachable)) }
    };
    let device_side = async {
        let PairAnswer::Accepted(mut pending) =
            request_pairing(&client, &payload, &d, dial).await.unwrap()
        else {
            panic!("refused")
        };
        assert_eq!(pending.expires_in_secs(), 60);
        assert_eq!(pending.device_key(), d);
        let words = pending.words();
        (words, pending.wait().await.unwrap())
    };
    let server_side = async {
        let incoming = accept_pair(b, &p, server.clone()).await.unwrap();
        let request = incoming.request.clone().unwrap();
        assert_eq!(request.device, "pixel-8");
        assert_eq!(request.key, d);
        assert_eq!(request.offer, offer);
        let held = incoming
            .respond(PairAck::Accepted {
                expires_in_secs: 60,
            })
            .await
            .unwrap()
            .unwrap();
        held.send_result(PairResult::Added).await.unwrap();
        request
    };
    let ((words, result), request) = block_on(zip(device_side, server_side));
    assert_eq!(dialed, payload.addresses);
    assert_eq!(words, request.words);
    assert_eq!(result, PairResult::Added);
    let authorized = d;

    // Reconnect with D from the vault: IK, the first message, and
    // multi-frame messages both ways on protocols 0, 1 and 2.
    let (a, b) = duplex();
    let mut a = Some(a);
    let big: Vec<u8> = (0..2 * MAX_CHUNK + 100).map(|i| (i % 241) as u8).collect();
    let device_side = async {
        let mut c = connect(
            &client,
            &server.public,
            &payload.addresses,
            &key_name,
            Some(b"hello"),
            |address: String| {
                let io = if address.starts_with("far") {
                    a.take()
                } else {
                    None
                };
                async move { io.ok_or_else(|| io::Error::from(io::ErrorKind::HostUnreachable)) }
            },
        )
        .await
        .unwrap();
        assert_eq!(c.peer(), &server.public);
        c.send(2, &big).await.unwrap();
        c.send_message(b"zero").await.unwrap();
        let got = (c.recv().await.unwrap(), c.recv().await.unwrap());
        c.close().await.unwrap();
        got
    };
    let server_side = async {
        let Incoming::Link(s) = accept_incoming(b, &p, server.clone(), |peer| *peer == authorized)
            .await
            .unwrap()
        else {
            panic!("not a link")
        };
        assert_eq!(s.peer, authorized);
        assert_eq!(s.first_message.as_deref(), Some(&b"hello"[..]));
        let mut s = s.stream;
        let two = s.recv().await.unwrap();
        let zero = s.recv_message().await.unwrap();
        s.send(1, b"t").await.unwrap();
        s.send(0, &big).await.unwrap();
        // The client closes: a clean end.
        assert!(matches!(s.recv().await, Err(LinkError::Closed)));
        (two, zero)
    };
    let (got, (two, zero)) = block_on(zip(device_side, server_side));
    assert_eq!(two, (2, big.clone()));
    assert_eq!(zero, b"zero");
    assert_eq!(got, ((1, b"t".to_vec()), (0, big)));
}

#[test]
fn recv_message_refuses_another_protocol_and_closes() {
    let (mut c, mut s, _) = linked(None);
    block_on(async {
        c.send(1, b"terminal").await.unwrap();
        assert!(matches!(s.recv_message().await, Err(LinkError::BadFrame)));
        assert!(matches!(s.recv().await, Err(LinkError::Closed)));
        assert!(matches!(s.send_message(b"x").await, Err(LinkError::Closed)));
        // The client reads the end of the stream.
        assert!(matches!(c.recv().await, Err(LinkError::Closed)));
    });
}

#[test]
fn send_refuses_protocol_15_and_keeps_the_link() {
    let (mut c, mut s, _) = linked(None);
    block_on(async {
        assert!(matches!(
            c.send(15, b"x").await,
            Err(LinkError::Protocol(15))
        ));
        c.send(14, b"y").await.unwrap();
        assert_eq!(s.recv().await.unwrap(), (14, b"y".to_vec()));
    });
}

#[test]
fn messages_sent_before_a_close_are_read_first() {
    let (mut c, mut s, _) = linked(Some(b"first"));
    block_on(async {
        c.send_message(b"one").await.unwrap();
        c.send(2, b"two").await.unwrap();
        c.close().await.unwrap();
        c.close().await.unwrap();
        assert!(matches!(c.send_message(b"x").await, Err(LinkError::Closed)));
        assert_eq!(s.recv_message().await.unwrap(), b"one");
        assert_eq!(s.recv().await.unwrap(), (2, b"two".to_vec()));
        assert!(matches!(s.recv().await, Err(LinkError::Closed)));
    });
}

#[test]
fn an_unauthorized_key_gets_no_reply() {
    let p = hltest();
    let server = Arc::new(generate_keypair().unwrap());
    let device = generate_keypair().unwrap();
    let (a, b) = duplex();
    let (c, s) = block_on(zip(
        reconnect(a, &p, device, &server.public, None),
        accept(b, &p, server.clone(), |_| false),
    ));
    assert!(matches!(s, Err(LinkError::Unauthorized)));
    assert!(matches!(c, Err(LinkError::Closed)));
}

#[test]
fn a_server_with_another_key_closes_with_no_reply() {
    let p = hltest();
    let server = generate_keypair().unwrap();
    let other = Arc::new(generate_keypair().unwrap());
    let device = generate_keypair().unwrap();
    let (a, b) = duplex();
    let (c, s) = block_on(zip(
        reconnect(a, &p, device, &server.public, None),
        accept(b, &p, other, |_| true),
    ));
    assert!(s.is_err());
    assert!(matches!(c, Err(LinkError::Closed)));
}

#[test]
fn a_wrong_mode_byte_is_refused() {
    let p = hltest();
    let server: Arc<StaticKeypair> = Arc::new(generate_keypair().unwrap());
    let device = generate_keypair().unwrap();
    // A link to a pairing-only accept, and a bare byte to a link accept.
    let (a, b) = duplex();
    let (_, s) = block_on(zip(
        reconnect(a, &p, device, &server.public, None),
        accept_pair(b, &p, server.clone()),
    ));
    assert!(matches!(s, Err(LinkError::UnknownMode(0x02))));
    let (mut a, b) = duplex();
    block_on(async {
        use futures_lite::AsyncWriteExt;
        a.write_all(&[0x01]).await.unwrap();
        let s = accept_incoming(b, &p, server.clone(), |_| true).await;
        assert!(matches!(s, Err(LinkError::UnknownMode(0x01))));
    });
}

#[test]
fn a_refusal_and_a_cancel_reach_the_other_side() {
    let p = hltest();
    let client = client("tablet");
    let server = Arc::new(generate_keypair().unwrap());
    let payload = PairingPayload {
        server_key: server.public,
        addresses: addrs(&["box"]),
        offer: Some(generate_offer().unwrap()),
    };
    let d = client.vault().generate("noise.static.d").unwrap();

    // Refused at once.
    let (a, b) = duplex();
    let mut a = Some(a);
    let (answer, ()) = block_on(zip(
        request_pairing(&client, &payload, &d, |_| {
            let io = a.take();
            async move { io.ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected)) }
        }),
        async {
            let incoming = accept_pair(b, &p, server.clone()).await.unwrap();
            let refused = PairAck::Refused(PairRefusal::Busy);
            assert!(incoming.respond(refused).await.unwrap().is_none());
        },
    ));
    assert!(matches!(answer, Ok(PairAnswer::Refused(PairRefusal::Busy))));

    // Accepted, then the device cancels while the server waits.
    let (a, b) = duplex();
    let mut a = Some(a);
    let (_, reason) = block_on(zip(
        async {
            let answer = request_pairing(&client, &payload, &d, |_| {
                let io = a.take();
                async move { io.ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected)) }
            })
            .await
            .unwrap();
            let PairAnswer::Accepted(pending) = answer else {
                panic!("refused")
            };
            pending.cancel().await;
        },
        async {
            let incoming = accept_pair(b, &p, server.clone()).await.unwrap();
            let mut held = incoming
                .respond(PairAck::Accepted { expires_in_secs: 5 })
                .await
                .unwrap()
                .unwrap();
            let reason = held.closed().await;
            assert!(matches!(
                held.send_result(PairResult::Added).await,
                Err(LinkError::Closed)
            ));
            reason
        },
    ));
    assert!(matches!(reason, CloseReason::PeerClosed));
}

#[test]
fn no_address_answering_is_an_error() {
    let client = client("phone");
    let server = generate_keypair().unwrap();
    let r = block_on(connect::<Duplex, _, _>(
        &client,
        &server.public,
        &addrs(&["a", "b"]),
        "noise.static.none",
        None,
        |_| async { Err(io::Error::from(io::ErrorKind::ConnectionRefused)) },
    ));
    // The key is not in the vault: refused before any dial.
    assert!(matches!(r, Err(LinkError::Vault(_))));
    client.vault().generate("noise.static.k").unwrap();
    let r = block_on(connect::<Duplex, _, _>(
        &client,
        &server.public,
        &addrs(&["a", "b"]),
        "noise.static.k",
        None,
        |_| async { Err(io::Error::from(io::ErrorKind::ConnectionRefused)) },
    ));
    let Err(LinkError::Io(e)) = r else {
        panic!("{r:?}", r = r.err())
    };
    assert_eq!(e.kind(), io::ErrorKind::ConnectionRefused);
}

#[test]
fn tokio_code_drives_it_through_async_compat() {
    use async_compat::Compat;
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    rt.block_on(async {
        let p = hltest();
        let server = Arc::new(generate_keypair().unwrap());
        let device = generate_keypair().unwrap();
        let device_key = device.public;
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (c, s) = zip(
            reconnect(Compat::new(a), &p, device, &server.public, None),
            accept(Compat::new(b), &p, server.clone(), |k| *k == device_key),
        )
        .await;
        let (mut c, mut s) = (c.unwrap(), s.unwrap().stream);
        c.send(1, b"over tokio").await.unwrap();
        assert_eq!(s.recv().await.unwrap(), (1, b"over tokio".to_vec()));
    });
}
