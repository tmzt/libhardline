//! The link and the pairing request over `tokio::io::duplex`: pairing
//! then reconnecting, and the stream's behaviour.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use libhardline_core::proto::{
    MAX_CHUNK, MAX_MESSAGE, MODE_PAIR, PairAck, PairRefusal, PairRequest, PairResult, Profile,
    pairing_words,
};
use libhardline_core::{
    CloseReason, Connection, Event, LinkError, Output, StaticKeypair, generate_keypair,
    generate_offer,
};
use libhardline_tokio::{
    Incoming, LinkStream, PairAnswer, accept, accept_incoming, reconnect, request_pairing_over,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

fn hltest() -> Profile {
    Profile::builder().url_scheme("hltest").build().unwrap()
}

fn pipe() -> (DuplexStream, DuplexStream) {
    duplex(256 * 1024)
}

/// A client and a server link with `first` carried in the handshake.
async fn connected() -> (LinkStream<DuplexStream>, LinkStream<DuplexStream>) {
    let server = generate_keypair().unwrap();
    let device = generate_keypair().unwrap();
    let (a, b) = pipe();
    let profile = hltest();
    let device_public = device.public;
    let (client, accepted) = tokio::join!(
        reconnect(a, &profile, device, &server.public, Some(b"hello")),
        accept(b, &profile, server.clone(), |k| *k == device_public),
    );
    let accepted = accepted.unwrap();
    assert_eq!(accepted.first_message.as_deref(), Some(&b"hello"[..]));
    (client.unwrap(), accepted.stream)
}

#[tokio::test]
async fn pairing_then_reconnecting() {
    let profile = hltest();
    let server = generate_keypair().unwrap();
    let device = generate_keypair().unwrap();
    let offer = generate_offer().unwrap();
    let authorized = Arc::new(Mutex::new(HashSet::new()));

    // The pairing request.
    let (a, b) = pipe();
    let request = PairRequest {
        device_key: device.public,
        name: "pixel".to_string(),
        offer,
    };
    let serve = {
        let (profile, server, authorized) = (profile.clone(), server.clone(), authorized.clone());
        async move {
            let incoming = accept_incoming(b, &profile, server, |_| false)
                .await
                .unwrap();
            let Incoming::Pair(incoming) = incoming else {
                panic!("not a pairing request")
            };
            let requested = incoming.request.clone().unwrap();
            assert_eq!(requested.device, "pixel");
            assert_eq!(requested.offer, offer);
            let held = incoming
                .respond(PairAck::Accepted {
                    expires_in_secs: 60,
                })
                .await
                .unwrap()
                .expect("held");
            authorized.lock().unwrap().insert(requested.key);
            held.send_result(PairResult::Added).await.unwrap();
            requested.words
        }
    };
    let ask = async {
        match request_pairing_over(a, &profile, &server.public, &request)
            .await
            .unwrap()
        {
            PairAnswer::Accepted(mut pending) => {
                assert_eq!(pending.expires_in_secs(), 60);
                assert_eq!(pending.device_key(), device.public);
                let words = pending.words();
                (words, pending.wait().await.unwrap())
            }
            PairAnswer::Refused(r) => panic!("refused: {r:?}"),
        }
    };
    let (server_words, (device_words, result)) = tokio::join!(serve, ask);
    assert_eq!(result, PairResult::Added);
    assert_eq!(server_words, device_words);
    assert_eq!(
        device_words,
        pairing_words(&profile, &server.public, &offer, &device.public)
    );

    // The first link with the new key.
    let (a, b) = pipe();
    let allowed = authorized.clone();
    let (client, accepted) = tokio::join!(
        reconnect(a, &profile, device.clone(), &server.public, Some(b"hello")),
        accept_incoming(b, &profile, server.clone(), move |k| allowed
            .lock()
            .unwrap()
            .contains(k)),
    );
    let mut client = client.unwrap();
    let Ok(Incoming::Link(accepted)) = accepted else {
        panic!("not a link")
    };
    assert_eq!(accepted.peer, device.public);
    assert_eq!(accepted.first_message.as_deref(), Some(&b"hello"[..]));
    assert_eq!(client.peer(), &server.public);
    let mut stream = accepted.stream;
    stream.send_message(b"welcome").await.unwrap();
    assert_eq!(client.recv_message().await.unwrap(), b"welcome");
    client.send(1, b"screen").await.unwrap();
    assert_eq!(stream.recv().await.unwrap(), (1, b"screen".to_vec()));
}

#[tokio::test]
async fn a_refused_pairing_request_carries_its_reason() {
    let profile = hltest();
    let server = generate_keypair().unwrap();
    let (a, b) = pipe();
    let request = PairRequest {
        device_key: [7; 32],
        name: "pixel".to_string(),
        offer: [1; 16],
    };
    let serve = async {
        let incoming = libhardline_tokio::accept_pair(b, &profile, server.clone())
            .await
            .unwrap();
        let held = incoming
            .respond(PairAck::Refused(PairRefusal::WrongOffer))
            .await
            .unwrap();
        assert!(held.is_none());
    };
    let (answer, ()) = tokio::join!(
        request_pairing_over(a, &profile, &server.public, &request),
        serve
    );
    assert!(matches!(
        answer.unwrap(),
        PairAnswer::Refused(PairRefusal::WrongOffer)
    ));
}

#[tokio::test]
async fn a_pairing_request_to_the_wrong_server_key_fails() {
    let profile = hltest();
    let server = generate_keypair().unwrap();
    let other = generate_keypair().unwrap();
    let (a, b) = pipe();
    let request = PairRequest {
        device_key: [7; 32],
        name: "pixel".to_string(),
        offer: [1; 16],
    };
    let serve = async {
        // The server cannot read it.
        assert!(
            libhardline_tokio::accept_pair(b, &profile, server)
                .await
                .is_err()
        );
    };
    let (answer, ()) = tokio::join!(
        request_pairing_over(a, &profile, &other.public, &request),
        serve
    );
    assert!(answer.is_err());
}

#[tokio::test]
async fn a_server_not_taking_requests_drops_them_unanswered() {
    let profile = hltest();
    let server = generate_keypair().unwrap();
    let (a, b) = pipe();
    let request = PairRequest {
        device_key: [7; 32],
        name: "pixel".to_string(),
        offer: [1; 16],
    };
    let serve = async {
        let incoming = accept_incoming(b, &profile, server.clone(), |_| false)
            .await
            .unwrap();
        drop(incoming);
    };
    let (answer, ()) = tokio::join!(
        request_pairing_over(a, &profile, &server.public, &request),
        serve
    );
    assert!(matches!(answer, Err(LinkError::Closed)));
}

#[tokio::test]
async fn the_device_cancelling_is_seen_by_the_server() {
    let profile = hltest();
    let server = generate_keypair().unwrap();
    let (a, b) = pipe();
    let request = PairRequest {
        device_key: [7; 32],
        name: "pixel".to_string(),
        offer: [1; 16],
    };
    let serve = async {
        let incoming = libhardline_tokio::accept_pair(b, &profile, server.clone())
            .await
            .unwrap();
        let mut held = incoming
            .respond(PairAck::Accepted {
                expires_in_secs: 60,
            })
            .await
            .unwrap()
            .unwrap();
        let reason = held.closed().await;
        assert!(matches!(reason, CloseReason::PeerClosed), "{reason:?}");
        assert!(held.send_result(PairResult::Added).await.is_err());
    };
    let ask = async {
        let PairAnswer::Accepted(pending) =
            request_pairing_over(a, &profile, &server.public, &request)
                .await
                .unwrap()
        else {
            panic!("refused")
        };
        pending.cancel().await;
    };
    tokio::join!(serve, ask);
}

#[tokio::test]
async fn an_unauthorized_key_gets_no_reply() {
    let profile = hltest();
    let server = generate_keypair().unwrap();
    let device = generate_keypair().unwrap();
    let (a, b) = pipe();
    let serve = async {
        let r = accept(b, &profile, server.clone(), |_| false).await;
        assert!(matches!(r, Err(LinkError::Unauthorized)));
    };
    let (client, ()) = tokio::join!(reconnect(a, &profile, device, &server.public, None), serve);
    assert!(matches!(client, Err(LinkError::Closed)));
}

#[tokio::test]
async fn an_unknown_mode_byte_and_the_pairing_mode_are_refused_by_accept() {
    let profile = hltest();
    let server = generate_keypair().unwrap();
    for mode in [0x01, MODE_PAIR] {
        let (mut a, b) = pipe();
        a.write_all(&[mode, 0, 0]).await.unwrap();
        let r = accept(b, &profile, server.clone(), |_| true).await;
        assert!(matches!(r, Err(LinkError::UnknownMode(m)) if m == mode));
    }
    let (mut a, b) = pipe();
    a.write_all(&[0x01]).await.unwrap();
    let r = accept_incoming(b, &profile, server, |_| true).await;
    assert!(matches!(r, Err(LinkError::UnknownMode(1))));
}

#[tokio::test]
async fn a_server_with_another_key_closes_with_no_reply() {
    let profile = hltest();
    let server = generate_keypair().unwrap();
    let other = generate_keypair().unwrap();
    let device = generate_keypair().unwrap();
    let (a, b) = pipe();
    let (client, _) = tokio::join!(
        reconnect(a, &profile, device, &other.public, None),
        accept(b, &profile, server, |_| true),
    );
    // The server cannot read the handshake and drops it.
    assert!(
        matches!(client, Err(LinkError::Closed)),
        "{:?}",
        client.err()
    );
}

#[tokio::test]
async fn one_mib_round_trips_in_many_frames() {
    let (mut client, mut server) = connected().await;
    let big: Vec<u8> = (0..MAX_MESSAGE).map(|i| i as u8).collect();
    assert!(big.len() > 16 * MAX_CHUNK);
    let (sent, got) = tokio::join!(client.send_message(&big), server.recv_message());
    sent.unwrap();
    assert_eq!(got.unwrap(), big);
    // And back, with small ones after it.
    let (sent, got) = tokio::join!(
        async {
            server.send(2, &big).await?;
            server.send_message(b"after").await
        },
        async {
            let a = client.recv().await?;
            let b = client.recv_message().await?;
            Ok::<_, LinkError>((a, b))
        }
    );
    sent.unwrap();
    let (a, b) = got.unwrap();
    assert_eq!(a, (2, big));
    assert_eq!(b, b"after");
}

#[tokio::test]
async fn a_message_over_the_limit_or_protocol_15_is_refused_and_the_link_stays() {
    let (mut client, mut server) = connected().await;
    let over = vec![0u8; MAX_MESSAGE + 1];
    assert!(matches!(
        client.send_message(&over).await,
        Err(LinkError::MessageTooLarge)
    ));
    assert!(matches!(
        client.send(15, b"x").await,
        Err(LinkError::Protocol(15))
    ));
    client.send_message(b"still here").await.unwrap();
    assert_eq!(server.recv_message().await.unwrap(), b"still here");
}

#[tokio::test]
async fn protocols_1_and_2_come_through_recv() {
    let (mut client, mut server) = connected().await;
    client.send(1, b"terminal").await.unwrap();
    client.send(2, b"blob").await.unwrap();
    client.send(14, b"last").await.unwrap();
    assert_eq!(server.recv().await.unwrap(), (1, b"terminal".to_vec()));
    assert_eq!(server.recv().await.unwrap(), (2, b"blob".to_vec()));
    assert_eq!(server.recv().await.unwrap(), (14, b"last".to_vec()));
}

#[tokio::test]
async fn recv_message_refuses_another_protocol_and_closes() {
    let (mut client, mut server) = connected().await;
    client.send(1, b"terminal").await.unwrap();
    assert!(matches!(
        server.recv_message().await,
        Err(LinkError::BadFrame)
    ));
    assert!(matches!(server.recv().await, Err(LinkError::Closed)));
    assert!(matches!(
        server.send_message(b"x").await,
        Err(LinkError::Closed)
    ));
    // The server shut the transport down.
    assert!(matches!(client.recv().await, Err(LinkError::Closed)));
}

#[tokio::test]
async fn close_is_the_end_of_the_stream_for_the_peer() {
    let (mut client, mut server) = connected().await;
    client.send_message(b"bye").await.unwrap();
    client.close().await.unwrap();
    client.close().await.unwrap();
    assert!(matches!(
        client.send_message(b"x").await,
        Err(LinkError::Closed)
    ));
    assert_eq!(server.recv_message().await.unwrap(), b"bye");
    assert!(matches!(server.recv().await, Err(LinkError::Closed)));
}

#[tokio::test]
async fn split_halves_carry_messages_both_ways_at_once() {
    let (client, server) = connected().await;
    let (mut cr, mut cw) = client.into_split();
    let (mut sr, mut sw) = server.into_split();
    let a = tokio::spawn(async move {
        for i in 0..50u8 {
            cw.send(u16::from(i % 3), &[i; 3000]).await.unwrap();
        }
        cw.close().await.unwrap();
    });
    let b = tokio::spawn(async move {
        for i in 0..50u8 {
            sw.send_message(&[i]).await.unwrap();
        }
    });
    for i in 0..50u8 {
        assert_eq!(sr.recv().await.unwrap(), (u16::from(i % 3), vec![i; 3000]));
        assert_eq!(cr.recv_message().await.unwrap(), vec![i]);
    }
    // The client closed its sending half: the server reads the end.
    assert!(matches!(sr.recv().await, Err(LinkError::Closed)));
    a.await.unwrap();
    b.await.unwrap();
}

#[tokio::test]
async fn recv_is_cancel_safe() {
    let (mut client, mut server) = connected().await;
    // A recv dropped before anything came.
    assert!(
        tokio::time::timeout(Duration::from_millis(20), server.recv())
            .await
            .is_err()
    );
    // A recv dropped half way through a message.
    let big = vec![9u8; 4 * MAX_CHUNK];
    let (sent, got) = tokio::join!(
        client.send_message(&big),
        tokio::time::timeout(Duration::from_millis(1), server.recv())
    );
    sent.unwrap();
    let message = match got {
        Ok(got) => got.unwrap().1,
        Err(_) => server.recv_message().await.unwrap(),
    };
    assert_eq!(message, big);
    client.send_message(b"next").await.unwrap();
    assert_eq!(server.recv_message().await.unwrap(), b"next");
}

#[tokio::test]
async fn messages_that_come_with_the_handshake_reply_are_kept() {
    // A server, driven by hand, writes its handshake reply and two
    // messages in one write: the client reads them in one read.
    let server = generate_keypair().unwrap();
    let device: StaticKeypair = generate_keypair().unwrap();
    let profile = hltest();
    let (a, mut b) = pipe();
    let serve = async {
        let mut c = Connection::server(&profile, server.clone()).unwrap();
        let mut buf = vec![0u8; 4096];
        let mut mode = [0u8; 1];
        b.read_exact(&mut mode).await.unwrap();
        let mut out = Vec::new();
        loop {
            let n = b.read(&mut buf).await.unwrap();
            c.handle_input(&buf[..n]).unwrap();
            let mut ready = false;
            while let Some(o) = c.poll_output() {
                match o {
                    Output::Event(Event::Authorize { .. }) => c.authorize(true).unwrap(),
                    Output::Event(Event::Ready { .. }) => ready = true,
                    Output::Transmit(bytes) => out.extend_from_slice(&bytes),
                    _ => {}
                }
            }
            if ready {
                break;
            }
        }
        c.send(0, b"first").unwrap();
        c.send(2, b"second").unwrap();
        while let Some(o) = c.poll_output() {
            if let Output::Transmit(bytes) = o {
                out.extend_from_slice(&bytes);
            }
        }
        b.write_all(&out).await.unwrap();
        b
    };
    let (mut client, _b) = tokio::join!(
        async {
            reconnect(a, &profile, device, &server.public, None)
                .await
                .unwrap()
        },
        serve
    );
    assert_eq!(client.recv().await.unwrap(), (0, b"first".to_vec()));
    assert_eq!(client.recv().await.unwrap(), (2, b"second".to_vec()));
}
