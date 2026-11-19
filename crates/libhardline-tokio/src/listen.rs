//! The server's listener: a libhardline-server [`Server`] on a tokio
//! [`TcpListener`].
//!
//! [`listen`] binds the address and accepts connections in a task of its
//! own, each connection's handshake in a task of its own within
//! [`HANDSHAKE_TIMEOUT`]:
//!
//! * A link ([`MODE_RECONNECT`](libhardline_core::proto::MODE_RECONNECT))
//!   from a key the authorized-keys file lists ([`Server::authorize`],
//!   read at each connection) is handed to [`Listener::accept`] with its
//!   entry. Any other key gets no reply.
//! * A pairing request ([`MODE_PAIR`](libhardline_core::proto::MODE_PAIR))
//!   goes to the open pairing run, if there is one: [`Listener::pair`]
//!   takes an [`Offer`] from [`Server::offer_pairing`] and returns a
//!   [`PairingRun`], which surfaces the offer's events
//!   ([`PairingRun::next_event`]) and takes the owner's answer
//!   ([`PairingRun::accept`], [`PairingRun::deny`]). The listener writes
//!   each request's ack and the result, holds the accepted request's
//!   connection meanwhile, and ends the run when the offer expires. With
//!   no run open, a pairing request is dropped with no reply.
//!
//! What the app does over an accepted link is its own.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use libhardline_core::proto::{PairAck, PairResult, PairingPayload, PairingStringError};
use libhardline_core::{CloseReason, LinkError, PairEvent};
use libhardline_server::{
    Accepted as Added, AnswerError, AuthEntry, Offer, OfferEvent, OfferOutput, Server,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::link::{Incoming, PairIncoming, accept_incoming};
use crate::stream::LinkStream;

/// How long a connection has to finish its handshake (for a pairing
/// request, to be read and acked), and to be sent its pairing result.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// How many accepted links wait for [`Listener::accept`] before the
/// listener waits too.
const QUEUED_LINKS: usize = 16;

/// An accepted link: the stream, the peer's authorized-keys entry, and the
/// message the client carried in its first handshake message, if any.
pub type Linked = (LinkStream<TcpStream>, AuthEntry, Option<Vec<u8>>);

/// Binds `addr` and starts accepting connections for `server`; see the
/// [module](self). Must be called within a tokio runtime. Dropping the
/// [`Listener`] stops accepting; connections already open carry on.
pub async fn listen(server: Arc<Server>, addr: SocketAddr) -> io::Result<Listener> {
    let tcp = TcpListener::bind(addr).await?;
    let local = tcp.local_addr()?;
    let shared = Arc::new(Shared {
        server,
        run: Mutex::new(Run::default()),
        changed: Notify::new(),
    });
    let (links, queue) = mpsc::channel(QUEUED_LINKS);
    let task = tokio::spawn(accept_loop(tcp, Arc::clone(&shared), links));
    Ok(Listener {
        local,
        shared,
        queue,
        task,
    })
}

/// A bound server; see the [module](self).
pub struct Listener {
    local: SocketAddr,
    shared: Arc<Shared>,
    queue: mpsc::Receiver<Linked>,
    task: JoinHandle<()>,
}

impl Listener {
    /// The address bound, with the port the system chose for port 0.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// The server.
    pub fn server(&self) -> &Arc<Server> {
        &self.shared.server
    }

    /// The next link from an authorized key, with its entry and first
    /// message. Cancel-safe. Connections that fail their handshake, or
    /// whose key is not authorized, are logged and never returned.
    pub async fn accept(&mut self) -> io::Result<Linked> {
        self.queue
            .recv()
            .await
            .ok_or_else(|| io::Error::other("the listener stopped"))
    }

    /// Opens `offer` (from [`Server::offer_pairing`]) as the pairing run
    /// that pairing requests go to, closing the run open before, if any
    /// ([`Offer::close`]). The run's expiry is driven by a timer task.
    /// Dropping the returned [`PairingRun`] closes the offer.
    pub fn pair(&self, offer: Offer) -> PairingRun {
        let payload = offer.payload().clone();
        let generation = {
            let mut run = self.shared.lock();
            run.end_offer();
            run.generation += 1;
            run.offer = Some(offer);
            run.generation
        };
        self.shared.changed.notify_one();
        tokio::spawn(expire(Arc::clone(&self.shared), generation));
        PairingRun {
            shared: Arc::clone(&self.shared),
            generation,
            payload,
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// An open pairing run, made by [`Listener::pair`]. Dropping it, or
/// another [`Listener::pair`], closes its offer: a held device is told
/// `Refused`.
pub struct PairingRun {
    shared: Arc<Shared>,
    generation: u64,
    payload: PairingPayload,
}

impl PairingRun {
    /// Runs `f` on the offer while it is this run's.
    fn with_offer<R>(&self, f: impl FnOnce(&mut Offer) -> R) -> Option<R> {
        let mut run = self.shared.lock();
        if run.generation != self.generation {
            return None;
        }
        let r = run.offer.as_mut().map(f);
        run.pump(&self.shared.changed);
        r
    }

    /// The pairing link as a URL in the server profile's scheme, for a QR
    /// code or to paste.
    pub fn url(&self) -> Result<String, PairingStringError> {
        self.payload.url(self.shared.server.profile())
    }

    /// The pairing link as a bare pairing string.
    pub fn string(&self) -> Result<String, PairingStringError> {
        self.payload.encode(self.shared.server.profile())
    }

    /// The pairing link's payload: the server's key, the addresses and the
    /// offer.
    pub fn payload(&self) -> &PairingPayload {
        &self.payload
    }

    /// The next thing that happened to the run: [`OfferEvent::Request`]
    /// (show the words and ask the owner, then [`accept`](Self::accept) or
    /// [`deny`](Self::deny)) or [`OfferEvent::Ended`]. `None` once the run
    /// is over and its events are read: answered, ended, or replaced by
    /// another run. Cancel-safe.
    pub async fn next_event(&self) -> Option<OfferEvent> {
        loop {
            {
                let mut run = self.shared.lock();
                if run.generation != self.generation {
                    return None;
                }
                if let Some(event) = run.events.pop_front() {
                    return Some(event);
                }
                if run.offer.as_ref().is_none_or(Offer::is_finished) {
                    return None;
                }
            }
            self.shared.changed.notified().await;
        }
    }

    /// The owner's yes to the held request: as [`Offer::accept`] (its key
    /// added to the authorized-keys file as `name`, else the device's own
    /// name, with `roles`), and the device told `Added`.
    pub fn accept(
        &self,
        name: Option<&str>,
        roles: Vec<String>,
        replace: bool,
    ) -> Result<Added, AnswerError> {
        self.with_offer(|o| o.accept(name, roles, replace, Instant::now()))
            .unwrap_or(Err(AnswerError::NotHeld))
    }

    /// The owner's no to the held request: as [`Offer::deny`], and the
    /// device told `Refused`.
    pub fn deny(&self) -> Result<(), AnswerError> {
        self.with_offer(|o| o.deny(Instant::now()))
            .unwrap_or(Err(AnswerError::NotHeld))
    }

    /// Ends the run for good, as dropping it does.
    pub fn close(self) {}
}

impl Drop for PairingRun {
    fn drop(&mut self) {
        let mut run = self.shared.lock();
        if run.generation == self.generation {
            run.end_offer();
        }
    }
}

struct Shared {
    server: Arc<Server>,
    run: Mutex<Run>,
    /// Told when the run has new events or changes.
    changed: Notify,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Run> {
        self.run.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// The open pairing run, if any, and the held sessions waiting for their
/// results.
#[derive(Default)]
struct Run {
    offer: Option<Offer>,
    /// Which [`Listener::pair`] made `offer`.
    generation: u64,
    /// The next pairing session's number; never reused.
    next_session: u64,
    /// Each held session's way to its result.
    sessions: HashMap<u64, oneshot::Sender<PairResult>>,
    /// The offer's events, not yet read by its [`PairingRun`].
    events: VecDeque<OfferEvent>,
}

impl Run {
    /// Carries out what the offer asks: events are queued for the run,
    /// results sent to their sessions.
    fn pump(&mut self, changed: &Notify) {
        let Run {
            offer,
            sessions,
            events,
            ..
        } = self;
        let Some(offer) = offer.as_mut() else { return };
        let mut any = false;
        while let Some(out) = offer.poll_output() {
            match out {
                OfferOutput::Event(event) => {
                    events.push_back(event);
                    any = true;
                }
                OfferOutput::Result { session, result } => {
                    if let Some(tell) = sessions.remove(&session) {
                        let _ = tell.send(result);
                        any = true;
                    }
                }
            }
        }
        if any {
            changed.notify_one();
        }
    }

    /// Closes the open offer, telling a held device `Refused`, and drops
    /// it and its unread events.
    fn end_offer(&mut self) {
        if let Some(offer) = self.offer.as_mut() {
            offer.close();
            while let Some(out) = offer.poll_output() {
                if let OfferOutput::Result { session, result } = out
                    && let Some(tell) = self.sessions.remove(&session)
                {
                    let _ = tell.send(result);
                }
            }
        }
        self.offer = None;
        self.events.clear();
    }
}

/// Ends the run of `generation` when its offer expires.
async fn expire(shared: Arc<Shared>, generation: u64) {
    loop {
        let deadline = {
            let run = shared.lock();
            match run.offer.as_ref() {
                Some(offer) if run.generation == generation => offer.poll_timeout(),
                _ => None,
            }
        };
        let Some(deadline) = deadline else { return };
        tokio::time::sleep_until(deadline.into()).await;
        let mut run = shared.lock();
        if run.generation != generation {
            return;
        }
        if let Some(offer) = run.offer.as_mut() {
            offer.handle_timeout(Instant::now());
        }
        run.pump(&shared.changed);
    }
}

async fn accept_loop(tcp: TcpListener, shared: Arc<Shared>, links: mpsc::Sender<Linked>) {
    loop {
        match tcp.accept().await {
            Ok((stream, peer)) => {
                tokio::spawn(handle(Arc::clone(&shared), stream, peer, links.clone()));
            }
            Err(e) => {
                log::warn!("link accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn handle(
    shared: Arc<Shared>,
    stream: TcpStream,
    peer: SocketAddr,
    links: mpsc::Sender<Linked>,
) {
    if let Err(e) = socket2::SockRef::from(&stream).set_keepalive(true) {
        log::warn!("link {peer}: SO_KEEPALIVE: {e}");
    }
    let server = &shared.server;
    let mut known: Option<AuthEntry> = None;
    let incoming = timeout(
        HANDSHAKE_TIMEOUT,
        accept_incoming(stream, server.profile(), server.static_key(), |key| {
            known = server.authorize(key);
            known.is_some()
        }),
    )
    .await;
    match incoming {
        Ok(Ok(Incoming::Link(accepted))) => {
            let Some(entry) = known else { return };
            log::info!("Link connection from '{}' ({peer})", entry.name);
            let _ = links
                .send((accepted.stream, entry, accepted.first_message))
                .await;
        }
        Ok(Ok(Incoming::Pair(incoming))) => pair(&shared, *incoming, peer).await,
        Ok(Err(e)) => log::info!("Refused a link connection from {peer}: {e}"),
        Err(_) => log::info!("Refused a link connection from {peer}: the handshake timed out"),
    }
}

/// A pairing request: acked as the open offer says, and an accepted one
/// held until the run answers it or the device goes.
async fn pair(shared: &Shared, incoming: PairIncoming<TcpStream>, peer: SocketAddr) {
    let event = match &incoming.request {
        Ok(r) => PairEvent::Request {
            words: r.words,
            device: r.device.clone(),
            key: r.key,
            offer: r.offer,
        },
        Err(e) => PairEvent::Malformed(*e),
    };
    let (session, ack, told) = {
        let mut run = shared.lock();
        let session = run.next_session;
        run.next_session += 1;
        let Some(offer) = run.offer.as_mut() else {
            log::info!("Dropped a pairing request from {peer}: no pairing offer is open");
            return;
        };
        let ack = offer.handle_session_event(session, &event, Instant::now());
        let told = matches!(ack, Some(PairAck::Accepted { .. })).then(|| {
            let (tell, told) = oneshot::channel();
            run.sessions.insert(session, tell);
            told
        });
        run.pump(&shared.changed);
        (session, ack, told)
    };
    let Some(ack) = ack else {
        log::info!("Dropped a pairing request from {peer}: the pairing offer is closed");
        return;
    };
    let responded = timeout(HANDSHAKE_TIMEOUT, incoming.respond(ack)).await;
    let Some(told) = told else {
        log::info!("Refused a pairing request from {peer}: {ack:?}");
        return;
    };
    let reason = match responded {
        Ok(Ok(Some(mut held))) => {
            {
                let mut run = shared.lock();
                if let Some(offer) = run.offer.as_mut() {
                    offer.ack_written(session);
                }
                run.pump(&shared.changed);
            }
            tokio::select! {
                result = told => {
                    if let Ok(result) = result {
                        let _ = timeout(HANDSHAKE_TIMEOUT, held.send_result(result)).await;
                    }
                    return;
                }
                reason = held.closed() => reason,
            }
        }
        Ok(Ok(None)) => CloseReason::Done,
        Ok(Err(e)) => CloseReason::Error(e),
        Err(_) => CloseReason::Error(LinkError::Closed),
    };
    let mut run = shared.lock();
    run.sessions.remove(&session);
    if let Some(offer) = run.offer.as_mut() {
        offer.handle_session_event(session, &PairEvent::Ended(reason), Instant::now());
    }
    run.pump(&shared.changed);
}
