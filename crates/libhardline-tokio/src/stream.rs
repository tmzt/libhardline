//! [`LinkStream`]: an open link over any tokio byte stream, driving a
//! libhardline-core [`Connection`].

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use libhardline_core::proto::KEY_LEN;
use libhardline_core::{CloseReason, Connection, Event, LinkError, Output};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};

/// How much one read takes from the transport.
pub(crate) const READ_BUF: usize = 64 * 1024;

/// The error a closed link's [`CloseReason`] is reported as: the link's
/// own error, or [`LinkError::Closed`] when it was closed (by the peer, by
/// this side, or after an exchange that ended as it should).
pub(crate) fn close_error(reason: CloseReason) -> LinkError {
    match reason {
        CloseReason::Error(e) => e,
        CloseReason::Unreachable { last: Some(last) } => close_error(*last),
        _ => LinkError::Closed,
    }
}

/// The receiving side's state: messages already read, and the error the
/// link closed with, reported once they are taken.
pub(crate) struct Inbox {
    messages: VecDeque<(u16, Vec<u8>)>,
    failed: Option<LinkError>,
    buf: Vec<u8>,
}

impl Inbox {
    /// The inbox after a handshake, with the events that came with it.
    fn new(events: VecDeque<Event>) -> Self {
        let mut inbox = Inbox {
            messages: VecDeque::new(),
            failed: None,
            buf: vec![0u8; READ_BUF],
        };
        for event in events {
            inbox.take(event);
        }
        inbox
    }

    fn take(&mut self, event: Event) {
        match event {
            Event::Message { protocol, bytes } => self.messages.push_back((protocol, bytes)),
            Event::Closed(reason) => self.failed = Some(close_error(reason)),
            _ => {}
        }
    }

    /// Reads until one whole message is in. Cancel-safe: a message is
    /// taken only when it is returned, and the bytes of one read go to the
    /// connection before the next await.
    async fn next<R: AsyncRead + Unpin>(
        &mut self,
        io: &mut R,
        conn: &Mutex<Connection>,
    ) -> Result<(u16, Vec<u8>), LinkError> {
        loop {
            if let Some(message) = self.messages.pop_front() {
                return Ok(message);
            }
            if let Some(e) = self.failed.take() {
                return Err(e);
            }
            let read = io.read(&mut self.buf).await;
            let mut c = conn.lock().unwrap();
            match read {
                Ok(0) => c.handle_eof(),
                Ok(n) => {
                    if c.handle_input(&self.buf[..n]).is_err() {
                        self.failed = Some(LinkError::Closed);
                    }
                }
                Err(e) => {
                    c.close(CloseReason::Local);
                    drain_events(&mut c);
                    return Err(e.into());
                }
            }
            while let Some(out) = c.poll_output() {
                if let Output::Event(event) = out {
                    self.take(event);
                }
            }
        }
    }
}

fn drain_events(c: &mut Connection) {
    while c.poll_output().is_some() {}
}

/// Seals one message on the shared connection: the bytes to write.
fn seal(conn: &Mutex<Connection>, protocol: u16, msg: &[u8]) -> Result<Vec<u8>, LinkError> {
    let mut c = conn.lock().unwrap();
    c.send(protocol, msg)?;
    let mut bytes = Vec::new();
    let mut closed = None;
    while let Some(out) = c.poll_output() {
        match out {
            Output::Transmit(b) => bytes.extend_from_slice(&b),
            Output::Event(Event::Closed(reason)) => closed = Some(close_error(reason)),
            _ => {}
        }
    }
    match closed {
        Some(e) => Err(e),
        None => Ok(bytes),
    }
}

async fn write<W: AsyncWrite + Unpin>(io: &mut W, bytes: &[u8]) -> Result<(), LinkError> {
    io.write_all(bytes).await?;
    io.flush().await?;
    Ok(())
}

/// An open link: the handshake has finished, and whole messages go both
/// ways, each with its protocol number (0 to 14). One
/// [`send`](Self::send) is one [`recv`](Self::recv) on the other side;
/// [`send_message`](Self::send_message) and
/// [`recv_message`](Self::recv_message) are protocol 0.
///
/// [`recv`](Self::recv) and [`recv_message`](Self::recv_message) are
/// cancel-safe: a message is taken only when it is returned. A send
/// dropped part way through leaves the peer out of step, as writing to
/// any stream would. To read and write at once,
/// [`into_split`](Self::into_split) the stream.
///
/// After any error but a refused send ([`LinkError::MessageTooLarge`],
/// [`LinkError::Protocol`]) the link is closed: the transport is shut
/// down, and every later call is [`LinkError::Closed`].
pub struct LinkStream<T> {
    io: T,
    conn: Arc<Mutex<Connection>>,
    peer_key: [u8; KEY_LEN],
    inbox: Inbox,
    closed: bool,
}

impl<T: AsyncRead + AsyncWrite + Unpin> LinkStream<T> {
    /// The stream over `io` for `conn`, whose handshake has finished, with
    /// the events that came with the handshake (messages read after it).
    pub(crate) fn new(
        io: T,
        conn: Connection,
        peer_key: [u8; KEY_LEN],
        events: VecDeque<Event>,
    ) -> Self {
        LinkStream {
            io,
            conn: Arc::new(Mutex::new(conn)),
            peer_key,
            inbox: Inbox::new(events),
            closed: false,
        }
    }

    /// The peer's static X25519 public key, authenticated by the handshake.
    pub fn peer(&self) -> &[u8; KEY_LEN] {
        &self.peer_key
    }

    /// The transport, for example to read its peer address.
    pub fn get_ref(&self) -> &T {
        &self.io
    }

    /// Sends one message of `protocol`, in as many frames as it needs.
    /// Refused without sending anything, leaving the link open: a protocol
    /// above 14 ([`LinkError::Protocol`]) or a message over
    /// [`MAX_MESSAGE`](libhardline_core::proto::MAX_MESSAGE)
    /// ([`LinkError::MessageTooLarge`]).
    pub async fn send(&mut self, protocol: u16, msg: &[u8]) -> Result<(), LinkError> {
        if self.closed {
            return Err(LinkError::Closed);
        }
        let bytes = match seal(&self.conn, protocol, msg) {
            Ok(bytes) => bytes,
            Err(e @ (LinkError::MessageTooLarge | LinkError::Protocol(_))) => return Err(e),
            Err(e) => {
                self.fail().await;
                return Err(e);
            }
        };
        let r = write(&mut self.io, &bytes).await;
        if r.is_err() {
            self.fail().await;
        }
        r
    }

    /// Sends one message of protocol 0, as [`send`](Self::send) does.
    pub async fn send_message(&mut self, msg: &[u8]) -> Result<(), LinkError> {
        self.send(0, msg).await
    }

    /// Receives one whole message of any protocol: its number and bytes.
    /// On any error, including a message reassembled past
    /// [`MAX_MESSAGE`](libhardline_core::proto::MAX_MESSAGE) or a frame
    /// that carries protocol 15, the link is closed. The peer closing the
    /// link is [`LinkError::Closed`].
    pub async fn recv(&mut self) -> Result<(u16, Vec<u8>), LinkError> {
        if self.closed {
            return Err(LinkError::Closed);
        }
        let r = self.inbox.next(&mut self.io, &self.conn).await;
        if r.is_err() {
            self.fail().await;
        }
        r
    }

    /// Receives one whole message of protocol 0. A message of any other
    /// protocol is [`LinkError::BadFrame`] and closes the link, as
    /// [`recv`](Self::recv)'s errors do.
    pub async fn recv_message(&mut self) -> Result<Vec<u8>, LinkError> {
        match self.recv().await? {
            (0, bytes) => Ok(bytes),
            _ => {
                self.fail().await;
                Err(LinkError::BadFrame)
            }
        }
    }

    /// Closes the link and shuts the transport down; the peer then reads
    /// the end of the stream. Closing a closed link does nothing.
    pub async fn close(&mut self) -> Result<(), LinkError> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        {
            let mut c = self.conn.lock().unwrap();
            c.close(CloseReason::Local);
            drain_events(&mut c);
        }
        self.io.shutdown().await?;
        Ok(())
    }

    /// Splits the stream into halves that can be used from different
    /// tasks. Messages already read stay with the reader.
    pub fn into_split(self) -> (LinkReader<ReadHalf<T>>, LinkWriter<WriteHalf<T>>) {
        let (r, w) = tokio::io::split(self.io);
        (
            LinkReader {
                io: r,
                conn: self.conn.clone(),
                inbox: self.inbox,
                closed: self.closed,
            },
            LinkWriter {
                io: w,
                conn: self.conn,
                closed: self.closed,
            },
        )
    }

    async fn fail(&mut self) {
        self.closed = true;
        {
            let mut c = self.conn.lock().unwrap();
            c.close(CloseReason::Local);
            drain_events(&mut c);
        }
        let _ = self.io.shutdown().await;
    }
}

/// The receiving half of a [`LinkStream`]. After an error, drop it and the
/// writer: the reader cannot shut the transport down by itself.
pub struct LinkReader<R> {
    io: R,
    conn: Arc<Mutex<Connection>>,
    inbox: Inbox,
    closed: bool,
}

impl<R: AsyncRead + Unpin> LinkReader<R> {
    /// As [`LinkStream::recv`]; cancel-safe.
    pub async fn recv(&mut self) -> Result<(u16, Vec<u8>), LinkError> {
        if self.closed {
            return Err(LinkError::Closed);
        }
        let r = self.inbox.next(&mut self.io, &self.conn).await;
        self.closed = r.is_err();
        r
    }

    /// As [`LinkStream::recv_message`]; cancel-safe.
    pub async fn recv_message(&mut self) -> Result<Vec<u8>, LinkError> {
        match self.recv().await? {
            (0, bytes) => Ok(bytes),
            _ => {
                self.closed = true;
                Err(LinkError::BadFrame)
            }
        }
    }
}

/// The sending half of a [`LinkStream`]. Closing it closes only the
/// sending direction: the reader goes on reading what the peer sends.
pub struct LinkWriter<W> {
    io: W,
    conn: Arc<Mutex<Connection>>,
    closed: bool,
}

impl<W: AsyncWrite + Unpin> LinkWriter<W> {
    /// As [`LinkStream::send`].
    pub async fn send(&mut self, protocol: u16, msg: &[u8]) -> Result<(), LinkError> {
        if self.closed {
            return Err(LinkError::Closed);
        }
        let r = match seal(&self.conn, protocol, msg) {
            Ok(bytes) => write(&mut self.io, &bytes).await,
            Err(e @ (LinkError::MessageTooLarge | LinkError::Protocol(_))) => return Err(e),
            Err(e) => Err(e),
        };
        if r.is_err() {
            self.closed = true;
            let _ = self.io.shutdown().await;
        }
        r
    }

    /// As [`LinkStream::send_message`].
    pub async fn send_message(&mut self, msg: &[u8]) -> Result<(), LinkError> {
        self.send(0, msg).await
    }

    /// Shuts the sending direction down; the peer then reads the end of
    /// the stream.
    pub async fn close(&mut self) -> Result<(), LinkError> {
        self.closed = true;
        self.io.shutdown().await?;
        Ok(())
    }
}
