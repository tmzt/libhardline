//! [`LinkStream`]: an open link over a `futures-io` byte stream.

use std::collections::VecDeque;

use futures_io::{AsyncRead, AsyncWrite};
use libhardline_core::proto::KEY_LEN;
use libhardline_core::{CloseReason, Connection, Event, LinkError, Output};

use crate::io::{READ_BUF, close, link_error, read, write_all};

/// An open link: a [`Connection`] whose handshake has finished, driven over
/// the transport `T`.
///
/// One [`send`](Self::send) of a protocol is one [`recv`](Self::recv) of
/// that protocol on the other side; [`send_message`](Self::send_message)
/// and [`recv_message`](Self::recv_message) are protocol 0. A message
/// longer than a frame is split and reassembled.
///
/// `recv` and `recv_message` are cancel-safe: a message half read when
/// the future is dropped stays in the connection for the next call. `send`
/// is not: a message half written when its future is dropped leaves the
/// stream out of step, so do not drop it mid-way. The stream reads and
/// writes from one task; it does not split.
pub struct LinkStream<T> {
    io: T,
    conn: Box<Connection>,
    peer: [u8; KEY_LEN],
    inbox: VecDeque<(u16, Vec<u8>)>,
    closed: bool,
    /// Why the link failed, reported once by the next call.
    error: Option<LinkError>,
    buf: Box<[u8]>,
}

impl<T: AsyncRead + AsyncWrite + Unpin> LinkStream<T> {
    pub(crate) fn new(io: T, conn: Connection, peer: [u8; KEY_LEN]) -> Self {
        LinkStream {
            io,
            conn: Box::new(conn),
            peer,
            inbox: VecDeque::new(),
            closed: false,
            error: None,
            buf: vec![0u8; READ_BUF].into_boxed_slice(),
        }
    }

    /// The peer's static X25519 public key, authenticated by the handshake.
    pub fn peer(&self) -> &[u8; KEY_LEN] {
        &self.peer
    }

    /// Sends one message of `protocol` (0 to 14), in as many frames as it
    /// needs. Refused without sending anything, the link staying open: a
    /// protocol of 15 and up ([`LinkError::Protocol`]) or a message over
    /// [`MAX_MESSAGE`](libhardline_core::proto::MAX_MESSAGE)
    /// ([`LinkError::MessageTooLarge`]). A write that fails closes the
    /// link and is returned.
    pub async fn send(&mut self, protocol: u16, bytes: &[u8]) -> Result<(), LinkError> {
        if self.closed {
            return Err(self.error.take().unwrap_or(LinkError::Closed));
        }
        self.conn.send(protocol, bytes)?;
        self.pump().await;
        match self.closed {
            true => Err(self.error.take().unwrap_or(LinkError::Closed)),
            false => Ok(()),
        }
    }

    /// Sends one message of protocol 0, as [`send`](Self::send).
    pub async fn send_message(&mut self, bytes: &[u8]) -> Result<(), LinkError> {
        self.send(0, bytes).await
    }

    /// Receives one whole message of any protocol, with its number. The
    /// messages that arrived before the peer closed are read first; then
    /// a clean close is [`LinkError::Closed`], and a link that failed
    /// returns why, once (then `Closed`).
    pub async fn recv(&mut self) -> Result<(u16, Vec<u8>), LinkError> {
        loop {
            self.pump().await;
            if let Some(message) = self.inbox.pop_front() {
                return Ok(message);
            }
            if self.closed {
                return Err(self.error.take().unwrap_or(LinkError::Closed));
            }
            match read(&mut self.io, &mut self.buf).await {
                Ok(0) => self.conn.handle_eof(),
                Ok(n) => {
                    // Only a closed connection refuses input, and it is open.
                    let _ = self.conn.handle_input(&self.buf[..n]);
                }
                Err(e) => self.conn.close(CloseReason::Error(e.into())),
            }
        }
    }

    /// Receives one whole message of protocol 0. A message of any other
    /// protocol is [`LinkError::BadFrame`] and closes the link, as a
    /// reader of one protocol always has.
    pub async fn recv_message(&mut self) -> Result<Vec<u8>, LinkError> {
        let (protocol, bytes) = self.recv().await?;
        if protocol == 0 {
            return Ok(bytes);
        }
        self.conn.close(CloseReason::Error(LinkError::BadFrame));
        self.pump().await;
        self.inbox.clear();
        self.error = None;
        Err(LinkError::BadFrame)
    }

    /// Closes the link and the transport's write side; the peer then
    /// reads the end of the stream. Closing a closed link does nothing.
    pub async fn close(&mut self) -> Result<(), LinkError> {
        if self.closed {
            return Ok(());
        }
        self.conn.close(CloseReason::Local);
        while self.conn.poll_output().is_some() {}
        self.closed = true;
        self.error = None;
        self.inbox.clear();
        close(&mut self.io).await?;
        Ok(())
    }

    /// Writes what the connection queued and collects what it reported.
    async fn pump(&mut self) {
        while let Some(out) = self.conn.poll_output() {
            match out {
                Output::Transmit(bytes) => {
                    if let Err(e) = write_all(&mut self.io, &bytes).await {
                        self.conn.close(CloseReason::Error(e.into()));
                    }
                }
                Output::Event(Event::Message { protocol, bytes }) => {
                    self.inbox.push_back((protocol, bytes));
                }
                Output::Event(Event::Closed(reason)) => {
                    self.closed = true;
                    self.error = Some(link_error(reason));
                    let _ = close(&mut self.io).await;
                }
                _ => {}
            }
        }
    }
}
