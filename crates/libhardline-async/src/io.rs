//! The few I/O helpers the adapter needs, written over `futures-io`'s
//! poll methods so the crate needs nothing beyond its traits.

use std::future::poll_fn;
use std::io::{self, ErrorKind};
use std::pin::Pin;

use futures_io::{AsyncRead, AsyncWrite};
use libhardline_core::{CloseReason, LinkError};

/// Reads what is there into `buf`; 0 is the end of the stream.
pub(crate) async fn read<T: AsyncRead + Unpin>(io: &mut T, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match poll_fn(|cx| Pin::new(&mut *io).poll_read(cx, buf)).await {
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            r => return r,
        }
    }
}

/// Reads one byte; the end of the stream is `UnexpectedEof`.
pub(crate) async fn read_byte<T: AsyncRead + Unpin>(io: &mut T) -> io::Result<u8> {
    let mut byte = [0u8; 1];
    match read(io, &mut byte).await? {
        0 => Err(ErrorKind::UnexpectedEof.into()),
        _ => Ok(byte[0]),
    }
}

/// Writes all of `bytes`, then flushes.
pub(crate) async fn write_all<T: AsyncWrite + Unpin>(
    io: &mut T,
    mut bytes: &[u8],
) -> io::Result<()> {
    while !bytes.is_empty() {
        match poll_fn(|cx| Pin::new(&mut *io).poll_write(cx, bytes)).await {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(n) => bytes = &bytes[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    poll_fn(|cx| Pin::new(&mut *io).poll_flush(cx)).await
}

/// Closes the write side; the peer reads the end of the stream.
pub(crate) async fn close<T: AsyncWrite + Unpin>(io: &mut T) -> io::Result<()> {
    poll_fn(|cx| Pin::new(&mut *io).poll_close(cx)).await
}

/// The most bytes taken from the transport in one read.
pub(crate) const READ_BUF: usize = 16 * 1024;

/// What a caller is told when a machine closed for `reason`.
pub(crate) fn link_error(reason: CloseReason) -> LinkError {
    match reason {
        CloseReason::Error(e) => e,
        CloseReason::Unreachable { last: Some(last) } => link_error(*last),
        CloseReason::Unreachable { last: None } => LinkError::Io(io::Error::new(
            ErrorKind::NotConnected,
            "no address answered",
        )),
        _ => LinkError::Closed,
    }
}
