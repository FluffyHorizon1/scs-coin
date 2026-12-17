//! The handshake seam.
//!
//! **PROVISIONAL B-N15, PQC M2.** The devnet speaks plaintext. A later
//! hybrid post-quantum handshake implements [`Transport`] and wraps the
//! socket before any frame is read. Private testnet only.

use std::future::Future;
use std::pin::Pin;

use tokio::net::TcpStream;

/// What happens to a socket before the devnet frames.
pub trait Transport: Send + Sync + 'static {
    /// Return the socket frames should use.
    fn adapt<'a>(
        &'a self,
        stream: TcpStream,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<TcpStream>> + Send + 'a>>;
}

/// No encryption. Devnet only.
#[derive(Clone, Copy, Debug, Default)]
pub struct Plaintext;

impl Transport for Plaintext {
    fn adapt<'a>(
        &'a self,
        stream: TcpStream,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<TcpStream>> + Send + 'a>> {
        Box::pin(async move { Ok(stream) })
    }
}
