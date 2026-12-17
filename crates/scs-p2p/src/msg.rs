//! Devnet message set v1.
//!
//! **PROVISIONAL B-N14 and B-N17, PQC M2.** There is no `Addr` message.
//! Counts above the caps are rejected before the vector is allocated.
//! Private testnet only.

use std::sync::Arc;

use scs_emission::network::{TESTNET_MAGIC, TESTNET_NETWORK_ID};
use scs_node::HEADER_LEN;

/// Most headers in one `Headers` or `GetHeaders` message. **PROVISIONAL.**
pub const MAX_HEADERS: usize = 2_000;
/// Most inventory entries in one message. **PROVISIONAL.**
pub const MAX_INV: usize = 500;
/// Most locator hashes in one `GetHeaders`. **PROVISIONAL.**
pub const MAX_LOCATORS: usize = 64;
/// Protocol version this crate speaks.
pub const PROTOCOL_VERSION: u16 = 1;

/// Message type bytes.
pub mod kind {
    /// Handshake announcement.
    pub const VERSION: u8 = 1;
    /// Handshake acknowledgement.
    pub const VERACK: u8 = 2;
    /// Liveness query.
    pub const PING: u8 = 3;
    /// Liveness reply.
    pub const PONG: u8 = 4;
    /// Ask for headers.
    pub const GET_HEADERS: u8 = 5;
    /// Header list.
    pub const HEADERS: u8 = 6;
    /// Ask for blocks or transactions.
    pub const GET_DATA: u8 = 7;
    /// One block body.
    pub const BLOCK: u8 = 8;
    /// One transaction.
    pub const TX: u8 = 9;
    /// Inventory advertisement.
    pub const INV: u8 = 10;
    /// The peer does not have the requested item.
    pub const NOT_FOUND: u8 = 11;
}

/// Why message bytes were rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsgError {
    /// The buffer ended early.
    Truncated,
    /// Bytes remain after the message.
    Trailing(usize),
    /// A count or a length does not fit, or it is over a cap.
    Overlong,
    /// The type byte is not in the v1 set.
    Unknown(u8),
    /// The network id is not the private testnet id.
    Network,
    /// The magic is not `SCTN`.
    Magic,
    /// The protocol version is not [`PROTOCOL_VERSION`].
    Version(u16),
}

/// One inventory item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inv {
    /// `1` block or `2` transaction.
    pub kind: u8,
    /// Block id or transaction id.
    pub hash: [u8; 32],
}

/// A v1 message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// The first message on a connection.
    Version(Version),
    /// The handshake is acceptable.
    Verack,
    /// A nonce to echo.
    Ping(u64),
    /// The echoed nonce.
    Pong(u64),
    /// Locator hashes and a stop hash.
    GetHeaders {
        /// Block ids, newest last. At most [`MAX_LOCATORS`].
        locators: Vec<[u8; 32]>,
        /// Stop at this id, or 32 zero bytes for "as far as the cap".
        stop: [u8; 32],
    },
    /// Encoded version-1 headers, in order.
    Headers(Vec<Vec<u8>>),
    /// Items the sender wants.
    GetData(Vec<Inv>),
    /// An encoded block body. Shared so one stored body can answer many peers.
    Block(Arc<Vec<u8>>),
    /// An encoded transaction.
    Tx(Vec<u8>),
    /// Items the sender can offer.
    Inv(Vec<Inv>),
    /// Items the sender does not have.
    NotFound(Vec<Inv>),
}

/// The version payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    /// Frame magic. Must be [`TESTNET_MAGIC`].
    pub magic: [u8; 4],
    /// Must be [`TESTNET_NETWORK_ID`].
    pub network_id: String,
    /// Must be [`PROTOCOL_VERSION`].
    pub protocol_version: u16,
    /// Genesis block id.
    pub genesis_id: [u8; 32],
    /// Tip height the sender has.
    pub best_height: u64,
    /// Provisional cumulative work.
    pub best_work: [u8; 32],
    /// Random per process. A peer that echoes ours is this process.
    pub nonce: u64,
    /// Devnet parameter digest. Peers must match. **PROVISIONAL.**
    pub params_digest: [u8; 32],
}

impl Message {
    /// Type byte.
    #[must_use]
    pub fn kind(&self) -> u8 {
        match self {
            Self::Version(_) => kind::VERSION,
            Self::Verack => kind::VERACK,
            Self::Ping(_) => kind::PING,
            Self::Pong(_) => kind::PONG,
            Self::GetHeaders { .. } => kind::GET_HEADERS,
            Self::Headers(_) => kind::HEADERS,
            Self::GetData(_) => kind::GET_DATA,
            Self::Block(_) => kind::BLOCK,
            Self::Tx(_) => kind::TX,
            Self::Inv(_) => kind::INV,
            Self::NotFound(_) => kind::NOT_FOUND,
        }
    }

    /// Payload length. Matches [`Self::encode`] without allocating.
    #[must_use]
    pub fn wire_len(&self) -> usize {
        match self {
            Self::Version(version) => 4 + 1 + version.network_id.len() + 2 + 32 + 8 + 32 + 8 + 32,
            Self::Verack => 0,
            Self::Ping(_) | Self::Pong(_) => 8,
            Self::GetHeaders { locators, .. } => 4 + locators.len() * 32 + 32,
            Self::Headers(headers) => 4 + headers.iter().map(Vec::len).sum::<usize>(),
            Self::GetData(items) | Self::Inv(items) | Self::NotFound(items) => 4 + items.len() * 33,
            Self::Block(bytes) => bytes.len(),
            Self::Tx(bytes) => bytes.len(),
        }
    }

    /// Canonical bytes of the payload (not the frame).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Version(version) => {
                let mut out = Vec::new();
                out.extend_from_slice(&version.magic);
                let id = version.network_id.as_bytes();
                out.push(u8::try_from(id.len()).unwrap_or(u8::MAX));
                out.extend_from_slice(id);
                out.extend_from_slice(&version.protocol_version.to_le_bytes());
                out.extend_from_slice(&version.genesis_id);
                out.extend_from_slice(&version.best_height.to_le_bytes());
                out.extend_from_slice(&version.best_work);
                out.extend_from_slice(&version.nonce.to_le_bytes());
                out.extend_from_slice(&version.params_digest);
                out
            }
            Self::Verack => Vec::new(),
            Self::Ping(nonce) | Self::Pong(nonce) => nonce.to_le_bytes().to_vec(),
            Self::GetHeaders { locators, stop } => {
                let mut out = Vec::new();
                push_hashes(&mut out, locators);
                out.extend_from_slice(stop);
                out
            }
            Self::Headers(headers) => {
                let mut out = Vec::new();
                push_count(&mut out, headers.len());
                for header in headers {
                    out.extend_from_slice(header);
                }
                out
            }
            Self::GetData(items) | Self::Inv(items) | Self::NotFound(items) => {
                let mut out = Vec::new();
                push_count(&mut out, items.len());
                for item in items {
                    out.push(item.kind);
                    out.extend_from_slice(&item.hash);
                }
                out
            }
            Self::Block(bytes) => bytes.as_ref().clone(),
            Self::Tx(bytes) => bytes.clone(),
        }
    }

    /// Decode a payload of type `kind` that is exactly `bytes`.
    ///
    /// # Errors
    ///
    /// A truncated buffer, a trailing byte, an overlong count, or a value
    /// this version does not speak.
    pub fn decode(kind: u8, bytes: &[u8]) -> Result<Self, MsgError> {
        match kind {
            kind::VERSION => Ok(Self::Version(decode_version(bytes)?)),
            kind::VERACK => empty(bytes).map(|()| Self::Verack),
            kind::PING => nonce(bytes).map(Self::Ping),
            kind::PONG => nonce(bytes).map(Self::Pong),
            kind::GET_HEADERS => decode_get_headers(bytes)
                .map(|(locators, stop)| Self::GetHeaders { locators, stop }),
            kind::HEADERS => decode_headers(bytes).map(Self::Headers),
            kind::GET_DATA => decode_inv(bytes).map(Self::GetData),
            kind::BLOCK => Ok(Self::Block(Arc::new(bytes.to_vec()))),
            kind::TX => Ok(Self::Tx(bytes.to_vec())),
            kind::INV => decode_inv(bytes).map(Self::Inv),
            kind::NOT_FOUND => decode_inv(bytes).map(Self::NotFound),
            other => Err(MsgError::Unknown(other)),
        }
    }
}

fn decode_version(bytes: &[u8]) -> Result<Version, MsgError> {
    let mut rest = bytes;
    let magic = read_array(&mut rest)?;
    if magic != TESTNET_MAGIC {
        return Err(MsgError::Magic);
    }
    if rest.is_empty() {
        return Err(MsgError::Truncated);
    }
    let id_len = rest[0] as usize;
    rest = &rest[1..];
    if id_len > rest.len() || id_len > 32 {
        return Err(MsgError::Overlong);
    }
    let network_id = std::str::from_utf8(&rest[..id_len]).map_err(|_| MsgError::Network)?;
    if network_id != TESTNET_NETWORK_ID {
        return Err(MsgError::Network);
    }
    rest = &rest[id_len..];
    let protocol_version = u16::from_le_bytes(read_array(&mut rest)?);
    if protocol_version != PROTOCOL_VERSION {
        return Err(MsgError::Version(protocol_version));
    }
    let genesis_id = read_array(&mut rest)?;
    let best_height = u64::from_le_bytes(read_array(&mut rest)?);
    let best_work = read_array(&mut rest)?;
    let nonce = u64::from_le_bytes(read_array(&mut rest)?);
    let params_digest = read_array(&mut rest)?;
    if !rest.is_empty() {
        return Err(MsgError::Trailing(rest.len()));
    }
    Ok(Version {
        magic,
        network_id: network_id.to_string(),
        protocol_version,
        genesis_id,
        best_height,
        best_work,
        nonce,
        params_digest,
    })
}

fn decode_get_headers(bytes: &[u8]) -> Result<(Vec<[u8; 32]>, [u8; 32]), MsgError> {
    let mut rest = bytes;
    let locators = read_hashes(&mut rest, MAX_LOCATORS)?;
    let stop = read_array(&mut rest)?;
    if !rest.is_empty() {
        return Err(MsgError::Trailing(rest.len()));
    }
    Ok((locators, stop))
}

fn decode_headers(bytes: &[u8]) -> Result<Vec<Vec<u8>>, MsgError> {
    let mut rest = bytes;
    let count = read_count(&mut rest, HEADER_LEN, MAX_HEADERS)?;
    let mut headers = Vec::with_capacity(count);
    for _ in 0..count {
        let header = read_exact(&mut rest, HEADER_LEN)?.to_vec();
        headers.push(header);
    }
    if !rest.is_empty() {
        return Err(MsgError::Trailing(rest.len()));
    }
    Ok(headers)
}

fn decode_inv(bytes: &[u8]) -> Result<Vec<Inv>, MsgError> {
    let mut rest = bytes;
    let count = read_count(&mut rest, 33, MAX_INV)?;
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        if rest.is_empty() {
            return Err(MsgError::Truncated);
        }
        let kind = rest[0];
        rest = &rest[1..];
        if kind != 1 && kind != 2 {
            return Err(MsgError::Unknown(kind));
        }
        let hash = read_array(&mut rest)?;
        items.push(Inv { kind, hash });
    }
    if !rest.is_empty() {
        return Err(MsgError::Trailing(rest.len()));
    }
    Ok(items)
}

fn empty(bytes: &[u8]) -> Result<(), MsgError> {
    if bytes.is_empty() {
        Ok(())
    } else {
        Err(MsgError::Trailing(bytes.len()))
    }
}

fn nonce(bytes: &[u8]) -> Result<u64, MsgError> {
    if bytes.len() < 8 {
        return Err(MsgError::Truncated);
    }
    if bytes.len() != 8 {
        return Err(MsgError::Trailing(bytes.len() - 8));
    }
    Ok(u64::from_le_bytes(bytes.try_into().expect("8 bytes")))
}

fn push_count(out: &mut Vec<u8>, count: usize) {
    let count = u32::try_from(count).unwrap_or(u32::MAX);
    out.extend_from_slice(&count.to_le_bytes());
}

fn push_hashes(out: &mut Vec<u8>, hashes: &[[u8; 32]]) {
    push_count(out, hashes.len());
    for hash in hashes {
        out.extend_from_slice(hash);
    }
}

fn read_hashes(rest: &mut &[u8], cap: usize) -> Result<Vec<[u8; 32]>, MsgError> {
    let count = read_count(rest, 32, cap)?;
    let mut hashes = Vec::with_capacity(count);
    for _ in 0..count {
        hashes.push(read_array(rest)?);
    }
    Ok(hashes)
}

fn read_count(rest: &mut &[u8], item: usize, cap: usize) -> Result<usize, MsgError> {
    if rest.len() < 4 {
        return Err(MsgError::Truncated);
    }
    let count = u32::from_le_bytes(rest[..4].try_into().expect("4 bytes"));
    let count = usize::try_from(count).map_err(|_| MsgError::Overlong)?;
    if count > cap {
        return Err(MsgError::Overlong);
    }
    let Some(bytes) = count.checked_mul(item) else {
        return Err(MsgError::Overlong);
    };
    if bytes > rest.len() - 4 {
        return Err(MsgError::Overlong);
    }
    *rest = &rest[4..];
    Ok(count)
}

fn read_exact<'a>(rest: &mut &'a [u8], len: usize) -> Result<&'a [u8], MsgError> {
    if rest.len() < len {
        return Err(MsgError::Truncated);
    }
    let (head, tail) = rest.split_at(len);
    *rest = tail;
    Ok(head)
}

fn read_array<const N: usize>(rest: &mut &[u8]) -> Result<[u8; N], MsgError> {
    read_exact(rest, N)?
        .try_into()
        .map_err(|_| MsgError::Truncated)
}

#[cfg(test)]
mod tests {
    use super::{Message, MsgError, MAX_LOCATORS};

    #[test]
    fn sixty_five_locators_are_rejected() {
        let ok = Message::GetHeaders {
            locators: vec![[1; 32]; MAX_LOCATORS],
            stop: [0; 32],
        };
        assert!(Message::decode(ok.kind(), &ok.encode()).is_ok());
        let big = Message::GetHeaders {
            locators: vec![[1; 32]; MAX_LOCATORS + 1],
            stop: [0; 32],
        };
        assert_eq!(
            Message::decode(big.kind(), &big.encode()),
            Err(MsgError::Overlong)
        );
    }
}
