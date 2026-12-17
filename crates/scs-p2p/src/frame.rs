//! Devnet frame codec.
//!
//! `SCTN | type | u32 length | payload`. The length is the payload only.
//! A length above the cap is rejected before a buffer of that size is
//! reserved. [`tokio_util::codec::LengthDelimitedCodec`] decodes a length
//! that passed the cap.
//!
//! **PROVISIONAL B-N14, PQC M2.** Private testnet only.

use std::io;

use bytes::{BufMut, Bytes, BytesMut};
use tokio_util::codec::{Decoder, Encoder, LengthDelimitedCodec};

use scs_node::BLOCK_SIZE_CAP;

/// Extra room past the block cap for a frame header and a small message.
pub const FRAME_SLACK: usize = 64 * 1024;

/// Largest encoded frame, header included. **PROVISIONAL B-N19** for the
/// block cap this adds to.
pub const MAX_FRAME: usize = BLOCK_SIZE_CAP + FRAME_SLACK;

const HEADER: usize = 9;
const MAGIC: [u8; 4] = *b"SCTN";

/// One decoded frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// Message type byte.
    pub kind: u8,
    /// Payload. Its length was checked against [`max_payload`](Self::max_payload).
    pub payload: Bytes,
}

impl Frame {
    /// Largest payload that fits in [`MAX_FRAME`].
    #[must_use]
    pub const fn max_payload() -> usize {
        MAX_FRAME - HEADER
    }
}

/// Codec for the devnet frame.
#[derive(Debug)]
pub struct FrameCodec {
    max_payload: usize,
    lengths: LengthDelimitedCodec,
}

impl FrameCodec {
    /// A codec that rejects payloads larger than [`Frame::max_payload`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_payload(Frame::max_payload())
    }

    /// A codec with an explicit payload cap. Used by tests.
    #[must_use]
    pub fn with_max_payload(max_payload: usize) -> Self {
        let lengths = LengthDelimitedCodec::builder()
            .length_field_type::<u32>()
            .little_endian()
            .max_frame_length(max_payload)
            .new_codec();
        Self {
            max_payload,
            lengths,
        }
    }
}

impl Default for FrameCodec {
    fn default() -> Self {
        Self::new()
    }
}

impl Decoder for FrameCodec {
    type Item = Frame;
    type Error = io::Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Frame>, Self::Error> {
        if src.len() < HEADER {
            return Ok(None);
        }
        if src[..4] != MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "frame magic is not SCTN",
            ));
        }
        let kind = src[4];
        let len = u32::from_le_bytes(src[5..9].try_into().expect("4 bytes")) as usize;
        if len > self.max_payload {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "frame length is above the cap",
            ));
        }
        if src.len() < HEADER + len {
            return Ok(None);
        }
        let mut rest = src.split_off(5);
        let payload = match self.lengths.decode(&mut rest) {
            Ok(Some(payload)) => payload,
            Ok(None) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "length codec did not accept a checked frame",
                ))
            }
            Err(err) => return Err(err),
        };
        src.clear();
        if !rest.is_empty() {
            src.extend_from_slice(&rest);
        }
        Ok(Some(Frame {
            kind,
            payload: payload.freeze(),
        }))
    }
}

impl Encoder<Frame> for FrameCodec {
    type Error = io::Error;

    fn encode(&mut self, item: Frame, dst: &mut BytesMut) -> Result<(), Self::Error> {
        if item.payload.len() > self.max_payload {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "frame length is above the cap",
            ));
        }
        dst.extend_from_slice(&MAGIC);
        dst.put_u8(item.kind);
        self.lengths.encode(item.payload, dst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn an_oversize_length_does_not_grow_the_buffer() {
        let mut codec = FrameCodec::with_max_payload(32);
        let mut src = BytesMut::from(&b"SCTN\x01"[..]);
        src.extend_from_slice(&10_000u32.to_le_bytes());
        let cap = src.capacity();
        let err = codec.decode(&mut src).unwrap_err();
        assert!(err.to_string().contains("cap"), "{err}");
        assert!(src.capacity() < cap + 10_000);
    }

    proptest! {
        #[test]
        fn arbitrary_bytes_do_not_panic(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
            let mut codec = FrameCodec::with_max_payload(64);
            let mut src = BytesMut::from(bytes.as_slice());
            let _ = codec.decode(&mut src);
        }
    }
}
