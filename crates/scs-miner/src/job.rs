//! A mining job: the bytes to hash, where the nonce goes, and the target.
//!
//! The miner does not parse blocks. A job carries the hashing blob as opaque
//! bytes and says where the nonce sits, the way Monero's `get_block_template`
//! hands a miner a `blockhashing_blob` and a nonce position. The devnet node
//! writes these files from its devnet-only header (`docs/follow-ups.md`).
//! That layout is not a settled consensus header. A job file can still be
//! written by hand.
//!
//! Job file version 1 writes the nonce as a 4-byte little-endian integer. The
//! header format may need something else, which would be a version 2.
//!
//! # The target rule is a consensus constant
//!
//! A RandomX output is a little-endian 256-bit integer and must be at most
//! the target (`le-at-most`, [`scs_node::HASH_ORDER`]). A job that names
//! another order, including `be-at-most`, is refused.
//!
//! **PROVISIONAL, pending Finnian's decision on B-N5.** Little-endian is the
//! comparison this testnet uses until that decision. RandomX key rotation
//! is also Finnian's call; this miner does not invent a schedule.

use std::fmt;

use serde::Deserialize;

use crate::hex::{self, HexError};

/// Bytes of nonce that job version 1 writes into the blob.
pub const NONCE_BYTES: usize = 4;

/// Largest blob a job may carry. A Monero hashing blob is 76 bytes; this
/// leaves room for a larger header without letting a job file allocate
/// without bound.
pub const MAX_BLOB_BYTES: usize = 65_536;

/// The only job file version this program reads.
pub const JOB_VERSION: u32 = 1;

/// How a RandomX output is compared with a target.
///
/// The target is a 256-bit number written as 64 hex digits, most significant
/// first. The hash is a little-endian integer. A hash equal to the target
/// meets it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetRule {
    /// The hash is a little-endian 256-bit integer, at most the target.
    /// Monero and Bitcoin read the PoW hash little-endian.
    LittleEndianAtMost,
}

impl TargetRule {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LittleEndianAtMost => "le-at-most",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "le-at-most" => Some(Self::LittleEndianAtMost),
            _ => None,
        }
    }

    /// The hash bytes reversed. Tests only. The consensus comparison is
    /// [`Self::meets`], which calls [`scs_node::meets_target`].
    #[cfg(test)]
    fn hash_as_big_endian(self, hash: &[u8; 32]) -> [u8; 32] {
        match self {
            Self::LittleEndianAtMost => {
                let mut be = *hash;
                be.reverse();
                be
            }
        }
    }

    /// Whether `hash` meets `target` under the consensus little-endian order.
    pub fn meets(self, hash: &[u8; 32], target: &[u8; 32]) -> bool {
        match self {
            Self::LittleEndianAtMost => {
                scs_node::meets_target(hash, scs_node::U256::from_be_bytes(*target))
            }
        }
    }
}

impl fmt::Display for TargetRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A job file that could not be used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JobError {
    Toml(String),
    Version(u32),
    Network(String),
    Blob(HexError),
    EmptyBlob,
    BlobTooLong(usize),
    NonceOutOfRange {
        offset: usize,
        blob_len: usize,
    },
    Target(HexError),
    TargetLength(usize),
    MissingTargetRule,
    /// The job named an order other than the consensus little-endian reading.
    NotConsensusOrder(String),
}

impl fmt::Display for JobError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Toml(e) => write!(f, "job file is not valid: {e}"),
            Self::Version(v) => write!(f, "job version {v} is not supported; this program reads version {JOB_VERSION}"),
            Self::Network(n) => write!(
                f,
                "job is for network {n:?}; this program mines {:?} only",
                scs_emission::network::TESTNET_NETWORK_ID
            ),
            Self::Blob(e) => write!(f, "blob: {e}"),
            Self::EmptyBlob => write!(f, "blob is empty"),
            Self::BlobTooLong(n) => write!(f, "blob is {n} bytes; the limit is {MAX_BLOB_BYTES}"),
            Self::NonceOutOfRange { offset, blob_len } => write!(
                f,
                "nonce_offset {offset} plus {NONCE_BYTES} nonce bytes runs past the {blob_len}-byte blob"
            ),
            Self::Target(e) => write!(f, "target: {e}"),
            Self::TargetLength(n) => write!(f, "target has {n} hex digits; it must have 64"),
            Self::MissingTargetRule => write!(
                f,
                "target_rule is not set. The little-endian reading \"le-at-most\" is PROVISIONAL, pending Finnian's decision on B-N5"
            ),
            Self::NotConsensusOrder(rule) => write!(
                f,
                "target_rule {rule:?} is not the consensus order \"le-at-most\""
            ),
        }
    }
}

impl std::error::Error for JobError {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JobFile {
    version: u32,
    network: String,
    blob: String,
    nonce_offset: usize,
    target: String,
    target_rule: Option<String>,
    #[serde(default)]
    start_nonce: u32,
}

/// A checked mining job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Job {
    blob: Vec<u8>,
    nonce_offset: usize,
    target: [u8; 32],
    rule: TargetRule,
    start_nonce: u32,
}

impl Job {
    /// Builds a job, applying the same checks as a job file.
    pub fn new(
        blob: Vec<u8>,
        nonce_offset: usize,
        target: [u8; 32],
        rule: TargetRule,
        start_nonce: u32,
    ) -> Result<Self, JobError> {
        if blob.is_empty() {
            return Err(JobError::EmptyBlob);
        }
        if blob.len() > MAX_BLOB_BYTES {
            return Err(JobError::BlobTooLong(blob.len()));
        }
        let fits = nonce_offset
            .checked_add(NONCE_BYTES)
            .is_some_and(|end| end <= blob.len());
        if !fits {
            return Err(JobError::NonceOutOfRange {
                offset: nonce_offset,
                blob_len: blob.len(),
            });
        }
        Ok(Self {
            blob,
            nonce_offset,
            target,
            rule,
            start_nonce,
        })
    }

    /// Parses and checks a version-1 job file.
    pub fn from_toml(text: &str) -> Result<Self, JobError> {
        let file: JobFile = toml::from_str(text).map_err(|e| JobError::Toml(e.to_string()))?;
        if file.version != JOB_VERSION {
            return Err(JobError::Version(file.version));
        }
        if file.network != scs_emission::network::TESTNET_NETWORK_ID {
            return Err(JobError::Network(file.network));
        }
        let blob = hex::decode(&file.blob).map_err(JobError::Blob)?;
        if file.target.len() != 64 {
            return Err(JobError::TargetLength(file.target.len()));
        }
        let target = hex::decode_32(&file.target).map_err(JobError::Target)?;
        let rule_name = file.target_rule.ok_or(JobError::MissingTargetRule)?;
        let rule = TargetRule::parse(&rule_name).ok_or(JobError::NotConsensusOrder(rule_name))?;
        Self::new(blob, file.nonce_offset, target, rule, file.start_nonce)
    }

    /// The job as a version-1 job file.
    pub fn to_toml(&self) -> String {
        format!(
            "version = {JOB_VERSION}\n\
             network = \"{}\"\n\
             blob = \"{}\"\n\
             nonce_offset = {}\n\
             target = \"{}\"\n\
             target_rule = \"{}\"\n\
             start_nonce = {}\n",
            scs_emission::network::TESTNET_NETWORK_ID,
            hex::encode(&self.blob),
            self.nonce_offset,
            hex::encode(&self.target),
            self.rule,
            self.start_nonce,
        )
    }

    pub fn blob(&self) -> &[u8] {
        &self.blob
    }

    pub fn nonce_offset(&self) -> usize {
        self.nonce_offset
    }

    pub fn target(&self) -> &[u8; 32] {
        &self.target
    }

    pub fn rule(&self) -> TargetRule {
        self.rule
    }

    pub fn start_nonce(&self) -> u32 {
        self.start_nonce
    }

    /// Writes `nonce` into `buf`, which must be a copy of [`Self::blob`].
    pub fn write_nonce(&self, buf: &mut [u8], nonce: u32) {
        buf[self.nonce_offset..self.nonce_offset + NONCE_BYTES]
            .copy_from_slice(&nonce.to_le_bytes());
    }

    /// The blob with `nonce` written in.
    pub fn blob_with_nonce(&self, nonce: u32) -> Vec<u8> {
        let mut buf = self.blob.clone();
        self.write_nonce(&mut buf, nonce);
        buf
    }

    pub fn meets(&self, hash: &[u8; 32]) -> bool {
        self.rule.meets(hash, &self.target)
    }
}

/// `2^bits - 1` as a big-endian 256-bit target. `bits` above 256 is 256.
/// For tests and the self-test: about `2^(256 - bits)` hashes find a nonce.
pub fn target_with_bits(bits: u32) -> [u8; 32] {
    let bits = bits.min(256) as usize;
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().rev().enumerate() {
        let low = i * 8;
        if bits >= low + 8 {
            *byte = 0xff;
        } else if bits > low {
            *byte = (1u8 << (bits - low)) - 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const TESTNET: &str = scs_emission::network::TESTNET_NETWORK_ID;

    fn sample_toml(extra: &str) -> String {
        format!(
            "version = 1\nnetwork = \"{TESTNET}\"\nblob = \"{}\"\nnonce_offset = 39\n\
             target = \"{}\"\n{extra}",
            "ab".repeat(76),
            "0f".repeat(32),
        )
    }

    #[test]
    fn parses_a_job_and_round_trips() {
        let job = Job::from_toml(&sample_toml("target_rule = \"le-at-most\"\n")).unwrap();
        assert_eq!(job.blob().len(), 76);
        assert_eq!(job.nonce_offset(), 39);
        assert_eq!(job.rule(), TargetRule::LittleEndianAtMost);
        assert_eq!(job.start_nonce(), 0);
        assert_eq!(Job::from_toml(&job.to_toml()).unwrap(), job);
    }

    #[test]
    fn target_rule_has_no_default() {
        assert_eq!(
            Job::from_toml(&sample_toml("")),
            Err(JobError::MissingTargetRule)
        );
        assert_eq!(
            Job::from_toml(&sample_toml("target_rule = \"lt\"\n")),
            Err(JobError::NotConsensusOrder("lt".into()))
        );
    }

    #[test]
    fn refuses_other_networks_versions_and_fields() {
        let good = sample_toml("target_rule = \"le-at-most\"\n");
        let main = good.replace(TESTNET, "scs-mainnet");
        assert_eq!(
            Job::from_toml(&main),
            Err(JobError::Network("scs-mainnet".into()))
        );
        let v2 = good.replace("version = 1", "version = 2");
        assert_eq!(Job::from_toml(&v2), Err(JobError::Version(2)));
        let extra = format!("{good}payout = \"x\"\n");
        assert!(matches!(Job::from_toml(&extra), Err(JobError::Toml(_))));
    }

    #[test]
    fn nonce_must_fit() {
        let t = [0xff; 32];
        let r = TargetRule::LittleEndianAtMost;
        assert!(Job::new(vec![0; 4], 0, t, r, 0).is_ok());
        assert_eq!(
            Job::new(vec![0; 4], 1, t, r, 0),
            Err(JobError::NonceOutOfRange {
                offset: 1,
                blob_len: 4
            })
        );
        assert!(matches!(
            Job::new(vec![0; 4], usize::MAX, t, r, 0),
            Err(JobError::NonceOutOfRange { .. })
        ));
        assert_eq!(Job::new(vec![], 0, t, r, 0), Err(JobError::EmptyBlob));
        assert_eq!(
            Job::new(vec![0; MAX_BLOB_BYTES + 1], 0, t, r, 0),
            Err(JobError::BlobTooLong(MAX_BLOB_BYTES + 1))
        );
    }

    #[test]
    fn target_must_be_64_digits() {
        let short = sample_toml("target_rule = \"le-at-most\"\n").replace(
            &format!("target = \"{}\"", "0f".repeat(32)),
            "target = \"0f\"",
        );
        assert_eq!(Job::from_toml(&short), Err(JobError::TargetLength(2)));
    }

    #[test]
    fn nonce_is_little_endian_at_the_offset() {
        let job = Job::new(vec![0; 8], 2, [0xff; 32], TargetRule::LittleEndianAtMost, 0).unwrap();
        assert_eq!(
            job.blob_with_nonce(0x0403_0201),
            vec![0, 0, 1, 2, 3, 4, 0, 0]
        );
    }

    #[test]
    fn a_hash_valid_only_under_the_other_order_is_rejected() {
        let mut hash = [0u8; 32];
        hash[31] = 1;
        let target = target_with_bits(8);
        assert!(!TargetRule::LittleEndianAtMost.meets(&hash, &target));
        assert_eq!(
            Job::from_toml(&sample_toml("target_rule = \"be-at-most\"\n")),
            Err(JobError::NotConsensusOrder("be-at-most".into()))
        );
    }

    #[test]
    fn equal_meets_and_one_more_does_not() {
        let target = target_with_bits(100);
        let rule = TargetRule::LittleEndianAtMost;
        let mut hash = target;
        hash.reverse();
        assert!(rule.meets(&hash, &target));
        let mut above = [0u8; 32];
        above[31 - 12] = 0x10;
        above.reverse();
        assert!(!rule.meets(&above, &target));
    }

    #[test]
    fn trivial_target_accepts_everything() {
        let trivial = hex::decode_32(scs_emission::network::TESTNET_TRIVIAL_TARGET_HEX).unwrap();
        assert_eq!(trivial, target_with_bits(256));
        let rule = TargetRule::LittleEndianAtMost;
        assert!(rule.meets(&[0xff; 32], &trivial));
        assert!(rule.meets(&[0; 32], &trivial));
    }

    #[test]
    fn target_with_bits_shapes() {
        assert_eq!(target_with_bits(0), [0; 32]);
        let t = target_with_bits(9);
        assert_eq!(&t[30..], &[0x01, 0xff]);
        assert!(t[..30].iter().all(|&b| b == 0));
        assert_eq!(target_with_bits(300), [0xff; 32]);
    }

    #[test]
    fn the_reversed_bytes_are_not_what_meets_compares() {
        let mut hash = [0u8; 32];
        hash[0] = 1;
        let reversed = TargetRule::LittleEndianAtMost.hash_as_big_endian(&hash);
        assert_eq!(reversed[31], 1);
        assert_ne!(reversed, hash);
        let target = [0u8; 32];
        // Integer 1 (little-endian) is above a target of 0. The reversed
        // form is not fed to the comparison.
        assert!(!TargetRule::LittleEndianAtMost.meets(&hash, &target));
    }

    #[test]
    fn an_asert_target_is_judged_the_same_by_the_node_and_the_miner() {
        use scs_node::{meets_target, Asert, U256};

        let mut anchor_be = [0u8; 32];
        anchor_be[0] = 0x0f;
        let asert =
            Asert::testnet_genesis(1_700_000_000, U256::from_be_bytes(anchor_be)).expect("anchor");
        let target = asert
            .next_target(0, 1_700_000_000)
            .expect("target of the block after the anchor");
        let target_be = target.to_be_bytes();
        let job = Job::new(
            vec![0u8; 76],
            39,
            target_be,
            TargetRule::LittleEndianAtMost,
            0,
        )
        .expect("job");
        let mut hash = target_be;
        hash.reverse();
        assert!(meets_target(&hash, target));
        assert!(job.meets(&hash));
        let round_trip = Job::from_toml(&job.to_toml()).expect("job file");
        assert!(round_trip.meets(&hash));
        let mut above = hash;
        above[0] = above[0].wrapping_add(1);
        assert!(!meets_target(&above, target));
        assert!(!job.meets(&above));
        assert!(!round_trip.meets(&above));
    }

    #[test]
    fn rule_names_round_trip() {
        assert_eq!(
            TargetRule::parse(TargetRule::LittleEndianAtMost.as_str()),
            Some(TargetRule::LittleEndianAtMost)
        );
        assert_eq!(TargetRule::parse("be-at-most"), None);
        assert_eq!(TargetRule::parse("le"), None);
    }
}
