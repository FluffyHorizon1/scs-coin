//! Wallet errors.

use core::fmt;

use crate::keystore::KdfParams;

/// Everything that can go wrong in this crate.
///
/// A wrong passphrase and a tampered ciphertext give the same
/// [`WalletError::Decrypt`]. The two are indistinguishable on purpose.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WalletError {
    /// The keystore bytes are not a well-formed keystore. The text names the
    /// field. Header fields are not secret, so this does not leak anything.
    Malformed(&'static str),
    /// The keystore format version is not one this build reads.
    UnsupportedVersion(u16),
    /// The keystore names a KDF or AEAD this build does not implement.
    UnsupportedAlgorithm,
    /// The keystore was written for a different network.
    WrongNetwork,
    /// The KDF parameters are below the floor or above the ceiling in
    /// [`KdfParams::is_within_policy`].
    KdfParamsOutOfPolicy(KdfParams),
    /// The passphrase is empty.
    EmptyPassphrase,
    /// Wrong passphrase, or the keystore was modified.
    Decrypt,
    /// Argon2id failed. In practice: not enough memory for the parameters.
    Kdf,
    /// The operating-system random-number generator failed.
    Rng,
    /// ML-DSA-65 refused to sign or verify a cold-device spend approval.
    Approval,
    /// A backup decrypted, but holds a different wallet from the one expected.
    FingerprintMismatch,
    /// The destination file exists and overwriting was not requested.
    AlreadyExists,
    /// The keystore file is readable or writable by group or others. The
    /// value is the file mode.
    InsecurePermissions(u32),
    /// The path is not a regular file (for example a symlink or a directory).
    NotARegularFile,
    /// The file is larger than any keystore this build writes.
    TooLarge,
    /// A filesystem error.
    Io(std::io::ErrorKind),
}

impl fmt::Display for WalletError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(field) => write!(f, "malformed keystore: {field}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported keystore version {v}"),
            Self::UnsupportedAlgorithm => f.write_str("unsupported keystore algorithm"),
            Self::WrongNetwork => f.write_str("keystore belongs to a different network"),
            Self::KdfParamsOutOfPolicy(p) => write!(
                f,
                "KDF parameters outside policy (m={} KiB, t={}, p={})",
                p.m_cost_kib, p.t_cost, p.p_cost
            ),
            Self::EmptyPassphrase => f.write_str("passphrase is empty"),
            Self::Decrypt => f.write_str("wrong passphrase or modified keystore"),
            Self::Kdf => f.write_str("key derivation failed (not enough memory?)"),
            Self::Rng => f.write_str("operating-system random-number generator failed"),
            Self::Approval => f.write_str("ML-DSA-65 spend approval failed"),
            Self::FingerprintMismatch => f.write_str("backup holds a different wallet"),
            Self::AlreadyExists => f.write_str("file already exists"),
            Self::InsecurePermissions(mode) => {
                write!(
                    f,
                    "keystore file mode {mode:o} allows group or other access"
                )
            }
            Self::NotARegularFile => f.write_str("not a regular file"),
            Self::TooLarge => f.write_str("file is too large to be a keystore"),
            Self::Io(kind) => write!(f, "I/O error: {kind}"),
        }
    }
}

impl std::error::Error for WalletError {}

impl From<std::io::Error> for WalletError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.kind())
    }
}
