//! Backup, restore, and passphrase change.
//!
//! A backup is a keystore ([`crate::keystore`]) sealed under a backup
//! passphrase, with its own salt and nonce. It holds only the master seed,
//! so it restores every key the wallet derives. It has no public-key step,
//! so recording it today does not help a future quantum attacker beyond a
//! passphrase search through Argon2id.
//!
//! Verify every backup after writing it: [`verify`] decrypts it and checks
//! that it holds the wallet the user expects, by [`Fingerprint`]. A backup
//! that has never been decrypted is a hope, not a backup.
//!
//! **Not yet decided:** a paper (word-list) form of the seed, and splitting
//! the seed across several holders. Both are open choices for Finnian; this
//! module does neither.

use crate::keys::{Fingerprint, WalletKeys};
use crate::keystore::{KdfParams, Keystore, Passphrase};
use crate::seed::MasterSeed;
use crate::WalletError;

/// Seal the wallet's seed into backup bytes.
///
/// # Errors
///
/// As [`Keystore::seal`].
pub fn export(
    keys: &WalletKeys,
    passphrase: &Passphrase,
    params: KdfParams,
) -> Result<Vec<u8>, WalletError> {
    Ok(Keystore::seal(keys.seed(), passphrase, params)?.to_bytes())
}

/// Decrypt `backup` and check that it holds the wallet with `expected`.
///
/// # Errors
///
/// [`WalletError::FingerprintMismatch`] if the backup decrypts to a
/// different wallet, and any error of [`restore`].
pub fn verify(
    backup: &[u8],
    passphrase: &Passphrase,
    expected: &Fingerprint,
) -> Result<(), WalletError> {
    let keys = WalletKeys::new(restore(backup, passphrase)?);
    if keys.fingerprint() == *expected {
        Ok(())
    } else {
        Err(WalletError::FingerprintMismatch)
    }
}

/// Decrypt `backup` to the master seed.
///
/// # Errors
///
/// As [`Keystore::from_bytes`] and [`Keystore::open`].
pub fn restore(backup: &[u8], passphrase: &Passphrase) -> Result<MasterSeed, WalletError> {
    Keystore::from_bytes(backup)?.open(passphrase)
}

/// Re-seal `keystore` under `new`, with a fresh salt and nonce and `params`.
/// Use it for a passphrase change, and to raise the KDF cost of an old file.
///
/// # Errors
///
/// [`WalletError::Decrypt`] if `old` is wrong, and any error of
/// [`Keystore::seal`].
pub fn change_passphrase(
    keystore: &Keystore,
    old: &Passphrase,
    new: &Passphrase,
    params: KdfParams,
) -> Result<Keystore, WalletError> {
    let seed = keystore.open(old)?;
    Keystore::seal(&seed, new, params)
}
