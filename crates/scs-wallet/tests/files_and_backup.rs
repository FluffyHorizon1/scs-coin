//! Keystore files and backups, end to end.

use std::path::PathBuf;

use scs_wallet::fs::{read_keystore, write_keystore, Overwrite};
use scs_wallet::{backup, KdfParams, Keystore, MasterSeed, Passphrase, WalletError, WalletKeys};

/// Cheapest parameters inside policy.
const FAST: KdfParams = KdfParams {
    m_cost_kib: KdfParams::MIN_M_COST_KIB,
    t_cost: 2,
    p_cost: 1,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let mut r = [0u8; 8];
        getrandom::fill(&mut r).expect("rng");
        let name: String = r.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir().join(format!("scs-wallet-{tag}-{name}"));
        std::fs::create_dir(&path).expect("mkdir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn pass(s: &str) -> Passphrase {
    Passphrase::new(s.to_owned()).expect("non-empty")
}

fn new_wallet() -> WalletKeys {
    WalletKeys::new(MasterSeed::generate().expect("rng"))
}

#[test]
fn write_then_read_then_open() {
    let dir = TempDir::new("rw");
    let path = dir.0.join("wallet.keys");
    let keys = new_wallet();
    let ks = Keystore::seal(keys.seed(), &pass("pw"), FAST).expect("seal");
    write_keystore(&path, &ks, Overwrite::Refuse).expect("write");

    let read = read_keystore(&path).expect("read");
    assert_eq!(read, ks);
    let seed = read.open(&pass("pw")).expect("open");
    assert_eq!(WalletKeys::new(seed).fingerprint(), keys.fingerprint());

    // No temporary file is left behind.
    let names: Vec<_> = std::fs::read_dir(&dir.0)
        .expect("ls")
        .map(|e| e.expect("entry").file_name())
        .collect();
    assert_eq!(names, vec![std::ffi::OsString::from("wallet.keys")]);
}

#[test]
fn refuse_does_not_clobber_an_existing_wallet() {
    let dir = TempDir::new("clobber");
    let path = dir.0.join("wallet.keys");
    let first = Keystore::seal(new_wallet().seed(), &pass("a"), FAST).expect("seal");
    let second = Keystore::seal(new_wallet().seed(), &pass("b"), FAST).expect("seal");
    write_keystore(&path, &first, Overwrite::Refuse).expect("write");
    assert_eq!(
        write_keystore(&path, &second, Overwrite::Refuse).unwrap_err(),
        WalletError::AlreadyExists
    );
    assert_eq!(read_keystore(&path).expect("read"), first);

    write_keystore(&path, &second, Overwrite::Replace).expect("replace");
    assert_eq!(read_keystore(&path).expect("read"), second);
}

#[cfg(unix)]
#[test]
fn file_is_owner_only_and_loose_modes_are_refused() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("mode");
    let path = dir.0.join("wallet.keys");
    let ks = Keystore::seal(new_wallet().seed(), &pass("pw"), FAST).expect("seal");
    write_keystore(&path, &ks, Overwrite::Refuse).expect("write");

    let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    for loose in [0o640, 0o604, 0o660, 0o644] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(loose)).expect("chmod");
        assert_eq!(
            read_keystore(&path).unwrap_err(),
            WalletError::InsecurePermissions(loose)
        );
    }
}

#[cfg(unix)]
#[test]
fn symlinks_and_directories_are_refused() {
    let dir = TempDir::new("link");
    let path = dir.0.join("wallet.keys");
    let ks = Keystore::seal(new_wallet().seed(), &pass("pw"), FAST).expect("seal");
    write_keystore(&path, &ks, Overwrite::Refuse).expect("write");
    let link = dir.0.join("link.keys");
    std::os::unix::fs::symlink(&path, &link).expect("symlink");
    assert_eq!(
        read_keystore(&link).unwrap_err(),
        WalletError::NotARegularFile
    );
    assert_eq!(
        read_keystore(&dir.0).unwrap_err(),
        WalletError::NotARegularFile
    );
}

#[test]
fn oversized_file_is_refused() {
    let dir = TempDir::new("big");
    let path = dir.0.join("wallet.keys");
    let ks = Keystore::seal(new_wallet().seed(), &pass("pw"), FAST).expect("seal");
    write_keystore(&path, &ks, Overwrite::Refuse).expect("write");
    let mut bytes = std::fs::read(&path).expect("read");
    bytes.extend_from_slice(&[0u8; 4096]);
    std::fs::write(&path, &bytes).expect("write");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    assert_eq!(read_keystore(&path).unwrap_err(), WalletError::TooLarge);
}

#[test]
fn backup_verify_restore() {
    let keys = new_wallet();
    let fp = keys.fingerprint();
    let bytes = backup::export(&keys, &pass("backup pw"), FAST).expect("export");

    backup::verify(&bytes, &pass("backup pw"), &fp).expect("verify");
    assert_eq!(
        backup::verify(&bytes, &pass("wrong"), &fp).unwrap_err(),
        WalletError::Decrypt
    );
    let other = new_wallet().fingerprint();
    assert_eq!(
        backup::verify(&bytes, &pass("backup pw"), &other).unwrap_err(),
        WalletError::FingerprintMismatch
    );

    let seed = backup::restore(&bytes, &pass("backup pw")).expect("restore");
    assert!(seed.ct_eq(keys.seed()));
}

#[test]
fn change_passphrase_rotates_salt_and_retires_old_passphrase() {
    let keys = new_wallet();
    let old = Keystore::seal(keys.seed(), &pass("old"), FAST).expect("seal");
    assert_eq!(
        backup::change_passphrase(&old, &pass("not old"), &pass("new"), FAST).unwrap_err(),
        WalletError::Decrypt
    );
    let new = backup::change_passphrase(&old, &pass("old"), &pass("new"), FAST).expect("change");
    assert_ne!(new.to_bytes(), old.to_bytes());
    assert_eq!(new.open(&pass("old")).unwrap_err(), WalletError::Decrypt);
    assert!(new.open(&pass("new")).expect("open").ct_eq(keys.seed()));
}

#[test]
fn recommended_params_round_trip() {
    // One run at the proposed default, so the default itself is exercised.
    let keys = new_wallet();
    let ks = Keystore::seal(keys.seed(), &pass("pw"), KdfParams::RECOMMENDED).expect("seal");
    assert_eq!(ks.kdf_params(), KdfParams::RECOMMENDED);
    let parsed = Keystore::from_bytes(&ks.to_bytes()).expect("parse");
    assert!(parsed.open(&pass("pw")).expect("open").ct_eq(keys.seed()));
}
