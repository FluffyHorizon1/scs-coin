//! The `scs-devnet` binary's argument handling, without building a RandomX cache.

use std::process::Command;

fn node() -> Command {
    Command::new(env!("CARGO_BIN_EXE_scs-devnet"))
}

#[test]
fn help_names_the_testnet_and_the_open_rule() {
    let output = node().arg("--help").output().unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("scs-testnet-1"));
    assert!(text.contains("devnet-only"));
    assert!(text.contains("B-N5"));
}

#[test]
fn missing_hash_compare_fails_before_any_hashing() {
    let output = node().output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    let text = String::from_utf8(output.stderr).unwrap();
    assert!(
        text.contains("B-N5") || text.contains("hash_compare") || text.contains("hash-compare")
    );
}

#[test]
fn a_public_listen_address_is_refused() {
    let output = node()
        .args(["--hash-compare", "le-at-most", "--listen", "0.0.0.0:18332"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let text = String::from_utf8(output.stderr).unwrap();
    assert!(text.contains("loopback"));
}
