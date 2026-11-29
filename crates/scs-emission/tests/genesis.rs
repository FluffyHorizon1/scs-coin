use scs_emission::genesis::{
    fake_treasury_spend_key, record_magic_matches_testnet, TestnetGenesis, TreasurySpendKey,
    GENESIS_RECORD_PREFIX, TESTNET_TREASURY_SPEND_KEY_PLACEHOLDER,
};
use scs_emission::network::{
    Network, TESTNET_ADDRESS_INTEGRATED, TESTNET_ADDRESS_STANDARD, TESTNET_ADDRESS_SUBADDRESS,
    TESTNET_MAGIC, TESTNET_NETWORK_ID, TESTNET_TRIVIAL_TARGET_HEX,
};
use scs_emission::params::PREMINE_ATOMIC;
use scs_emission::schedule::Schedule;
use scs_emission::Atomic;

#[test]
fn placeholder_fixture_is_the_ascii_sentence() {
    let bytes = TESTNET_TREASURY_SPEND_KEY_PLACEHOLDER.as_bytes();
    assert_eq!(&bytes, b"TESTNET-PLACEHOLDER-NOT-A-KEY!!!");
    assert!(bytes.windows(11).any(|window| window == b"PLACEHOLDER"));
    assert_ne!(bytes, [0u8; 32]);
}

#[test]
fn runtime_fake_key_is_labelled_and_not_a_secret_derivation() {
    let key = fake_treasury_spend_key(b"treasury-a");
    let bytes = key.as_bytes();
    assert_eq!(&bytes[..8], b"FAKEKEY!");
    assert_eq!(&bytes[8..18], b"treasury-a");
    assert_eq!(bytes[31], 0xFF);
    assert_ne!(key, TESTNET_TREASURY_SPEND_KEY_PLACEHOLDER);
    let truncated = fake_treasury_spend_key(&[b'x'; 64]);
    assert_eq!(&truncated.as_bytes()[8..31], &[b'x'; 23]);
}

#[test]
fn testnet_genesis_pays_the_public_premine_and_no_subsidy() {
    let genesis = TestnetGenesis::with_placeholder_treasury();
    assert_eq!(genesis.network, Network::Testnet);
    assert_eq!(genesis.network.id(), TESTNET_NETWORK_ID);
    assert_eq!(genesis.network.magic(), TESTNET_MAGIC);
    assert_eq!(genesis.height, 0);
    assert_eq!(genesis.pow_subsidy, Atomic::ZERO);
    assert_eq!(genesis.output.amount.get(), PREMINE_ATOMIC);
    genesis.check_emission(Schedule::proposed()).unwrap();

    let custom = TestnetGenesis::build(fake_treasury_spend_key(b"signer"));
    custom.check_emission(Schedule::proposed()).unwrap();
    assert_eq!(
        custom.output.treasury_spend_key,
        fake_treasury_spend_key(b"signer")
    );
}

#[test]
fn canonical_record_layout_is_98_bytes() {
    let key = TreasurySpendKey::from_bytes(*b"TESTNET-PLACEHOLDER-NOT-A-KEY!!!");
    let genesis = TestnetGenesis::build(key);
    let record = genesis.canonical_record();

    let mut expected = Vec::new();
    expected.extend_from_slice(GENESIS_RECORD_PREFIX);
    expected.extend_from_slice(&TESTNET_MAGIC);
    expected.extend_from_slice(&0u64.to_le_bytes());
    expected.extend_from_slice(&PREMINE_ATOMIC.to_le_bytes());
    expected.extend_from_slice(&0u128.to_le_bytes());
    expected.extend_from_slice(&key.as_bytes());

    assert_eq!(record, expected);
    assert_eq!(record.len(), 98);
    assert!(record_magic_matches_testnet(&record));
    assert_eq!(&record[..22], b"SCS-TESTNET-GENESIS-v1");
    assert_eq!(&record[22..26], &TESTNET_MAGIC);
}

#[test]
fn testnet_address_tags_and_magic_are_distinct() {
    assert_eq!(TESTNET_MAGIC, [0x53, 0x43, 0x54, 0x4E]);
    assert_eq!(TESTNET_NETWORK_ID, "scs-testnet-1");
    assert_ne!(TESTNET_ADDRESS_STANDARD, TESTNET_ADDRESS_SUBADDRESS);
    assert_ne!(TESTNET_ADDRESS_STANDARD, TESTNET_ADDRESS_INTEGRATED);
    assert_eq!(TESTNET_TRIVIAL_TARGET_HEX.len(), 64);
    let tags = [
        TESTNET_ADDRESS_STANDARD,
        TESTNET_ADDRESS_SUBADDRESS,
        TESTNET_ADDRESS_INTEGRATED,
    ];
    assert!(tags.iter().all(|tag| u32::from(*tag) > 0x00FF));
}

#[test]
fn sources_do_not_define_a_mainnet_network() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    for entry in std::fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            !text.contains("Mainnet") && !text.contains("MAINNET"),
            "{} names a mainnet symbol",
            path.display()
        );
    }
}
