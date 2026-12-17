//! Genesis record: the layout helper never panics on arbitrary bytes, and a
//! record built from any treasury key has the documented 98-byte layout.
#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use scs_emission::genesis::{
    fake_treasury_spend_key, record_magic_matches_testnet, TestnetGenesis, TreasurySpendKey,
    GENESIS_RECORD_PREFIX,
};
use scs_emission::network::TESTNET_MAGIC;
use scs_emission::schedule::Schedule;

#[derive(Debug, Arbitrary)]
struct Input {
    bytes: Vec<u8>,
    key: [u8; 32],
    label: Vec<u8>,
}

fuzz_target!(|input: Input| {
    let expected = input.bytes.len() >= 26 && input.bytes[22..26] == TESTNET_MAGIC;
    assert_eq!(record_magic_matches_testnet(&input.bytes), expected);

    let genesis = TestnetGenesis::build(TreasurySpendKey::from_bytes(input.key));
    assert!(genesis.check_emission(Schedule::proposed()).is_ok());
    let record = genesis.canonical_record();
    assert_eq!(record.len(), 98);
    assert_eq!(&record[..22], GENESIS_RECORD_PREFIX);
    assert_eq!(&record[66..], &input.key);
    assert!(record_magic_matches_testnet(&record));

    let fake = fake_treasury_spend_key(&input.label).as_bytes();
    assert_eq!(&fake[..8], b"FAKEKEY!");
    assert_eq!(fake[31], 0xFF);
});
