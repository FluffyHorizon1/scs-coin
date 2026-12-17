//! Single-node devnet: mine through the loopback hand-off, mature a coinbase
//! note, and scan a note sealed to the spend-seed incoming key.
//!
//! The hasher is a fixed 32 bytes. The devnet target is the existing trivial
//! testnet target, so the template's own header meets it. RandomX stays in
//! `scs-devnet`. This crate does not link it.
//!
//! Coinbase maturity in the fast test is 2. A second test uses the default
//! [`scs_ledger::PROVISIONAL_COINBASE_MATURITY_BLOCKS`] (60). **60 is
//! PROVISIONAL, pending Finnian's decision.** Rollback of that test uses one
//! shared depth for the chain and the ledger. **That depth is PROVISIONAL,
//! pending Finnian's decision on B-N6.**

mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{SystemTime, UNIX_EPOCH};

use scs_crypto::domain_separated_sha3_256;
use scs_crypto::pq::circuit_hash;
use scs_crypto::pq::note::{self, NoteOpening};
use scs_crypto::pq::spend::decode_canonical;
use scs_emission::network::TESTNET_NETWORK_ID;
use scs_ledger::{
    BlockDelta, LedgerError, LedgerState, NoteCommitment, Nullifier, Spend,
    PROVISIONAL_COINBASE_MATURITY_BLOCKS,
};
use scs_node::rpc::HeaderHasher;
use scs_node::{Chain, ChainParams, DevnetServer, DevnetState, DevnetStateError};
use scs_wallet::seed::MasterSeed;
use scs_wallet::WalletKeys;
use zeroize::Zeroizing;

use common::{cm, params, TestHash};

const MATURITY: u64 = 2;

struct FixedHasher;

impl HeaderHasher for FixedHasher {
    fn hash_header(&mut self, _header: &[u8]) -> Result<[u8; 32], String> {
        Ok([0u8; 32])
    }
}

fn exchange(addr: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .expect("timeout");
    stream.write_all(request.as_bytes()).expect("write");
    let mut buf = String::new();
    stream.read_to_string(&mut buf).expect("read");
    buf
}

fn body_of(response: &str) -> &str {
    response.split("\r\n\r\n").nth(1).unwrap_or(response)
}

fn blob_of(body: &str) -> String {
    body.split("blob = \"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("job blob")
        .to_string()
}

fn mine(addr: SocketAddr) -> String {
    let template = exchange(addr, "GET /template HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    assert!(template.starts_with("HTTP/1.1 200"), "{template}");
    let body = body_of(&template);
    assert!(body.contains("target_rule = \"le-at-most\""));
    let hex = blob_of(body);
    let submit = format!(
        "POST /submit HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{hex}",
        hex.len()
    );
    let accepted = exchange(addr, &submit);
    assert!(
        accepted.starts_with("HTTP/1.1 200"),
        "trivial target should accept the template: {accepted}"
    );
    assert!(body_of(&accepted).contains("accepted"));
    let again = exchange(addr, &submit);
    assert!(again.starts_with("HTTP/1.1 400"), "{again}");
    body_of(&accepted).to_string()
}

#[test]
fn mined_coinbase_matures_and_the_wallet_scans_the_note() {
    assert_eq!(PROVISIONAL_COINBASE_MATURITY_BLOCKS, 60);
    assert_eq!(
        scs_emission::network::COINBASE_MATURITY_BLOCKS,
        PROVISIONAL_COINBASE_MATURITY_BLOCKS
    );
    assert_ne!(MATURITY, PROVISIONAL_COINBASE_MATURITY_BLOCKS);

    let wallet = WalletKeys::new(MasterSeed::from_bytes(Zeroizing::new([9; 32])));
    let material = wallet.spend_material();
    assert!(decode_canonical(&material.sk_bytes()).is_some());
    assert!(decode_canonical(&material.nk_bytes()).is_some());
    let encapsulation = wallet.receive_key(0).encapsulation_key().clone();
    let (kem, shared) = encapsulation.encapsulate();
    let rho_bytes = [3u8; 32];
    let rcm_bytes = [4u8; 32];
    let opening = NoteOpening::new(1_000, &rho_bytes, &rcm_bytes);
    let rho = decode_canonical(&rho_bytes).expect("rho");
    let rcm = decode_canonical(&rcm_bytes).expect("rcm");
    let commitment = circuit_hash::note_commitment(
        &circuit_hash::owner_key(material.sk()),
        opening.value(),
        &rho,
        &rcm,
    )
    .expect("commitment");
    let aad = note::note_aad(
        &kem,
        &commitment,
        TESTNET_NETWORK_ID.as_bytes(),
        note::VERSION,
    )
    .expect("network id");
    let ciphertext = note::seal(&shared, &opening, &aad).expect("seal");
    let output = NoteCommitment::from_bytes(commitment);
    let nullifier = Nullifier::from_bytes(domain_separated_sha3_256(
        b"scs-coin/testnet/devnet-nullifier/v1",
        b"coinbase-0",
    ));

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let chain = Chain::open(ChainParams::devnet_only(now.saturating_sub(120))).expect("chain");
    let server = DevnetServer::start("127.0.0.1:0".parse().unwrap(), chain, || Ok(FixedHasher))
        .expect("server");
    assert!(server.addr().ip().is_loopback());

    let mut ledger = LedgerState::new(TestHash, params(MATURITY, 8, None)).expect("ledger");
    ledger
        .apply(BlockDelta {
            height: 0,
            spends: vec![],
            commitments: vec![],
            coinbase: vec![cm(1)],
        })
        .expect("coinbase at genesis");
    assert_eq!(ledger.commitment_count(), 0, "still queued at h");

    let mut probe = ledger.clone();
    probe
        .apply(BlockDelta {
            height: 1,
            spends: vec![],
            commitments: vec![],
            coinbase: vec![],
        })
        .expect("probe inserts at h + maturity - 1");
    let inserted = probe.root();
    let early = BlockDelta {
        height: 1,
        spends: vec![Spend {
            nullifier,
            anchor: inserted,
        }],
        commitments: vec![],
        coinbase: vec![],
    };
    assert_eq!(
        ledger.check(&early).expect_err("immature"),
        LedgerError::UnknownAnchor(inserted),
        "h + maturity - 1 cannot spend the note that block is about to insert"
    );
    assert!(!ledger.is_spent(&nullifier));

    let accepted = mine(server.addr());
    assert!(accepted.contains("height=1"), "{accepted}");
    ledger
        .apply(BlockDelta {
            height: 1,
            spends: vec![],
            commitments: vec![],
            coinbase: vec![],
        })
        .expect("insertion block");
    assert_eq!(ledger.commitment_count(), 1);
    let anchor = ledger.root();
    assert_eq!(anchor, inserted);

    let accepted = mine(server.addr());
    assert!(accepted.contains("height=2"), "{accepted}");
    ledger
        .apply(BlockDelta {
            height: 2,
            spends: vec![Spend { nullifier, anchor }],
            commitments: vec![output],
            coinbase: vec![],
        })
        .expect("spendable at h + maturity");
    assert!(ledger.is_spent(&nullifier));
    assert_eq!(ledger.commitment_count(), 2);
    assert_eq!(
        ledger.check(&BlockDelta {
            height: 3,
            spends: vec![Spend { nullifier, anchor }],
            commitments: vec![],
            coinbase: vec![],
        }),
        Err(LedgerError::NullifierAlreadySpent(nullifier))
    );

    let got = wallet
        .scan_output(kem.as_bytes(), ciphertext.as_bytes(), &commitment)
        .expect("receive key");
    assert_eq!(got.value(), opening.value());
    assert_eq!(got.rho(), opening.rho());
    assert_eq!(got.rcm(), opening.rcm());
    let foreign = WalletKeys::new(MasterSeed::from_bytes(Zeroizing::new([8; 32])));
    assert!(foreign
        .scan_output(kem.as_bytes(), ciphertext.as_bytes(), &commitment)
        .is_none());

    let tip = exchange(
        server.addr(),
        "GET /tip HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    assert!(body_of(&tip).contains("height=2"), "{tip}");
    assert!(body_of(&tip).contains("hash_compare=le-at-most"), "{tip}");
}

#[test]
fn default_maturity_sixty_rolls_chain_ledger_and_supply_back_together() {
    assert_eq!(PROVISIONAL_COINBASE_MATURITY_BLOCKS, 60);
    let maturity = PROVISIONAL_COINBASE_MATURITY_BLOCKS;
    let reorg = maturity + 2;
    let now0 = 1_700_000_000u64;
    let mut state =
        DevnetState::open(now0, TestHash, params(maturity, 1, None), reorg).expect("state");
    assert_eq!(state.reorg_depth(), reorg);
    assert_eq!(
        state.chain().reorg_depth(),
        state.ledger().max_reorg_depth()
    );

    let nullifier = Nullifier::from_bytes([7u8; 32]);
    state
        .apply_genesis(BlockDelta {
            height: 0,
            spends: vec![],
            commitments: vec![],
            coinbase: vec![cm(1)],
        })
        .expect("genesis note");
    assert_eq!(state.ledger().commitment_count(), 0, "queued at height 0");
    assert_lockstep(&state);

    for step in 1..maturity {
        accept_empty(&mut state, now0 + 30 * step);
    }
    assert_eq!(state.chain().tip_height(), maturity - 1);
    assert_eq!(state.ledger().commitment_count(), 1);
    let anchor = state.ledger().root();
    let fork_height = state.chain().tip_height();
    let fork_issued = state.chain().issued();
    let fork_digest = state.ledger().state_digest();

    accept(
        &mut state,
        now0 + 30 * maturity,
        BlockDelta {
            height: maturity,
            spends: vec![Spend { nullifier, anchor }],
            commitments: vec![],
            coinbase: vec![],
        },
    );
    assert!(state.ledger().is_spent(&nullifier));
    assert_ne!(state.chain().issued(), fork_issued);

    state.rollback(1).expect("undo the spend and its coinbase");
    assert_eq!(state.chain().tip_height(), fork_height);
    assert_eq!(state.chain().issued(), fork_issued);
    assert_eq!(state.ledger().state_digest(), fork_digest);
    assert!(!state.ledger().is_spent(&nullifier));
    assert_eq!(
        state.ledger().commitment_count(),
        1,
        "the matured coinbase is in the tree and unspent"
    );
    assert_lockstep(&state);

    let tip = state.chain().tip_id();
    let issued = state.chain().issued();
    let digest = state.ledger().state_digest();
    assert_eq!(
        state.rollback(reorg + 1),
        Err(DevnetStateError::TooDeep {
            depth: reorg + 1,
            max: reorg,
        })
    );
    assert_eq!(state.chain().tip_id(), tip);
    assert_eq!(state.chain().issued(), issued);
    assert_eq!(state.ledger().state_digest(), digest);
    assert_lockstep(&state);
}

fn accept_empty(state: &mut DevnetState<TestHash>, now: u64) {
    let height = state.chain().tip_height() + 1;
    accept(
        state,
        now,
        BlockDelta {
            height,
            spends: vec![],
            commitments: vec![],
            coinbase: vec![],
        },
    );
}

fn accept(state: &mut DevnetState<TestHash>, now: u64, delta: BlockDelta) {
    let bytes = state
        .chain()
        .template(now)
        .expect("template")
        .header_bytes();
    state
        .accept_solved(&bytes, &mut FixedHasher, now, delta)
        .expect("accept");
    assert_lockstep(state);
}

fn assert_lockstep(state: &DevnetState<TestHash>) {
    assert_eq!(state.ledger().next_height(), state.chain().tip_height() + 1);
}
