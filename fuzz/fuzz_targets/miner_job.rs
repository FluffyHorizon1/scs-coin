//! Miner-side text decoders: the job TOML the node's `/template` returns,
//! the hex codec, the target rule and mode names, and the miner and devnet
//! config files.
//!
//! Untrusted input: the miner fetches its job from a node over HTTP. A job
//! the miner accepts must be safe to mine: its nonce field must lie inside
//! the blob, and it must survive a TOML round trip unchanged.
#![no_main]

use libfuzzer_sys::fuzz_target;
use scs_miner::config::MinerConfig;
use scs_miner::hex;
use scs_miner::job::{Job, TargetRule};
use scs_miner::pow::Mode;
use scs_node::config::DevnetConfig;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let text = text.as_ref();

    if let Ok(job) = Job::from_toml(text) {
        // Writing the nonce must stay in bounds for any start nonce.
        let mut blob = job.blob_with_nonce(job.start_nonce());
        assert_eq!(blob.len(), job.blob().len());
        job.write_nonce(&mut blob, u32::MAX);
        assert!(job.nonce_offset() + 4 <= job.blob().len());
        let again = Job::from_toml(&job.to_toml()).expect("a written job parses");
        assert_eq!(again, job, "job TOML round trip changed the job");
        let _ = job.meets(&[0u8; 32]);
    }

    match hex::decode(text) {
        Ok(bytes) => assert_eq!(bytes.len() * 2, text.len()),
        Err(_) => {}
    }
    if let Ok(b32) = hex::decode_32(text) {
        assert_eq!(hex::decode(text).expect("32-byte hex is hex"), b32.to_vec());
    }
    if let Some(rule) = TargetRule::parse(text) {
        assert_eq!(rule.as_str(), text);
    }
    if let Some(mode) = Mode::parse(text) {
        assert_eq!(mode.as_str(), text);
    }

    if let Ok(cfg) = MinerConfig::from_toml(text) {
        let _ = cfg.validate();
        let _ = cfg.to_toml();
    }
    if let Ok(cfg) = DevnetConfig::parse(text) {
        let _ = cfg.listen();
        let _ = cfg.hash_compare();
        let _ = cfg.genesis_timestamp();
    }
});
