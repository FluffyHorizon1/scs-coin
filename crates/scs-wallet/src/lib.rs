//! Placeholder for the SCS Coin wallet.
//!
//! Keys and transaction construction live in `scs-crypto` once a transaction
//! format exists. This crate is private testnet and local development only.

#![forbid(unsafe_code)]

/// Workspace marker for the future wallet crate.
pub const PLACEHOLDER: &str = "scs-wallet";

#[cfg(test)]
mod tests {
    use super::PLACEHOLDER;

    #[test]
    fn placeholder_names_the_wallet_crate() {
        assert_eq!(PLACEHOLDER, "scs-wallet");
    }
}
