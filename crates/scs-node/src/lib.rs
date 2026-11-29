//! Placeholder for the SCS Coin node.
//!
//! Consensus, storage, and networking are later milestones. This crate is
//! private testnet and local development only.

#![forbid(unsafe_code)]

/// Workspace marker for the future node crate.
pub const PLACEHOLDER: &str = "scs-node";

#[cfg(test)]
mod tests {
    use super::PLACEHOLDER;

    #[test]
    fn placeholder_names_the_node_crate() {
        assert_eq!(PLACEHOLDER, "scs-node");
    }
}
