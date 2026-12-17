//! Property tests for the stable integer and hashing parts of `scs-crypto`
//! (QA, test-only).
//!
//! Covered: `Amount` arithmetic and display, and domain-separated hashing.
//! The post-quantum wrappers are in `pq_properties.rs`.
//!
//! Dropped after ADR 0010 (PRs #22 to #26): the Ed25519 key/signature
//! encoding properties and the two-limb split and limb-balance properties.
//! Those modules are superseded by the STARK shielded pool, so they are no
//! longer QA targets. CLSAG, Bulletproofs+ and the adaptor signature remain
//! uninhabited placeholders and are not covered.

use proptest::prelude::*;
use scs_crypto::{domain_separated_sha3_256, Amount, ATOMIC_PER_COIN};

/// Amounts biased towards the edges: zero, the 2^64 boundary, `u128::MAX`, and the 18M-coin target.
fn amount() -> impl Strategy<Value = Amount> {
    prop_oneof![
        3 => any::<u128>(),
        2 => (0u128..64).prop_map(|i| 1u128 << (i + 64)),
        2 => (-4i128..=4).prop_map(|d| (1u128 << 64).wrapping_add_signed(d)),
        2 => (-4i128..=4).prop_map(|d| u128::MAX.wrapping_add_signed(d)),
        1 => (-4i128..=4).prop_map(|d| (18_000_000 * ATOMIC_PER_COIN).wrapping_add_signed(d)),
        2 => 0u128..1_000_000,
        1 => any::<u64>().prop_map(u128::from),
    ]
    .prop_map(Amount::from_atomic)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn amount_checked_ops_match_u128(a in any::<u128>(), b in any::<u128>(), k in any::<u128>()) {
        let (x, y) = (Amount::from_atomic(a), Amount::from_atomic(b));
        prop_assert_eq!(x.checked_add(y).map(Amount::atomic), a.checked_add(b));
        prop_assert_eq!(x.checked_sub(y).map(Amount::atomic), a.checked_sub(b));
        prop_assert_eq!(x.checked_mul(k).map(Amount::atomic), a.checked_mul(k));
        prop_assert_eq!(x.checked_div(k).map(Amount::atomic), a.checked_div(k));
    }

    /// Folding a list of edge-biased amounts with `checked_add` gives the same
    /// answer as `u128` arithmetic, including where the sum overflows, and
    /// ordering matches the atomic value.
    #[test]
    fn amount_sums_and_order_match_u128(xs in proptest::collection::vec(amount(), 0..6), b in amount()) {
        let got = xs.iter().try_fold(Amount::from_atomic(0), |acc, x| acc.checked_add(*x));
        let want = xs.iter().try_fold(0u128, |acc, x| acc.checked_add(x.atomic()));
        prop_assert_eq!(got.map(Amount::atomic), want);
        for x in &xs {
            prop_assert_eq!(x.cmp(&b), x.atomic().cmp(&b.atomic()));
        }
    }

    #[test]
    fn amount_add_then_sub_is_identity(a in any::<u128>(), b in any::<u128>()) {
        let (x, y) = (Amount::from_atomic(a), Amount::from_atomic(b));
        if let Some(sum) = x.checked_add(y) {
            prop_assert_eq!(sum.checked_sub(y), Some(x));
            prop_assert_eq!(sum.checked_sub(x), Some(y));
        }
    }

    #[test]
    fn amount_from_coins_is_exact_or_none(coins in any::<u128>()) {
        match Amount::from_coins(coins) {
            Some(a) => {
                prop_assert_eq!(a.atomic() / ATOMIC_PER_COIN, coins);
                prop_assert_eq!(a.atomic() % ATOMIC_PER_COIN, 0);
            }
            None => prop_assert!(coins.checked_mul(ATOMIC_PER_COIN).is_none()),
        }
    }

    /// Display has exactly 15 fractional digits, no leading zeros in the whole
    /// part, and parses back to the same atomic value (canonical encoding).
    #[test]
    fn amount_display_round_trips(atomic in any::<u128>()) {
        let text = Amount::from_atomic(atomic).to_string();
        let (whole, frac) = text.split_once('.').unwrap();
        prop_assert_eq!(frac.len(), 15);
        prop_assert!(whole == "0" || !whole.starts_with('0'));
        let value = whole.parse::<u128>().unwrap() * ATOMIC_PER_COIN + frac.parse::<u128>().unwrap();
        prop_assert_eq!(value, atomic);
    }

    /// Domain-separated hashing is deterministic and the length prefixes make
    /// the (domain, message) split unambiguous: moving a byte across the
    /// boundary changes the digest.
    #[test]
    fn domain_hash_is_deterministic_and_boundary_safe(
        data in proptest::collection::vec(any::<u8>(), 2..64),
        cut in 1usize..63,
    ) {
        let cut = cut.min(data.len() - 1);
        let (d1, m1) = data.split_at(cut);
        let (d2, m2) = data.split_at(cut - 1);
        prop_assert_eq!(domain_separated_sha3_256(d1, m1), domain_separated_sha3_256(d1, m1));
        prop_assert_ne!(domain_separated_sha3_256(d1, m1), domain_separated_sha3_256(d2, m2));
    }

    #[test]
    fn domain_hash_depends_on_both_inputs(
        domain in proptest::collection::vec(any::<u8>(), 0..32),
        other in proptest::collection::vec(any::<u8>(), 0..32),
        message in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        prop_assume!(domain != other);
        prop_assert_ne!(
            domain_separated_sha3_256(&domain, &message),
            domain_separated_sha3_256(&other, &message)
        );
        prop_assert_ne!(
            domain_separated_sha3_256(&message, &domain),
            domain_separated_sha3_256(&message, &other)
        );
    }
}
