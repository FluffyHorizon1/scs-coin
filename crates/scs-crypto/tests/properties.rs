//! Property tests for the real, stable parts of `scs-crypto` (QA, test-only).
//!
//! Covered: `Amount` arithmetic and display, limb split/recombine, the
//! `u128` and limb balance equations, domain-separated hashing, and Ed25519
//! key/signature encodings. The adaptor-signature helpers stay out of this
//! file. CLSAG and Bulletproofs+ are not part of this crate.

use proptest::prelude::*;
use scs_crypto::{
    amounts_balance, domain_separated_sha3_256, limbs_balance, Amount, AmountLimbs, PublicKey,
    SecretKey, Signature, ATOMIC_PER_COIN,
};

/// Amounts biased towards the places where limb arithmetic breaks: zero, the
/// 2^64 limb boundary, `u128::MAX`, and the 18M-coin target.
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

fn amounts(max_len: usize) -> impl Strategy<Value = Vec<Amount>> {
    proptest::collection::vec(amount(), 0..=max_len)
}

/// `PROPTEST_CASES`, when it is a positive `u32`. Otherwise 512.
fn proptest_config() -> ProptestConfig {
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|value| value.parse::<u32>().ok())
        .filter(|cases| *cases > 0)
        .unwrap_or(512);
    ProptestConfig {
        cases,
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(proptest_config())]

    #[test]
    fn amount_checked_ops_match_u128(a in any::<u128>(), b in any::<u128>(), k in any::<u128>()) {
        let (x, y) = (Amount::from_atomic(a), Amount::from_atomic(b));
        prop_assert_eq!(x.checked_add(y).map(Amount::atomic), a.checked_add(b));
        prop_assert_eq!(x.checked_sub(y).map(Amount::atomic), a.checked_sub(b));
        prop_assert_eq!(x.checked_mul(k).map(Amount::atomic), a.checked_mul(k));
        prop_assert_eq!(x.checked_div(k).map(Amount::atomic), a.checked_div(k));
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

    #[test]
    fn limbs_split_and_recombine_round_trip(atomic in any::<u128>(), lo in any::<u64>(), hi in any::<u64>()) {
        let a = Amount::from_atomic(atomic);
        let limbs = a.split_limbs();
        prop_assert_eq!(limbs.recombine(), a);
        prop_assert_eq!(Amount::from_limbs(limbs.lo, limbs.hi), a);
        prop_assert_eq!(u128::from(limbs.lo) | (u128::from(limbs.hi) << 64), atomic);
        // The other direction: every limb pair is a distinct amount.
        let back = Amount::from_limbs(lo, hi).split_limbs();
        prop_assert_eq!(back, AmountLimbs { lo, hi });
    }

    /// Splitting is order-preserving: comparing (hi, lo) lexicographically is
    /// comparing the amounts.
    #[test]
    fn limb_order_matches_amount_order(a in amount(), b in amount()) {
        let (la, lb) = (a.split_limbs(), b.split_limbs());
        prop_assert_eq!((la.hi, la.lo).cmp(&(lb.hi, lb.lo)), a.cmp(&b));
    }

    /// The two balance checks always agree, for any number of inputs and
    /// outputs, including the overflow cases.
    #[test]
    fn u128_and_limb_balance_always_agree(
        inputs in amounts(5),
        outputs in amounts(5),
        fee in amount(),
    ) {
        prop_assert_eq!(
            amounts_balance(&inputs, &outputs, fee),
            limbs_balance(&inputs, &outputs, fee)
        );
    }

    /// Build a set that balances by construction (outputs plus fee equal the
    /// inputs): both checks accept it, in any order, and both reject it after
    /// moving one atomic unit between the fee and an input.
    #[test]
    fn constructed_balance_is_accepted_and_off_by_one_is_rejected(
        outputs in amounts(4),
        fee in amount(),
        split in 0usize..4,
    ) {
        let mut total = Some(fee);
        for o in &outputs {
            total = total.and_then(|t| t.checked_add(*o));
        }
        prop_assume!(total.is_some());
        let total = total.unwrap();
        // Break the total into two inputs at a random point.
        let first = Amount::from_atomic(total.atomic() >> (split as u32));
        let second = total.checked_sub(first).unwrap();
        let mut inputs = vec![first, second];
        prop_assert!(amounts_balance(&inputs, &outputs, fee));
        prop_assert!(limbs_balance(&inputs, &outputs, fee));
        inputs.reverse();
        prop_assert!(amounts_balance(&inputs, &outputs, fee));
        prop_assert!(limbs_balance(&inputs, &outputs, fee));

        if let Some(bumped) = fee.checked_add(Amount::from_atomic(1)) {
            prop_assert!(!amounts_balance(&inputs, &outputs, bumped));
            prop_assert!(!limbs_balance(&inputs, &outputs, bumped));
        }
        if let Some(lower) = fee.checked_sub(Amount::from_atomic(1)) {
            prop_assert!(!amounts_balance(&inputs, &outputs, lower));
            prop_assert!(!limbs_balance(&inputs, &outputs, lower));
        }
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

proptest! {
    #![proptest_config(proptest_config())]

    /// Sign and verify round-trip, and verification fails for a different
    /// message, a different key, and a signature with any flipped bit.
    #[test]
    fn ed25519_sign_verify_and_tamper(
        seed in any::<[u8; 32]>(),
        other_seed in any::<[u8; 32]>(),
        message in proptest::collection::vec(any::<u8>(), 0..128),
        bit in 0usize..512,
    ) {
        let secret = SecretKey::from_seed(seed);
        let public = secret.public_key();
        let signature = secret.sign(&message);
        prop_assert!(public.verify(&message, &signature).is_ok());

        let mut other_message = message.clone();
        other_message.push(0);
        prop_assert!(public.verify(&other_message, &signature).is_err());

        prop_assume!(seed != other_seed);
        let other_public = SecretKey::from_seed(other_seed).public_key();
        prop_assert!(other_public.verify(&message, &signature).is_err());

        let mut bytes = signature.to_bytes();
        bytes[bit / 8] ^= 1 << (bit % 8);
        // A flipped bit may be rejected at parse time or at verify time.
        if let Ok(tampered) = Signature::from_bytes(&bytes) {
            prop_assert!(public.verify(&message, &tampered).is_err());
        }
    }

    /// Key and signature encodings round-trip, signing is deterministic, and
    /// the seed round-trips through `to_seed_bytes`.
    #[test]
    fn ed25519_encodings_round_trip(seed in any::<[u8; 32]>(), message in proptest::collection::vec(any::<u8>(), 0..64)) {
        let secret = SecretKey::from_seed(seed);
        prop_assert_eq!(*secret.to_seed_bytes(), seed);
        prop_assert!(secret.ct_eq(&SecretKey::from_seed(seed)));

        let public = secret.public_key();
        let parsed = PublicKey::from_bytes(public.as_bytes()).unwrap();
        prop_assert_eq!(parsed, public);
        prop_assert_eq!(parsed.as_bytes(), public.as_bytes());

        let signature = secret.sign(&message);
        prop_assert_eq!(secret.sign(&message), signature);
        let parsed_sig = Signature::from_bytes(&signature.to_bytes()).unwrap();
        prop_assert_eq!(parsed_sig, signature);
    }

    /// Parsing arbitrary 32-byte strings as public keys never panics, and
    /// whatever is accepted re-encodes to exactly the input bytes.
    #[test]
    fn public_key_parse_is_total_and_reencodes(bytes in any::<[u8; 32]>()) {
        if let Ok(key) = PublicKey::from_bytes(&bytes) {
            prop_assert_eq!(key.as_bytes(), &bytes);
        }
    }

    /// Parsing arbitrary 64-byte strings as signatures never panics, and
    /// whatever is accepted re-encodes to exactly the input bytes.
    #[test]
    fn signature_parse_is_total_and_reencodes(bytes in any::<[u8; 64]>()) {
        if let Ok(sig) = Signature::from_bytes(&bytes) {
            prop_assert_eq!(sig.to_bytes(), bytes);
        }
    }
}
