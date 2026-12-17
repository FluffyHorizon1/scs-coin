//! Running supply check.
//!
//! `docs/specs/emission.md` sets two per-block rules. A block's coinbase
//! equals that height's scheduled issuance plus the block's fees. And the
//! node keeps `issued = pre-mine + Σ subsidies` as blocks arrive and compares
//! it with the schedule's closed form for the height. [`SupplyLedger`] is
//! that running total.
//!
//! The two sides of the second comparison are computed differently on
//! purpose. The ledger adds what each block's coinbase created. The schedule
//! multiplies whole eras. A fault in either one shows up as a mismatch.
//!
//! Public burns are counted beside issuance, so the issued supply the
//! transaction specification defines (`pre-mine + Σ subsidies − Σ public
//! burns`) can be read at any height. In this module [`SupplyLedger::issued`]
//! is the first two terms, the quantity the schedule fixes, and
//! [`SupplyLedger::supply`] is all three.
//!
//! The ledger takes a block's totals as given. Working those totals out of
//! the block's transactions, and proving the hidden amounts balance, is
//! transaction validation and is not in this module.
//!
//! The coinbase rule is [`CoinbaseFeeRule`]. `emission.md` and the consensus
//! parameters say the public amount is the subsidy plus fees.
//! `tx-format.md` and ADR 0005 say it is the subsidy alone. **Both readings
//! are PROVISIONAL, pending Finnian's decision.** [`SupplyLedger::new`] uses
//! the subsidy-plus-fees reading so existing checks keep their meaning.
//! [`SupplyLedger::resume`] is given the rule the node was started with.
//! The note is in `docs/specs/consensus-parameters.md`.

use core::fmt;

use scs_emission::{Atomic, EmissionError, Schedule};

/// How a block's public coinbase relates to fees.
///
/// The two specifications disagree. **PROVISIONAL, pending Finnian's decision.**
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoinbaseFeeRule {
    /// `emission.md`: `coinbase = scheduled issuance + fees`.
    SubsidyPlusFees,
    /// `tx-format.md` and ADR 0005: the public coinbase is the subsidy alone.
    SubsidyOnly,
}

/// The public amounts one block adds to, moves within, and removes from the supply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockSupply {
    /// Height of the block.
    pub height: u64,
    /// Public amount of the block's coinbase output.
    pub coinbase: Atomic,
    /// Sum of the public fees of the block's transactions.
    pub fees: Atomic,
    /// Sum of the public amounts of the block's burn outputs.
    pub burned: Atomic,
}

/// Issued and burned totals of a chain, one block at a time.
///
/// It is `Clone` but not `Copy`, so that a block is never applied to a
/// copy by accident.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupplyLedger {
    /// Height of the last block applied, or `None` before the genesis block.
    tip_height: Option<u64>,
    issued: Atomic,
    burned: Atomic,
    fee_rule: CoinbaseFeeRule,
}

impl SupplyLedger {
    /// A ledger with no blocks. The first block it accepts is height 0.
    #[must_use]
    pub const fn new() -> Self {
        Self::with_fee_rule(CoinbaseFeeRule::SubsidyPlusFees)
    }

    /// [`Self::new`] with an explicit coinbase/fee reading.
    ///
    /// **PROVISIONAL, pending Finnian's decision.** See [`CoinbaseFeeRule`].
    #[must_use]
    pub const fn with_fee_rule(fee_rule: CoinbaseFeeRule) -> Self {
        Self {
            tip_height: None,
            issued: Atomic::ZERO,
            burned: Atomic::ZERO,
            fee_rule,
        }
    }

    /// The ledger of a chain whose tip is `tip_height` and whose burn
    /// outputs so far add up to `burned`, still enforcing `fee_rule`.
    ///
    /// Issuance up to a height is fixed by the schedule, so only the burned
    /// total and the coinbase rule have to be stored between runs. This
    /// module does not store the rule. The caller keeps it beside `burned`
    /// and passes it back. The rule is not implied by the height. A
    /// subsidy-only node that resumed under subsidy-plus-fees would accept a
    /// different coinbase on the next block. A later chain store should bind
    /// the rule into its header beside the burned total.
    ///
    /// Each block can burn only coins that existed before it, so a chain
    /// can have burned at most what was issued up to the block below its
    /// tip, and nothing at genesis. A larger total is refused with
    /// [`SupplyError::BurnedTotalTooLarge`]: no chain that [`Self::apply`]
    /// accepts reaches it.
    pub fn resume(
        tip_height: u64,
        burned: Atomic,
        fee_rule: CoinbaseFeeRule,
    ) -> Result<Self, SupplyError> {
        let schedule = schedule();
        let issued = schedule.cumulative_issued(tip_height)?;
        let burnable = match tip_height.checked_sub(1) {
            Some(previous) => schedule.cumulative_issued(previous)?,
            None => Atomic::ZERO,
        };
        if burned > burnable {
            return Err(SupplyError::BurnedTotalTooLarge { burned, burnable });
        }
        Ok(Self {
            tip_height: Some(tip_height),
            issued,
            burned,
            fee_rule,
        })
    }

    /// The coinbase/fee reading this ledger enforces.
    #[must_use]
    pub const fn fee_rule(&self) -> CoinbaseFeeRule {
        self.fee_rule
    }

    /// Height of the next block the ledger accepts, or `None` once it has
    /// applied the block at `u64::MAX`.
    #[must_use]
    pub const fn next_height(&self) -> Option<u64> {
        match self.tip_height {
            None => Some(0),
            Some(tip) => tip.checked_add(1),
        }
    }

    /// Height of the last block applied, if there is one.
    #[must_use]
    pub const fn tip_height(&self) -> Option<u64> {
        self.tip_height
    }

    /// Pre-mine plus every subsidy so far, before burns. Fees are not
    /// issuance. This is what `Schedule::cumulative_issued` gives for the tip.
    #[must_use]
    pub const fn issued(&self) -> Atomic {
        self.issued
    }

    /// Sum of every public burn so far.
    #[must_use]
    pub const fn burned(&self) -> Atomic {
        self.burned
    }

    /// Issued coins that have not been burned: the issued supply of
    /// `docs/specs/tx-format.md`.
    ///
    /// Lost coins cannot be seen on a private chain and are still counted here.
    #[must_use]
    pub fn supply(&self) -> Atomic {
        // `burned <= issued` holds after every `resume` and `apply`.
        self.issued.checked_sub(self.burned).unwrap_or(Atomic::ZERO)
    }

    /// Check `block` against the schedule and add it to the totals.
    ///
    /// The checks, in order:
    ///
    /// 1. the height is the next one;
    /// 2. the coinbase matches [`Self::fee_rule`];
    /// 3. issuance so far, with this block's, equals the schedule's closed form;
    /// 4. fees and burns together do not exceed the supply before this block.
    ///
    /// A block that fails leaves the ledger as it was.
    pub fn apply(&mut self, block: BlockSupply) -> Result<(), SupplyError> {
        let expected = self.next_height().ok_or(SupplyError::HeightOverflow)?;
        if block.height != expected {
            return Err(SupplyError::HeightOutOfOrder {
                expected,
                actual: block.height,
            });
        }
        let schedule = schedule();
        let minted = match self.fee_rule {
            CoinbaseFeeRule::SubsidyPlusFees => {
                schedule.check_coinbase(block.height, block.coinbase, block.fees)?;
                block
                    .coinbase
                    .checked_sub(block.fees)
                    .ok_or(SupplyError::Overflow)?
            }
            CoinbaseFeeRule::SubsidyOnly => {
                if block.height == 0 && block.fees.get() != 0 {
                    return Err(SupplyError::Emission(EmissionError::GenesisFees));
                }
                let subsidy = schedule
                    .scheduled_issuance(block.height)
                    .map_err(SupplyError::Emission)?;
                if block.coinbase.get() != subsidy.get() {
                    return Err(SupplyError::Emission(EmissionError::CoinbaseMismatch {
                        height: block.height,
                        expected: subsidy,
                        actual: block.coinbase,
                    }));
                }
                subsidy
            }
        };
        let issued = self
            .issued
            .checked_add(minted)
            .ok_or(SupplyError::Overflow)?;
        schedule.check_issued(block.height, issued)?;

        // Fees and burns are paid out of coins that existed before this
        // block. Its own coinbase is not spendable yet.
        let supply_before = self.supply();
        let moved = block
            .fees
            .checked_add(block.burned)
            .ok_or(SupplyError::Overflow)?;
        if moved > supply_before {
            return Err(SupplyError::ExceedsSupply {
                moved,
                supply: supply_before,
            });
        }
        let burned = self
            .burned
            .checked_add(block.burned)
            .ok_or(SupplyError::Overflow)?;

        self.tip_height = Some(block.height);
        self.issued = issued;
        self.burned = burned;
        Ok(())
    }
}

impl Default for SupplyLedger {
    fn default() -> Self {
        Self::new()
    }
}

fn schedule() -> Schedule {
    Schedule::proposed()
}

/// Why a block's supply totals were refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SupplyError {
    /// The block is not the next height.
    HeightOutOfOrder { expected: u64, actual: u64 },
    /// The ledger has applied the block at `u64::MAX`, the last height there is.
    HeightOverflow,
    /// The coinbase or the running issuance does not match the schedule.
    Emission(EmissionError),
    /// The block's fees and burns add up to more than the supply before it.
    ExceedsSupply { moved: Atomic, supply: Atomic },
    /// From [`SupplyLedger::resume`]: the stored burned total is more than
    /// any chain of that height can have burned, which is what was issued
    /// up to the block below the tip.
    BurnedTotalTooLarge { burned: Atomic, burnable: Atomic },
    /// A total does not fit its integer type.
    Overflow,
}

impl From<EmissionError> for SupplyError {
    fn from(error: EmissionError) -> Self {
        Self::Emission(error)
    }
}

impl fmt::Display for SupplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HeightOutOfOrder { expected, actual } => {
                write!(f, "expected the block at height {expected}, got {actual}")
            }
            Self::HeightOverflow => write!(f, "the chain is at the largest height there is"),
            Self::Emission(error) => write!(f, "{error}"),
            Self::ExceedsSupply { moved, supply } => {
                write!(f, "fees and burns of {moved} exceed the supply of {supply}")
            }
            Self::BurnedTotalTooLarge { burned, burnable } => write!(
                f,
                "a burned total of {burned} is more than the {burnable} issued below the tip"
            ),
            Self::Overflow => write!(f, "a supply total overflowed"),
        }
    }
}

impl std::error::Error for SupplyError {
    /// `Emission` shows the emission error's own message, so it passes on
    /// that error's source rather than the error itself. A report that
    /// prints the chain of causes then does not print one message twice.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Emission(error) => std::error::Error::source(error),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{BlockSupply, CoinbaseFeeRule, SupplyError, SupplyLedger};
    use scs_emission::params::{
        ATOMIC_PER_COIN, HALVING_INTERVAL, PREMINE, PREMINE_ATOMIC, R0_ATOMIC, TAIL_EMISSION_ATOMIC,
    };
    use scs_emission::{Atomic, EmissionError, Schedule};

    fn atomic(value: u128) -> Atomic {
        Atomic::new(value)
    }

    fn genesis() -> BlockSupply {
        BlockSupply {
            height: 0,
            coinbase: PREMINE,
            fees: Atomic::ZERO,
            burned: Atomic::ZERO,
        }
    }

    /// A block that pays exactly the scheduled subsidy plus `fees`.
    fn block(height: u64, fees: u128, burned: u128) -> BlockSupply {
        let coinbase = Schedule::proposed()
            .expected_coinbase(height, atomic(fees))
            .expect("coinbase");
        BlockSupply {
            height,
            coinbase,
            fees: atomic(fees),
            burned: atomic(burned),
        }
    }

    fn after_genesis() -> SupplyLedger {
        let mut ledger = SupplyLedger::new();
        ledger.apply(genesis()).expect("genesis");
        ledger
    }

    #[test]
    fn an_empty_ledger_has_no_tip_and_no_supply() {
        let ledger = SupplyLedger::new();
        assert_eq!(ledger, SupplyLedger::default());
        assert_eq!(ledger.next_height(), Some(0));
        assert_eq!(ledger.tip_height(), None);
        assert_eq!(ledger.issued(), Atomic::ZERO);
        assert_eq!(ledger.burned(), Atomic::ZERO);
        assert_eq!(ledger.supply(), Atomic::ZERO);
    }

    #[test]
    fn genesis_issues_the_premine_and_nothing_else() {
        let ledger = after_genesis();
        assert_eq!(ledger.tip_height(), Some(0));
        assert_eq!(ledger.next_height(), Some(1));
        assert_eq!(ledger.issued().get(), PREMINE_ATOMIC);
        assert_eq!(ledger.supply().get(), 1_600_000 * ATOMIC_PER_COIN);
    }

    #[test]
    fn a_wrong_genesis_is_refused_and_changes_nothing() {
        let mut ledger = SupplyLedger::new();
        let short = BlockSupply {
            coinbase: atomic(PREMINE_ATOMIC - 1),
            ..genesis()
        };
        assert_eq!(
            ledger.apply(short),
            Err(SupplyError::Emission(EmissionError::CoinbaseMismatch {
                height: 0,
                expected: PREMINE,
                actual: atomic(PREMINE_ATOMIC - 1),
            }))
        );
        let with_fees = BlockSupply {
            coinbase: atomic(PREMINE_ATOMIC + 5),
            fees: atomic(5),
            ..genesis()
        };
        assert_eq!(
            ledger.apply(with_fees),
            Err(SupplyError::Emission(EmissionError::GenesisFees))
        );
        // Nothing exists before genesis, so nothing can be burned in it.
        let with_burn = BlockSupply {
            burned: atomic(1),
            ..genesis()
        };
        assert_eq!(
            ledger.apply(with_burn),
            Err(SupplyError::ExceedsSupply {
                moved: atomic(1),
                supply: Atomic::ZERO,
            })
        );
        assert_eq!(ledger, SupplyLedger::new());
    }

    #[test]
    fn blocks_must_arrive_in_height_order() {
        let mut ledger = SupplyLedger::new();
        assert_eq!(
            ledger.apply(block(1, 0, 0)),
            Err(SupplyError::HeightOutOfOrder {
                expected: 0,
                actual: 1,
            })
        );
        ledger.apply(genesis()).expect("genesis");
        assert_eq!(
            ledger.apply(genesis()),
            Err(SupplyError::HeightOutOfOrder {
                expected: 1,
                actual: 0,
            })
        );
        // The height is checked before the coinbase: this block is wrong on
        // both counts and is reported as out of order.
        let wrong_twice = BlockSupply {
            coinbase: atomic(R0_ATOMIC - 1),
            ..block(2, 0, 0)
        };
        assert_eq!(
            ledger.apply(wrong_twice),
            Err(SupplyError::HeightOutOfOrder {
                expected: 1,
                actual: 2,
            })
        );
        assert_eq!(
            ledger.apply(block(2, 0, 0)),
            Err(SupplyError::HeightOutOfOrder {
                expected: 1,
                actual: 2,
            })
        );
        ledger.apply(block(1, 0, 0)).expect("block 1");
        assert_eq!(ledger.tip_height(), Some(1));
    }

    #[test]
    fn the_first_block_pays_r0() {
        let mut ledger = after_genesis();
        let first = block(1, 0, 0);
        assert_eq!(first.coinbase.get(), R0_ATOMIC);
        ledger.apply(first).expect("block 1");
        assert_eq!(ledger.issued().get(), PREMINE_ATOMIC + R0_ATOMIC);
    }

    #[test]
    fn a_coinbase_one_unit_off_is_refused_either_way() {
        for delta in [-1i128, 1] {
            let mut ledger = after_genesis();
            let before = ledger.clone();
            let wrong = atomic((R0_ATOMIC as i128 + delta) as u128);
            let bad = BlockSupply {
                coinbase: wrong,
                ..block(1, 0, 0)
            };
            assert_eq!(
                ledger.apply(bad),
                Err(SupplyError::Emission(EmissionError::CoinbaseMismatch {
                    height: 1,
                    expected: atomic(R0_ATOMIC),
                    actual: wrong,
                }))
            );
            assert_eq!(ledger, before);
        }
    }

    #[test]
    fn subsidy_only_keeps_fees_out_of_the_public_coinbase() {
        let mut ledger = SupplyLedger::with_fee_rule(CoinbaseFeeRule::SubsidyOnly);
        ledger.apply(genesis()).expect("genesis");
        let fees = 7 * ATOMIC_PER_COIN;
        let plus_fees = block(1, fees, 0);
        assert!(
            ledger.apply(plus_fees).is_err(),
            "fees must not be in the coinbase"
        );
        let mut subsidy = block(1, 0, 0);
        subsidy.fees = atomic(fees);
        ledger
            .apply(subsidy)
            .expect("subsidy alone, fees declared beside it");
        assert_eq!(
            ledger.issued().get(),
            PREMINE_ATOMIC + R0_ATOMIC,
            "fees are not issuance"
        );
    }

    #[test]
    fn fees_are_paid_to_the_coinbase_and_are_not_issuance() {
        let mut ledger = after_genesis();
        let fees = 7 * ATOMIC_PER_COIN;
        let with_fees = block(1, fees, 0);
        assert_eq!(with_fees.coinbase.get(), R0_ATOMIC + fees);
        ledger.apply(with_fees).expect("block 1");
        assert_eq!(ledger.issued().get(), PREMINE_ATOMIC + R0_ATOMIC);
        assert_eq!(ledger.supply(), ledger.issued());

        // Claiming the fees without declaring them is a coinbase mismatch.
        let undeclared = BlockSupply {
            fees: Atomic::ZERO,
            ..block(2, fees, 0)
        };
        assert!(matches!(
            ledger.apply(undeclared),
            Err(SupplyError::Emission(EmissionError::CoinbaseMismatch {
                height: 2,
                ..
            }))
        ));
    }

    #[test]
    fn burns_lower_the_supply_and_not_the_issuance() {
        let mut ledger = after_genesis();
        let burned = 250_000 * ATOMIC_PER_COIN;
        ledger.apply(block(1, 0, burned)).expect("block 1");
        assert_eq!(ledger.burned().get(), burned);
        assert_eq!(ledger.issued().get(), PREMINE_ATOMIC + R0_ATOMIC);
        assert_eq!(ledger.supply().get(), PREMINE_ATOMIC + R0_ATOMIC - burned);
        ledger.apply(block(2, 0, 1)).expect("block 2");
        assert_eq!(ledger.burned().get(), burned + 1);
        assert_eq!(
            ledger.supply().get(),
            PREMINE_ATOMIC + 2 * R0_ATOMIC - burned - 1
        );
    }

    #[test]
    fn a_block_cannot_move_more_than_the_supply_before_it() {
        let mut ledger = after_genesis();
        let before = ledger.clone();
        // The bound lets block 1 move up to the pre-mine, and not its own
        // subsidy. Maturity is transaction validation, not checked here.
        assert_eq!(
            ledger.apply(block(1, 0, PREMINE_ATOMIC + 1)),
            Err(SupplyError::ExceedsSupply {
                moved: atomic(PREMINE_ATOMIC + 1),
                supply: PREMINE,
            })
        );
        assert_eq!(
            ledger.apply(block(1, 1, PREMINE_ATOMIC)),
            Err(SupplyError::ExceedsSupply {
                moved: atomic(PREMINE_ATOMIC + 1),
                supply: PREMINE,
            })
        );
        assert_eq!(ledger, before);
        ledger
            .apply(block(1, 1, PREMINE_ATOMIC - 1))
            .expect("exactly the supply");
        assert_eq!(ledger.burned().get(), PREMINE_ATOMIC - 1);
        assert_eq!(ledger.supply().get(), R0_ATOMIC + 1);

        // Burned coins are gone: block 2 can move only what is left.
        let after_block_1 = ledger.clone();
        assert_eq!(
            ledger.apply(block(2, 0, PREMINE_ATOMIC)),
            Err(SupplyError::ExceedsSupply {
                moved: PREMINE,
                supply: atomic(R0_ATOMIC + 1),
            })
        );
        assert_eq!(ledger, after_block_1);
        ledger
            .apply(block(2, 0, R0_ATOMIC + 1))
            .expect("what is left");
        assert_eq!(ledger.supply().get(), R0_ATOMIC);
    }

    #[test]
    fn totals_that_do_not_fit_are_an_error() {
        let mut ledger = after_genesis();
        let huge = BlockSupply {
            height: 1,
            coinbase: atomic(u128::MAX),
            fees: atomic(u128::MAX),
            burned: Atomic::ZERO,
        };
        assert_eq!(
            ledger.apply(huge),
            Err(SupplyError::Emission(EmissionError::Overflow))
        );
        let burn_overflow = BlockSupply {
            burned: atomic(u128::MAX),
            ..block(1, 1, 0)
        };
        assert_eq!(ledger.apply(burn_overflow), Err(SupplyError::Overflow));
        assert_eq!(ledger, after_genesis());
    }

    #[test]
    fn the_last_height_has_no_successor() {
        let schedule = Schedule::proposed();
        let mut ledger =
            SupplyLedger::resume(u64::MAX - 1, Atomic::ZERO, CoinbaseFeeRule::SubsidyPlusFees)
                .expect("resume");
        assert_eq!(ledger.next_height(), Some(u64::MAX));
        ledger.apply(block(u64::MAX, 0, 0)).expect("the last block");
        assert_eq!(ledger.tip_height(), Some(u64::MAX));
        assert_eq!(ledger.next_height(), None);
        assert_eq!(Ok(ledger.issued()), schedule.cumulative_issued(u64::MAX));

        // There is no next height to apply, whatever the block says.
        let last = ledger.clone();
        for height in [0, 1, u64::MAX] {
            assert_eq!(
                ledger.apply(block(height, 0, 0)),
                Err(SupplyError::HeightOverflow)
            );
        }
        assert_eq!(ledger, last);
        // The same chain loaded from storage is the same ledger.
        assert_eq!(
            SupplyLedger::resume(u64::MAX, Atomic::ZERO, CoinbaseFeeRule::SubsidyPlusFees),
            Ok(last)
        );
    }

    #[test]
    fn a_running_total_off_the_schedule_is_caught() {
        // Every per-block check passes here. Only the running total is
        // wrong, by one atomic unit either way. The public API cannot reach
        // such a state, so the test builds it.
        let correct = SupplyLedger::resume(4, Atomic::ZERO, CoinbaseFeeRule::SubsidyPlusFees)
            .expect("resume");
        for issued in [correct.issued.get() - 1, correct.issued.get() + 1] {
            let mut drifted = SupplyLedger {
                issued: atomic(issued),
                ..correct
            };
            let before = drifted.clone();
            assert_eq!(
                drifted.apply(block(5, 0, 0)),
                Err(SupplyError::Emission(EmissionError::IssuedMismatch {
                    height: 5,
                    expected: atomic(PREMINE_ATOMIC + 5 * R0_ATOMIC),
                    actual: atomic(issued + R0_ATOMIC),
                }))
            );
            assert_eq!(drifted, before);
        }
    }

    fn block_for(rule: CoinbaseFeeRule, height: u64, fees: u128) -> BlockSupply {
        match rule {
            CoinbaseFeeRule::SubsidyPlusFees => block(height, fees, 0),
            CoinbaseFeeRule::SubsidyOnly => {
                let mut subsidy = block(height, 0, 0);
                subsidy.fees = atomic(fees);
                subsidy
            }
        }
    }

    #[test]
    fn resume_restores_subsidy_only_and_subsidy_plus_fees() {
        let fees = 11u128;
        for rule in [
            CoinbaseFeeRule::SubsidyPlusFees,
            CoinbaseFeeRule::SubsidyOnly,
        ] {
            let mut walked = SupplyLedger::with_fee_rule(rule);
            walked.apply(genesis()).expect("genesis");
            walked
                .apply(block_for(rule, 1, fees))
                .expect("block 1 under the configured rule");
            let tip = walked.tip_height().expect("tip");
            let resumed = SupplyLedger::resume(tip, walked.burned(), rule).expect("resume");
            assert_eq!(resumed.fee_rule(), rule);
            assert_eq!(resumed, walked);
            let mut continued = resumed;
            continued
                .apply(block_for(rule, 2, fees))
                .expect("the same rule still accepts its coinbase");

            let other = match rule {
                CoinbaseFeeRule::SubsidyPlusFees => CoinbaseFeeRule::SubsidyOnly,
                CoinbaseFeeRule::SubsidyOnly => CoinbaseFeeRule::SubsidyPlusFees,
            };
            let mut switched =
                SupplyLedger::resume(tip, walked.burned(), other).expect("resume other");
            assert_eq!(switched.fee_rule(), other);
            assert!(
                switched.apply(block_for(rule, 2, fees)).is_err(),
                "a restart must not spend the other reading's coinbase"
            );
        }
    }

    #[test]
    fn resume_matches_a_walk_from_genesis() {
        let mut walked = after_genesis();
        for height in 1..=5_000u64 {
            let burned = if height % 1_000 == 0 { 42 } else { 0 };
            walked
                .apply(block(height, height.into(), burned))
                .expect("block");
        }
        let resumed = SupplyLedger::resume(5_000, atomic(5 * 42), CoinbaseFeeRule::SubsidyPlusFees)
            .expect("resume");
        assert_eq!(resumed, walked);
        assert_eq!(resumed.issued().get(), PREMINE_ATOMIC + 5_000 * R0_ATOMIC);
        assert_eq!(
            SupplyLedger::resume(0, Atomic::ZERO, CoinbaseFeeRule::SubsidyPlusFees),
            Ok(after_genesis())
        );
    }

    #[test]
    fn resume_refuses_a_burned_total_no_chain_can_reach() {
        // Nothing exists before genesis, so a chain of one block has burned
        // nothing.
        assert_eq!(
            SupplyLedger::resume(0, atomic(1), CoinbaseFeeRule::SubsidyPlusFees),
            Err(SupplyError::BurnedTotalTooLarge {
                burned: atomic(1),
                burnable: Atomic::ZERO,
            })
        );
        // The bound lets block 1 burn up to the pre-mine, and not its own
        // subsidy.
        assert_eq!(
            SupplyLedger::resume(
                1,
                atomic(PREMINE_ATOMIC + 1),
                CoinbaseFeeRule::SubsidyPlusFees
            ),
            Err(SupplyError::BurnedTotalTooLarge {
                burned: atomic(PREMINE_ATOMIC + 1),
                burnable: PREMINE,
            })
        );
        let mut walked = after_genesis();
        walked
            .apply(block(1, 0, PREMINE_ATOMIC))
            .expect("burn the pre-mine");
        let resumed = SupplyLedger::resume(1, PREMINE, CoinbaseFeeRule::SubsidyPlusFees)
            .expect("the largest burned total");
        assert_eq!(resumed, walked);
        assert_eq!(resumed.supply().get(), R0_ATOMIC);
    }

    #[test]
    fn the_first_halving_is_followed() {
        let mut ledger = SupplyLedger::resume(
            HALVING_INTERVAL - 1,
            Atomic::ZERO,
            CoinbaseFeeRule::SubsidyPlusFees,
        )
        .expect("resume");
        let last_of_era = block(HALVING_INTERVAL, 0, 0);
        assert_eq!(last_of_era.coinbase.get(), R0_ATOMIC);
        ledger.apply(last_of_era).expect("last block of era 1");
        assert_eq!(
            ledger.issued().get(),
            PREMINE_ATOMIC + u128::from(HALVING_INTERVAL) * R0_ATOMIC
        );

        // The old subsidy is refused one block later.
        let stale = BlockSupply {
            coinbase: atomic(R0_ATOMIC),
            ..block(HALVING_INTERVAL + 1, 0, 0)
        };
        assert!(matches!(
            ledger.apply(stale),
            Err(SupplyError::Emission(
                EmissionError::CoinbaseMismatch { .. }
            ))
        ));
        let first_of_next = block(HALVING_INTERVAL + 1, 0, 0);
        assert_eq!(first_of_next.coinbase.get(), R0_ATOMIC >> 1);
        ledger.apply(first_of_next).expect("first block of era 2");
    }

    #[test]
    fn the_tail_takes_over_at_block_4_134_241() {
        let mut ledger =
            SupplyLedger::resume(4_134_239, Atomic::ZERO, CoinbaseFeeRule::SubsidyPlusFees)
                .expect("resume");
        let last_halving = block(4_134_240, 0, 0);
        assert_eq!(last_halving.coinbase.get(), R0_ATOMIC >> 5);
        ledger.apply(last_halving).expect("last halving block");
        // 17743749.999999997534720 coins, from docs/specs/emission.md.
        assert_eq!(ledger.issued().get(), 17_743_749_999_999_997_534_720);
        for height in 4_134_241..=4_134_250u64 {
            let tail = block(height, 0, 0);
            assert_eq!(tail.coinbase.get(), TAIL_EMISSION_ATOMIC);
            ledger.apply(tail).expect("tail block");
        }
        assert_eq!(
            ledger.issued().get(),
            17_743_749_999_999_997_534_720 + 10 * TAIL_EMISSION_ATOMIC
        );
    }

    #[test]
    fn supply_passes_eighteen_million_without_a_cap() {
        let target = 18_000_000 * ATOMIC_PER_COIN;
        let mut ledger =
            SupplyLedger::resume(4_988_405, Atomic::ZERO, CoinbaseFeeRule::SubsidyPlusFees)
                .expect("resume");
        ledger.apply(block(4_988_406, 0, 0)).expect("block before");
        assert!(ledger.issued().get() < target);
        ledger
            .apply(block(4_988_407, 0, 0))
            .expect("crossing block");
        assert!(ledger.issued().get() > target);
        ledger.apply(block(4_988_408, 0, 0)).expect("block after");
    }

    #[test]
    fn errors_have_messages_and_no_repeated_source() {
        use std::error::Error as _;
        // A wrapped emission error shows the emission error's message, so
        // it does not also give that error as its source.
        let emission = SupplyError::from(EmissionError::Overflow);
        assert_eq!(emission.to_string(), EmissionError::Overflow.to_string());
        assert!(emission.source().is_none());
        let messages = [
            (
                SupplyError::HeightOutOfOrder {
                    expected: 1,
                    actual: 2,
                },
                "expected the block at height 1, got 2",
            ),
            (
                SupplyError::HeightOverflow,
                "the chain is at the largest height there is",
            ),
            (
                SupplyError::ExceedsSupply {
                    moved: atomic(2),
                    supply: atomic(1),
                },
                "fees and burns of 0.000000000000002 exceed the supply of 0.000000000000001",
            ),
            (
                SupplyError::BurnedTotalTooLarge {
                    burned: atomic(2),
                    burnable: atomic(1),
                },
                "a burned total of 0.000000000000002 is more than the 0.000000000000001 issued below the tip",
            ),
            (SupplyError::Overflow, "a supply total overflowed"),
        ];
        for (error, message) in messages {
            assert!(error.source().is_none());
            assert_eq!(error.to_string(), message);
        }
    }
}
