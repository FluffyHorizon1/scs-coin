//! A two-column toy AIR for the PQ-3a bake-off.
//!
//! Column 0 is a public counter (0, 1, 2, ...). Column 1 holds a secret that
//! stays constant down the trace. Only the counter's first value is public.
//! A zero-knowledge prover would reveal nothing about the secret; the tests
//! in `tests/leak.rs` show that Winterfell 0.13.1 reveals it.

use winterfell::{
    Air, AirContext, Assertion, AuxRandElements, BatchingMethod, CompositionPoly,
    CompositionPolyTrace, ConstraintCompositionCoefficients, DefaultConstraintCommitment,
    DefaultConstraintEvaluator, DefaultTraceLde, EvaluationFrame, FieldExtension, PartitionOptions,
    Proof, ProofOptions, Prover, StarkDomain, TraceInfo, TracePolyTable, TraceTable,
    TransitionConstraintDegree,
    crypto::{DefaultRandomCoin, MerkleTree, hashers::Blake3_256},
    math::{FieldElement, ToElements, fields::f128::BaseElement},
    matrix::ColMatrix,
};

/// The field element type used here.
pub type Felt = BaseElement;
type Hash = Blake3_256<Felt>;
type Vc = MerkleTree<Hash>;
type Coin = DefaultRandomCoin<Hash>;

/// Trace length (the minimum Winterfell accepts is 8).
pub const STEPS: usize = 64;

/// Public inputs: only where the counter starts.
#[derive(Clone, Copy)]
pub struct Public {
    /// First counter value.
    pub start: Felt,
}

impl ToElements<Felt> for Public {
    fn to_elements(&self) -> Vec<Felt> {
        vec![self.start]
    }
}

/// The AIR: counter steps by one, the secret column never changes.
pub struct SecretAir {
    context: AirContext<Felt>,
    start: Felt,
}

impl Air for SecretAir {
    type BaseField = Felt;
    type PublicInputs = Public;

    fn new(trace_info: TraceInfo, pub_inputs: Public, options: ProofOptions) -> Self {
        assert_eq!(2, trace_info.width());
        let degrees = vec![
            TransitionConstraintDegree::new(1),
            TransitionConstraintDegree::new(1),
        ];
        Self {
            context: AirContext::new(trace_info, degrees, 1, options),
            start: pub_inputs.start,
        }
    }

    fn evaluate_transition<E: FieldElement + From<Felt>>(
        &self,
        frame: &EvaluationFrame<E>,
        _periodic_values: &[E],
        result: &mut [E],
    ) {
        let (cur, next) = (frame.current(), frame.next());
        result[0] = next[0] - cur[0] - E::ONE;
        result[1] = next[1] - cur[1];
    }

    fn get_assertions(&self) -> Vec<Assertion<Felt>> {
        vec![Assertion::single(0, 0, self.start)]
    }

    fn context(&self) -> &AirContext<Felt> {
        &self.context
    }
}

/// Builds the trace for a given secret.
pub fn trace(secret: Felt) -> TraceTable<Felt> {
    let mut t = TraceTable::new(2, STEPS);
    t.fill(
        |s| {
            s[0] = Felt::ZERO;
            s[1] = secret;
        },
        |_, s| {
            s[0] += Felt::ONE;
        },
    );
    t
}

/// Proof options close to the ones in the Plonky3 run: blowup 8, 80 queries,
/// 16 grinding bits, no field extension (the f128 field is already large).
pub fn options() -> ProofOptions {
    ProofOptions::new(
        80,
        8,
        16,
        FieldExtension::None,
        8,
        31,
        BatchingMethod::Linear,
        BatchingMethod::Linear,
    )
}

/// The prover.
pub struct SecretProver {
    options: ProofOptions,
}

impl Default for SecretProver {
    fn default() -> Self {
        Self { options: options() }
    }
}

impl Prover for SecretProver {
    type BaseField = Felt;
    type Air = SecretAir;
    type Trace = TraceTable<Felt>;
    type HashFn = Hash;
    type VC = Vc;
    type RandomCoin = Coin;
    type TraceLde<E: FieldElement<BaseField = Felt>> = DefaultTraceLde<E, Hash, Vc>;
    type ConstraintCommitment<E: FieldElement<BaseField = Felt>> =
        DefaultConstraintCommitment<E, Hash, Vc>;
    type ConstraintEvaluator<'a, E: FieldElement<BaseField = Felt>> =
        DefaultConstraintEvaluator<'a, SecretAir, E>;

    fn get_pub_inputs(&self, trace: &Self::Trace) -> Public {
        Public {
            start: trace.get(0, 0),
        }
    }

    fn options(&self) -> &ProofOptions {
        &self.options
    }

    fn new_trace_lde<E: FieldElement<BaseField = Felt>>(
        &self,
        trace_info: &TraceInfo,
        main_trace: &ColMatrix<Felt>,
        domain: &StarkDomain<Felt>,
        partition_option: PartitionOptions,
    ) -> (Self::TraceLde<E>, TracePolyTable<E>) {
        DefaultTraceLde::new(trace_info, main_trace, domain, partition_option)
    }

    fn build_constraint_commitment<E: FieldElement<BaseField = Felt>>(
        &self,
        composition_poly_trace: CompositionPolyTrace<E>,
        num_constraint_composition_columns: usize,
        domain: &StarkDomain<Felt>,
        partition_options: PartitionOptions,
    ) -> (Self::ConstraintCommitment<E>, CompositionPoly<E>) {
        DefaultConstraintCommitment::new(
            composition_poly_trace,
            num_constraint_composition_columns,
            domain,
            partition_options,
        )
    }

    fn new_evaluator<'a, E: FieldElement<BaseField = Felt>>(
        &self,
        air: &'a SecretAir,
        aux_rand_elements: Option<AuxRandElements<E>>,
        composition_coefficients: ConstraintCompositionCoefficients<E>,
    ) -> Self::ConstraintEvaluator<'a, E> {
        DefaultConstraintEvaluator::new(air, aux_rand_elements, composition_coefficients)
    }
}

/// Proves knowledge of a trace with the given secret.
pub fn prove(secret: Felt) -> Proof {
    SecretProver::default()
        .prove(trace(secret))
        .expect("proving failed")
}

/// Verifies a proof against the public start value 0.
pub fn verify(proof: Proof) -> bool {
    let acceptable = winterfell::AcceptableOptions::OptionSet(vec![options()]);
    winterfell::verify::<SecretAir, Hash, Coin, Vc>(
        proof,
        Public { start: Felt::ZERO },
        &acceptable,
    )
    .is_ok()
}
