//! The aggregator register and the `Aggregate` action's home in the ledger (block aggregation,
//! spec §2–§4).
//!
//! Modelled on S2's validator register ([`super::staking`]): one public row per registered
//! aggregator, hashed into the state root as a component present exactly when
//! `genesis.aggregation` is `Some`. A chain without the section behaves byte-for-byte as
//! before — the register is empty, the component is absent, and the five actions are refused
//! with a named error rather than applied.

use crate::crypto::{merkle_root, Address, Hash, PublicKey};
use crate::notes::{word8_to_bytes, ShieldedAddress, Word8};
use crate::types::DeclaredShape;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The aggregation section of a genesis file (spec §2.3): present exactly on chains that
/// aggregate. Every field is part of the genesis hash, like the bridge section.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AggregationConfig {
    /// The bond an aggregator burns at registration (`RegisterAggregator`'s bundle burns
    /// exactly this).
    pub bond: u64,
    /// The most bundles one aggregate may cover.
    pub max_covers: u32,
    /// The subsidy at `n = 0` (`subsidy_base >> (n / halving_blocks)` thereafter, spec §5.1).
    pub subsidy_base: u64,
    /// The halving interval, in sealed blocks.
    pub halving_blocks: u64,
    /// How many finalised blocks an aggregate may lag (spec §3.3), and the pruning gate.
    pub window: u64,
    /// The registered inner shapes: at activation exactly one (the constraint-set-6 bundle
    /// guest at its production shape).
    pub admitted_shapes: Vec<AdmittedShape>,
}

/// One registered inner shape and its aggregate program digest (spec §2.3). The inner
/// verifier key's preprocessed cap is derived at startup, never stored here.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct AdmittedShape {
    pub shape: DeclaredShape,
    /// The bundle guest's digest — what `pv::HC0..7` of every covered bundle must equal, so an
    /// aggregate cannot cover a proof of some other guest.
    pub hc: Hash,
    /// `aggregate_program_digest(shape, key)` for the shape, measured at activation.
    pub aggregate_program_digest: [u64; 4],
}

/// The five words an rVM proof declares (`randprotocol_rvm::shape::RvmHeights`, mirrored: core
/// never names the rVM).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct RvmHeights {
    pub tier: u8,
    pub reg_log_height: u8,
    pub ram_log_height: u8,
    pub poseidon2_log_height: u8,
    pub reduce_log_height: u8,
}

/// One level's pins in a [`TreeConfig`]: `steps[k − 1]` is level `k`'s interior step. The spec's
/// three parallel lists (circuits spec 2026-10-08 §4 "Genesis pins", R2/R3/R6) as one list of
/// structs, so they cannot drift in length: `heights` is level `k`'s step program's heights —
/// its `tier` is the spec's `step_tiers[k − 1]`, the tier a level-`k` root must declare (R6) —
/// `program_digest` is `step_digests[k − 1]`, and `key` is `step_keys[k − 1]`, the key digest of
/// level `k`'s step proofs (the `vk_c` level `k + 1` publishes).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct TreeStepPin {
    pub heights: RvmHeights,
    pub program_digest: [u64; 4],
    pub key: [u64; 4],
}

/// Tree aggregation (circuits spec 2026-10-08 §4, R2–R4, R6): the leaf size, the deepest tree,
/// the leaf heights and key, and the per-level step list — whose **last entry repeats** for every
/// deeper level (R3's fixed point). The node rebuilds every listed program and key from these
/// heights and compares them with the pins.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct TreeConfig {
    /// The admitted shape this tree aggregates; must be one of `admitted_shapes`.
    pub shape: DeclaredShape,
    /// `L`: the bundle proofs one leaf (`rv32n`) covers.
    pub leaf_size: u8,
    /// The deepest tree admitted. A tree covers at most `L·2^max_depth`, its own cap: the flat
    /// `max_covers` does not bound it (the cover cap is the layout's).
    pub max_depth: u8,
    /// The leaf program's heights (`rv32n` at `L`; its program digest is today's
    /// `aggregate_program_digest`).
    pub leaf: RvmHeights,
    /// The key digest of `rv32n` at the leaf shape — the `vk_c` level 1 publishes.
    pub vk_leaf: [u64; 4],
    /// Level `k`'s step at `steps[k − 1]`, the last entry repeating ([`Self::step_at`]).
    pub steps: Vec<TreeStepPin>,
}

/// What an executor rebuilds from a [`TreeConfig`] (step 7b and the startup check compare it):
/// the leaf key and, per listed level in `steps`' order, `(program digest, key digest)`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TreeDigests {
    pub vk_leaf: [u64; 4],
    pub steps: Vec<([u64; 4], [u64; 4])>,
}

impl TreeConfig {
    /// The largest depth a genesis may name (`L·2^8` covers is far past any block).
    pub const MAX_DEPTH: u8 = 8;
    /// The rVM's production reduce ceiling on one aggregate (circuits docs/06 §3): a leaf is one.
    pub const MAX_LEAF: u8 = 5;

    /// The index into `steps` for level `level ≥ 1`, the last entry repeating. Level 0 reads as
    /// level 1. Meaningful only for a non-empty list ([`Self::check`] refuses an empty one).
    pub fn step_index(&self, level: u32) -> usize {
        (level.max(1) as usize).min(self.steps.len()).saturating_sub(1)
    }

    /// Level `level`'s step pins (`level ≥ 1`), the last entry repeating for every deeper level.
    /// Panics on an empty list, which [`Self::check`] refuses and admission never reads.
    pub fn step_at(&self, level: u32) -> &TreeStepPin {
        &self.steps[self.step_index(level)]
    }

    /// The genesis-time bounds: `1 ≤ leaf_size ≤ MAX_LEAF`, `1 ≤ max_depth ≤ MAX_DEPTH`, a
    /// non-empty step list no longer than `max_depth`, an admitted `shape`, and no zero digest or
    /// key (the activation placeholder). What only the rVM can judge — the leaf size against its
    /// N ceiling, canonical reduce heights, a fixed point past the list — is the node's startup
    /// check (`agg_executor::check_tree_pins`).
    pub fn check(&self, cfg: &AggregationConfig) -> Result<(), String> {
        if !(1..=Self::MAX_LEAF).contains(&self.leaf_size) {
            return Err(format!("aggregation_tree.leaf_size {} is outside 1..={} (the rVM's reduce ceiling)", self.leaf_size, Self::MAX_LEAF));
        }
        if !(1..=Self::MAX_DEPTH).contains(&self.max_depth) {
            return Err(format!("aggregation_tree.max_depth {} is outside 1..={}", self.max_depth, Self::MAX_DEPTH));
        }
        if self.steps.is_empty() {
            return Err("aggregation_tree.steps is empty: a tree needs at least level 1's step".into());
        }
        if self.steps.len() > self.max_depth as usize {
            return Err(format!(
                "aggregation_tree.steps lists {} levels, more than max_depth {} can reach",
                self.steps.len(),
                self.max_depth
            ));
        }
        // No `max_covers` bound (tree Task 3b, 3a's I3): the cover cap is the layout's. A tree is
        // bounded by this section, at most MAX_LEAF·2^MAX_DEPTH = 1280 covers; `max_covers` stays
        // the flat cap, under the rVM's flat N ceiling.
        if !cfg.admitted_shapes.iter().any(|a| a.shape == self.shape) {
            return Err("aggregation_tree.shape is not an admitted shape".into());
        }
        let mut pins = std::iter::once(&self.vk_leaf).chain(self.steps.iter().flat_map(|s| [&s.program_digest, &s.key]));
        if pins.any(|d| *d == [0; 4]) {
            return Err("aggregation_tree has a zero digest (the activation placeholder)".into());
        }
        Ok(())
    }
}

/// Step 4's count rule, by layout (tree Task 3b, 3a's I3): a flat aggregate covers at most
/// `max_covers`; a tree exactly `L·2^d` with `1 ≤ d ≤ max_depth` ([`tree_depth`]) — its own
/// section's cap, whatever `max_covers` says — and needs the section (`TreeNotAdmitted`; one
/// whose step list is empty admits no tree). Integer work against genesis constants, run before
/// the duplicate scan so an over-long cover list buys no quadratic work. The shape half of 6t
/// (the section naming the covered shape) waits for the covered records.
pub fn check_cover_count(
    layout: AggregateLayout,
    covers: usize,
    cfg: &AggregationConfig,
    tree: Option<&TreeConfig>,
) -> Result<(), AggregationError> {
    if covers == 0 {
        return Err(AggregationError::EmptyCoverSet);
    }
    match layout {
        AggregateLayout::Flat if covers > cfg.max_covers as usize => {
            Err(AggregationError::TooManyCovers { got: covers, max: cfg.max_covers })
        }
        AggregateLayout::Flat => Ok(()),
        AggregateLayout::Tree => {
            let t = tree.filter(|t| !t.steps.is_empty()).ok_or(AggregationError::TreeNotAdmitted)?;
            tree_depth(covers, t).map(|_| ())
        }
    }
}

/// The layout rule (spec §2): exactly `L·2^d` covers, `1 ≤ d ≤ max_depth`. Returns `d`.
pub fn tree_depth(covers: usize, tree: &TreeConfig) -> Result<u32, AggregationError> {
    let l = tree.leaf_size as usize;
    let layout = AggregationError::TreeLayout { covers, leaf_size: tree.leaf_size };
    if l == 0 || !covers.is_multiple_of(l) {
        return Err(layout);
    }
    let leaves = covers / l;
    if leaves < 2 || !leaves.is_power_of_two() {
        return Err(layout);
    }
    let d = leaves.trailing_zeros();
    if d > tree.max_depth as u32 {
        return Err(AggregationError::TreeDepth { depth: d, max: tree.max_depth });
    }
    Ok(d)
}

/// Step 7b for a tree (AGG-6 per level): the root program — level `d`'s pinned digest, the last
/// entry repeating — then every key a depth-`d` recompute uses, in circuits' `keys.at_level(j)`
/// numbering (the level `j` that *consumes* the key): level 1 uses `vk_leaf`, level `j ≥ 2`
/// uses level `j − 1`'s step key (`step_at(j − 1).key`), for `j` in `1..=d`. The rebuilt list is
/// read at the pinned list's index. A rebuilt list with no entry for the root's level has no
/// program, read as the zero digest (`AggregateProgramMismatch { built: [0; 4] }` — a pin no
/// genesis can hold); one with no entry for a key's level is `TreeKeyPin { level: j }`.
fn check_tree_pins(t: &TreeConfig, built: &TreeDigests, d: u32) -> Result<(), AggregationError> {
    let pinned = t.step_at(d).program_digest;
    let root = built.steps.get(t.step_index(d)).map_or([0; 4], |(program, _)| *program);
    if root != pinned {
        return Err(AggregationError::AggregateProgramMismatch { pinned, built: root });
    }
    if built.vk_leaf != t.vk_leaf {
        return Err(AggregationError::TreeKeyPin { level: 1 });
    }
    for j in 2..=d {
        let level = AggregationError::TreeKeyPin { level: j as u8 };
        let (_, key) = built.steps.get(t.step_index(j - 1)).ok_or(level.clone())?;
        if *key != t.step_at(j - 1).key {
            return Err(level);
        }
    }
    Ok(())
}

/// One row of the aggregator register (spec §2.1): the Dilithium2 key, the burned bond, the
/// shielded payout, the action nonce, and the unbonding release height when set. The validator
/// entry's twin, one role over.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AggregatorEntry {
    pub public_key: PublicKey,
    pub bond: u64,
    pub payout: ShieldedAddress,
    pub nonce: u64,
    pub unbonding: Option<u64>,
}

/// The register's leaf (spec §2.1): `blake3("rand-aggregator-leaf-1", addr ‖ bond ‖ nonce ‖
/// presence+release ‖ payout pk ‖ payout kem_ek)`. The unbonding option is a presence byte plus
/// the height, so `None` and `Some(0)` can never collide.
pub fn aggregator_leaf(addr: &Address, entry: &AggregatorEntry) -> Hash {
    let mut buf = Vec::with_capacity(32 + 8 + 8 + 1 + 8 + 8 + entry.payout.kem_ek.len());
    buf.extend_from_slice(addr.as_bytes());
    buf.extend_from_slice(&entry.bond.to_be_bytes());
    buf.extend_from_slice(&entry.nonce.to_be_bytes());
    buf.push(entry.unbonding.is_some() as u8);
    buf.extend_from_slice(&entry.unbonding.unwrap_or(0).to_be_bytes());
    buf.extend_from_slice(&word8_to_bytes(&entry.payout.pk));
    buf.extend_from_slice(&entry.payout.kem_ek);
    Hash::digest_domain(b"rand-aggregator-leaf-1", &buf)
}

/// The register's component of the state root: the merkle root of every entry's leaf, empty at
/// chain-9 block 0. Joined into the root (under the `rand-state-3` domain) exactly when
/// `genesis.aggregation` is `Some`; a chain without the section keeps the state-2 root
/// byte-for-byte.
pub fn aggregators_root(register: &BTreeMap<Address, AggregatorEntry>) -> Hash {
    let leaves: Vec<Hash> = register.iter().map(|(addr, e)| aggregator_leaf(addr, e)).collect();
    merkle_root(&leaves)
}

/// The register's whole state-root component: [`aggregators_root`] alone while no address has
/// ever withdrawn — so every root computed before the interface review's IFACE-6 is unchanged —
/// and, once one has, `blake3("rand-aggregators-retired-1", aggregators_root ‖ retired_root)`
/// where `retired_root` is the merkle root of `blake3("rand-aggregator-retired-leaf-1", addr ‖
/// floor)` per withdrawn address. The floors are consensus state: they decide which nonce a
/// re-registration starts at, so two replicas disagreeing about one must not share a root.
pub fn aggregators_component(
    register: &BTreeMap<Address, AggregatorEntry>,
    retired: &BTreeMap<Address, u64>,
) -> Hash {
    let root = aggregators_root(register);
    if retired.is_empty() {
        return root;
    }
    let leaves: Vec<Hash> = retired
        .iter()
        .map(|(addr, floor)| {
            let mut buf = Vec::with_capacity(40);
            buf.extend_from_slice(addr.as_bytes());
            buf.extend_from_slice(&floor.to_be_bytes());
            Hash::digest_domain(b"rand-aggregator-retired-leaf-1", &buf)
        })
        .collect();
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(root.as_bytes());
    buf.extend_from_slice(merkle_root(&leaves).as_bytes());
    Hash::digest_domain(b"rand-aggregators-retired-1", &buf)
}

// ── the register's four actions (spec §2.2) ─────────────────────────────────────────────────

use crate::crypto::Signature;
use crate::gas;
use crate::ledger::{Ledger, TxError};
use crate::types::actions::{envelope_digest, AggregatorRegistration};
use crate::types::{Action, AggregateLayout, Transaction};

/// Why an aggregation action was refused. Carried inside [`TxError::Aggregation`] so admission
/// reports the module's own name for it — [`super::staking::StakingError`]'s role, one role over.
#[derive(Debug, thiserror::Error, PartialEq, Eq, Clone)]
pub enum AggregationError {
    #[error("aggregator {0} is not in the register")]
    UnknownAggregator(Address),
    #[error("aggregator {0} is already registered")]
    AlreadyRegistered(Address),
    #[error("the registration is for another aggregator or its payout is not an address")]
    BadRegistration,
    #[error("bad aggregator signature")]
    BadSignature,
    #[error("wrong nonce: expected {expected}, got {actual}")]
    BadNonce { expected: u64, actual: u64 },
    #[error("a register bundle must burn exactly the genesis bond: burn {burn}, bond {bond}")]
    BondMismatch { burn: u64, bond: u64 },
    #[error("aggregator {0} is unbonding and cannot submit")]
    Unbonding(Address),
    #[error("nothing is released before height {release}; withdraw at {height} refused")]
    NothingReleased { release: u64, height: u64 },
    #[error("withdraw of {amount} does not cover the bundle base {base}")]
    BelowBundleBase { amount: u64, base: u64 },
    /// `SlashAggregator` is refused outright (the interface review's INTERFACE-1). Two headers
    /// at one `(aggregator, nonce)` with different content are what every honest retry looks
    /// like — the nonce moves only when an aggregate commits — so "equivocation" punished the
    /// aggregator who lost a race; and it harms nothing, because exactly one aggregate can
    /// consume a nonce. The variant stays on the wire (bincode indices and txids depend on it);
    /// no state can make it valid again, so the verdict is permanent.
    #[error("slashing aggregators is retired: a same-nonce retry is not equivocation")]
    SlashingRetired,
    #[error("an aggregate covers at least one bundle")]
    EmptyCoverSet,
    #[error("an aggregate covers {got} bundles, over the cap {max}")]
    TooManyCovers { got: usize, max: u32 },
    #[error("the cover set names {0} twice")]
    DuplicateCover(Hash),
    #[error("the covered records ({covered}) do not match the cover set ({covers})")]
    CoverAssemblyMismatch { covers: usize, covered: usize },
    #[error("covered bundle {0}'s declared shape is not a registered shape")]
    UnregisteredShape(Hash),
    #[error("covered bundle {cover} declares {field} {actual}; the set's first bundle declares {expected}")]
    CoveredShapeMismatch { cover: Hash, field: &'static str, expected: u8, actual: u8 },
    #[error("covered bundle {0} is a proof of another guest")]
    CoveredGuestMismatch(Hash),
    /// The genesis pinned an aggregate-program digest this build does not produce (audit v3,
    /// AGG-6): the chain and the binary disagree about what an aggregate proof even is.
    #[error("the genesis pins aggregate program {pinned:?}; this build emits {built:?}")]
    AggregateProgramMismatch { pinned: [u64; 4], built: [u64; 4] },
    /// The cover set's node-side half (spec §3.2): the hash names no committed transaction.
    #[error("cover {0} names no committed transaction")]
    UnknownCover(Hash),
    /// It names one, but not a bundle-carrying one — there is no bundle proof to aggregate.
    #[error("cover {0} names a transaction with no bundle")]
    CoverNotABundle(Hash),
    /// Its block has scrolled out of the aggregation window (spec §3.3).
    #[error("cover {cover}'s block {block} is outside the window at head {head}")]
    CoverOutsideWindow { cover: Hash, block: u64, head: u64 },
    /// It is already covered: `sealed_by` is present (spec §3.2.3). A statement about committed
    /// history — a seal, once committed, never un-happens — so a permanent verdict.
    #[error("cover {0} is already sealed by another aggregate")]
    CoverSealed(Hash),
    /// The stored record a cover names cannot be read back — this node's store, not the
    /// transaction, is at fault; never a permanent verdict.
    #[error("the stored record for cover {0} is corrupt")]
    CoverStoreCorrupt(Hash),
    /// The ledger's half of coverability, a block-validity rule (the pre-v0.1 review's H1): the
    /// cover is not in the ledger's coverable set — never a bundle this chain applied, already
    /// covered, or past its window and swept. The node's three verdicts above name the case at
    /// admission; at apply the ledger only knows the set. Permanent: none of the three un-happens.
    #[error("cover {0} is not coverable: unknown, already covered, or past its window")]
    CoverNotCoverable(Hash),
    /// The aggregate's signed `payout_total` is not what the ledger pays it now
    /// ([`Ledger::aggregate_payment`]'s `total`): the schedule moved between sealing and inclusion
    /// — a `SetRandPrice`, the voted price going stale, a halving — so its envelope would open to
    /// a commitment matching no leaf. Refused rather than paid; nothing leaves the bucket. State,
    /// never cached: the aggregator re-seals (the proof does not commit to the payout).
    #[error("the aggregate's payout_total is {got}, the ledger pays {expected}: re-seal at the current schedule")]
    PayoutMismatch { expected: u64, got: u64 },
    /// A `Tree` aggregate on a chain whose genesis has no `aggregation_tree` section for the
    /// covered shape. A genesis constant, so a permanent verdict.
    #[error("tree aggregates are not admitted for this shape: the genesis has no aggregation_tree section for it")]
    TreeNotAdmitted,
    /// A `Tree` aggregate whose cover count is not `L·2^d` with `d ≥ 1` (spec §2's layout rule).
    #[error("a tree covers exactly L·2^d bundles: {covers} covers is no tree at leaf size {leaf_size}")]
    TreeLayout { covers: usize, leaf_size: u8 },
    /// A `Tree` aggregate deeper than the genesis `max_depth`.
    #[error("a tree of depth {depth} is deeper than the genesis max_depth {max}")]
    TreeDepth { depth: u32, max: u8 },
    /// The root proof's declared tier is not the tier pinned for the root's level (R6).
    #[error("the tree root declares tier {declared}; its level is pinned at tier {pinned}")]
    TreeTier { declared: u8, pinned: u8 },
    /// No key, or not the pinned key, for tree level `level` — numbered by the level that
    /// *uses* the key, circuits' `keys.at_level(j)`: level 1 uses `vk_leaf`, level `j ≥ 2` uses
    /// `steps[j − 2].key` (level `j − 1`'s step proofs' key, the last entry repeating). AGG-6's
    /// rebuilt-key mismatch, or `verify_tree`'s level with no step key — one numbering for both.
    #[error("tree level {level} has no key or not the pinned one")]
    TreeKeyPin { level: u8 },
    /// Covered bundle `index`'s public-value run is not a canonical run (`verify_tree` refuses
    /// it before the recompute).
    #[error("covered bundle {index}'s public values are not a canonical run")]
    CoveredPublicValues { index: usize },
    /// The tree's recomputed root digest is not the root proof's public words.
    #[error("the tree's recomputed root digest is not the proof's")]
    TreeRootDigest,
    /// Step 7b could not rebuild the `aggregation_tree` section's programs and keys at all (an
    /// executor without the rVM, a section the rVM cannot serve). The node's failure, never the
    /// transaction's — so never a permanent verdict, as `TreeKeyPin` is not (final review m3). The
    /// startup check refuses to start on such a section, so a running node cannot reach it.
    #[error("this build cannot rebuild the aggregation_tree section: {0}")]
    TreeRebuild(crate::confidential::ConfidentialError),
    #[error("arithmetic overflow")]
    Overflow,
}

/// What an action reaching this module that it does not own gets. Only a routing mistake in
/// [`super::Ledger::validate_inner`] can produce one, and refusing it is the safe answer
/// (`super::staking`'s `NOT_STAKING`, mirrored).
pub(super) const NOT_AGGREGATION: TxError = TxError::UnsupportedAction("aggregation");

/// The bundle-burn check (spec §2.2): a `RegisterAggregator`'s bundle must burn exactly the
/// genesis bond. `None` on a chain without the section — where the action itself is refused at
/// the action step and the burn number does not matter.
pub(super) fn check_burn(ledger: &Ledger, burn: u64) -> Result<(), TxError> {
    let Some(cfg) = ledger.aggregation() else { return Ok(()) };
    if burn != cfg.bond {
        return Err(AggregationError::BondMismatch { burn, bond: cfg.bond }.into());
    }
    Ok(())
}

/// The action step of admission for the four register actions (spec §2.2), the staking
/// module's `validate` mirrored: the Aggregate itself is not this module's yet (Task 4).
pub(super) fn validate(
    ledger: &Ledger,
    tx: &Transaction,
    action: &Action,
    executor: &dyn crate::confidential::ConfidentialExecutor,
) -> Result<(), TxError> {
    // The absolute gate (spec §9): a chain without the section refuses every aggregation action
    // by name, before any register check — and `apply` never sees one.
    if ledger.aggregation().is_none() {
        return Err(NOT_AGGREGATION);
    }
    match action {
        Action::RegisterAggregator { registration } => {
            check_register(ledger, registration, tx.chain_id)?;
        }
        Action::UnbondAggregator { aggregator, nonce, signature } => {
            check_unbond(ledger, aggregator, *nonce, signature, tx.chain_id)?;
        }
        Action::WithdrawAggregator { aggregator, nonce, time, r, envelope, signature } => {
            check_withdraw(ledger, aggregator, *nonce, *time, r, envelope, signature, tx.chain_id)?;
            // The deposit the chain is about to create must be a note nobody has created yet
            // (the staking `Withdraw` rule, verbatim).
            let cm = withdraw_note(ledger, aggregator, *time, r, executor)?;
            if ledger.has_commitment(&cm) {
                return Err(TxError::CommitmentExists(cm));
            }
        }
        // Retired (the interface review's INTERFACE-1), a validity rule on every aggregating
        // chain. The register nonce moves only when an aggregate commits, so a retry after a
        // lost selection race, a refusal or censorship must re-sign the same nonce over new
        // content — two such headers were the whole "equivocation" proof, public the moment they
        // were gossiped, and anyone could burn an honest aggregator's bond with them. Nothing is
        // lost by retiring it: exactly one aggregate can consume a nonce (and one aggregate
        // commits per block, `BlockError::SecondAggregate`), so two headers at one nonce can
        // never both be paid; the bond already prices spam. The variant stays in `Action` — its
        // bincode index is the wire format and every txid — and is refused here before any
        // state is read. Node-only to ship: aggregation is genesis-gated and off on every live
        // chain (the gate above refuses the action first there).
        Action::SlashAggregator { .. } => {
            return Err(AggregationError::SlashingRetired.into());
        }
        _ => return Err(NOT_AGGREGATION),
    }
    Ok(())
}

/// The apply step, in lockstep with [`validate`]: each arm re-runs its checks through the
/// `Ledger` method that owns the mutation, so the two halves cannot drift apart (`staking`'s
/// `apply`, mirrored).
pub(super) fn apply(
    ledger: &mut Ledger,
    tx: &Transaction,
    action: &Action,
    proposer: &Address,
    executor: &dyn crate::confidential::ConfidentialExecutor,
) -> Result<(), TxError> {
    match action {
        Action::RegisterAggregator { registration } => {
            let bond = ledger.aggregation().expect("gated by validate").bond;
            ledger.register_aggregator(registration, bond, tx.chain_id)?;
        }
        Action::UnbondAggregator { aggregator, nonce, signature } => {
            ledger.unbond_aggregator(aggregator, *nonce, signature, tx.chain_id)?;
        }
        Action::WithdrawAggregator { aggregator, nonce, time, r, envelope, signature } => {
            // Everything that can fail happens before the first mutation (the staking
            // `Withdraw` rule, verbatim): the register's half is checked by `withdraw`, and the
            // note and the proposer's credit are worked out here.
            let cm = withdraw_note(ledger, aggregator, *time, r, executor)?;
            if ledger.has_commitment(&cm) {
                return Err(TxError::CommitmentExists(cm));
            }
            let rewards = ledger.validators().get(proposer).ok_or(TxError::UnknownProposer(*proposer))?.rewards;
            let _ = rewards.checked_add(gas::BUNDLE_BASE).ok_or(TxError::Overflow)?;
            let bond = ledger
                .aggregators()
                .get(aggregator)
                .ok_or(TxError::Aggregation(AggregationError::UnknownAggregator(*aggregator)))?
                .bond;
            let paid = note_amount(bond)?;

            ledger.withdraw_aggregator(aggregator, *nonce, *time, r, envelope, signature, tx.chain_id)?;
            ledger.append_deposit(cm, envelope.clone(), executor)?;
            // The base goes to the proposer, exactly as a `Withdraw`'s; and what actually
            // reached the pool is the note, not the bond (see `ledger::supply`).
            let e = ledger.validators.get_mut(proposer).expect("looked up above");
            e.rewards = e.rewards.checked_add(gas::BUNDLE_BASE).ok_or(TxError::Overflow)?;
            ledger.supply.withdraw_deposited =
                ledger.supply.withdraw_deposited.checked_add(paid).ok_or(TxError::Overflow)?;
            ledger.supply.aggregator_bonds =
                ledger.supply.aggregator_bonds.checked_sub(bond).ok_or(TxError::Overflow)?;
        }
        // Refused in `validate` (INTERFACE-1); `apply_tx` validates first, so this arm is the
        // lockstep twin of that refusal, never a mutation.
        Action::SlashAggregator { .. } => {
            return Err(AggregationError::SlashingRetired.into());
        }
        _ => return Err(NOT_AGGREGATION),
    }
    Ok(())
}

// ── the `Aggregate` itself: admission (spec §4) and apply (spec §5) ──────────────────────────

use crate::confidential::{ConfidentialError, ConfidentialExecutor};
use crate::ledger::fees::{FeesConfig, UsdSubsidy};
use crate::types::{pv, CoveredBundle};

/// What a valid aggregate carries past admission (spec §4): the covered-bundle records the
/// node assembled, the payout note's derived commitment (step 5), and each covered bundle's
/// `OUT0..7` as the proof returned them, in cover order (step 8) — apply's inputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedAggregate {
    pub covered: Vec<CoveredBundle>,
    pub payout_cm: Word8,
    pub outs: Vec<[u32; 8]>,
}

/// The aggregate's payment (spec §5.4): the subsidy at the ledger's sealed-block counter — under
/// `fees.subsidy_net_of_fees` only its shortfall over the shares, the part minted — the covered
/// bundles' proving shares, their sum, and the one deposit note they are paid as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Payment {
    pub subsidy: u64,
    pub proving_shares: u64,
    pub total: u64,
    pub note: Word8,
}

/// One aggregate as the ledger paid it (spec §5.4): the aggregate transaction's hash, the
/// schedule index `n` it was paid at (`sealed_blocks` before its own increment) and its
/// [`Payment`]. Transient output exactly like [`super::Deposit`]: recorded by
/// [`Ledger::apply_aggregate`], cleared when a block starts, carried to storage on
/// `CommittedBlock::aggregates`, never hashed and never compared. Storage writes
/// `rand_getAggregate`'s `subsidy`, `proving_share` and `n` from it, so the record is the
/// ledger's own payment by construction rather than a recomputation from the database — which
/// missed a cover committed earlier in the same write batch (a sync commits several blocks at
/// once) and read `n` off the batch's last ledger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaidAggregate {
    pub tx: Hash,
    pub n: u64,
    pub payment: Payment,
}

impl Ledger {
    /// At bundle inclusion: the proposer keeps `gas::BUNDLE_BASE`; the excess is bucketed
    /// against the bundle transaction's hash (spec §5.2) with its coverable-until height —
    /// the two resolutions of which are the aggregate's payment and the commit sweep.
    pub(crate) fn bucket_excess(&mut self, bundle_hash: Hash, excess: u64, proposer: Address, expires_at: u64) {
        self.unsealed_fees.insert(bundle_hash, (excess, proposer, expires_at));
    }

    /// At block commit: every bucket entry whose window passed is credited to its recorded
    /// proposer (spec §5.2) — the moment the excess actually leaves the pool's accounting, so
    /// `fees_paid` moves here and not at inclusion. Bounded by construction (the bucket holds
    /// at most `window × max_covers` entries) and a no-op on a chain without the section.
    pub(crate) fn sweep_expired_excesses(&mut self, head_height: u64, committing: &Address) {
        if self.aggregation().is_none() {
            return;
        }
        let expired: Vec<Hash> = self
            .unsealed_fees
            .iter()
            .filter(|(_, (_, _, until))| *until <= head_height)
            .map(|(h, _)| *h)
            .collect();
        for h in expired {
            let (excess, recorded, _) = self.unsealed_fees.remove(&h).expect("iterated from the map");
            // The recorded proposer's entry may be gone — it withdrew since including the
            // bundle; the committing block's proposer takes the excess then, so it always
            // lands register-side. Either way it leaves the pool now: `fees_paid` moves.
            // Saturating, per `Supply::pool_value`'s own rule: the arithmetic cannot wrap on a
            // chain whose blocks all applied, and a damaged counter shows up as the audit's
            // invariant failing, not as a panic inside block application.
            let credit = if self.validators.contains_key(&recorded) { recorded } else { *committing };
            let e = self.validators.get_mut(&credit).expect("the committing proposer is in the register");
            e.rewards = e.rewards.saturating_add(excess);
            self.supply.fees_paid = self.supply.fees_paid.saturating_add(excess);
        }
    }

    /// The aggregate's one deposit note (spec §5.4): `subsidy(sealed_blocks)` plus the covered
    /// bundles' bucketed excesses, derived exactly as a validator's `Withdraw` note — the
    /// amount admission's step 5 derives, the mempool claims, and apply appends.
    ///
    /// Under the genesis `fees.subsidy_net_of_fees` (`docs/fees.md` §1.3) the shares pay the
    /// schedule first ([`minted_subsidy`]): the note carries `max(schedule, shares)` and only
    /// `subsidy` is new RAND (`apply_aggregate` moves `subsidised` by it). Admission and apply
    /// both derive the payment here, so they still derive one note from one state.
    fn aggregate_payment(
        &self,
        covers: &[Hash],
        cfg: &AggregationConfig,
        time: u32,
        r: &Word8,
        payout: &ShieldedAddress,
        executor: &dyn ConfidentialExecutor,
    ) -> Result<Payment, TxError> {
        let (subsidy, proving_shares, total) = self.payment_amounts(covers, cfg)?;
        let note = executor.note_commitment(&payout.pk, &[0; 8], total, 0, time, r);
        Ok(Payment { subsidy, proving_shares, total, note })
    }

    /// The amounts of [`Ledger::aggregate_payment`] — `(minted subsidy, proving shares, total)` —
    /// without the note: the schedule ([`Ledger::schedule_subsidy`]) netted by
    /// [`minted_subsidy`], plus the covers' bucketed shares.
    fn payment_amounts(&self, covers: &[Hash], cfg: &AggregationConfig) -> Result<(u64, u64, u64), TxError> {
        let schedule = self.schedule_subsidy(self.supply.sealed_blocks, cfg);
        let proving_shares = covers.iter().try_fold(0u64, |acc, c| {
            // Validation already required the entry; a missing one here is the same refusal,
            // never a silent zero share.
            let e = self.unsealed_fees.get(c).map(|(excess, _, _)| *excess).ok_or(AggregationError::CoverNotCoverable(*c))?;
            acc.checked_add(e).ok_or(TxError::Overflow)
        })?;
        let subsidy = minted_subsidy(schedule, proving_shares, self.fees());
        let total = subsidy.checked_add(proving_shares).ok_or(TxError::Overflow)?;
        Ok((subsidy, proving_shares, total))
    }

    /// The `payout_total` an aggregate over `covers` must sign on this state — what
    /// [`Ledger::aggregate_payment`] pays now. For tests and tooling that hold a ledger; the
    /// daemon derives the same number from the node's RPC.
    pub fn payout_total_for(&self, covers: &[Hash]) -> Result<u64, TxError> {
        let Some(cfg) = self.aggregation() else { return Err(NOT_AGGREGATION) };
        Ok(self.payment_amounts(covers, cfg)?.2)
    }
}

/// The sealing subsidy's schedule for the `n`-th sealed block — the one statement of which
/// schedule applies. Under the genesis `fees.usd_subsidy` with a fresh voted price
/// (`fresh_price_micros`: the caller has already applied `price_max_age_blocks`, as
/// [`Ledger::fresh_rand_price`] does) it is the dollar target converted at that price and capped,
/// [`UsdSubsidy::amount_at`]: `min(⌊usd_micros_per_sealed_block · 10⁹ / price⌋,
/// max_subsidy_per_block)`, computed in u128, rounded down. Otherwise — no section, no price, or
/// a stale one — the RAND schedule [`gas::subsidy`], capped under the section (below). [`Ledger::aggregate_payment`] (through
/// [`Ledger::schedule_subsidy`]), `rand_getEmission.current` and the aggregate daemon all call it,
/// so none of them can disagree; [`minted_subsidy`] then nets it against the shares exactly as it
/// nets the RAND schedule.
///
/// Under the section the cap binds in **every** branch: the stale or absent-price fallback is
/// `min(gas::subsidy(n), max_subsidy_per_block)`, so a lapsed quorum can never mint above the cap
/// the genesis fixed (ruling 2026-10-09).
pub fn schedule_subsidy(n: u64, cfg: &AggregationConfig, usd: Option<&UsdSubsidy>, fresh_price_micros: Option<u64>) -> u64 {
    match (usd, fresh_price_micros) {
        (Some(usd), Some(price)) => usd.amount_at(price),
        (Some(usd), None) => gas::subsidy(n, cfg).min(usd.max_subsidy_per_block),
        (None, _) => gas::subsidy(n, cfg),
    }
}

/// The new RAND an aggregate mints (spec §5.4): the subsidy schedule's `subsidy(n)` in full, or,
/// under the genesis `fees.subsidy_net_of_fees` (`docs/fees.md` §1.3), only its shortfall over the
/// covered proving shares — `schedule − shares`, nothing once the shares reach it. Fee-first: the
/// fees already collected for this proving count toward the schedule, so a busy chain mints less
/// and a chain whose fees cover the schedule mints nothing. The one statement of the rule:
/// [`Ledger::aggregate_payment`] derives the note from it — and the node's sealed-aggregate record
/// (`rand_getAggregate`'s `subsidy`) stores that payment ([`PaidAggregate`]) — and the aggregate
/// daemon seals its payout note at the amount it gives, so none of the three can disagree.
pub fn minted_subsidy(schedule: u64, proving_shares: u64, fees: &FeesConfig) -> u64 {
    if fees.subsidy_net_of_fees() {
        schedule.saturating_sub(proving_shares)
    } else {
        schedule
    }
}

/// The aggregate's payout note (spec §5.4), derived for admission and the mempool's claim:
/// the entry's payout address looked up, then [`Ledger::aggregate_payment`]'s note.
pub(crate) fn payout_note(
    ledger: &Ledger,
    aggregator: &Address,
    covers: &[Hash],
    time: u32,
    r: &Word8,
    executor: &dyn ConfidentialExecutor,
) -> Result<Word8, TxError> {
    let cfg = ledger.aggregation().expect("gated by the caller");
    let e = ledger
        .aggregators()
        .get(aggregator)
        .ok_or(TxError::Aggregation(AggregationError::UnknownAggregator(*aggregator)))?;
    Ok(ledger.aggregate_payment(covers, cfg, time, r, &e.payout, executor)?.note)
}

/// Spec §4's nine steps, in order, cheap before expensive (`validate_inner`'s discipline,
/// extended). Steps 1–4's ledger half refuse before any hashing; step 8 is the one expensive
/// step, last. The cover set's other half — every hash naming a *coverable* bundle (finalised,
/// in-window, unsealed) — is the node's, which assembled `covered` from its store (spec §3.2);
/// this function checks everything the ledger can check against `covered` as given.
#[allow(clippy::too_many_arguments)]
pub(super) fn validate_aggregate(
    ledger: &Ledger,
    tx: &Transaction,
    covers: &[Hash],
    aggregator: &Address,
    nonce: u64,
    time: u32,
    r: &Word8,
    envelope: &crate::notes::Envelope,
    signature: &Signature,
    proof: &[u8],
    payout_total: u64,
    layout: AggregateLayout,
    covered: &[CoveredBundle],
    executor: &dyn ConfidentialExecutor,
    kem: crate::pq_policy::KemGate,
) -> Result<ValidatedAggregate, TxError> {
    // The absolute gate (spec §9), first here as it is in `validate`.
    let Some(cfg) = ledger.aggregation() else { return Err(NOT_AGGREGATION) };
    // 1. The wire caps (`validate_inner`'s step 1 has them too — this entry must stand alone)
    //    and the chain id, before any register work.
    if proof.len() > ledger.max_proof_bytes() {
        return Err(TxError::ProofTooLarge);
    }
    ledger.check_note_envelope(envelope, kem)?;
    if tx.encoded_len() > ledger.max_aggregate_bytes() {
        return Err(TxError::AggregateTooLarge { size: tx.encoded_len(), max: ledger.max_aggregate_bytes() });
    }
    if tx.chain_id != ledger.chain_id() {
        return Err(TxError::WrongChain { expected: ledger.chain_id(), actual: tx.chain_id });
    }
    // 2. The aggregator: registered, not unbonding, the nonce the register expects, and the
    //    signature over the action's signing hash — `signed_by`'s three, plus the bar. The
    //    layout picks the message (tree aggregation R8): a `Tree` signs its own domain.
    let entry = signed_by(ledger, aggregator, nonce, signature, || {
        ledger.binding_domain().aggregate_signing_hash_at(
            layout,
            tx.chain_id,
            nonce,
            time,
            r,
            covers,
            &Hash::digest(proof),
            &envelope_digest(envelope),
            payout_total,
        )
    })?;
    if entry.unbonding.is_some() {
        return Err(AggregationError::Unbonding(*aggregator).into());
    }
    // 3. The payout note's `time`, the ledger's ordinary window (a bundle-less `Withdraw`'s
    //    rule, one action over).
    ledger.check_time(time)?;
    // 4. The cover set's ledger half: `1 ≤ covers ≤ max_covers`, no duplicates, and the node's
    //    covered records matching the set one for one. (Coverability itself — finalised,
    //    in-window, unsealed — is the node's half, spec §3.2.)
    check_cover_count(layout, covers.len(), cfg, ledger.aggregation_tree())?;
    for (i, cover) in covers.iter().enumerate() {
        if covers[..i].contains(cover) {
            return Err(AggregationError::DuplicateCover(*cover).into());
        }
    }
    if covered.len() != covers.len() {
        return Err(AggregationError::CoverAssemblyMismatch { covers: covers.len(), covered: covered.len() }.into());
    }
    //    And the ledger's own half of coverability (the pre-v0.1 review's H1): every cover
    //    must stand in the coverable set — a bundle this chain applied, not yet covered, and
    //    inside its window. The node's admission names the case; here the set is the rule, so
    //    a block that re-covers a sealed bundle, or covers one whose window passed, is invalid
    //    on every replica and not only refused by an honest pool.
    for cover in covers {
        if !ledger.unsealed_fees.contains_key(cover) {
            return Err(AggregationError::CoverNotCoverable(*cover).into());
        }
    }
    // 5. The payment: the amount the aggregator signed is the one the ledger pays now
    //    (`PayoutMismatch` otherwise — refused, never underpaid into an unopenable note), and the
    //    payout note's commitment is new — derived as a `BridgeAttest`'s is, claimed in the
    //    mempool by the same `derived_commitment` arm.
    let payment = ledger.aggregate_payment(covers, cfg, time, r, &entry.payout, executor)?;
    if payment.total != payout_total {
        return Err(AggregationError::PayoutMismatch { expected: payment.total, got: payout_total }.into());
    }
    let payout_cm = payment.note;
    if ledger.has_commitment(&payout_cm) {
        return Err(TxError::CommitmentExists(payout_cm));
    }
    // 6. Per covered bundle, the declared-shape check (pure integer compares): the first
    //    bundle's shape must be a registered shape, and every other bundle's must equal it —
    //    the aggregate program's interface digest binds one inner verifier key, so a mixed set
    //    could never digest-match, and refusing here names it before any rVM work.
    let first = &covered[0];
    let admitted = cfg
        .admitted_shapes
        .iter()
        .find(|a| a.shape == first.shape)
        .ok_or(AggregationError::UnregisteredShape(covers[0]))?;
    for (c, cover) in covered[1..].iter().zip(&covers[1..]) {
        if let Some((field, expected, actual)) = shape_mismatch(&first.shape, &c.shape) {
            return Err(AggregationError::CoveredShapeMismatch { cover: *cover, field, expected, actual }.into());
        }
    }
    // 6t. The tree layout (tree aggregation spec §2): a `Tree` names the chain's tree section for
    //     this shape, and the cover count is exactly L·2^d, 1 ≤ d ≤ max_depth. Integer work, before
    //     step 7's compares and everything after. A section with no step list admits no tree
    //     (genesis refuses one; this keeps `step_at` total).
    let tree = match layout {
        AggregateLayout::Flat => None,
        AggregateLayout::Tree => {
            let t = ledger
                .aggregation_tree()
                .filter(|t| t.shape == first.shape && !t.steps.is_empty())
                .ok_or(AggregationError::TreeNotAdmitted)?;
            Some((t, tree_depth(covers.len(), t)?))
        }
    };
    // 7. The chain-side half of the digest step: every covered bundle must be a proof of the
    //    registered guest — `HC0..7` equals its `hc`. The digest compare itself cannot catch a
    //    wrong-guest cover (a prover commits those very words), so the ledger pins it; the
    //    compare against the proof's batch public values is the executor's, inside step 8.
    let hc_words = crate::notes::word8_from_bytes(admitted.hc.as_bytes()).expect("a Hash is 32 bytes");
    for (c, cover) in covered.iter().zip(covers) {
        if (0..8).any(|k| c.public_values[pv::HC0 + k] != hc_words[k] as u64) {
            return Err(AggregationError::CoveredGuestMismatch(*cover).into());
        }
    }
    // 7a. The proof's header — its decode, canonical encoding and admitted rVM tier (AGG-3) —
    //     before 7b's program build (the interface review's INTERFACE-5): the tier gate used to
    //     live only inside step 8, so a proof at a tier this chain never admits first bought the
    //     program emission below. The executor re-checks it all in step 8.
    //     A tree's root is gated on its own level's pinned tier, exactly (R6): an honest root is
    //     a fixed workload at that tier, so any other is refused before 7b's builds (AGG-3,
    //     tightened); the flat path keeps `admitted_tiers`.
    match tree {
        None => executor.check_aggregate_header(proof).map_err(TxError::InvalidAggregateProof)?,
        Some((t, d)) => {
            let declared = executor.aggregate_proof_tier(proof).map_err(TxError::InvalidAggregateProof)?;
            let pinned = t.step_at(d).heights.tier;
            if declared != pinned {
                return Err(AggregationError::TreeTier { declared, pinned }.into());
            }
        }
    }
    // 7b. The genesis pin, enforced (audit v3, AGG-6). `admitted_shapes[i].aggregate_program_digest`
    //     is measured at activation and bound into the genesis hash, but nothing ever compared it
    //     with the program this build emits: `verify_aggregate` verifies against whatever
    //     `aggregate_program` produces here and now, so the pin decided nothing and upstream drift
    //     — or the AGG-2 program change — would go unnoticed until two nodes disagreed on a block.
    //     Cheap (a DSL emission, no proof) and before the rVM verify, in this function's
    //     cheap-before-expensive order.
    //     For a tree, per level: the root's program (level d's pin) and every key the depth
    //     uses, rebuilt by the executor from the pinned heights ([`check_tree_pins`]).
    if let Some((t, d)) = tree {
        // Fail closed (review I2): `verify_tree` checks no pin, so an executor that cannot
        // rebuild the tree's programs and keys refuses here, never reaching step 8 — as
        // `TreeRebuild`, the node's failure, which the admission cache does not hold (final
        // review m3; `InvalidAggregateProof` would be cached as a verdict on the bytes).
        let built = executor.tree_digests(t).map_err(|e| TxError::Aggregation(AggregationError::TreeRebuild(e)))?;
        check_tree_pins(t, &built, d)?;
    } else {
        match executor.aggregate_program_digest(&first.shape) {
            Ok(built) if built == admitted.aggregate_program_digest => {}
            Ok(built) => {
                return Err(AggregationError::AggregateProgramMismatch {
                    pinned: admitted.aggregate_program_digest,
                    built,
                }
                .into())
            }
            // An executor that cannot build the program at all (the stub, and any build without the
            // rVM) says so through the proof step below, where it also says what it cannot do.
            Err(_) => {}
        }
    }
    // 8. The proof: the interface-list recompute and digest compare, then the rVM
    //    `Machine::verify` — the executor's pair, the one expensive step, last. The binding is
    //    this transaction's own `(chain, aggregator, nonce)` (audit v3, AGG-2), recomputed here
    //    and never read from the proof: the proof committed to its prover's triple, so a copy
    //    re-signed by another aggregator, or replayed at another nonce, does not verify.
    //    A tree's is `verify_tree` at the depth 6t derived, its named refusals reported under
    //    their ledger names (spec §4 Errors); every other refusal is the proof's.
    let binding = ledger.binding_domain().aggregate_binding(tx.chain_id, aggregator, nonce);
    let verdict = match tree {
        None => executor.verify_aggregate(&first.shape, covered, proof, &binding),
        Some((t, d)) => executor.verify_tree(t, covered, proof, &binding, d),
    };
    let outs = verdict.map_err(|e| match e {
        ConfidentialError::TreeRootDigest => TxError::Aggregation(AggregationError::TreeRootDigest),
        ConfidentialError::TreeKeyPin { level } => TxError::Aggregation(AggregationError::TreeKeyPin { level }),
        ConfidentialError::CoveredPublicValues { index } => {
            TxError::Aggregation(AggregationError::CoveredPublicValues { index })
        }
        e => TxError::InvalidAggregateProof(e),
    })?;
    Ok(ValidatedAggregate { covered: covered.to_vec(), payout_cm, outs })
}

/// The first field on which two declared shapes differ, as `(field, expected, actual)` — the
/// profile compared as its discriminant. `None` when they are equal.
fn shape_mismatch(a: &DeclaredShape, b: &DeclaredShape) -> Option<(&'static str, u8, u8)> {
    let profile = |p: &crate::types::FriProfile| match p {
        crate::types::FriProfile::Test => 0,
        crate::types::FriProfile::Production => 1,
    };
    let fields: [(&'static str, u8, u8); 8] = [
        ("profile", profile(&a.profile), profile(&b.profile)),
        ("tier", a.tier, b.tier),
        ("program_log_height", a.program_log_height, b.program_log_height),
        ("input_log_height", a.input_log_height, b.input_log_height),
        ("keccak_log_height", a.keccak_log_height, b.keccak_log_height),
        ("sha256_log_height", a.sha256_log_height, b.sha256_log_height),
        ("public_log_height", a.public_log_height, b.public_log_height),
        ("mem_log_height", a.mem_log_height, b.mem_log_height),
    ];
    fields.into_iter().find(|(_, x, y)| x != y)
}

impl Ledger {
    /// The half of aggregate admission that needs no covered record (spec §4 steps 1, 2 and
    /// 4's ledger rules), run by the node before it assembles them, so a garbage aggregate is
    /// refused before any storage read: the byte-level caps and the chain id first — cacheable
    /// verdicts, never pre-empted by state — then the cover count and duplicates, then the
    /// register's entry, nonce, signature and unbonding bar (ZKQ-1). `validate_aggregate`
    /// re-runs all of it — this is a pre-screen, like the mempool's.
    pub fn preflight_aggregate(&self, tx: &Transaction) -> Result<(), TxError> {
        let Action::Aggregate { covers, proof, aggregator, nonce, time, r, envelope, signature, payout_total, layout } = &tx.action
        else {
            return Err(NOT_AGGREGATION);
        };
        let Some(cfg) = self.aggregation() else { return Err(NOT_AGGREGATION) };
        if proof.len() > self.max_proof_bytes() {
            return Err(TxError::ProofTooLarge);
        }
        // Issue #217: a pre-screen of admission, so the KEM activation is the next block's.
        self.check_note_envelope(envelope, self.kem_gate_for_admission())?;
        if tx.encoded_len() > self.max_aggregate_bytes() {
            return Err(TxError::AggregateTooLarge { size: tx.encoded_len(), max: self.max_aggregate_bytes() });
        }
        if tx.chain_id != self.chain_id {
            return Err(TxError::WrongChain { expected: self.chain_id, actual: tx.chain_id });
        }
        // Everything else the transaction's own bytes and the register decide, before the node
        // reads a single cover from its store (the rescan's ZKQ-1). These ran only inside
        // `validate_aggregate`, after `assemble_covered` — so one bundle hash repeated up to the
        // byte cap (~65 000 times, a junk proof) bought as many RocksDB reads and decodes of a
        // ~1.2 MB record and saturated the admission workers. Step 4's count and duplicate rules,
        // then step 2's register, nonce, signature and unbonding bar: the same checks, in the
        // same order, that `validate_aggregate` re-runs.
        // Step 4's count rule by layout, with 6t's count half for a tree (a chain with no tree
        // section, a count that is not L·2^d within max_depth): integer work against genesis
        // constants, before the duplicate scan and before the register and the signature, so a
        // stale nonce never hides the permanent verdict. The shape half — the section naming the
        // covered shape — waits for the records.
        check_cover_count(*layout, covers.len(), cfg, self.aggregation_tree())?;
        for (i, cover) in covers.iter().enumerate() {
            if covers[..i].contains(cover) {
                return Err(AggregationError::DuplicateCover(*cover).into());
            }
        }
        let entry = signed_by(self, aggregator, *nonce, signature, || {
            self.binding_domain().aggregate_signing_hash_at(
                *layout,
                tx.chain_id,
                *nonce,
                *time,
                r,
                covers,
                &Hash::digest(proof),
                &envelope_digest(envelope),
                *payout_total,
            )
        })?;
        if entry.unbonding.is_some() {
            return Err(AggregationError::Unbonding(*aggregator).into());
        }
        Ok(())
    }

    /// The covered-carrying admission of an `Aggregate` (spec §4): `validate_inner`'s action
    /// arm names its refusal because the covered bundles' records live in node storage, so the
    /// node's workers assemble them (spec §3.2's coverability) and come here.
    ///
    /// Judged as block apply judges it, at this ledger's height ([`Ledger::kem_gate`]); the
    /// node's admission on the tip's ledger uses [`Ledger::validate_aggregate_for_admission`].
    pub fn validate_aggregate(
        &self,
        tx: &Transaction,
        covered: &[CoveredBundle],
        executor: &dyn ConfidentialExecutor,
    ) -> Result<ValidatedAggregate, TxError> {
        self.validate_aggregate_at(tx, covered, executor, self.kem_gate())
    }

    /// [`Ledger::validate_aggregate`] on the tip's ledger for an aggregate that would land in the
    /// **next** block: the payout envelope's KEM activation (issue #217) is judged at
    /// `height + 1`, as [`Ledger::validate_for_admission`] judges every other transaction's.
    pub fn validate_aggregate_for_admission(
        &self,
        tx: &Transaction,
        covered: &[CoveredBundle],
        executor: &dyn ConfidentialExecutor,
    ) -> Result<ValidatedAggregate, TxError> {
        self.validate_aggregate_at(tx, covered, executor, self.kem_gate_for_admission())
    }

    fn validate_aggregate_at(
        &self,
        tx: &Transaction,
        covered: &[CoveredBundle],
        executor: &dyn ConfidentialExecutor,
        kem: crate::pq_policy::KemGate,
    ) -> Result<ValidatedAggregate, TxError> {
        let Action::Aggregate { covers, proof, aggregator, nonce, time, r, envelope, signature, payout_total, layout } = &tx.action
        else {
            return Err(NOT_AGGREGATION);
        };
        validate_aggregate(
            self, tx, covers, aggregator, *nonce, *time, r, envelope, signature, proof, *payout_total, *layout, covered, executor, kem,
        )
    }

    /// The payment half of an `Aggregate`'s admission, with no signature, store or proof work:
    /// every cover still in the bucket and the signed `payout_total` the ledger's own
    /// [`Ledger::aggregate_payment`] total on this state. What the mempool asks of a pooled
    /// aggregate at every tip, so one whose schedule moved (a price vote, a stale price, a
    /// halving) leaves the pool rather than being offered to, and refused by, every block.
    pub fn check_aggregate_payout(&self, tx: &Transaction) -> Result<(), TxError> {
        let Action::Aggregate { covers, payout_total, .. } = &tx.action else {
            return Ok(());
        };
        let Some(cfg) = self.aggregation() else { return Err(NOT_AGGREGATION) };
        for cover in covers {
            if !self.unsealed_fees.contains_key(cover) {
                return Err(AggregationError::CoverNotCoverable(*cover).into());
            }
        }
        let total = self.payment_amounts(covers, cfg)?.2;
        if total != *payout_total {
            return Err(AggregationError::PayoutMismatch { expected: total, got: *payout_total }.into());
        }
        Ok(())
    }

    /// The apply half, in lockstep with [`Ledger::validate_aggregate`] (spec §4 validated, then
    /// spec §5 paid): the one deposit note of subsidy plus covered proving shares is appended,
    /// the covered excesses leave the bucket, the subsidy counters and the register nonce move.
    /// Everything fallible is in the validation and the payment's derivation, before the first
    /// mutation (`apply_tx`'s rule for its own arms, one action over). Sealing (spec §6) is
    /// Task 6's, and until its covered pre-pass lands no proposer includes an aggregate
    /// (`apply_tx`'s arm refuses the action by name, so a block carrying one cannot be built or
    /// applied yet).
    pub fn apply_aggregate(
        &mut self,
        tx: &Transaction,
        covered: &[CoveredBundle],
        executor: &dyn ConfidentialExecutor,
    ) -> Result<(), TxError> {
        let Action::Aggregate { covers, aggregator, time, r, envelope, .. } = &tx.action else {
            return Err(NOT_AGGREGATION);
        };
        let (covers, aggregator, time, r, envelope) = (covers.clone(), *aggregator, *time, *r, envelope.clone());
        let validated = self.validate_aggregate(tx, covered, executor)?;
        let cfg = self.aggregation().expect("validated above").clone();
        let payout = self.aggregators().get(&aggregator).expect("validated above").payout.clone();
        let payment = self.aggregate_payment(&covers, &cfg, time, &r, &payout, executor)?;
        debug_assert_eq!(
            payment.note, validated.payout_cm,
            "admission and apply derive one note from one state"
        );
        self.append_deposit(payment.note, envelope, executor)?;
        for c in &covers {
            self.unsealed_fees.remove(c);
        }
        let n = self.supply.sealed_blocks;
        self.supply.subsidised = self.supply.subsidised.checked_add(payment.subsidy).ok_or(TxError::Overflow)?;
        self.supply.sealed_blocks = self.supply.sealed_blocks.checked_add(1).ok_or(TxError::Overflow)?;
        let e = self.aggregators.get_mut(&aggregator).expect("validated above");
        e.nonce += 1;
        self.paid_aggregates.push(PaidAggregate { tx: tx.hash(), n, payment });
        Ok(())
    }
}

impl Ledger {
    /// Register the address as an aggregator (spec §2.2), inserting the entry at the address's
    /// nonce floor — 0 for an address that never withdrew, else where its last entry's nonce
    /// stopped (IFACE-6: the signed actions carry only `(chain, address, nonce)`, so restarting
    /// at 0 made every old unbond and withdraw of the address valid again). The
    /// bundle's burn is checked by admission, not here — a register only ever arrives as an
    /// `Action::RegisterAggregator` whose bundle burned the genesis bond (crate-internal, like
    /// the validator register's `bond`).
    pub(crate) fn register_aggregator(
        &mut self,
        registration: &AggregatorRegistration,
        bond: u64,
        chain_id: u64,
    ) -> Result<(), AggregationError> {
        check_register(self, registration, chain_id)?;
        let aggregator = registration.public_key.address();
        self.aggregators.insert(
            aggregator,
            AggregatorEntry {
                public_key: registration.public_key.clone(),
                bond,
                payout: registration.payout.clone(),
                nonce: self.retired_aggregator_nonces.get(&aggregator).copied().unwrap_or(0),
                unbonding: None,
            },
        );
        self.supply.aggregator_bonds =
            self.supply.aggregator_bonds.checked_add(bond).ok_or(AggregationError::Overflow)?;
        Ok(())
    }

    /// Stop the aggregator submitting and set its unbonding release height (spec §2.2).
    pub fn unbond_aggregator(
        &mut self,
        aggregator: &Address,
        nonce: u64,
        signature: &Signature,
        chain_id: u64,
    ) -> Result<(), AggregationError> {
        check_unbond(self, aggregator, nonce, signature, chain_id)?;
        let release = self
            .height
            .checked_add(self.aggregation().expect("gated").window)
            .ok_or(AggregationError::Overflow)?;
        let e = self.aggregators.get_mut(aggregator).expect("checked above");
        e.unbonding = Some(release);
        e.nonce += 1;
        Ok(())
    }

    /// Pay the released bond as a derived deposit note and delete the entry (spec §2.2). The
    /// note itself is created by [`apply`], which owns the executor; this is the register's
    /// half. The base goes to the block's proposer (also in [`apply`]).
    #[allow(clippy::too_many_arguments)] // the action's own fields, as `check_withdraw` takes them
    pub fn withdraw_aggregator(
        &mut self,
        aggregator: &Address,
        nonce: u64,
        time: u32,
        r: &Word8,
        envelope: &crate::notes::Envelope,
        signature: &Signature,
        chain_id: u64,
    ) -> Result<(), AggregationError> {
        check_withdraw(self, aggregator, nonce, time, r, envelope, signature, chain_id)?;
        // The withdraw consumes `nonce` like every signed action, so the floor is one past it:
        // every message this address ever signed stays spent (IFACE-6). Worked out before the
        // entry goes, so an overflow changes nothing.
        let floor = nonce.checked_add(1).ok_or(AggregationError::Overflow)?;
        self.aggregators.remove(aggregator).expect("checked above");
        self.retired_aggregator_nonces.insert(*aggregator, floor);
        Ok(())
    }
}

/// Registration's rules (spec §2.2): the address is unknown, the registration's key claims
/// that very address, its payout is sealable (a fixed-width `kem_ek`, the validator
/// registration's rule), and the signature is over the register message — `check_bond`'s
/// registration arm, one register over.
fn check_register(
    ledger: &Ledger,
    registration: &AggregatorRegistration,
    chain_id: u64,
) -> Result<(), AggregationError> {
    let aggregator = registration.public_key.address();
    if ledger.aggregators().contains_key(&aggregator) {
        return Err(AggregationError::AlreadyRegistered(aggregator));
    }
    if registration.payout.kem_ek.len() != crate::notes::KEM_EK_BYTES {
        return Err(AggregationError::BadRegistration);
    }
    if !registration
        .public_key
        .verify(ledger.binding_domain().aggregator_register_message(chain_id, &aggregator, &registration.payout).as_bytes(), &registration.signature)
    {
        return Err(AggregationError::BadSignature);
    }
    Ok(())
}

/// The three signed actions share three checks, in this order (`staking`'s `signed_by`): the
/// aggregator is in the register, the nonce is the one the register expects, and the signature
/// is that aggregator's over `message`.
fn signed_by<'a>(
    ledger: &'a Ledger,
    aggregator: &Address,
    nonce: u64,
    signature: &Signature,
    message: impl FnOnce() -> crate::crypto::Hash,
) -> Result<&'a AggregatorEntry, AggregationError> {
    let e = ledger.aggregators().get(aggregator).ok_or(AggregationError::UnknownAggregator(*aggregator))?;
    if nonce != e.nonce {
        return Err(AggregationError::BadNonce { expected: e.nonce, actual: nonce });
    }
    if !e.public_key.verify(message().as_bytes(), signature) {
        return Err(AggregationError::BadSignature);
    }
    Ok(e)
}

fn check_unbond(
    ledger: &Ledger,
    aggregator: &Address,
    nonce: u64,
    signature: &Signature,
    chain_id: u64,
) -> Result<(), AggregationError> {
    let e = signed_by(ledger, aggregator, nonce, signature, || ledger.binding_domain().aggregator_unbond_message(chain_id, aggregator, nonce))?;
    if e.unbonding.is_some() {
        return Err(AggregationError::Unbonding(*aggregator));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn check_withdraw(
    ledger: &Ledger,
    aggregator: &Address,
    nonce: u64,
    time: u32,
    r: &Word8,
    envelope: &crate::notes::Envelope,
    signature: &Signature,
    chain_id: u64,
) -> Result<(), AggregationError> {
    let e = signed_by(ledger, aggregator, nonce, signature, || {
        ledger.binding_domain().aggregator_withdraw_message(chain_id, aggregator, nonce, time, r, envelope)
    })?;
    if e.bond <= gas::BUNDLE_BASE {
        return Err(AggregationError::BelowBundleBase { amount: e.bond, base: gas::BUNDLE_BASE });
    }
    match e.unbonding {
        Some(release) if release <= ledger.height => Ok(()),
        _ => Err(AggregationError::NothingReleased {
            release: e.unbonding.unwrap_or(0),
            height: ledger.height,
        }),
    }
}

/// The deposit note an aggregator withdraw creates: the register's payout address, no sender,
/// the bond less the bundle base, the native asset, the action's own `time`, and the blinding
/// it published — the validator withdraw note's exact construction, one register over.
pub(crate) fn withdraw_note(
    ledger: &Ledger,
    aggregator: &Address,
    time: u32,
    r: &Word8,
    executor: &dyn crate::confidential::ConfidentialExecutor,
) -> Result<Word8, TxError> {
    let e = ledger
        .aggregators()
        .get(aggregator)
        .ok_or(TxError::Aggregation(AggregationError::UnknownAggregator(*aggregator)))?;
    Ok(executor.note_commitment(&e.payout.pk, &[0; 8], note_amount(e.bond)?, 0, time, r))
}

/// What an aggregator withdraw's note is worth: the bond, less the bundle base it pays the
/// proposer (`staking`'s `note_amount`, one register over).
fn note_amount(bond: u64) -> Result<u64, AggregationError> {
    bond.checked_sub(gas::BUNDLE_BASE)
        .ok_or(AggregationError::BelowBundleBase { amount: bond, base: gas::BUNDLE_BASE })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::confidential::StubExecutor;
    use crate::crypto::{Keypair, Hash};
    use crate::gas;
    use crate::ledger::staking::ValidatorEntry;
    use crate::ledger::Ledger;
    use crate::types::{Action, AggregatorRegistration, SignedAggregateHeader, UNITS_PER_RAND};
    use std::collections::BTreeMap;

    fn keys() -> (Keypair, Keypair) {
        (Keypair::from_seed([1; 32]).unwrap(), Keypair::from_seed([2; 32]).unwrap())
    }

    fn entry(k: &Keypair, stake: u64) -> (Address, ValidatorEntry) {
        (
            k.public_key().address(),
            ValidatorEntry {
                public_key: k.public_key().clone(),
                stake,
                pending: Vec::new(),
                rewards: 0,
                payout: crate::notes::ShieldedAddress { pk: [1; 8], kem_ek: vec![2; 32] },
                nonce: 0,
                activation_epoch: 0,
            },
        )
    }

    fn ledger() -> Ledger {
        let (a, b) = keys();
        let register: BTreeMap<Address, ValidatorEntry> = [entry(&a, 10), entry(&b, 10)].into_iter().collect();
        let mut l = Ledger::new(7, [11; 8], register, &StubExecutor);
        l.set_faucet(true);
        l.set_confidential(true);
        l.set_height(1);
        l
    }

    fn cfg() -> AggregationConfig {
        AggregationConfig {
            bond: 100 * UNITS_PER_RAND,
            max_covers: 3,
            subsidy_base: 100 * UNITS_PER_RAND,
            halving_blocks: 210_000,
            window: 256,
            admitted_shapes: vec![],
        }
    }

    /// The manual state-root computation, written out per the documented construction: the
    /// state-2 root of `tree ‖ nullifiers ‖ validators ‖ programs [‖ bridge]`, the state-3 root
    /// with the aggregator component appended, each hashed with its own domain. Any drift in the
    /// implementation's construction fails against this, not against a hash pasted from it.
    fn manual_state_root(l: &Ledger, domain: &'static [u8], with_aggregators: bool) -> Hash {
        use crate::crypto::merkle_root;
        use crate::notes::word8_to_bytes;
        let mut nf_leaves: Vec<Hash> = Vec::new();
        l.nullifiers().for_each_sorted(|nf| nf_leaves.push(Hash::digest_domain(b"rand-nullifier-leaf", &word8_to_bytes(nf))));
        let val_leaves: Vec<Hash> = l
            .validators()
            .iter()
            .map(|(addr, v)| {
                let mut buf = Vec::new();
                buf.extend_from_slice(addr.as_bytes());
                buf.extend_from_slice(&v.stake.to_be_bytes());
                buf.extend_from_slice(&v.rewards.to_be_bytes());
                buf.extend_from_slice(&v.nonce.to_be_bytes());
                buf.extend_from_slice(&(v.pending.len() as u64).to_be_bytes());
                for (release_epoch, amount) in &v.pending {
                    buf.extend_from_slice(&release_epoch.to_be_bytes());
                    buf.extend_from_slice(&amount.to_be_bytes());
                }
                buf.extend_from_slice(&word8_to_bytes(&v.payout.pk));
                buf.extend_from_slice(&v.payout.kem_ek);
                Hash::digest_domain(b"rand-validator-leaf-2", &buf)
            })
            .collect();
        let prog_leaves: Vec<Hash> = l
            .programs()
            .keys()
            .map(|id| Hash::digest_domain(b"rand-program-leaf", id.as_bytes()))
            .collect();
        let mut buf = Vec::new();
        buf.extend_from_slice(&word8_to_bytes(&l.root()));
        buf.extend_from_slice(merkle_root(&nf_leaves).as_bytes());
        buf.extend_from_slice(merkle_root(&val_leaves).as_bytes());
        buf.extend_from_slice(merkle_root(&prog_leaves).as_bytes());
        if let Some(bridge) = l.bridge() {
            buf.extend_from_slice(bridge.root().as_bytes());
        }
        if with_aggregators {
            buf.extend_from_slice(aggregators_root(l.aggregators()).as_bytes());
            // The proving-share bucket, committed beside the register (audit v3, AGG-4): written
            // out here the documented way, so drift in the implementation's construction fails
            // against this rather than against a hash pasted from it.
            let unsealed: Vec<Hash> = l
                .unsealed_fees()
                .iter()
                .map(|(tx, (excess, proposer, until))| {
                    let mut leaf = Vec::new();
                    leaf.extend_from_slice(tx.as_bytes());
                    leaf.extend_from_slice(&excess.to_le_bytes());
                    leaf.extend_from_slice(&proposer.0);
                    leaf.extend_from_slice(&until.to_le_bytes());
                    Hash::digest_domain(b"rand-unsealed-leaf-1", &leaf)
                })
                .collect();
            buf.extend_from_slice(merkle_root(&unsealed).as_bytes());
        }
        Hash::digest_domain(domain, &buf)
    }

    /// The absolute gate: an aggregation-less chain's root is today's, computed exactly the way
    /// it is computed now — and a gated chain's is a different domain's, with the component in.
    /// Audit v3, AGG-4: the proving-share bucket decides who is paid and which bundles an
    /// aggregate may cover, so it is consensus state and belongs under the root. It used to be
    /// "derived state like supply", outside both the root and `Ledger`'s equality — so two
    /// replicas that disagreed about it, one having lost an entry or kept an expired one,
    /// computed the *same* state root, stayed in consensus, and paid different aggregators.
    #[test]
    fn two_ledgers_differing_only_in_the_unsealed_bucket_are_not_equal() {
        let mut a = ledger();
        a.set_aggregation(Some(cfg()));
        let mut b = a.clone();
        assert_eq!(a, b);
        assert_eq!(a.state_root(), b.state_root());

        // One entry, on one side only: the fee excess of an included bundle.
        b.bucket_excess(Hash::digest(b"a bundle"), 7, Address([3; 32]), 99);
        assert_ne!(a, b, "the bucket is outside equality");
        assert_ne!(a.state_root(), b.state_root(), "the bucket is outside the state root");

        // The same entry on both sides agrees again; a different value in it does not.
        a.bucket_excess(Hash::digest(b"a bundle"), 7, Address([3; 32]), 99);
        assert_eq!(a, b);
        assert_eq!(a.state_root(), b.state_root());
        a.bucket_excess(Hash::digest(b"a bundle"), 8, Address([3; 32]), 99);
        assert_ne!(a.state_root(), b.state_root(), "the excess itself is bound");
        a.bucket_excess(Hash::digest(b"a bundle"), 7, Address([4; 32]), 99);
        assert_ne!(a.state_root(), b.state_root(), "the proposer is bound");
        a.bucket_excess(Hash::digest(b"a bundle"), 7, Address([3; 32]), 100);
        assert_ne!(a.state_root(), b.state_root(), "the expiry is bound");

        // And a chain without the section hashes exactly as it did: the bucket is empty there and
        // the component is not appended at all.
        let plain = ledger();
        assert_eq!(plain.state_root(), manual_state_root(&plain, b"rand-state-2", false));
    }

    #[test]
    fn a_chain_without_the_section_keeps_todays_state_root_byte_for_byte() {
        let l = ledger();
        assert_eq!(l.state_root(), manual_state_root(&l, b"rand-state-2", false));
        // The same ledger, gated, gets a different root — and the component is the empty
        // register's (so an empty register at chain-9 block 0 is well-defined).
        let mut gated = l.clone();
        gated.set_aggregation(Some(cfg()));
        assert_eq!(gated.state_root(), manual_state_root(&gated, b"rand-state-3", true));
        assert_ne!(gated.state_root(), l.state_root());
        // And taking the section back off is the identity, not a third value.
        let mut ungated = gated.clone();
        ungated.set_aggregation(None);
        assert_eq!(ungated.state_root(), l.state_root());
    }

    /// The register's leaf: every field of the entry is in the hash, in the documented order —
    /// addr ‖ bond ‖ nonce ‖ presence+release ‖ payout pk ‖ payout kem_ek.
    #[test]
    fn the_aggregator_leaf_hashes_every_field() {
        let payout = crate::notes::ShieldedAddress { pk: [7; 8], kem_ek: vec![8; 32] };
        let entry = AggregatorEntry {
            public_key: Keypair::from_seed([1; 32]).unwrap().public_key().clone(),
            bond: 42,
            payout: payout.clone(),
            nonce: 3,
            unbonding: Some(999),
        };
        let mut buf = Vec::new();
        buf.extend_from_slice(entry.public_key.address().as_bytes());
        buf.extend_from_slice(&42u64.to_be_bytes());
        buf.extend_from_slice(&3u64.to_be_bytes());
        buf.push(1u8);
        buf.extend_from_slice(&999u64.to_be_bytes());
        buf.extend_from_slice(&crate::notes::word8_to_bytes(&payout.pk));
        buf.extend_from_slice(&payout.kem_ek);
        assert_eq!(aggregator_leaf(&entry.public_key.address(), &entry), Hash::digest_domain(b"rand-aggregator-leaf-1", &buf));
        // A second entry with `unbonding: None` must not collide with `Some(0)`.
        let none_entry = AggregatorEntry { unbonding: None, ..entry.clone() };
        let zero_entry = AggregatorEntry { unbonding: Some(0), ..entry.clone() };
        assert_ne!(
            aggregator_leaf(&entry.public_key.address(), &none_entry),
            aggregator_leaf(&entry.public_key.address(), &zero_entry)
        );
    }

    /// The five actions on the wire: bincode round-trips, and `bundle_less` names the four
    /// bundle-less ones — `RegisterAggregator` is the one that rides a bundle (it burns the bond).
    #[test]
    fn the_five_actions_roundtrip_and_their_bundle_shape() {
        let kp = Keypair::from_seed([2; 32]).unwrap();
        let sig = kp.sign(b"test");
        let payout = crate::notes::ShieldedAddress { pk: [5; 8], kem_ek: vec![6; 32] };
        let registration = AggregatorRegistration {
            public_key: kp.public_key().clone(),
            payout,
            signature: sig.clone(),
        };
        let actions = vec![
            Action::RegisterAggregator { registration },
            Action::UnbondAggregator { aggregator: kp.public_key().address(), nonce: 1, signature: sig.clone() },
            Action::WithdrawAggregator {
                aggregator: kp.public_key().address(),
                nonce: 2,
                time: 9,
                r: [3; 8],
                envelope: env(),
                signature: sig.clone(),
            },
            Action::SlashAggregator {
                a: Box::new(signed_header(&kp, 1, &sig)),
                b: Box::new(signed_header(&kp, 1, &sig)),
            },
            Action::Aggregate {
                covers: vec![Hash::digest(b"one"), Hash::digest(b"two")],
                proof: vec![9; 64],
                aggregator: kp.public_key().address(),
                nonce: 3,
                time: 9,
                r: [4; 8],
                envelope: env(),
                signature: sig,
                payout_total: 1_000,
                layout: crate::types::AggregateLayout::Flat,
            },
        ];
        for a in &actions {
            let back: Action = bincode::deserialize(&bincode::serialize(a).unwrap()).unwrap();
            assert_eq!(*a, back);
        }
        assert_eq!(actions[0].bundle_less(), None, "RegisterAggregator burns the bond through its bundle");
        assert_eq!(actions[1].bundle_less(), Some("unbond_aggregator"));
        assert_eq!(actions[2].bundle_less(), Some("withdraw_aggregator"));
        assert_eq!(actions[3].bundle_less(), Some("slash_aggregator"));
        assert_eq!(actions[4].bundle_less(), Some("aggregate"));
    }

    fn signed_header(kp: &Keypair, nonce: u64, sig: &crate::crypto::Signature) -> SignedAggregateHeader {
        SignedAggregateHeader {
            aggregator: kp.public_key().address(),
            nonce,
            time: 9,
            r: [1; 8],
            covers: vec![Hash::digest(b"x")],
            proof_hash: Hash::digest(b"p"),
            signature: sig.clone(),
        }
    }

    fn env() -> crate::notes::Envelope {
        crate::notes::Envelope { kem_ct: vec![1; 8], to_receiver: vec![2; 4], to_sender: vec![3; 4], body: vec![4; 16] }
    }

    /// The wire cap: the proof cap plus the covers and the interface-list bound and the fixed
    /// overhead — pinned as a derivation, not a magic number (spec §3.1).
    #[test]
    fn max_aggregate_bytes_is_the_proof_cap_plus_the_cover_and_list_bounds() {
        assert_eq!(
            gas::MAX_AGGREGATE_BYTES,
            gas::MAX_PROOF_BYTES + 3 * 32 + (4 + 1 + 35 * 3) * 8 + 4_400
        );
        // And it admits a 2 MiB proof with the three covers and the envelope.
        const { assert!(gas::MAX_AGGREGATE_BYTES > gas::MAX_PROOF_BYTES + 3 * 32 + 2_000) };
    }

    /// The genesis section gates the ledger (spec §9): a genesis without it builds a ledger
    /// whose `aggregation` is `None`; with it, the section is installed, the register starts
    /// empty, and the state root is the gated one. And the activation placeholder — an admitted
    /// shape with an all-zero program digest — is refused at validation, so it can never reach
    /// a fleet.
    fn genesis() -> crate::genesis::Genesis {
        let k = Keypair::from_seed([9; 32]).unwrap();
        crate::genesis::Genesis {
            chain_id: 42,
            timestamp_ms: 1_700_000_000_000,
            validators: vec![crate::genesis::GenesisValidator {
                public_key: k.public_key().clone(),
                stake: crate::ledger::staking::MIN_STAKE as u128,
                payout: crate::notes::ShieldedAddress { pk: [4; 8], kem_ek: vec![5; crate::notes::KEM_EK_BYTES] }.to_string(),
            }],
            alloc: vec![],
            faucet: false,
            confidential: true,
            fri_profile: "production".into(),
            hc_bundle: crate::notes::word8_to_hex(&[3; 8]),
            bridge: None,
            tokens: None,
            aggregation: None,
            consensus_domain: None,
            staking: None,
            epoch_blocks: crate::genesis::EPOCH_BLOCKS_DEFAULT,
            max_program_words: None,
            max_proof_bytes: None,
            max_block_bytes: None,
            max_call_envelope_bytes: None,
            max_program_public_words: None,
            envelope_bytes: None,
            vesting: None,
            gas: None,
            testnet: None,
            binding_domain: None,
            proof_window_blocks: None,
            program_state: None,
            multisig: None,
            aggregation_tree: None,
            incremental_nullifier_root: None,
            perps: None,
            hardening_v6: None,
            hc_auth: None,
            fees: None,
            hc_auth_multisig: None,
            beacon: None,
        }
    }

    #[test]
    fn the_genesis_section_gates_the_ledger_and_the_placeholder_is_refused() {
        let mut g = genesis();
        assert!(g.aggregation.is_none());
        let built = g.build(&StubExecutor).unwrap();
        assert!(built.ledger.aggregation().is_none());

        g.aggregation = Some(cfg());
        let built = g.build(&StubExecutor).unwrap();
        assert!(built.ledger.aggregation().is_some());
        assert!(built.ledger.aggregators().is_empty());
        assert_eq!(
            built.ledger.state_root(),
            manual_state_root(&built.ledger, b"rand-state-3", true)
        );

        let mut bad = genesis();
        let mut c = cfg();
        c.admitted_shapes = vec![AdmittedShape {
            shape: crate::types::DeclaredShape {
                profile: crate::types::FriProfile::Production,
                tier: 14,
                program_log_height: 13,
                input_log_height: 12,
                keccak_log_height: 0,
                sha256_log_height: 0,
                public_log_height: 2,
                mem_log_height: 18,
            },
            hc: crate::crypto::Hash::digest(b"bundle guest"),
            aggregate_program_digest: [0; 4],
        }];
        bad.aggregation = Some(c);
        assert!(matches!(
            bad.build(&StubExecutor),
            Err(crate::genesis::GenesisError::BadAggregationConfig(_))
        ));
    }

    /// The subsidy schedule: 100 RAND per sealed block, halving every 210 000, zero from the
    /// 64th halving (spec §5.1).
    #[test]
    fn the_subsidy_halves_on_schedule_and_ends_at_the_64th() {
        let c = cfg();
        assert_eq!(gas::subsidy(0, &c), 100 * UNITS_PER_RAND);
        assert_eq!(gas::subsidy(209_999, &c), 100 * UNITS_PER_RAND);
        assert_eq!(gas::subsidy(210_000, &c), 50 * UNITS_PER_RAND);
        assert_eq!(gas::subsidy(210_000 * 63, &c), c.subsidy_base >> 63);
        assert_eq!(gas::subsidy(210_000 * 64, &c), 0);
        assert_eq!(gas::subsidy(u64::MAX, &c), 0);
        // Monotone non-increasing across the whole schedule.
        let mut prev = u64::MAX;
        for k in 0..70u64 {
            let s = gas::subsidy(k * 210_000, &c);
            assert!(s <= prev, "subsidy increased at halving {k}");
            prev = s;
        }
    }
}

// ── the register's four actions (Task 2) ─────────────────────────────────────────────────────
#[cfg(test)]
mod register_tests {
    use super::*;
    use crate::confidential::{ConfidentialExecutor, StubExecutor};
    use crate::crypto::{Hash, Keypair};
    use crate::gas;
    use crate::ledger::staking::ValidatorEntry;
    use crate::ledger::Ledger;
    use crate::notes::{Bundle, Envelope, ShieldedAddress, Word8};
    use crate::types::actions::{
        aggregator_register_message, aggregator_unbond_message, aggregator_withdraw_message,
        aggregate_signing_hash, AggregatorRegistration,
    };
    use crate::types::{Action, SignedAggregateHeader, Transaction};
    use std::collections::BTreeMap;

    const HC: Word8 = [11; 8];

    fn keys() -> (Keypair, Keypair) {
        (Keypair::from_seed([1; 32]).unwrap(), Keypair::from_seed([2; 32]).unwrap())
    }

    fn entry(k: &Keypair, stake: u64) -> (Address, ValidatorEntry) {
        (
            k.public_key().address(),
            ValidatorEntry {
                public_key: k.public_key().clone(),
                stake,
                pending: Vec::new(),
                rewards: 0,
                payout: ShieldedAddress { pk: [1; 8], kem_ek: vec![2; 32] },
                nonce: 0,
                activation_epoch: 0,
            },
        )
    }

    fn gated() -> Ledger {
        let (a, b) = keys();
        let register: BTreeMap<Address, ValidatorEntry> = [entry(&a, 10), entry(&b, 10)].into_iter().collect();
        let mut l = Ledger::new(7, HC, register, &StubExecutor);
        l.set_faucet(true);
        l.set_confidential(true);
        l.set_height(1);
        l.set_aggregation(Some(cfg()));
        l
    }

    fn cfg() -> AggregationConfig {
        AggregationConfig {
            bond: 100 * crate::types::UNITS_PER_RAND,
            max_covers: 3,
            subsidy_base: 100 * crate::types::UNITS_PER_RAND,
            halving_blocks: 210_000,
            window: 256,
            admitted_shapes: vec![],
        }
    }

    fn env() -> Envelope {
        Envelope { kem_ct: vec![1; 8], to_receiver: vec![2; 4], to_sender: vec![3; 4], body: vec![4; 16] }
    }

    fn bundle(l: &Ledger, nfs: [Word8; 2], cms: [Word8; 2], fee: u64, burn: u64) -> Bundle {
        let mut b = Bundle {
            anchor: l.root(),
            nullifiers: crate::notes::pad4(nfs),
            commitments: crate::notes::pad4(cms),
            fee,
            burn_a: 0,
            burn_r: burn,
            burn_asset: 0,
            time: l.height as u32,
            envelopes: [env(), env(), env(), env()],
            proof: vec![],
            auth_commit: [0; 8],
            auth_proof: Vec::new(),
        };
        let d = StubExecutor.bundle_digest(&b.digest_input());
        b.proof = StubExecutor::make_bundle_proof(&HC, &d, &[0; 8]);
        b
    }

    fn registration(kp: &Keypair, payout: &ShieldedAddress) -> AggregatorRegistration {
        AggregatorRegistration {
            public_key: kp.public_key().clone(),
            payout: payout.clone(),
            signature: kp.sign(aggregator_register_message(7, payout).as_bytes()),
        }
    }

    fn register_tx(l: &Ledger, kp: &Keypair, payout: &ShieldedAddress, burn: u64) -> Transaction {
        StubExecutor::bound(Transaction::shielded(
            7,
            bundle(l, [[1; 8], [2; 8]], [[3; 8], [4; 8]], gas::BUNDLE_BASE, burn),
            Action::RegisterAggregator { registration: registration(kp, payout) },
        ))
    }

    fn unbond_tx(kp: &Keypair, nonce: u64) -> Transaction {
        let aggregator = kp.public_key().address();
        Transaction {
            chain_id: 7,
            bundle: None,
            action: Action::UnbondAggregator {
                aggregator,
                nonce,
                signature: kp.sign(aggregator_unbond_message(7, &aggregator, nonce).as_bytes()),
            },
        }
    }

    fn withdraw_tx(kp: &Keypair, nonce: u64, time: u32, r: Word8) -> Transaction {
        let aggregator = kp.public_key().address();
        let envelope = env();
        Transaction {
            chain_id: 7,
            bundle: None,
            action: Action::WithdrawAggregator {
                aggregator,
                nonce,
                time,
                r,
                envelope: envelope.clone(),
                signature: kp.sign(aggregator_withdraw_message(7, &aggregator, nonce, time, &r, &envelope).as_bytes()),
            },
        }
    }

    fn signed_header(kp: &Keypair, nonce: u64, covers: Vec<Hash>, proof_hash: Hash) -> Box<SignedAggregateHeader> {
        let aggregator = kp.public_key().address();
        let signature = kp.sign(aggregate_signing_hash(7, nonce, 9, &[1; 8], &covers, &proof_hash, &Hash::ZERO, 0).as_bytes());
        Box::new(SignedAggregateHeader { aggregator, nonce, time: 9, r: [1; 8], covers, proof_hash, signature })
    }

    fn payout_addr() -> ShieldedAddress {
        ShieldedAddress { pk: [7; 8], kem_ek: vec![8; crate::notes::KEM_EK_BYTES] }
    }

    fn proposer(l: &Ledger) -> Address {
        *l.validators().keys().next().unwrap()
    }

    /// Registering: the bundle burns exactly the genesis bond, the entry appears at nonce 0,
    /// and the register's root moves.
    #[test]
    fn registering_creates_the_entry_and_moves_the_root() {
        let mut l = gated();
        let (kp, _) = keys();
        let payout = payout_addr();
        let before = crate::ledger::aggregation::aggregators_root(l.aggregators());
        let tx = register_tx(&l, &kp, &payout, cfg().bond);
        l.apply_tx(&tx, &proposer(&l), &StubExecutor).unwrap();
        let e = &l.aggregators()[&kp.public_key().address()];
        assert_eq!(e.bond, cfg().bond);
        assert_eq!(e.payout, payout);
        assert_eq!(e.nonce, 0);
        assert_eq!(e.unbonding, None);
        assert_ne!(crate::ledger::aggregation::aggregators_root(l.aggregators()), before);
    }

    /// The burn must be exactly the genesis bond — no more, no less (spec §2.2).
    #[test]
    fn registering_with_the_wrong_burn_is_refused() {
        let mut l = gated();
        let (kp, _) = keys();
        let payout = payout_addr();
        for burn in [cfg().bond - 1, cfg().bond + 1, 0] {
            let tx = register_tx(&l, &kp, &payout, burn);
            match l.apply_tx(&tx, &proposer(&l), &StubExecutor) {
                Err(crate::ledger::TxError::Aggregation(AggregationError::BondMismatch { burn: b, bond })) => {
                    assert_eq!(b, burn);
                    assert_eq!(bond, cfg().bond);
                }
                other => panic!("burn {burn} must fail the bond check, got {other:?}"),
            }
        }
        assert!(l.aggregators().is_empty());
    }

    /// A second registration under the same address is refused.
    #[test]
    fn registering_twice_is_refused() {
        let mut l = gated();
        let (kp, _) = keys();
        let payout = payout_addr();
        let tx = register_tx(&l, &kp, &payout, cfg().bond);
        l.apply_tx(&tx, &proposer(&l), &StubExecutor).unwrap();
        let tx2 = register_tx(&l, &kp, &payout, cfg().bond);
        // The second bundle spends the same nullifiers, so use fresh ones.
        let mut tx2 = tx2;
        tx2.bundle.as_mut().unwrap().nullifiers = crate::notes::pad4([[5; 8], [6; 8]]);
        tx2.bundle.as_mut().unwrap().commitments = crate::notes::pad4([[7; 8], [8; 8]]);
        let d = StubExecutor.bundle_digest(&tx2.bundle.as_ref().unwrap().digest_input());
        tx2.bundle.as_mut().unwrap().proof = StubExecutor::make_bundle_proof(&HC, &d, &[0; 8]);
        assert!(l.apply_tx(&tx2, &proposer(&l), &StubExecutor).is_err());
    }

    /// A chain without the section refuses every aggregation action by name.
    #[test]
    fn the_actions_are_refused_on_an_ungated_chain() {
        let (a, b) = keys();
        let register: BTreeMap<Address, ValidatorEntry> = [entry(&a, 10), entry(&b, 10)].into_iter().collect();
        let mut l = Ledger::new(7, HC, register, &StubExecutor);
        l.set_faucet(true);
        l.set_confidential(true);
        l.set_height(1);
        let (kp, _) = keys();
        let tx = register_tx(&l, &kp, &payout_addr(), cfg().bond);
        match l.apply_tx(&tx, &proposer(&l), &StubExecutor) {
            Err(crate::ledger::TxError::UnsupportedAction("aggregation")) => {}
            other => panic!("expected the named refusal, got {other:?}"),
        }
        match l.apply_tx(&unbond_tx(&kp, 0), &proposer(&l), &StubExecutor) {
            Err(crate::ledger::TxError::UnsupportedAction("aggregation")) => {}
            other => panic!("expected the named refusal, got {other:?}"),
        }
    }

    /// A registration signed over the wrong message is refused.
    #[test]
    fn a_bad_registration_signature_is_refused() {
        let mut l = gated();
        let (kp, _) = keys();
        let payout = payout_addr();
        let mut registration = registration(&kp, &payout);
        registration.signature = kp.sign(b"not the registration message");
        let tx = StubExecutor::bound(Transaction::shielded(
            7,
            bundle(&l, [[1; 8], [2; 8]], [[3; 8], [4; 8]], gas::BUNDLE_BASE, cfg().bond),
            Action::RegisterAggregator { registration },
        ));
        assert!(l.apply_tx(&tx, &proposer(&l), &StubExecutor).is_err());
    }

    /// Unbonding sets the release height and bars further submissions; the nonce is monotonic.
    #[test]
    fn unbonding_sets_the_release_and_the_nonce_is_monotonic() {
        let mut l = gated();
        let (kp, _) = keys();
        l.apply_tx(&register_tx(&l, &kp, &payout_addr(), cfg().bond), &proposer(&l), &StubExecutor).unwrap();
        l.apply_tx(&unbond_tx(&kp, 0), &proposer(&l), &StubExecutor).unwrap();
        let e = &l.aggregators()[&kp.public_key().address()];
        assert_eq!(e.nonce, 1);
        assert_eq!(e.unbonding, Some(l.height + cfg().window));
        // The replay: nonce 0 again is refused.
        assert!(l.apply_tx(&unbond_tx(&kp, 0), &proposer(&l), &StubExecutor).is_err());
        // And a second unbond with unbonding already set is refused.
        assert!(l.apply_tx(&unbond_tx(&kp, 1), &proposer(&l), &StubExecutor).is_err());
    }

    /// The withdraw: before the release height it is refused; at it, the bond less the base is
    /// paid as a note the ledger derives, the base goes to the proposer, and the entry is gone.
    #[test]
    fn the_withdraw_pays_the_bond_less_the_base_at_release() {
        let mut l = gated();
        let (kp, _) = keys();
        let payout = payout_addr();
        l.apply_tx(&register_tx(&l, &kp, &payout, cfg().bond), &proposer(&l), &StubExecutor).unwrap();
        l.apply_tx(&unbond_tx(&kp, 0), &proposer(&l), &StubExecutor).unwrap();
        let release = l.height + cfg().window;
        // Before the release: refused.
        assert!(l.apply_tx(&withdraw_tx(&kp, 1, l.height as u32, [9; 8]), &proposer(&l), &StubExecutor).is_err());
        // At the release height: pays bond − BUNDLE_BASE as a derived note.
        l.set_height(release);
        let before_rewards = l.validators()[&proposer(&l)].rewards;
        let tx = withdraw_tx(&kp, 1, release as u32, [9; 8]);
        let expected_cm = l.derived_commitment(&tx.action, &StubExecutor).expect("the note is derivable at admission");
        l.apply_tx(&tx, &proposer(&l), &StubExecutor).unwrap();
        assert!(l.has_commitment(&expected_cm), "the derived note is in the tree");
        assert_eq!(
            l.validators()[&proposer(&l)].rewards,
            before_rewards + gas::BUNDLE_BASE,
            "the base goes to the proposer"
        );
        assert!(l.aggregators().get(&kp.public_key().address()).is_none(), "the entry is deleted");
    }

    /// The interface review's IFACE-6: a withdraw deletes the entry, and a re-registration used
    /// to start the nonce at 0 again — while the unbond message is only `(chain, address,
    /// nonce)`. The first registration's unbond at nonce 0, public on chain, then replayed
    /// against the second registration and started its unbonding without its key. The nonce
    /// floor now survives the withdraw: the re-registration starts where the old entry stopped.
    #[test]
    fn an_old_unbond_does_not_replay_against_a_re_registration() {
        let mut l = gated();
        let (kp, _) = keys();
        let addr = kp.public_key().address();
        l.apply_tx(&register_tx(&l, &kp, &payout_addr(), cfg().bond), &proposer(&l), &StubExecutor).unwrap();
        let old_unbond = unbond_tx(&kp, 0);
        l.apply_tx(&old_unbond, &proposer(&l), &StubExecutor).unwrap();
        let release = l.height + cfg().window;
        l.set_height(release);
        l.apply_tx(&withdraw_tx(&kp, 1, release as u32, [9; 8]), &proposer(&l), &StubExecutor).unwrap();
        assert!(l.aggregators().get(&addr).is_none(), "withdrawn");
        assert_eq!(l.retired_aggregator_nonces().get(&addr), Some(&2), "the floor survives the entry");
        // The floor is in the register's root component once there is one, and a register with
        // no floors hashes exactly as before.
        assert_ne!(
            aggregators_component(l.aggregators(), l.retired_aggregator_nonces()),
            aggregators_root(l.aggregators())
        );
        assert_eq!(aggregators_component(l.aggregators(), &BTreeMap::new()), aggregators_root(l.aggregators()));

        // Register again, from a fresh bundle anchored at the current root.
        l.record_anchor(release);
        let mut again = register_tx(&l, &kp, &payout_addr(), cfg().bond);
        let b = again.bundle.as_mut().unwrap();
        b.nullifiers = crate::notes::pad4([[5; 8], [6; 8]]);
        b.commitments = crate::notes::pad4([[7; 8], [8; 8]]);
        let d = StubExecutor.bundle_digest(&b.digest_input());
        b.proof = StubExecutor::make_bundle_proof(&HC, &d, &[0; 8]);
        let again = StubExecutor::bound(again);
        l.apply_tx(&again, &proposer(&l), &StubExecutor).unwrap();
        assert_eq!(l.aggregators()[&addr].nonce, 2, "the re-registration starts at the floor the withdraw left");

        // The first registration's unbond, replayed: refused, and nothing moves.
        match l.apply_tx(&old_unbond, &proposer(&l), &StubExecutor) {
            Err(crate::ledger::TxError::Aggregation(AggregationError::BadNonce { expected: 2, actual: 0 })) => {}
            other => panic!("a replayed unbond must be refused, got {other:?}"),
        }
        assert_eq!(l.aggregators()[&addr].unbonding, None, "the new registration is not unbonding");
        // The owner's own next unbond, at the floor, still works.
        l.apply_tx(&unbond_tx(&kp, 2), &proposer(&l), &StubExecutor).unwrap();
    }

    /// Slashing is retired (INTERFACE-1): two headers by one aggregator at one nonce with
    /// different content — what "equivocation" meant, and what every honest retry looks like —
    /// are refused by name, and so is the pair that never was equivocation (identical headers,
    /// different nonces). The entry and its bond survive every one.
    #[test]
    fn a_slash_is_refused_whatever_its_headers() {
        let mut l = gated();
        let (kp, _) = keys();
        l.apply_tx(&register_tx(&l, &kp, &payout_addr(), cfg().bond), &proposer(&l), &StubExecutor).unwrap();
        let h = Hash::digest(b"covers");
        let p = Hash::digest(b"proof");
        let pairs = [
            (signed_header(&kp, 1, vec![Hash::digest(b"covers one")], Hash::digest(b"proof one")),
             signed_header(&kp, 1, vec![Hash::digest(b"covers two")], Hash::digest(b"proof two"))),
            (signed_header(&kp, 1, vec![h], p), signed_header(&kp, 1, vec![h], p)),
            (signed_header(&kp, 1, vec![h], p), signed_header(&kp, 2, vec![Hash::digest(b"other")], Hash::digest(b"other proof"))),
        ];
        for (a, b) in pairs {
            let slash = Transaction { chain_id: 7, bundle: None, action: Action::SlashAggregator { a, b } };
            // The pool's half (audit v6 HB-4: the mutation control showed the apply arm alone
            // answered here, so the `validate` arm's refusal had no test of its own).
            assert_eq!(
                l.validate(&slash, &StubExecutor),
                Err(crate::ledger::TxError::Aggregation(AggregationError::SlashingRetired)),
                "admission refuses a slash by name, before apply"
            );
            match l.apply_tx(&slash, &proposer(&l), &StubExecutor) {
                Err(crate::ledger::TxError::Aggregation(AggregationError::SlashingRetired)) => {}
                other => panic!("every slash is refused by name, got {other:?}"),
            }
        }
        assert_eq!(l.aggregators()[&kp.public_key().address()].bond, cfg().bond, "the bond survives");
        assert_eq!(l.supply().slashed, 0);
    }
}

// ── Task 4: aggregate admission (spec §4) ────────────────────────────────────────────────────
#[cfg(test)]
mod admission_tests {
    use super::*;
    use crate::confidential::{ConfidentialError, ConfidentialExecutor, StubExecutor};
    use crate::crypto::{Hash, Keypair};
    use crate::gas;
    use crate::ledger::staking::ValidatorEntry;
    use crate::ledger::{Ledger, TxError};
    use crate::notes::{word8_from_bytes, Bundle, Envelope, ShieldedAddress, Word8};
    use crate::types::actions::{
        aggregate_binding, aggregate_signing_hash, aggregate_tree_signing_hash, aggregator_register_message, AggregatorRegistration,
    };
    use crate::types::{pv, Action, AggregateLayout, BindingDomain, CoveredBundle, DeclaredShape, FriProfile, Transaction};
    use std::collections::BTreeMap;

    const HC: Word8 = [11; 8];

    fn keys() -> (Keypair, Keypair) {
        (Keypair::from_seed([1; 32]).unwrap(), Keypair::from_seed([2; 32]).unwrap())
    }

    fn entry(k: &Keypair, stake: u64) -> (Address, ValidatorEntry) {
        (
            k.public_key().address(),
            ValidatorEntry {
                public_key: k.public_key().clone(),
                stake,
                pending: Vec::new(),
                rewards: 0,
                payout: ShieldedAddress { pk: [1; 8], kem_ek: vec![2; 32] },
                nonce: 0,
                activation_epoch: 0,
            },
        )
    }

    /// The one registered shape these tests admit, and its bundle-guest `hc`.
    fn shape() -> DeclaredShape {
        DeclaredShape {
            profile: FriProfile::Test,
            tier: 14,
            program_log_height: 13,
            input_log_height: 12,
            keccak_log_height: 0,
            sha256_log_height: 0,
            public_log_height: 2,
            mem_log_height: 18,
        }
    }

    fn guest_hc() -> Hash {
        Hash::digest(b"the bundle guest")
    }

    fn cfg() -> AggregationConfig {
        AggregationConfig {
            bond: 100 * crate::types::UNITS_PER_RAND,
            max_covers: 3,
            subsidy_base: 100 * crate::types::UNITS_PER_RAND,
            halving_blocks: 210_000,
            window: 256,
            admitted_shapes: vec![AdmittedShape { shape: shape(), hc: guest_hc(), aggregate_program_digest: StubExecutor.aggregate_program_digest(&shape()).unwrap() }],
        }
    }

    fn gated() -> Ledger {
        let (a, b) = keys();
        let register: BTreeMap<Address, ValidatorEntry> = [entry(&a, 10), entry(&b, 10)].into_iter().collect();
        let mut l = Ledger::new(7, HC, register, &StubExecutor);
        l.set_faucet(true);
        l.set_confidential(true);
        l.set_height(100);
        l.set_aggregation(Some(cfg()));
        l
    }

    fn env() -> Envelope {
        Envelope { kem_ct: vec![1; 8], to_receiver: vec![2; 4], to_sender: vec![3; 4], body: vec![4; 16] }
    }

    fn bundle(l: &Ledger, nfs: [Word8; 2], cms: [Word8; 2], fee: u64, burn: u64) -> Bundle {
        let mut b = Bundle {
            anchor: l.root(),
            nullifiers: crate::notes::pad4(nfs),
            commitments: crate::notes::pad4(cms),
            fee,
            burn_a: 0,
            burn_r: burn,
            burn_asset: 0,
            time: l.height() as u32,
            envelopes: [env(), env(), env(), env()],
            proof: vec![],
            auth_commit: [0; 8],
            auth_proof: Vec::new(),
        };
        let d = StubExecutor.bundle_digest(&b.digest_input());
        b.proof = StubExecutor::make_bundle_proof(&HC, &d, &[0; 8]);
        b
    }

    fn payout_addr() -> ShieldedAddress {
        ShieldedAddress { pk: [7; 8], kem_ek: vec![8; crate::notes::KEM_EK_BYTES] }
    }

    fn proposer(l: &Ledger) -> Address {
        *l.validators().keys().next().unwrap()
    }

    /// Register `kp` as an aggregator (nonce 0), through the ordinary apply path.
    fn register(l: &mut Ledger, kp: &Keypair) {
        let payout = payout_addr();
        let registration = AggregatorRegistration {
            public_key: kp.public_key().clone(),
            payout: payout.clone(),
            signature: kp.sign(aggregator_register_message(7, &payout).as_bytes()),
        };
        let tx = StubExecutor::bound(Transaction::shielded(
            7,
            bundle(l, [[1; 8], [2; 8]], [[3; 8], [4; 8]], gas::BUNDLE_BASE, cfg().bond),
            Action::RegisterAggregator { registration },
        ));
        l.apply_tx(&tx, &proposer(l), &StubExecutor).unwrap();
    }

    /// A well-formed aggregate transaction over `covers`; the stub executor accepts any proof
    /// but `b"reject"`.
    fn aggregate_tx(l: &Ledger, kp: &Keypair, nonce: u64, time: u32, covers: Vec<Hash>, proof: Vec<u8>) -> Transaction {
        aggregate_tx_at(l, kp, nonce, time, covers, proof, AggregateLayout::Flat)
    }

    /// [`aggregate_tx`] at an explicit layout (tree aggregation R8): `Flat` signs
    /// `aggregate_signing_hash`, as every aggregate always has, and `Tree` signs
    /// `aggregate_tree_signing_hash`.
    fn aggregate_tx_at(
        l: &Ledger,
        kp: &Keypair,
        nonce: u64,
        time: u32,
        covers: Vec<Hash>,
        proof: Vec<u8>,
        layout: AggregateLayout,
    ) -> Transaction {
        let aggregator = kp.public_key().address();
        let r = [9; 8];
        // The amount the ledger pays on `l` — what an honest aggregator seals and signs (0 when
        // the covers are not coverable: a test of a refusal earlier than the payment's).
        let payout_total = l.payout_total_for(&covers).unwrap_or(0);
        let signing_hash = match layout {
            AggregateLayout::Flat => aggregate_signing_hash,
            AggregateLayout::Tree => aggregate_tree_signing_hash,
        };
        let signature = kp.sign(
            signing_hash(7, nonce, time, &r, &covers, &Hash::digest(&proof), &envelope_digest(&env()), payout_total).as_bytes(),
        );
        Transaction {
            chain_id: 7,
            bundle: None,
            action: Action::Aggregate {
                covers,
                proof,
                aggregator,
                nonce,
                time,
                r,
                envelope: env(),
                signature,
                payout_total,
                layout,
            },
        }
    }

    /// The covered-bundle records the node would assemble for an honest aggregate: the
    /// registered shape, the registered guest's `hc` at `HC0..7`, and a distinct `OUT0..7` run
    /// per bundle (so the stub's return is checkable).
    fn covered_records(shape: &DeclaredShape, tags: &[u8]) -> Vec<CoveredBundle> {
        let hc_words = word8_from_bytes(guest_hc().as_bytes()).unwrap();
        tags.iter()
            .map(|&t| {
                let mut public_values = [0u64; crate::types::pv::NUM];
                public_values[pv::TIER] = shape.tier as u64;
                for k in 0..8 {
                    public_values[pv::OUT0 + k] = t as u64 * 100 + k as u64;
                    public_values[pv::HC0 + k] = hc_words[k] as u64;
                }
                CoveredBundle { public_values, shape: *shape }
            })
            .collect()
    }

    fn covers(n: usize) -> Vec<Hash> {
        (0..n).map(|i| Hash::digest(&[i as u8 + 40])).collect()
    }

    fn setup() -> (Ledger, Keypair) {
        let mut l = gated();
        let (kp, _) = keys();
        register(&mut l, &kp);
        // The synthetic covers in the ledger's coverable set (H1's block rule), excess-free.
        let p = proposer(&l);
        for c in covers(16) {
            l.bucket_excess(c, 0, p, u64::MAX);
        }
        (l, kp)
    }

    /// Audit v3, AGG-6: the genesis pins an aggregate-program digest, and until now nothing ever
    /// compared it with the program the running build emits — `verify_aggregate` verifies against
    /// whatever `aggregate_program` produces here and now, so the pin decided nothing. A build
    /// whose rVM drifted (or one carrying AGG-2's program change against a chain cut before it)
    /// would have gone on accepting aggregates until two nodes disagreed about a block.
    #[test]
    fn an_aggregate_program_the_genesis_did_not_pin_is_refused() {
        let (mut l, kp) = setup();
        // The chain pins a digest that is not this executor's.
        let mut cfg = l.aggregation().expect("an aggregating chain").clone();
        cfg.admitted_shapes[0].aggregate_program_digest = [0xdeadbeef; 4];
        l.set_aggregation(Some(cfg));

        let tx = aggregate_tx(&l, &kp, 0, 100, covers(2), b"ok".to_vec());
        let covered = covered_records(&shape(), &[1, 2]);
        match l.validate_aggregate(&tx, &covered, &StubExecutor) {
            Err(TxError::Aggregation(AggregationError::AggregateProgramMismatch { pinned, built })) => {
                assert_eq!(pinned, [0xdeadbeef; 4]);
                assert_eq!(built, StubExecutor.aggregate_program_digest(&shape()).unwrap());
            }
            other => panic!("a pin this build cannot produce must be refused, got {other:?}"),
        }
        // The check is cheap and comes before the rVM verify: the same chain with the pin the
        // build does produce validates as before.
        let mut cfg = l.aggregation().expect("an aggregating chain").clone();
        cfg.admitted_shapes[0].aggregate_program_digest = StubExecutor.aggregate_program_digest(&shape()).unwrap();
        l.set_aggregation(Some(cfg));
        assert!(l.validate_aggregate(&tx, &covered, &StubExecutor).is_ok());
    }

    /// Audit v3, AGG-2: the aggregate proof binds `(chain, aggregator, nonce)`. Aggregator A's
    /// valid aggregate, re-signed by registered aggregator B at B's own nonce with the same proof
    /// bytes, is refused at the proof step — before the fix the proof said nothing about who made
    /// it, and B was paid for A's work.
    #[test]
    fn a_resigned_aggregate_is_refused() {
        // Both registered, B's registration anchored at the genesis root (the root after A's is
        // not yet a known anchor): `setup`, with B's registration ahead of the covers.
        let mut l = gated();
        let genesis_root = l.root();
        let (a, b) = keys();
        register(&mut l, &a);
        let payout = payout_addr();
        let registration = AggregatorRegistration {
            public_key: b.public_key().clone(),
            payout: payout.clone(),
            signature: b.sign(aggregator_register_message(7, &payout).as_bytes()),
        };
        let mut bb = bundle(&l, [[5; 8], [6; 8]], [[7; 8], [8; 8]], gas::BUNDLE_BASE, cfg().bond);
        bb.anchor = genesis_root;
        let d = StubExecutor.bundle_digest(&bb.digest_input());
        bb.proof = StubExecutor::make_bundle_proof(&HC, &d, &[0; 8]);
        let reg = StubExecutor::bound(Transaction::shielded(7, bb, Action::RegisterAggregator { registration }));
        l.apply_tx(&reg, &proposer(&l), &StubExecutor).unwrap();
        let p = proposer(&l);
        for c in covers(4) {
            l.bucket_excess(c, 0, p, u64::MAX);
        }

        let proof = StubExecutor::make_aggregate_proof(&aggregate_binding(7, &a.public_key().address(), 0));
        let covered = covered_records(&shape(), &[1, 2]);
        let honest = aggregate_tx(&l, &a, 0, 100, covers(2), proof.clone());
        assert!(l.validate_aggregate(&honest, &covered, &StubExecutor).is_ok(), "A's own aggregate validates");

        let resigned = aggregate_tx(&l, &b, 0, 100, covers(2), proof);
        match l.validate_aggregate(&resigned, &covered, &StubExecutor) {
            Err(TxError::InvalidAggregateProof(_)) => {}
            other => panic!("A's proof re-signed by B must be refused, got {other:?}"),
        }
    }

    /// V-INTERFACE-2 (recursion-VM review, dormant): the aggregator's signature covered the
    /// chain, nonce, time, `r`, covers and proof hash — not the payout note's envelope. A relayer
    /// holding the aggregate could swap the envelope for one that opens to nobody, and the
    /// aggregator's payout note would land in the tree unfindable by its own wallet. The signing
    /// hash (domain `rand-aggregate-2`) now carries the envelope's digest, so the swap is a bad
    /// signature.
    #[test]
    fn a_swapped_payout_envelope_breaks_the_aggregators_signature() {
        let (l, kp) = setup();
        let covered = covered_records(&shape(), &[1, 2]);
        let honest = aggregate_tx(&l, &kp, 0, 100, covers(2), b"ok".to_vec());
        assert!(l.validate_aggregate(&honest, &covered, &StubExecutor).is_ok());
        let mut swapped = honest.clone();
        let Action::Aggregate { envelope, .. } = &mut swapped.action else { unreachable!() };
        envelope.body = vec![5; 16];
        match l.validate_aggregate(&swapped, &covered, &StubExecutor) {
            Err(TxError::Aggregation(AggregationError::BadSignature)) => {}
            other => panic!("a swapped payout envelope must break the signature, got {other:?}"),
        }
    }

    /// The interface review's INTERFACE-5 (and the rescan's ZKQ-2): step 7b rebuilds the
    /// aggregate program to compare its digest with the genesis pin — seconds of DSL emission —
    /// and it ran before the AGG-3 tier gate, which lived inside step 8's `verify_aggregate`. So
    /// an aggregate at a tier the chain never admits bought the program build first. The header
    /// gate (`check_aggregate_header`: decode, canonical, tier) now runs before step 7b.
    #[test]
    fn a_proof_the_header_gate_refuses_never_reaches_the_program_digest() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        /// The stub, with a header gate that refuses and a count of step 7b's calls.
        struct HeaderRefusing(AtomicUsize);
        impl ConfidentialExecutor for HeaderRefusing {
            fn auth_header(&self, proof: &[u8]) -> Result<(crate::confidential::AuthShape, crate::notes::Word8, Option<u64>), crate::confidential::ConfidentialError> {
                StubExecutor.auth_header(proof)
            }
            fn warm_auth_multisig(&self) {}
            fn auth_multisig_key_ready(&self) -> bool {
                true
            }
            fn install_msauth_vk(&self, blob: &[u8]) -> Result<(), String> {
                StubExecutor.install_msauth_vk(blob)
            }
            fn enable_auth_multisig(&self) {
                StubExecutor.enable_auth_multisig()
            }
            fn build_msauth_key(&self) -> Result<(), String> {
                StubExecutor.build_msauth_key()
            }
            fn check_program(&self, base_pc: u32, words: &[u32]) -> Result<Vec<u8>, ConfidentialError> {
                StubExecutor.check_program(base_pc, words)
            }
            fn verify_call(&self, program: &crate::program::ProgramRecord, proof: &[u8]) -> Result<crate::program::CallOutcome, ConfidentialError> {
                StubExecutor.verify_call(program, proof)
            }
            fn public_digest(&self, words: &[u32]) -> Word8 {
                StubExecutor.public_digest(words)
            }
            fn node_hash(&self, left: &Word8, right: &Word8) -> Word8 {
                StubExecutor.node_hash(left, right)
            }
            fn hash_domain(&self, domain: u32, msg: &[u32]) -> Word8 {
                StubExecutor.hash_domain(domain, msg)
            }
            fn note_commitment(&self, pk: &Word8, from: &Word8, amount: u64, asset: u32, time: u32, r: &Word8) -> Word8 {
                StubExecutor.note_commitment(pk, from, amount, asset, time, r)
            }
            fn bundle_digest(&self, input: &crate::notes::BundleDigestInput) -> Word8 {
                StubExecutor.bundle_digest(input)
            }
            fn bundle_digest_v3(&self, input: &crate::notes::BundleDigestInput) -> Word8 {
                StubExecutor.bundle_digest_v3(input)
            }
            fn bundle_proof_digest(&self, hc_bundle: &Word8, proof: &[u8]) -> Result<Word8, ConfidentialError> {
                StubExecutor.bundle_proof_digest(hc_bundle, proof)
            }
            fn auth_proof_digest(&self, proof: &[u8]) -> Result<Word8, ConfidentialError> {
                StubExecutor.auth_proof_digest(proof)
            }
            fn verify_auth(&self, hc_auth: &Word8, proof: &[u8], binding: &[u32; 8]) -> Result<Word8, ConfidentialError> {
                StubExecutor.verify_auth(hc_auth, proof, binding)
            }
            fn bundle_gas_limit(&self, proof: &[u8]) -> Result<Option<u64>, ConfidentialError> {
                StubExecutor.bundle_gas_limit(proof)
            }
            fn auth_gas_limit(&self, proof: &[u8]) -> Result<Option<u64>, ConfidentialError> {
                StubExecutor.auth_gas_limit(proof)
            }
            fn verify_bundle(&self, hc: &Word8, proof: &[u8], binding: &[u32; crate::types::TX_BINDING_WORDS]) -> Result<(), ConfidentialError> {
                StubExecutor.verify_bundle(hc, proof, binding)
            }
            fn aggregate_program_digest(&self, shape: &DeclaredShape) -> Result<[u64; 4], ConfidentialError> {
                self.0.fetch_add(1, Ordering::SeqCst);
                StubExecutor.aggregate_program_digest(shape)
            }
            fn check_aggregate_header(&self, _proof: &[u8]) -> Result<(), ConfidentialError> {
                Err(ConfidentialError::InvalidAggregateProof("aggregate proof at tier 25".into()))
            }
            fn verify_aggregate(
                &self,
                shape: &DeclaredShape,
                covered: &[CoveredBundle],
                proof: &[u8],
                binding: &[u32; 8],
            ) -> Result<Vec<[u32; 8]>, ConfidentialError> {
                StubExecutor.verify_aggregate(shape, covered, proof, binding)
            }
        }
        let (l, kp) = setup();
        let ex = HeaderRefusing(AtomicUsize::new(0));
        let tx = aggregate_tx(&l, &kp, 0, 100, covers(2), b"ok".to_vec());
        match l.validate_aggregate(&tx, &covered_records(&shape(), &[1, 2]), &ex) {
            Err(TxError::InvalidAggregateProof(ConfidentialError::InvalidAggregateProof(m))) => assert!(m.contains("tier"), "{m}"),
            other => panic!("the header gate must refuse, got {other:?}"),
        }
        assert_eq!(ex.0.load(Ordering::SeqCst), 0, "step 7b's program build never ran");
    }

    /// The interface review's INTERFACE-1: a retry is not equivocation. The register nonce moves
    /// only when an aggregate *commits* (`apply_aggregate`), so an aggregator that loses the
    /// selection race to a rival — or is refused, or censored — must re-sign the very same nonce
    /// over new content the next time round (the `--watch` daemon draws a fresh `r` and `time`
    /// every pass). Both headers are public the moment they are gossiped, and before the fix any
    /// keyless third party could pair them into a `SlashAggregator` and burn the honest
    /// aggregator's whole bond. The slash is refused outright now, as a validity rule.
    #[test]
    fn a_retry_at_the_same_nonce_is_not_slashable() {
        let mut l = gated();
        let genesis_root = l.root();
        let (v, rival) = keys();
        register(&mut l, &v);
        // The rival's registration, anchored at the genesis root (`a_resigned_aggregate_is_refused`'s
        // construction: the root after V's registration is not yet a known anchor).
        let payout = payout_addr();
        let registration = AggregatorRegistration {
            public_key: rival.public_key().clone(),
            payout: payout.clone(),
            signature: rival.sign(aggregator_register_message(7, &payout).as_bytes()),
        };
        let mut rb = bundle(&l, [[5; 8], [6; 8]], [[7; 8], [8; 8]], gas::BUNDLE_BASE, cfg().bond);
        rb.anchor = genesis_root;
        let d = StubExecutor.bundle_digest(&rb.digest_input());
        rb.proof = StubExecutor::make_bundle_proof(&HC, &d, &[0; 8]);
        let reg = StubExecutor::bound(Transaction::shielded(7, rb, Action::RegisterAggregator { registration }));
        l.apply_tx(&reg, &proposer(&l), &StubExecutor).unwrap();
        let p = proposer(&l);
        for c in covers(4) {
            l.bucket_excess(c, 0, p, u64::MAX);
        }
        let v_addr = v.public_key().address();
        let bonds_before = l.supply().aggregator_bonds;

        // V signs nonce 0 over cover c0 — and loses: the rival's aggregate over c0 commits first.
        let v_proof = StubExecutor::make_aggregate_proof(&aggregate_binding(7, &v_addr, 0));
        let first = aggregate_tx(&l, &v, 0, 100, vec![covers(1)[0]], v_proof.clone());
        let rival_proof = StubExecutor::make_aggregate_proof(&aggregate_binding(7, &rival.public_key().address(), 0));
        let rivals = aggregate_tx(&l, &rival, 0, 100, vec![covers(1)[0]], rival_proof);
        l.apply_aggregate(&rivals, &covered_records(&shape(), &[1]), &StubExecutor).unwrap();
        assert_eq!(l.aggregators()[&v_addr].nonce, 0, "V's nonce did not move: nothing of V's committed");

        // V's retry: the same nonce, new content — and it is a valid aggregate.
        let retry = aggregate_tx(&l, &v, 0, 99, vec![covers(2)[1]], v_proof);
        l.validate_aggregate(&retry, &covered_records(&shape(), &[2]), &StubExecutor)
            .expect("the retry at the uncommitted nonce is valid");

        // A keyless third party pairs the two public headers.
        let header = |tx: &Transaction| {
            let Action::Aggregate { covers, proof, aggregator, nonce, time, r, signature, .. } = &tx.action else {
                unreachable!()
            };
            Box::new(crate::types::SignedAggregateHeader {
                aggregator: *aggregator,
                nonce: *nonce,
                time: *time,
                r: *r,
                covers: covers.clone(),
                proof_hash: Hash::digest(proof),
                signature: signature.clone(),
            })
        };
        let slash = Transaction {
            chain_id: 7,
            bundle: None,
            action: Action::SlashAggregator { a: header(&first), b: header(&retry) },
        };
        match l.apply_tx(&slash, &p, &StubExecutor) {
            Err(TxError::Aggregation(AggregationError::SlashingRetired)) => {}
            other => panic!("a retry must never be slashable, got {other:?}"),
        }
        assert_eq!(l.aggregators()[&v_addr].bond, cfg().bond, "V's bond is untouched");
        assert_eq!(l.supply().aggregator_bonds, bonds_before, "no bond left the register");
        assert_eq!(l.supply().slashed, 0, "nothing was slashed");
    }

    /// The happy path, end to end through the covered-carrying entry: steps 1–8 pass, the
    /// validated record carries the payout commitment and the covered bundles' `OUT0..7`, and
    /// apply moves the register nonce and nothing else (payment is Task 5's).
    #[test]
    fn a_valid_aggregate_validates_and_applies() {
        let (mut l, kp) = setup();
        let tx = aggregate_tx(&l, &kp, 0, 100, covers(2), b"ok".to_vec());
        let covered = covered_records(&shape(), &[1, 2]);
        let v = l.validate_aggregate(&tx, &covered, &StubExecutor).expect("a well-formed aggregate validates");
        // The payout note: subsidy(0) = subsidy_base at a chain that has sealed nothing, to the
        // entry's payout address, stamped with the action's own time and blinding (spec §5.4).
        let want_cm = StubExecutor.note_commitment(&payout_addr().pk, &[0; 8], cfg().subsidy_base, 0, 100, &[9; 8]);
        assert_eq!(v.payout_cm, want_cm);
        assert_eq!(
            l.derived_commitment(&tx.action, &StubExecutor),
            Some(want_cm),
            "the mempool claims exactly the note admission derives"
        );
        assert_eq!(v.covered, covered);
        let want_outs: Vec<[u32; 8]> = (1..=2u8)
            .map(|t| std::array::from_fn(|k| (t as u32) * 100 + k as u32))
            .collect();
        assert_eq!(v.outs, want_outs);
        l.apply_aggregate(&tx, &covered, &StubExecutor).unwrap();
        assert_eq!(l.aggregators()[&kp.public_key().address()].nonce, 1);
        // And the same transaction can never apply again.
        match l.apply_aggregate(&tx, &covered, &StubExecutor) {
            Err(TxError::Aggregation(AggregationError::BadNonce { expected: 1, actual: 0 })) => {}
            other => panic!("a replayed aggregate must fail the nonce check, got {other:?}"),
        }
    }

    /// The absolute gate (spec §9): a chain without the section refuses the covered-carrying
    /// path by name too.
    #[test]
    fn an_ungated_chain_refuses_the_covered_carrying_path_by_name() {
        let (a, b) = keys();
        let register: BTreeMap<Address, ValidatorEntry> = [entry(&a, 10), entry(&b, 10)].into_iter().collect();
        let mut l = Ledger::new(7, HC, register, &StubExecutor);
        l.set_faucet(true);
        l.set_confidential(true);
        l.set_height(100);
        let (kp, _) = keys();
        let tx = aggregate_tx(&l, &kp, 0, 100, covers(1), b"ok".to_vec());
        assert_eq!(
            l.validate_aggregate(&tx, &covered_records(&shape(), &[1]), &StubExecutor),
            Err(NOT_AGGREGATION)
        );
        assert_eq!(l.preflight_aggregate(&tx), Err(NOT_AGGREGATION));
    }

    /// Step 1, the wire caps: the proof cap, the envelope cap, and the composite
    /// `MAX_AGGREGATE_BYTES` — each refused before any register work, and the first two exactly
    /// where `validate_inner` puts every action's caps.
    #[test]
    fn step_1_refuses_the_oversized_before_any_state_work() {
        let (l, kp) = setup();
        let big_proof = aggregate_tx(&l, &kp, 0, 100, covers(1), vec![0; gas::MAX_PROOF_BYTES + 1]);
        assert_eq!(l.preflight_aggregate(&big_proof), Err(TxError::ProofTooLarge));
        assert_eq!(l.validate(&big_proof, &StubExecutor), Err(TxError::ProofTooLarge), "validate_inner's step 1 shares the cap");
        let mut big_env = aggregate_tx(&l, &kp, 0, 100, covers(1), b"ok".to_vec());
        if let Action::Aggregate { envelope, .. } = &mut big_env.action {
            envelope.body = vec![0; crate::notes::MAX_ENVELOPE_BYTES + 1];
        }
        assert_eq!(l.preflight_aggregate(&big_env), Err(TxError::EnvelopeTooLarge));
        // The composite cap is over the whole transaction's encoding — a giant cover list is
        // the cheapest way over it without tripping a per-field cap.
        let giant = aggregate_tx(&l, &kp, 0, 100, vec![Hash::ZERO; gas::MAX_AGGREGATE_BYTES / 32], b"ok".to_vec());
        match l.preflight_aggregate(&giant) {
            Err(TxError::AggregateTooLarge { .. }) => {}
            other => panic!("expected the composite cap, got {other:?}"),
        }
        // And the wrong chain id is step 1's other half, refused before the aggregator is consulted.
        let mut wrong_chain = aggregate_tx(&l, &kp, 0, 100, covers(1), b"ok".to_vec());
        wrong_chain.chain_id = 99;
        match l.preflight_aggregate(&wrong_chain) {
            Err(TxError::WrongChain { expected: 7, actual: 99 }) => {}
            other => panic!("expected WrongChain, got {other:?}"),
        }
    }

    /// Spec 2026-09-26 §2.4: under a genesis `envelope_bytes` the aggregate's payout envelope is
    /// held to the exact length at both entries — the pre-screen and the covered-carrying one.
    #[test]
    fn under_envelope_bytes_the_payout_envelope_is_exact() {
        use crate::notes::MEMO_ENVELOPE_BYTES as W;
        let (mut l, kp) = setup();
        l.set_envelope_bytes(Some(W));
        let sized = |len: usize| {
            let mut t = aggregate_tx(&l, &kp, 0, 100, covers(1), b"ok".to_vec());
            if let Action::Aggregate { envelope, .. } = &mut t.action {
                *envelope = crate::notes::Envelope { kem_ct: vec![], to_receiver: vec![], to_sender: vec![], body: vec![0; len] };
            }
            t
        };
        let want = Err(TxError::EnvelopeSize { expected: W, got: W - 1 });
        assert_eq!(l.preflight_aggregate(&sized(W - 1)), want);
        assert_eq!(l.validate_aggregate(&sized(W - 1), &covered_records(&shape(), &[1]), &StubExecutor).map(|_| ()), want);
        assert!(!matches!(l.preflight_aggregate(&sized(W)), Err(TxError::EnvelopeSize { .. })));
    }

    /// The call limits (spec §4): an aggregate's proof cap is the ledger's `max_proof_bytes`, in
    /// all three places it is checked, and the composite wire cap grows with it — so a proof the
    /// raised cap admits is not refused by the composite one instead.
    #[test]
    fn the_aggregate_proof_cap_is_the_ledgers_max_proof_bytes() {
        let (l, kp) = setup();
        let (mut raised, _) = setup();
        raised.set_max_proof_bytes(8 << 20);
        raised.set_max_block_bytes(17 << 20);
        assert_eq!(l.max_aggregate_bytes(), gas::MAX_AGGREGATE_BYTES, "the default is today's cap");
        assert_eq!(raised.max_aggregate_bytes(), gas::MAX_AGGREGATE_BYTES + (6 << 20));
        let over = aggregate_tx(&l, &kp, 0, 100, covers(1), vec![0; gas::MAX_PROOF_BYTES + 1]);
        let covered = covered_records(&shape(), &[1]);
        assert_eq!(l.preflight_aggregate(&over), Err(TxError::ProofTooLarge));
        assert_eq!(l.validate(&over, &StubExecutor), Err(TxError::ProofTooLarge));
        assert!(matches!(l.validate_aggregate(&over, &covered, &StubExecutor), Err(TxError::ProofTooLarge)));
        let not_size = |r: Result<(), TxError>| {
            !matches!(r, Err(TxError::ProofTooLarge | TxError::AggregateTooLarge { .. } | TxError::TransactionTooLarge { .. }))
        };
        assert_eq!(raised.preflight_aggregate(&over), Ok(()), "the byte-level pre-screen passes");
        assert!(not_size(raised.validate(&over, &StubExecutor)));
        assert!(not_size(raised.validate_aggregate(&over, &covered, &StubExecutor).map(|_| ())));
        let at = aggregate_tx(&l, &kp, 0, 100, covers(1), vec![0; 8 << 20]);
        assert_eq!(raised.preflight_aggregate(&at), Ok(()));
        let past = aggregate_tx(&l, &kp, 0, 100, covers(1), vec![0; (8 << 20) + 1]);
        assert_eq!(raised.preflight_aggregate(&past), Err(TxError::ProofTooLarge));
    }

    /// Step 2: the aggregator must be registered, not unbonding, at the action's nonce, and the
    /// signature must be over the action's signing hash — in that order.
    #[test]
    fn step_2_refuses_the_unknown_unbonding_stale_and_forged() {
        let (mut l, kp) = setup();
        let covered = covered_records(&shape(), &[1]);
        // Unknown: never registered.
        let (_, stranger) = keys();
        let tx = aggregate_tx(&l, &stranger, 0, 100, covers(1), b"ok".to_vec());
        match l.validate_aggregate(&tx, &covered, &StubExecutor) {
            Err(TxError::Aggregation(AggregationError::UnknownAggregator(a))) => {
                assert_eq!(a, stranger.public_key().address())
            }
            other => panic!("expected UnknownAggregator, got {other:?}"),
        }
        // Bad nonce.
        let tx = aggregate_tx(&l, &kp, 7, 100, covers(1), b"ok".to_vec());
        match l.validate_aggregate(&tx, &covered, &StubExecutor) {
            Err(TxError::Aggregation(AggregationError::BadNonce { expected: 0, actual: 7 })) => {}
            other => panic!("expected BadNonce, got {other:?}"),
        }
        // A signature over something else.
        let mut tx = aggregate_tx(&l, &kp, 0, 100, covers(1), b"ok".to_vec());
        if let Action::Aggregate { signature, .. } = &mut tx.action {
            *signature = kp.sign(b"not the signing hash");
        }
        assert_eq!(
            l.validate_aggregate(&tx, &covered, &StubExecutor),
            Err(TxError::Aggregation(AggregationError::BadSignature))
        );
        // Unbonding: the register entry is mid-exit and cannot submit.
        let aggregator = kp.public_key().address();
        let unbond = Transaction {
            chain_id: 7,
            bundle: None,
            action: Action::UnbondAggregator {
                aggregator,
                nonce: 0,
                signature: kp.sign(
                    crate::types::actions::aggregator_unbond_message(7, &aggregator, 0).as_bytes()
                ),
            },
        };
        l.apply_tx(&unbond, &proposer(&l), &StubExecutor).unwrap();
        let tx = aggregate_tx(&l, &kp, 1, 100, covers(1), b"ok".to_vec());
        match l.validate_aggregate(&tx, &covered, &StubExecutor) {
            Err(TxError::Aggregation(AggregationError::Unbonding(a))) => assert_eq!(a, aggregator),
            other => panic!("expected Unbonding, got {other:?}"),
        }
    }

    /// Step 3: the payout note's `time` is held to the ledger's ordinary window.
    #[test]
    fn step_3_refuses_a_time_outside_the_window() {
        let (l, kp) = setup();
        // A future time: at height 100 every past time is inside the 256-block window.
        let tx = aggregate_tx(&l, &kp, 0, 101, covers(1), b"ok".to_vec());
        match l.validate_aggregate(&tx, &covered_records(&shape(), &[1]), &StubExecutor) {
            Err(TxError::TimeOutOfWindow { time: 101, height: 100, window: 256 }) => {}
            other => panic!("expected TimeOutOfWindow, got {other:?}"),
        }
    }

    /// Step 4's ledger half: `1 ≤ covers ≤ max_covers`, no duplicates, and the node's covered
    /// records must match the cover set one for one.
    #[test]
    fn step_4_refuses_the_empty_the_too_many_the_duplicated_and_the_mismatched() {
        let (l, kp) = setup();
        let tx = aggregate_tx(&l, &kp, 0, 100, vec![], b"ok".to_vec());
        assert_eq!(
            l.validate_aggregate(&tx, &[], &StubExecutor),
            Err(TxError::Aggregation(AggregationError::EmptyCoverSet))
        );
        let tx = aggregate_tx(&l, &kp, 0, 100, covers(4), b"ok".to_vec());
        match l.validate_aggregate(&tx, &covered_records(&shape(), &[1, 2, 3, 4]), &StubExecutor) {
            Err(TxError::Aggregation(AggregationError::TooManyCovers { got: 4, max: 3 })) => {}
            other => panic!("expected TooManyCovers, got {other:?}"),
        }
        let dup = Hash::digest(b"one cover twice");
        let tx = aggregate_tx(&l, &kp, 0, 100, vec![dup, Hash::digest(b"other"), dup], b"ok".to_vec());
        assert_eq!(
            l.validate_aggregate(&tx, &covered_records(&shape(), &[1, 2, 3]), &StubExecutor),
            Err(TxError::Aggregation(AggregationError::DuplicateCover(dup)))
        );
        let tx = aggregate_tx(&l, &kp, 0, 100, covers(2), b"ok".to_vec());
        match l.validate_aggregate(&tx, &covered_records(&shape(), &[1]), &StubExecutor) {
            Err(TxError::Aggregation(AggregationError::CoverAssemblyMismatch { covers: 2, covered: 1 })) => {}
            other => panic!("expected CoverAssemblyMismatch, got {other:?}"),
        }
    }

    /// Step 5: the payout note's commitment must be new — derived exactly as a `Withdraw`'s and
    /// refused when the tree already holds it.
    #[test]
    fn step_5_refuses_a_payout_commitment_the_tree_already_holds() {
        let (mut l, kp) = setup();
        let tx = aggregate_tx(&l, &kp, 0, 100, covers(1), b"ok".to_vec());
        let cm = l.derived_commitment(&tx.action, &StubExecutor).expect("a registered aggregator's note derives");
        l.append_deposit(cm, env(), &StubExecutor).unwrap();
        assert_eq!(
            l.validate_aggregate(&tx, &covered_records(&shape(), &[1]), &StubExecutor),
            Err(TxError::CommitmentExists(cm))
        );
    }

    /// Step 6: every covered bundle's declared shape must equal a registered shape — the first
    /// bundle's sets the set's, and a later bundle differing from it names the field.
    #[test]
    fn step_6_refuses_the_unregistered_and_the_mixed_shape() {
        let (l, kp) = setup();
        let tx = aggregate_tx(&l, &kp, 0, 100, covers(2), b"ok".to_vec());
        // covered[0] is not a registered shape at all.
        let mut foreign = shape();
        foreign.mem_log_height += 1;
        let mut bad = covered_records(&shape(), &[1, 2]);
        for c in &mut bad {
            c.shape = foreign;
        }
        match l.validate_aggregate(&tx, &bad, &StubExecutor) {
            Err(TxError::Aggregation(AggregationError::UnregisteredShape(cover))) => {
                assert_eq!(cover, tx_covers(&tx)[0])
            }
            other => panic!("expected UnregisteredShape, got {other:?}"),
        }
        // covered[1] differs from covered[0] in one field — named in the error.
        let mut mixed = covered_records(&shape(), &[1, 2]);
        mixed[1].shape.input_log_height += 1;
        match l.validate_aggregate(&tx, &mixed, &StubExecutor) {
            Err(TxError::Aggregation(AggregationError::CoveredShapeMismatch {
                cover,
                field: "input_log_height",
                expected,
                actual,
            })) => {
                assert_eq!(cover, tx_covers(&tx)[1]);
                assert_eq!((expected, actual), (shape().input_log_height, shape().input_log_height + 1));
            }
            other => panic!("expected CoveredShapeMismatch, got {other:?}"),
        }
    }

    fn tx_covers(tx: &Transaction) -> Vec<Hash> {
        match &tx.action {
            Action::Aggregate { covers, .. } => covers.clone(),
            _ => panic!("not an aggregate"),
        }
    }

    /// Step 7's chain-side half: a covered bundle whose `HC0..7` is not the registered guest's
    /// `hc` is a proof of something else — the digest compare cannot catch it (a prover would
    /// commit those very words), so the ledger pins it itself.
    #[test]
    fn step_7_refuses_a_proof_of_another_guest() {
        let (l, kp) = setup();
        let tx = aggregate_tx(&l, &kp, 0, 100, covers(2), b"ok".to_vec());
        let mut bad = covered_records(&shape(), &[1, 2]);
        bad[1].public_values[pv::HC0] += 1;
        assert_eq!(
            l.validate_aggregate(&tx, &bad, &StubExecutor),
            Err(TxError::Aggregation(AggregationError::CoveredGuestMismatch(tx_covers(&tx)[1])))
        );
    }

    /// Step 8: the proof itself — the one expensive step, last, through the executor.
    #[test]
    fn step_8_refuses_the_proof_the_executor_refuses() {
        let (l, kp) = setup();
        let tx = aggregate_tx(&l, &kp, 0, 100, covers(1), b"reject".to_vec());
        match l.validate_aggregate(&tx, &covered_records(&shape(), &[1]), &StubExecutor) {
            Err(TxError::InvalidAggregateProof(ConfidentialError::InvalidAggregateProof(_))) => {}
            other => panic!("expected InvalidAggregateProof, got {other:?}"),
        }
    }

    /// The ordinary `Ledger::validate` cannot take an aggregate anywhere: its covered bundles
    /// live in node storage, so the action arm names the covered-carrying path instead.
    #[test]
    fn validate_inner_names_the_covered_carrying_path() {
        let (l, kp) = setup();
        let tx = aggregate_tx(&l, &kp, 0, 100, covers(1), b"ok".to_vec());
        assert_eq!(l.validate(&tx, &StubExecutor), Err(TxError::AggregateNeedsCovered));
    }

    /// BIND-1 (audit v6; dormant — aggregation is on no chain): under genesis `binding_domain: 1`
    /// the aggregator's four signed messages and the aggregate binding the proof commits to carry
    /// the genesis hash. Two ledgers, one chain id, one register: a registration, an unbond, a
    /// withdraw and an aggregate signed for genesis A are refused on B, and A's proof under a
    /// signature made for B is refused at the proof step — its binding is A's.
    #[test]
    fn under_binding_domain_the_aggregator_messages_and_the_aggregate_binding_bind_the_genesis() {
        use crate::types::BindingDomain;
        let genesis_root = gated().root();
        let (base, kp) = setup();
        let on = |g: u8| {
            let mut l = base.clone();
            l.set_binding_domain(BindingDomain::Genesis(Hash([g; 32])));
            l
        };
        let (la, lb) = (on(0xa), on(0xb));
        let (da, db, v1) = (*la.binding_domain(), *lb.binding_domain(), BindingDomain::ChainId);
        let bad = |r: Result<(), TxError>| r == Err(TxError::Aggregation(AggregationError::BadSignature));
        let aggregator = kp.public_key().address();

        // Register: a second aggregator, its fee bundle anchored at the genesis root.
        let (_, newcomer) = keys();
        let register = |l: &Ledger, d: &BindingDomain| {
            let payout = payout_addr();
            let message = d.aggregator_register_message(7, &newcomer.public_key().address(), &payout);
            let registration = AggregatorRegistration { public_key: newcomer.public_key().clone(), payout, signature: newcomer.sign(message.as_bytes()) };
            let mut b = bundle(l, [[5; 8], [6; 8]], [[7; 8], [8; 8]], gas::BUNDLE_BASE, cfg().bond);
            b.anchor = genesis_root;
            b.proof = StubExecutor::make_bundle_proof(&HC, &StubExecutor.bundle_digest(&b.digest_input()), &[0; 8]);
            StubExecutor::bound_in(Transaction::shielded(7, b, Action::RegisterAggregator { registration }), l.binding_domain())
        };
        assert_eq!(base.validate(&register(&base, &v1), &StubExecutor), Ok(()), "today");
        assert_eq!(la.validate(&register(&la, &da), &StubExecutor), Ok(()));
        assert!(bad(lb.validate(&register(&lb, &da), &StubExecutor)), "A's registration on B");
        assert!(bad(la.validate(&register(&la, &v1), &StubExecutor)), "a chain-id registration under the flag");

        // Unbond and withdraw, bundle-less.
        let unbond = |d: &BindingDomain| Transaction {
            chain_id: 7,
            bundle: None,
            action: Action::UnbondAggregator { aggregator, nonce: 0, signature: kp.sign(d.aggregator_unbond_message(7, &aggregator, 0).as_bytes()) },
        };
        assert_eq!(base.validate(&unbond(&v1), &StubExecutor), Ok(()), "today");
        assert_eq!(la.validate(&unbond(&da), &StubExecutor), Ok(()));
        assert!(bad(lb.validate(&unbond(&da), &StubExecutor)));
        assert!(bad(la.validate(&unbond(&v1), &StubExecutor)));
        let withdraw = |d: &BindingDomain| Transaction {
            chain_id: 7,
            bundle: None,
            action: Action::WithdrawAggregator {
                aggregator,
                nonce: 0,
                time: 1,
                r: [4; 8],
                envelope: env(),
                signature: kp.sign(d.aggregator_withdraw_message(7, &aggregator, 0, 1, &[4; 8], &env()).as_bytes()),
            },
        };
        // Not unbonding, so the honest withdraw stops one rule after the signature — on both.
        let honest = base.validate(&withdraw(&v1), &StubExecutor);
        assert!(honest.is_err() && !bad(honest.clone()), "{honest:?}");
        assert_eq!(la.validate(&withdraw(&da), &StubExecutor), honest);
        assert!(bad(lb.validate(&withdraw(&da), &StubExecutor)));
        assert!(bad(la.validate(&withdraw(&v1), &StubExecutor)));

        // The aggregate: signed over `signed`'s signing hash, its proof bound to `proved`'s binding.
        let aggregate = |signed: &BindingDomain, proved: &BindingDomain| {
            let proof = StubExecutor::make_aggregate_proof(&proved.aggregate_binding(7, &aggregator, 0));
            let (covers, r) = (covers(2), [9; 8]);
            let payout_total = base.payout_total_for(&covers).unwrap();
            let signature = kp.sign(
                signed.aggregate_signing_hash(7, 0, 100, &r, &covers, &Hash::digest(&proof), &envelope_digest(&env()), payout_total).as_bytes(),
            );
            Transaction {
                chain_id: 7,
                bundle: None,
                action: Action::Aggregate { covers, proof, aggregator, nonce: 0, time: 100, r, envelope: env(), signature, payout_total, layout: crate::types::AggregateLayout::Flat },
            }
        };
        let covered = covered_records(&shape(), &[1, 2]);
        assert!(base.validate_aggregate(&aggregate(&v1, &v1), &covered, &StubExecutor).is_ok(), "today");
        assert!(la.validate_aggregate(&aggregate(&da, &da), &covered, &StubExecutor).is_ok());
        assert!(bad(lb.validate_aggregate(&aggregate(&da, &da), &covered, &StubExecutor).map(|_| ())), "A's aggregate on B");
        assert!(bad(la.validate_aggregate(&aggregate(&v1, &v1), &covered, &StubExecutor).map(|_| ())));
        let lifted = lb.validate_aggregate(&aggregate(&db, &da), &covered, &StubExecutor).map(|_| ());
        assert!(matches!(lifted, Err(TxError::InvalidAggregateProof(_))), "A's proof re-signed for B: {lifted:?}");
    }
    // ── tree aggregation (circuits spec 2026-10-08 §4–§4.1, Task 3a) ─────────────────────────

    /// One level's heights at the test profile (R7: tier 19), differing only in the reduce
    /// table: level 1's step reduces at 2^16 and level 2's — the repeated last entry — at 2^17,
    /// the measured R3 shapes.
    fn level_heights(reduce_log_height: u8) -> RvmHeights {
        RvmHeights { tier: 19, reg_log_height: 20, ram_log_height: 20, poseidon2_log_height: 15, reduce_log_height }
    }

    /// The test profile's tree section: L = 1, depth up to 3, and a two-entry step list, so a
    /// depth-3 root runs on the repeated last entry.
    fn tree_cfg() -> TreeConfig {
        let d = StubExecutor.tree_digests_for_tests();
        TreeConfig {
            shape: shape(),
            leaf_size: 1,
            max_depth: 3,
            leaf: level_heights(15),
            vk_leaf: d.vk_leaf,
            steps: vec![
                TreeStepPin { heights: level_heights(16), program_digest: d.steps[0].0, key: d.steps[0].1 },
                TreeStepPin { heights: level_heights(17), program_digest: d.steps[1].0, key: d.steps[1].1 },
            ],
        }
    }

    /// `setup`, on a chain whose cover cap admits sixteen and whose genesis carries [`tree_cfg`].
    fn tree_setup() -> (Ledger, Keypair) {
        let (mut l, kp) = setup();
        let mut cfg = l.aggregation().expect("gated").clone();
        cfg.max_covers = 16;
        l.set_aggregation(Some(cfg));
        l.set_aggregation_tree(Some(tree_cfg()));
        (l, kp)
    }

    /// A tree aggregate over the first `n` covers, its stub root declaring `tier` and `depth`,
    /// made under `l`'s own binding for the aggregator at nonce 0.
    fn tree_tx(l: &Ledger, kp: &Keypair, n: usize, tier: u8, depth: u8) -> Transaction {
        let binding = l.binding_domain().aggregate_binding(7, &kp.public_key().address(), 0);
        aggregate_tx_at(l, kp, 0, 100, covers(n), StubExecutor::make_tree_proof(tier, depth, &binding), AggregateLayout::Tree)
    }

    fn tags(n: usize) -> Vec<u8> {
        (1..=n as u8).collect()
    }

    /// Validate `tree_tx(n, tier, depth)` against the honest covered records.
    fn tree_at(l: &Ledger, kp: &Keypair, n: usize, tier: u8, depth: u8, ex: &dyn ConfidentialExecutor) -> Result<ValidatedAggregate, TxError> {
        l.validate_aggregate(&tree_tx(l, kp, n, tier, depth), &covered_records(&shape(), &tags(n)), ex)
    }

    /// The stub, with the tree hooks observable: step 7b's rebuild counted and optionally cut
    /// short (`steps` entries kept), and `verify_tree`'s verdict optionally replaced.
    struct TreeProbe {
        builds: std::sync::atomic::AtomicUsize,
        verifies: std::sync::atomic::AtomicUsize,
        keep_steps: Option<usize>,
        digests_fail: bool,
        verdict: Option<ConfidentialError>,
    }

    impl TreeProbe {
        fn new() -> Self {
            TreeProbe {
                builds: std::sync::atomic::AtomicUsize::new(0),
                verifies: std::sync::atomic::AtomicUsize::new(0),
                keep_steps: None,
                digests_fail: false,
                verdict: None,
            }
        }
        fn builds(&self) -> usize {
            self.builds.load(std::sync::atomic::Ordering::SeqCst)
        }
        fn verifies(&self) -> usize {
            self.verifies.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl ConfidentialExecutor for TreeProbe {
        fn auth_header(&self, proof: &[u8]) -> Result<(crate::confidential::AuthShape, crate::notes::Word8, Option<u64>), crate::confidential::ConfidentialError> {
            StubExecutor.auth_header(proof)
        }
        fn warm_auth_multisig(&self) {}
        fn auth_multisig_key_ready(&self) -> bool {
            true
        }
        fn install_msauth_vk(&self, blob: &[u8]) -> Result<(), String> {
            StubExecutor.install_msauth_vk(blob)
        }
        fn enable_auth_multisig(&self) {
            StubExecutor.enable_auth_multisig()
        }
        fn build_msauth_key(&self) -> Result<(), String> {
            StubExecutor.build_msauth_key()
        }
        fn check_program(&self, base_pc: u32, words: &[u32]) -> Result<Vec<u8>, ConfidentialError> {
            StubExecutor.check_program(base_pc, words)
        }
        fn verify_call(&self, program: &crate::program::ProgramRecord, proof: &[u8]) -> Result<crate::program::CallOutcome, ConfidentialError> {
            StubExecutor.verify_call(program, proof)
        }
        fn public_digest(&self, words: &[u32]) -> Word8 {
            StubExecutor.public_digest(words)
        }
        fn node_hash(&self, left: &Word8, right: &Word8) -> Word8 {
            StubExecutor.node_hash(left, right)
        }
        fn hash_domain(&self, domain: u32, msg: &[u32]) -> Word8 {
            StubExecutor.hash_domain(domain, msg)
        }
        fn note_commitment(&self, pk: &Word8, from: &Word8, amount: u64, asset: u32, time: u32, r: &Word8) -> Word8 {
            StubExecutor.note_commitment(pk, from, amount, asset, time, r)
        }
        fn bundle_digest(&self, input: &crate::notes::BundleDigestInput) -> Word8 {
            StubExecutor.bundle_digest(input)
        }
        fn bundle_digest_v3(&self, input: &crate::notes::BundleDigestInput) -> Word8 {
            StubExecutor.bundle_digest_v3(input)
        }
        fn bundle_proof_digest(&self, hc_bundle: &Word8, proof: &[u8]) -> Result<Word8, ConfidentialError> {
            StubExecutor.bundle_proof_digest(hc_bundle, proof)
        }
        fn auth_proof_digest(&self, proof: &[u8]) -> Result<Word8, ConfidentialError> {
            StubExecutor.auth_proof_digest(proof)
        }
        fn verify_auth(&self, hc_auth: &Word8, proof: &[u8], binding: &[u32; 8]) -> Result<Word8, ConfidentialError> {
            StubExecutor.verify_auth(hc_auth, proof, binding)
        }
        fn bundle_gas_limit(&self, proof: &[u8]) -> Result<Option<u64>, ConfidentialError> {
            StubExecutor.bundle_gas_limit(proof)
        }
        fn auth_gas_limit(&self, proof: &[u8]) -> Result<Option<u64>, ConfidentialError> {
            StubExecutor.auth_gas_limit(proof)
        }
        fn verify_bundle(&self, hc: &Word8, proof: &[u8], binding: &[u32; crate::types::TX_BINDING_WORDS]) -> Result<(), ConfidentialError> {
            StubExecutor.verify_bundle(hc, proof, binding)
        }
        fn aggregate_program_digest(&self, shape: &DeclaredShape) -> Result<[u64; 4], ConfidentialError> {
            StubExecutor.aggregate_program_digest(shape)
        }
        fn verify_aggregate(&self, shape: &DeclaredShape, covered: &[CoveredBundle], proof: &[u8], binding: &[u32; 8]) -> Result<Vec<[u32; 8]>, ConfidentialError> {
            StubExecutor.verify_aggregate(shape, covered, proof, binding)
        }
        fn aggregate_proof_tier(&self, proof: &[u8]) -> Result<u8, ConfidentialError> {
            StubExecutor.aggregate_proof_tier(proof)
        }
        fn tree_digests(&self, tree: &TreeConfig) -> Result<TreeDigests, ConfidentialError> {
            self.builds.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.digests_fail {
                return Err(ConfidentialError::AggregationUnsupported);
            }
            let mut d = StubExecutor.tree_digests(tree)?;
            if let Some(n) = self.keep_steps {
                d.steps.truncate(n);
            }
            Ok(d)
        }
        fn verify_tree(&self, tree: &TreeConfig, covered: &[CoveredBundle], proof: &[u8], binding: &[u32; 8], depth: u32) -> Result<Vec<[u32; 8]>, ConfidentialError> {
            self.verifies.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            match &self.verdict {
                Some(e) => Err(e.clone()),
                None => StubExecutor.verify_tree(tree, covered, proof, binding, depth),
            }
        }
    }

    /// Spec §2's layout rule, each boundary by name and before any executor call: a tree covers
    /// exactly `L·2^d` bundles, `1 ≤ d ≤ max_depth`, on a chain whose `aggregation_tree` names
    /// the covered shape. The flat path beside it is unchanged.
    #[test]
    fn tree_layout_boundaries_are_named() {
        let (l, kp) = tree_setup();
        assert!(tree_cfg().check(l.aggregation().unwrap()).is_ok(), "the fixture is a genesis-valid section");
        assert!(tree_at(&l, &kp, 2, 19, 1, &StubExecutor).is_ok(), "L·2^1");
        assert!(tree_at(&l, &kp, 4, 19, 2, &StubExecutor).is_ok(), "L·2^2");
        assert!(tree_at(&l, &kp, 8, 19, 3, &StubExecutor).is_ok(), "L·2^max_depth, on the repeated last step");
        let probe = TreeProbe::new();
        let r = tree_at(&l, &kp, 16, 19, 4, &probe);
        assert!(matches!(r, Err(TxError::Aggregation(AggregationError::TreeDepth { depth: 4, max: 3 }))), "{r:?}");
        for n in [1usize, 3, 5, 6, 12] {
            let r = tree_at(&l, &kp, n, 19, 1, &probe);
            assert!(
                matches!(r, Err(TxError::Aggregation(AggregationError::TreeLayout { covers, leaf_size: 1 })) if covers == n),
                "{n} covers: {r:?}"
            );
        }
        assert_eq!(probe.builds(), 0, "a layout refusal buys no program build");
        // Flat is today's path, beside a tree section: two covers, a flat proof.
        assert!(l.validate_aggregate(&aggregate_tx(&l, &kp, 0, 100, covers(2), b"ok".to_vec()), &covered_records(&shape(), &[1, 2]), &StubExecutor).is_ok());
        // No section, or a section for another shape: the tree is not admitted.
        let (mut ungated, kp2) = tree_setup();
        ungated.set_aggregation_tree(None);
        assert!(matches!(tree_at(&ungated, &kp2, 2, 19, 1, &StubExecutor), Err(TxError::Aggregation(AggregationError::TreeNotAdmitted))));
        let mut elsewhere = tree_cfg();
        elsewhere.shape.mem_log_height += 1;
        ungated.set_aggregation_tree(Some(elsewhere));
        assert!(matches!(tree_at(&ungated, &kp2, 2, 19, 1, &StubExecutor), Err(TxError::Aggregation(AggregationError::TreeNotAdmitted))));
    }

    /// `tree_depth` at a leaf of two: whole leaves only, at least two of them, a power of two.
    #[test]
    fn tree_depth_counts_whole_leaves_in_powers_of_two() {
        let mut t = tree_cfg();
        t.leaf_size = 2;
        assert_eq!(tree_depth(4, &t), Ok(1));
        assert_eq!(tree_depth(8, &t), Ok(2));
        assert_eq!(tree_depth(16, &t), Ok(3));
        assert_eq!(tree_depth(32, &t), Err(AggregationError::TreeDepth { depth: 4, max: 3 }));
        for n in [0usize, 1, 2, 3, 5, 6, 12] {
            assert_eq!(tree_depth(n, &t), Err(AggregationError::TreeLayout { covers: n, leaf_size: 2 }), "{n}");
        }
    }

    /// R6, per level: the root's declared tier must be exactly the tier pinned for the root's
    /// level (`step_at(depth)`, the last entry repeating), and a mismatch is refused before 7b
    /// builds anything.
    #[test]
    fn a_tree_root_at_another_tier_is_refused_before_any_build() {
        let (mut l, kp) = tree_setup();
        let probe = TreeProbe::new();
        let r = tree_at(&l, &kp, 2, 20, 1, &probe);
        assert!(matches!(r, Err(TxError::Aggregation(AggregationError::TreeTier { declared: 20, pinned: 19 }))), "{r:?}");
        assert_eq!(probe.builds(), 0, "the tier gate runs before 7b's rebuild");
        // Level 2 pinned at tier 20: depth 2 and depth 3 (the repeat) take it, depth 1 keeps 19.
        let mut t = tree_cfg();
        t.steps[1].heights.tier = 20;
        l.set_aggregation_tree(Some(t));
        assert!(tree_at(&l, &kp, 2, 19, 1, &StubExecutor).is_ok());
        assert!(tree_at(&l, &kp, 4, 20, 2, &StubExecutor).is_ok());
        assert!(tree_at(&l, &kp, 8, 20, 3, &StubExecutor).is_ok());
        let r = tree_at(&l, &kp, 4, 19, 2, &StubExecutor);
        assert!(matches!(r, Err(TxError::Aggregation(AggregationError::TreeTier { declared: 19, pinned: 20 }))), "{r:?}");
        // A root whose header does not decode is the proof's own refusal.
        let junk = aggregate_tx_at(&l, &kp, 0, 100, covers(2), b"junk".to_vec(), AggregateLayout::Tree);
        let r = l.validate_aggregate(&junk, &covered_records(&shape(), &[1, 2]), &StubExecutor);
        assert!(matches!(r, Err(TxError::InvalidAggregateProof(ConfidentialError::MalformedProof))), "{r:?}");
    }

    /// Step 7b per level (AGG-6): the root program is level `d`'s pinned digest, and the keys
    /// compared are exactly the ones a depth-`d` recompute uses — `vk_leaf` (level 0), then each
    /// level `1..d`'s step key — so a wrong pin refuses the depths that use it and no other.
    #[test]
    fn the_tree_pins_are_checked_per_level() {
        let (mut l, kp) = tree_setup();
        let d = StubExecutor.tree_digests_for_tests();
        let with = |l: &mut Ledger, f: &dyn Fn(&mut TreeConfig)| {
            let mut t = tree_cfg();
            f(&mut t);
            l.set_aggregation_tree(Some(t));
        };
        let key = |r: Result<ValidatedAggregate, TxError>| match r {
            Err(TxError::Aggregation(AggregationError::TreeKeyPin { level })) => Some(level),
            Ok(_) => None,
            other => panic!("{other:?}"),
        };
        // `TreeKeyPin.level` is the level that *uses* the key, circuits' `keys.at_level(j)`
        // numbering: vk_leaf is level 1's, `steps[k − 1].key` level k + 1's.
        // vk_leaf: level 1 uses it, so every depth.
        with(&mut l, &|t| t.vk_leaf = [0xdead; 4]);
        assert_eq!(key(tree_at(&l, &kp, 2, 19, 1, &StubExecutor)), Some(1));
        assert_eq!(key(tree_at(&l, &kp, 8, 19, 3, &StubExecutor)), Some(1));
        // Level 1's step key (`vk_t_leaf`): level 2 uses it, so depth ≥ 2 only.
        with(&mut l, &|t| t.steps[0].key = [0xdead; 4]);
        assert_eq!(key(tree_at(&l, &kp, 2, 19, 1, &StubExecutor)), None);
        assert_eq!(key(tree_at(&l, &kp, 4, 19, 2, &StubExecutor)), Some(2));
        // Level 2's step key (the last entry): level 3 uses it, so depth 3 only.
        with(&mut l, &|t| t.steps[1].key = [0xdead; 4]);
        assert_eq!(key(tree_at(&l, &kp, 4, 19, 2, &StubExecutor)), None);
        assert_eq!(key(tree_at(&l, &kp, 8, 19, 3, &StubExecutor)), Some(3));
        // Level 1's program: the root of a depth-1 tree only.
        with(&mut l, &|t| t.steps[0].program_digest = [0xbeef; 4]);
        let r = tree_at(&l, &kp, 2, 19, 1, &StubExecutor);
        assert!(
            matches!(r, Err(TxError::Aggregation(AggregationError::AggregateProgramMismatch { pinned, built })) if pinned == [0xbeef; 4] && built == d.steps[0].0),
            "{r:?}"
        );
        assert!(tree_at(&l, &kp, 4, 19, 2, &StubExecutor).is_ok());
        // Level 2's program: depth 2 and, repeating, depth 3.
        with(&mut l, &|t| t.steps[1].program_digest = [0xbeef; 4]);
        assert!(tree_at(&l, &kp, 2, 19, 1, &StubExecutor).is_ok());
        for (n, depth) in [(4usize, 2u8), (8, 3)] {
            let r = tree_at(&l, &kp, n, 19, depth, &StubExecutor);
            assert!(matches!(r, Err(TxError::Aggregation(AggregationError::AggregateProgramMismatch { pinned, .. })) if pinned == [0xbeef; 4]), "{r:?}");
        }
        // An executor that rebuilt no entry for the root's level: no program, which reads as the
        // zero digest — a pin no genesis can hold (`check` refuses zero) — so a mismatch.
        l.set_aggregation_tree(Some(tree_cfg()));
        let short = TreeProbe { keep_steps: Some(1), ..TreeProbe::new() };
        assert!(tree_at(&l, &kp, 2, 19, 1, &short).is_ok());
        let r = tree_at(&l, &kp, 4, 19, 2, &short);
        assert!(
            matches!(r, Err(TxError::Aggregation(AggregationError::AggregateProgramMismatch { pinned, built: [0, 0, 0, 0] })) if pinned == d.steps[1].0),
            "{r:?}"
        );
        assert_eq!(short.verifies(), 1, "only the depth-1 tree reached verify_tree");
    }

    /// 7b fails closed on the tree path (review I2): an executor that cannot rebuild the tree's
    /// programs and keys refuses the aggregate, and `verify_tree` — which checks no pin — is never
    /// called. The refusal is `TreeRebuild`, the node's own failure (final review m3), not
    /// `InvalidAggregateProof`: the admission cache holds the latter permanently, and a build
    /// that cannot serve the genesis is no verdict on the transaction (`TreeKeyPin`'s rationale).
    /// (The flat path's fall-through is the stub's and rVM-less builds', whose
    /// `verify_aggregate` then refuses anyway.)
    #[test]
    fn a_tree_whose_pins_cannot_be_rebuilt_is_refused_before_verify_tree() {
        let (l, kp) = tree_setup();
        let probe = TreeProbe { digests_fail: true, ..TreeProbe::new() };
        let r = tree_at(&l, &kp, 2, 19, 1, &probe);
        assert!(
            matches!(r, Err(TxError::Aggregation(AggregationError::TreeRebuild(ConfidentialError::AggregationUnsupported)))),
            "{r:?}"
        );
        assert_eq!((probe.builds(), probe.verifies()), (1, 0));
    }

    /// A tree section with no step list (genesis refuses one; `set_aggregation_tree` does not)
    /// admits no tree, at admission and at the pre-screen — and never reaches `step_at`'s panic.
    #[test]
    fn an_empty_step_list_admits_no_tree() {
        let (mut l, kp) = tree_setup();
        let mut t = tree_cfg();
        t.steps.clear();
        l.set_aggregation_tree(Some(t));
        let tx = tree_tx(&l, &kp, 2, 19, 1);
        assert!(matches!(l.preflight_aggregate(&tx), Err(TxError::Aggregation(AggregationError::TreeNotAdmitted))));
        assert!(matches!(
            l.validate_aggregate(&tx, &covered_records(&shape(), &[1, 2]), &StubExecutor),
            Err(TxError::Aggregation(AggregationError::TreeNotAdmitted))
        ));
    }

    /// The recompute's refusals reach the ledger as `TreeRootDigest`: the stub models a root made
    /// at another depth or under another binding (a re-signed or replayed tree).
    #[test]
    fn a_root_the_recompute_refuses_is_tree_root_digest() {
        let (l, kp) = tree_setup();
        let binding = l.binding_domain().aggregate_binding(7, &kp.public_key().address(), 0);
        let lying = aggregate_tx_at(&l, &kp, 0, 100, covers(4), StubExecutor::make_tree_proof(19, 1, &binding), AggregateLayout::Tree);
        let r = l.validate_aggregate(&lying, &covered_records(&shape(), &tags(4)), &StubExecutor);
        assert!(matches!(r, Err(TxError::Aggregation(AggregationError::TreeRootDigest))), "{r:?}");
        let other = aggregate_tx_at(&l, &kp, 0, 100, covers(2), StubExecutor::make_tree_proof(19, 1, &[9; 8]), AggregateLayout::Tree);
        let r = l.validate_aggregate(&other, &covered_records(&shape(), &[1, 2]), &StubExecutor);
        assert!(matches!(r, Err(TxError::Aggregation(AggregationError::TreeRootDigest))), "{r:?}");
        // And the honest root returns each covered bundle's OUT words, in cover order.
        let ok = tree_at(&l, &kp, 4, 19, 2, &StubExecutor).unwrap();
        assert_eq!(ok.outs.len(), 4);
        assert_eq!(ok.outs[3][0], 400);
    }

    /// `verify_tree`'s other named verdicts map to their ledger names (spec §4 Errors): a covered
    /// run that is not canonical is `CoveredPublicValues { index }` (refused before the
    /// recompute, so the short or aliased run never reaches it), and a level with no step key is
    /// `TreeKeyPin { level }`. Any other refusal stays the proof's own.
    #[test]
    fn verify_trees_named_refusals_keep_their_names() {
        let (l, kp) = tree_setup();
        let mut covered = covered_records(&shape(), &[1, 2]);
        covered[1].public_values[pv::OUT0 + 3] = 1 << 32;
        let r = l.validate_aggregate(&tree_tx(&l, &kp, 2, 19, 1), &covered, &StubExecutor);
        assert!(matches!(r, Err(TxError::Aggregation(AggregationError::CoveredPublicValues { index: 1 }))), "{r:?}");
        let probe = TreeProbe { verdict: Some(ConfidentialError::TreeKeyPin { level: 2 }), ..TreeProbe::new() };
        assert!(matches!(tree_at(&l, &kp, 8, 19, 3, &probe), Err(TxError::Aggregation(AggregationError::TreeKeyPin { level: 2 }))));
        let probe = TreeProbe { verdict: Some(ConfidentialError::InvalidAggregateProof("quotient identity[0]".into())), ..TreeProbe::new() };
        assert!(matches!(tree_at(&l, &kp, 2, 19, 1, &probe), Err(TxError::InvalidAggregateProof(ConfidentialError::InvalidAggregateProof(_)))));
    }

    /// R8: the layout is signed. Flipping it on a signed transaction breaks the signature — at
    /// admission and at the node's pre-screen — and a `Flat` aggregate's signing hash is today's,
    /// byte for byte.
    #[test]
    fn the_layout_is_signed_and_flat_signs_as_before() {
        let (l, kp) = tree_setup();
        let mut tx = tree_tx(&l, &kp, 2, 19, 1);
        assert!(l.preflight_aggregate(&tx).is_ok());
        if let Action::Aggregate { layout, .. } = &mut tx.action {
            *layout = AggregateLayout::Flat;
        }
        assert!(matches!(l.preflight_aggregate(&tx), Err(TxError::Aggregation(AggregationError::BadSignature))));
        assert!(matches!(
            l.validate_aggregate(&tx, &covered_records(&shape(), &[1, 2]), &StubExecutor),
            Err(TxError::Aggregation(AggregationError::BadSignature))
        ));
        let mut flat = aggregate_tx(&l, &kp, 0, 100, covers(2), b"ok".to_vec());
        if let Action::Aggregate { layout, .. } = &mut flat.action {
            *layout = AggregateLayout::Tree;
        }
        assert!(matches!(l.preflight_aggregate(&flat), Err(TxError::Aggregation(AggregationError::BadSignature))));
        let (r, c, p, e) = ([9; 8], covers(2), Hash::digest(b"p"), envelope_digest(&env()));
        let a = aggregate_signing_hash(7, 0, 100, &r, &c, &p, &e, 5);
        assert_eq!(a, BindingDomain::ChainId.aggregate_signing_hash(7, 0, 100, &r, &c, &p, &e, 5));
        assert_ne!(a, BindingDomain::ChainId.aggregate_tree_signing_hash(7, 0, 100, &r, &c, &p, &e, 5));
        assert_eq!(aggregate_tree_signing_hash(7, 0, 100, &r, &c, &p, &e, 5), BindingDomain::ChainId.aggregate_tree_signing_hash(7, 0, 100, &r, &c, &p, &e, 5));
        let g = BindingDomain::Genesis(Hash([0xa; 32]));
        assert_ne!(g.aggregate_signing_hash(7, 0, 100, &r, &c, &p, &e, 5), g.aggregate_tree_signing_hash(7, 0, 100, &r, &c, &p, &e, 5));
    }

    /// The node's pre-screen refuses a tree the chain cannot admit by its count alone, before a
    /// single cover is read from the store: no section, or a count that is not `L·2^d`.
    #[test]
    fn preflight_refuses_a_tree_by_its_count() {
        let (mut l, kp) = tree_setup();
        assert!(matches!(l.preflight_aggregate(&tree_tx(&l, &kp, 3, 19, 1)), Err(TxError::Aggregation(AggregationError::TreeLayout { covers: 3, leaf_size: 1 }))));
        assert!(matches!(l.preflight_aggregate(&tree_tx(&l, &kp, 16, 19, 4)), Err(TxError::Aggregation(AggregationError::TreeDepth { depth: 4, max: 3 }))));
        // Integer work against genesis constants, before the register and the signature (review
        // M3): a stale nonce does not hide the permanent verdict.
        let binding = l.binding_domain().aggregate_binding(7, &kp.public_key().address(), 5);
        let stale = aggregate_tx_at(&l, &kp, 5, 100, covers(3), StubExecutor::make_tree_proof(19, 1, &binding), AggregateLayout::Tree);
        assert!(matches!(l.preflight_aggregate(&stale), Err(TxError::Aggregation(AggregationError::TreeLayout { covers: 3, leaf_size: 1 }))));
        l.set_aggregation_tree(None);
        assert!(matches!(l.preflight_aggregate(&tree_tx(&l, &kp, 2, 19, 1)), Err(TxError::Aggregation(AggregationError::TreeNotAdmitted))));
    }

    /// The cover cap is the layout's (tree Task 3b, 3a's deferred I3): flat keeps `max_covers`
    /// (today's semantics, under the rVM's flat N ceiling), a tree is bounded by its own section
    /// (`L·2^max_depth`), not by `max_covers` — at preflight and at validate alike. A tree's count
    /// is judged before the duplicate scan, so an over-long tree buys no quadratic work.
    #[test]
    fn the_cover_cap_is_the_layouts() {
        let (mut l, kp) = tree_setup();
        let mut cfg = l.aggregation().unwrap().clone();
        cfg.max_covers = 3;
        l.set_aggregation(Some(cfg.clone()));
        assert!(tree_cfg().check(&cfg).is_ok(), "L·2^3 = 8 over max_covers 3 is a valid section");
        assert!(l.preflight_aggregate(&tree_tx(&l, &kp, 8, 19, 3)).is_ok(), "eight covers as a tree, at preflight");
        assert!(tree_at(&l, &kp, 8, 19, 3, &StubExecutor).is_ok(), "and at validate");
        let too_many = |r: Result<_, TxError>| matches!(r, Err(TxError::Aggregation(AggregationError::TooManyCovers { got: 4, max: 3 })));
        let flat4 = aggregate_tx(&l, &kp, 0, 100, covers(4), b"ok".to_vec());
        assert!(too_many(l.preflight_aggregate(&flat4).map(|_| ())), "flat keeps max_covers");
        assert!(too_many(l.validate_aggregate(&flat4, &covered_records(&shape(), &tags(4)), &StubExecutor).map(|_| ())));
        let depth = |r: Result<_, TxError>| matches!(r, Err(TxError::Aggregation(AggregationError::TreeDepth { depth: 4, max: 3 })));
        assert!(depth(l.preflight_aggregate(&tree_tx(&l, &kp, 16, 19, 4)).map(|_| ())), "past its section, by name");
        assert!(depth(tree_at(&l, &kp, 16, 19, 4, &StubExecutor).map(|_| ())));
        let mut dup = covers(16);
        dup[15] = dup[0];
        let binding = l.binding_domain().aggregate_binding(7, &kp.public_key().address(), 0);
        let long = aggregate_tx_at(&l, &kp, 0, 100, dup, StubExecutor::make_tree_proof(19, 4, &binding), AggregateLayout::Tree);
        assert!(depth(l.preflight_aggregate(&long).map(|_| ())), "the count before the duplicate scan");
        assert!(depth(l.validate_aggregate(&long, &covered_records(&shape(), &tags(16)), &StubExecutor).map(|_| ())));
    }

    /// `TreeConfig::check`, the genesis-time bounds, one refusal each (R2–R4 as lists).
    #[test]
    fn a_tree_section_out_of_bounds_is_refused_by_check() {
        let (l, _) = tree_setup();
        let cfg = l.aggregation().unwrap().clone();
        let bad = |f: &dyn Fn(&mut TreeConfig)| {
            let mut t = tree_cfg();
            f(&mut t);
            t.check(&cfg)
        };
        assert!(bad(&|_| {}).is_ok());
        assert!(bad(&|t| t.steps.clear()).is_err(), "an empty step list");
        assert!(bad(&|t| { t.max_depth = 1; }).is_err(), "more steps than levels");
        assert!(bad(&|t| { t.max_depth = 2; }).is_ok(), "as many steps as levels");
        assert!(bad(&|t| t.leaf_size = 0).is_err());
        assert!(bad(&|t| t.leaf_size = TreeConfig::MAX_LEAF + 1).is_err());
        assert!(bad(&|t| t.max_depth = 0).is_err());
        assert!(bad(&|t| t.max_depth = TreeConfig::MAX_DEPTH + 1).is_err());
        assert!(bad(&|t| t.max_depth = 5).is_ok(), "L·2^5 = 32 over max_covers 16: a tree is bounded by its section (I3)");
        assert!(bad(&|t| t.vk_leaf = [0; 4]).is_err());
        assert!(bad(&|t| t.steps[1].program_digest = [0; 4]).is_err());
        assert!(bad(&|t| t.steps[0].key = [0; 4]).is_err());
        assert!(bad(&|t| t.shape.tier += 1).is_err(), "a shape no admitted shape is");
        // The two constant bounds alone (review M4): under a cover cap that refuses neither.
        let mut roomy = cfg.clone();
        roomy.max_covers = 4096;
        let only = |f: &dyn Fn(&mut TreeConfig)| {
            let mut t = tree_cfg();
            f(&mut t);
            t.check(&roomy)
        };
        assert!(only(&|t| { t.leaf_size = TreeConfig::MAX_LEAF; t.max_depth = TreeConfig::MAX_DEPTH; }).is_ok(), "5·2^8 = 1280 fits");
        let e = only(&|t| t.leaf_size = TreeConfig::MAX_LEAF + 1).unwrap_err();
        assert!(e.contains("leaf_size"), "{e}");
        let e = only(&|t| t.max_depth = TreeConfig::MAX_DEPTH + 1).unwrap_err();
        assert!(e.contains("max_depth"), "{e}");
    }

    /// `step_at` reads level `k`'s entry, the last one repeating for every deeper level.
    #[test]
    fn step_at_repeats_the_last_entry() {
        let t = tree_cfg();
        assert_eq!(t.step_at(1).heights.reduce_log_height, 16);
        assert_eq!(t.step_at(2).heights.reduce_log_height, 17);
        assert_eq!(t.step_at(3), t.step_at(2));
        assert_eq!(t.step_at(8), &t.steps[1]);
    }

}

// ── Task 5: the subsidy, the proving share, and the supply audit ─────────────────────────────
#[cfg(test)]
mod payment_tests {
    use super::*;
    use crate::confidential::{ConfidentialExecutor, StubExecutor};
    use crate::crypto::{Hash, Keypair};
    use crate::gas;
    use crate::ledger::staking::ValidatorEntry;
    use crate::ledger::{Ledger, TxError};
    use crate::types::{Block, BlockHeader, QuorumCertificate};
    use crate::notes::{word8_from_bytes, Bundle, Envelope, ShieldedAddress, Word8};
    use crate::types::actions::{aggregate_signing_hash, aggregator_register_message, AggregatorRegistration};
    use crate::types::{pv, Action, CoveredBundle, DeclaredShape, FriProfile, Transaction};
    use std::collections::BTreeMap;

    const HC: Word8 = [11; 8];

    fn keys() -> (Keypair, Keypair) {
        (Keypair::from_seed([1; 32]).unwrap(), Keypair::from_seed([2; 32]).unwrap())
    }

    fn entry(k: &Keypair, stake: u64) -> (Address, ValidatorEntry) {
        (
            k.public_key().address(),
            ValidatorEntry {
                public_key: k.public_key().clone(),
                stake,
                pending: Vec::new(),
                rewards: 0,
                payout: ShieldedAddress { pk: [1; 8], kem_ek: vec![2; 32] },
                nonce: 0,
                activation_epoch: 0,
            },
        )
    }

    fn shape() -> DeclaredShape {
        DeclaredShape {
            profile: FriProfile::Test,
            tier: 14,
            program_log_height: 13,
            input_log_height: 12,
            keccak_log_height: 0,
            sha256_log_height: 0,
            public_log_height: 2,
            mem_log_height: 18,
        }
    }

    fn cfg_with_window(window: u64) -> AggregationConfig {
        AggregationConfig {
            bond: 100 * crate::types::UNITS_PER_RAND,
            max_covers: 3,
            subsidy_base: 100 * crate::types::UNITS_PER_RAND,
            halving_blocks: 210_000,
            window,
            admitted_shapes: vec![AdmittedShape { shape: shape(), hc: Hash::digest(b"the bundle guest"), aggregate_program_digest: StubExecutor.aggregate_program_digest(&shape()).unwrap() }],
        }
    }

    fn gated(window: u64) -> Ledger {
        gated_with_stake(window, 10)
    }

    /// [`gated`] with both validators staked at `stake` — at `MIN_STAKE` they are a voting set,
    /// so the RAND price vote can run on this chain.
    fn gated_with_stake(window: u64, stake: u64) -> Ledger {
        let (a, b) = keys();
        let register: BTreeMap<Address, ValidatorEntry> = [entry(&a, stake), entry(&b, stake)].into_iter().collect();
        let mut l = Ledger::new(7, HC, register, &StubExecutor);
        l.set_faucet(true);
        l.set_confidential(true);
        l.set_height(1);
        l.set_aggregation(Some(cfg_with_window(window)));
        l.set_genesis_supply(300 * crate::types::UNITS_PER_RAND - 20, 2 * stake);
        l
    }

    fn env() -> Envelope {
        Envelope { kem_ct: vec![1; 8], to_receiver: vec![2; 4], to_sender: vec![3; 4], body: vec![4; 16] }
    }

    fn payout_addr() -> ShieldedAddress {
        ShieldedAddress { pk: [7; 8], kem_ek: vec![8; crate::notes::KEM_EK_BYTES] }
    }

    fn proposer(l: &Ledger) -> Address {
        *l.validators().keys().next().unwrap()
    }

    /// A fee-paying bundle whose stub proof publishes the recomputed digest.
    fn bundle(l: &Ledger, nfs: [Word8; 2], cms: [Word8; 2], fee: u64, burn: u64) -> Bundle {
        let mut b = Bundle {
            anchor: l.root(),
            nullifiers: crate::notes::pad4(nfs),
            commitments: crate::notes::pad4(cms),
            fee,
            burn_a: 0,
            burn_r: burn,
            burn_asset: 0,
            time: l.height() as u32,
            envelopes: [env(), env(), env(), env()],
            proof: vec![],
            auth_commit: [0; 8],
            auth_proof: Vec::new(),
        };
        let d = StubExecutor.bundle_digest(&b.digest_input());
        b.proof = StubExecutor::make_bundle_proof(&HC, &d, &[0; 8]);
        b
    }

    fn register(l: &mut Ledger, kp: &Keypair, tag: u32) {
        let payout = payout_addr();
        let registration = AggregatorRegistration {
            public_key: kp.public_key().clone(),
            payout: payout.clone(),
            signature: kp.sign(aggregator_register_message(7, &payout).as_bytes()),
        };
        let tx = StubExecutor::bound(Transaction::shielded(
            7,
            bundle(l, [[tag; 8], [tag + 1; 8]], [[tag + 2; 8], [tag + 3; 8]], gas::BUNDLE_BASE, cfg_with_window(256).bond),
            Action::RegisterAggregator { registration },
        ));
        l.apply_tx(&tx, &proposer(l), &StubExecutor).unwrap();
        l.record_anchor(l.height());
    }

    fn aggregate_tx(l: &Ledger, kp: &Keypair, nonce: u64, time: u32, covers: Vec<Hash>, proof: Vec<u8>) -> Transaction {
        let aggregator = kp.public_key().address();
        let r = [9; 8];
        // The amount the ledger pays on `l` — what an honest aggregator seals and signs (0 when
        // the covers are not coverable: a test of a refusal earlier than the payment's).
        let payout_total = l.payout_total_for(&covers).unwrap_or(0);
        let signature = kp.sign(
            aggregate_signing_hash(7, nonce, time, &r, &covers, &Hash::digest(&proof), &envelope_digest(&env()), payout_total).as_bytes(),
        );
        Transaction {
            chain_id: 7,
            bundle: None,
            action: Action::Aggregate { covers, proof, aggregator, nonce, time, r, envelope: env(), signature, payout_total, layout: crate::types::AggregateLayout::Flat },
        }
    }

    fn covered_records(tags: &[u8]) -> Vec<CoveredBundle> {
        let hc_words = word8_from_bytes(Hash::digest(b"the bundle guest").as_bytes()).unwrap();
        tags.iter()
            .map(|&t| {
                let mut public_values = [0u64; crate::types::pv::NUM];
                public_values[pv::TIER] = shape().tier as u64;
                for k in 0..8 {
                    public_values[pv::OUT0 + k] = t as u64 * 100 + k as u64;
                    public_values[pv::HC0 + k] = hc_words[k] as u64;
                }
                CoveredBundle { public_values, shape: shape() }
            })
            .collect()
    }

    /// A block signed by `key` over the ledger's real post-apply root — `mod.rs`'s own fixture.
    fn signed_block(l: &Ledger, txs: Vec<Transaction>, key: &Keypair, height: u64) -> Block {
        signed_block_with_covered(l, txs, key, height, &BTreeMap::new())
    }

    /// `signed_block` whose transactions may include an `Aggregate`: the root is computed
    /// through the covered-carrying apply, exactly as `apply_block` now runs it.
    fn signed_block_with_covered(
        l: &Ledger,
        txs: Vec<Transaction>,
        key: &Keypair,
        height: u64,
        covered: &BTreeMap<usize, Vec<CoveredBundle>>,
    ) -> Block {
        let mut after = l.clone();
        after.set_height(height);
        after.set_timestamp_ms(height);
        after.apply_transactions_with_covered(&txs, &key.address(), covered, &StubExecutor).unwrap();
        after.sweep_expired_excesses(height, &key.address());
        after.record_anchor(height);
        let header = BlockHeader {
            height,
            view: height,
            parent: Hash::ZERO,
            proposer: key.public_key().clone(),
            timestamp_ms: height,
            tx_root: Block::tx_root(&txs),
            state_root: after.state_root(),
            justify: QuorumCertificate::genesis(Hash::ZERO),
        };
        Block::sign(&crate::types::SigningDomain::v0(Hash::ZERO), header, txs, key)
    }

    /// The fee split at bundle inclusion (spec §5.2): the proposer keeps exactly the floor, the
    /// excess is bucketed against the bundle's hash with its coverable-until height — and an
    /// ungated chain keeps the full fee to the proposer, byte-for-byte.
    #[test]
    fn the_proposer_keeps_the_floor_and_the_excess_is_bucketed() {
        let mut l = gated(256);
        let p = proposer(&l);
        let fee = gas::BUNDLE_BASE + 60;
        let tx = StubExecutor::bound(Transaction::shielded(7, bundle(&l, [[1; 8], [2; 8]], [[3; 8], [4; 8]], fee, 0), Action::None));
        l.apply_tx(&tx, &p, &StubExecutor).unwrap();
        assert_eq!(l.validators()[&p].rewards, gas::BUNDLE_BASE, "the proposer keeps the floor");
        assert_eq!(l.supply().fees_paid, gas::BUNDLE_BASE, "only the floor has left the pool so far");
        assert_eq!(
            l.unsealed_fees().get(&tx.hash()),
            Some(&(60, p, 1 + 256)),
            "the excess is bucketed with the coverable-until height"
        );
        assert!(l.audit().invariant_holds(), "{:?}", l.audit());

        // Ungated: the split is off, exactly today's accounting.
        let (a, b) = keys();
        let register: BTreeMap<Address, ValidatorEntry> = [entry(&a, 10), entry(&b, 10)].into_iter().collect();
        let mut u = Ledger::new(7, HC, register, &StubExecutor);
        u.set_faucet(true);
        u.set_confidential(true);
        u.set_height(1);
        let tx = StubExecutor::bound(Transaction::shielded(7, bundle(&u, [[1; 8], [2; 8]], [[3; 8], [4; 8]], fee, 0), Action::None));
        u.apply_tx(&tx, &p, &StubExecutor).unwrap();
        assert_eq!(u.validators()[&p].rewards, fee);
        assert_eq!(u.supply().fees_paid, fee);
        assert!(u.unsealed_fees().is_empty(), "no bucket exists without the section");
    }

    /// The covered exit (spec §5.2/§5.4): the aggregate's one deposit note pays subsidy(n) plus
    /// the covered bundles' excesses to the entry's payout address; the bucket empties of them;
    /// the counters move exactly the subsidy's worth.
    #[test]
    fn a_covering_aggregate_pays_subsidy_plus_the_covered_excesses() {
        let mut l = gated(256);
        let (kp, _) = keys();
        register(&mut l, &kp, 10);
        l.record_anchor(1);
        let p = proposer(&l);
        let fee = gas::BUNDLE_BASE + 60;
        let covered_tx = StubExecutor::bound(Transaction::shielded(7, bundle(&l, [[21; 8], [22; 8]], [[23; 8], [24; 8]], fee, 0), Action::None));
        l.apply_tx(&covered_tx, &p, &StubExecutor).unwrap();
        let before = l.supply();

        let tx = aggregate_tx(&l, &kp, 0, 1, vec![covered_tx.hash()], b"ok".to_vec());
        let covered = covered_records(&[1]);
        let v = l.validate_aggregate(&tx, &covered, &StubExecutor).unwrap();
        let subsidy = gas::subsidy(0, &cfg_with_window(256));
        let want_cm = StubExecutor.note_commitment(&payout_addr().pk, &[0; 8], subsidy + 60, 0, 1, &[9; 8]);
        assert_eq!(v.payout_cm, want_cm, "the T4 derivation, now with the real amount (spec §5.4)");
        l.apply_aggregate(&tx, &covered, &StubExecutor).unwrap();
        assert!(l.has_commitment(&want_cm), "the payout note is in the tree");
        assert!(!l.unsealed_fees().contains_key(&covered_tx.hash()), "the covered excess left the bucket");
        assert_eq!(l.supply().subsidised, subsidy);
        assert_eq!(l.supply().sealed_blocks, 1);
        assert_eq!(l.supply().fees_paid, before.fees_paid, "the payout is not a fee movement");
        assert_eq!(l.supply().withdraw_deposited, before.withdraw_deposited, "nor a withdraw's");
        assert_eq!(l.aggregators()[&kp.public_key().address()].nonce, 1);
        assert!(l.audit().invariant_holds(), "{:?}", l.audit());
    }

    /// The expiry exit: a bundle whose window passes uncovered has its excess credited to the
    /// recorded proposer at block commit — the moment it actually leaves the pool's accounting.
    #[test]
    fn an_expired_excess_is_swept_to_the_recorded_proposer_at_commit() {
        let mut l = gated(2);
        let (a, _) = keys();
        let p = proposer(&l);
        let fee = gas::BUNDLE_BASE + 60;
        let tx = StubExecutor::bound(Transaction::shielded(7, bundle(&l, [[1; 8], [2; 8]], [[3; 8], [4; 8]], fee, 0), Action::None));
        l.apply_block(&signed_block(&l, vec![tx.clone()], &a, 1), &StubExecutor).unwrap();
        assert_eq!(l.unsealed_fees().get(&tx.hash()), Some(&(60, p, 3)), "bucketed, coverable until 1 + 2");
        assert!(l.audit().invariant_holds());

        // Block 2 commits with the bundle still coverable: the bucket holds, nothing moves.
        l.apply_block(&signed_block(&l, vec![], &a, 2), &StubExecutor).unwrap();
        assert_eq!(l.unsealed_fees().len(), 1, "still bucketed inside the window");
        assert_eq!(l.validators()[&p].rewards, gas::BUNDLE_BASE);

        // Block 3 is the first head at which the bundle is uncoverable: the sweep lands.
        l.apply_block(&signed_block(&l, vec![], &a, 3), &StubExecutor).unwrap();
        assert!(l.unsealed_fees().is_empty(), "the window passed: the entry resolved");
        assert_eq!(l.validators()[&p].rewards, gas::BUNDLE_BASE + 60, "the recorded proposer takes the excess");
        assert_eq!(l.supply().fees_paid, fee, "and only now has the whole fee left the pool");
        assert!(l.audit().invariant_holds(), "{:?}", l.audit());
    }

    /// Fee feedback, `fees.burn_base` on an aggregating chain (`docs/fees.md` §1.3): the base is
    /// destroyed, so the proposer keeps nothing at inclusion; the excess `fee − BUNDLE_BASE` is
    /// bucketed exactly as without the flag and resolves exactly as before — a covering aggregate
    /// pays it in its note, the sweep pays it to the recorded proposer. The audit holds throughout,
    /// with the burned bases on the right of its identity.
    #[test]
    fn burn_base_on_an_aggregating_chain_buckets_the_excess_and_pays_the_proposer_nothing() {
        let burning = |window: u64| {
            let mut l = gated(window);
            l.set_fees(crate::ledger::fees::FeesConfig { burn_base: Some(true), subsidy_net_of_fees: None, burn_floor: None, proposer_share_bps: None, prove_base: None, usd_subsidy: None });
            // The fixture issues nothing to the pool; tell the audit what genesis deposited so its
            // identity is checkable (the fees below are paid out of it).
            let staked = l.supply().genesis_staked;
            l.set_genesis_supply(1_000 * crate::types::UNITS_PER_RAND, staked);
            l
        };
        let fee = gas::BUNDLE_BASE + 60;

        // Inclusion: nothing to the proposer, the base burned, the excess bucketed.
        let mut l = burning(256);
        let (kp, _) = keys();
        register(&mut l, &kp, 10);
        l.record_anchor(1);
        let p = proposer(&l);
        let (rewards, before) = (l.validators()[&p].rewards, l.supply());
        let burned_before = l.base_fees_burned();
        let covered_tx = StubExecutor::bound(Transaction::shielded(7, bundle(&l, [[21; 8], [22; 8]], [[23; 8], [24; 8]], fee, 0), Action::None));
        l.apply_tx(&covered_tx, &p, &StubExecutor).unwrap();
        assert_eq!(l.validators()[&p].rewards, rewards, "the proposer keeps nothing at inclusion");
        assert_eq!(l.supply().fees_paid, before.fees_paid, "so nothing is paid out of the pool to it");
        assert_eq!(l.supply().burned, before.burned + gas::BUNDLE_BASE, "the base is destroyed");
        assert_eq!(l.base_fees_burned(), burned_before + gas::BUNDLE_BASE);
        assert_eq!(l.unsealed_fees()[&covered_tx.hash()].0, 60, "the bucket holds fee − BUNDLE_BASE, as without the flag");
        assert!(l.audit().invariant_holds(), "{:?}", l.audit());

        // The covered exit: the aggregate's note pays subsidy(n) plus the excess, as before.
        let tx = aggregate_tx(&l, &kp, 0, 1, vec![covered_tx.hash()], b"ok".to_vec());
        let covered = covered_records(&[1]);
        let v = l.validate_aggregate(&tx, &covered, &StubExecutor).unwrap();
        let subsidy = gas::subsidy(0, &cfg_with_window(256));
        let want_cm = StubExecutor.note_commitment(&payout_addr().pk, &[0; 8], subsidy + 60, 0, 1, &[9; 8]);
        assert_eq!(v.payout_cm, want_cm, "the aggregator is paid the excess the bucket held");
        l.apply_aggregate(&tx, &covered, &StubExecutor).unwrap();
        assert!(l.has_commitment(&want_cm));
        assert!(l.audit().invariant_holds(), "{:?}", l.audit());

        // The expiry exit: the sweep pays the recorded proposer the excess, and only the excess.
        let mut l = burning(2);
        let (a, _) = keys();
        let p = proposer(&l);
        let tx = StubExecutor::bound(Transaction::shielded(7, bundle(&l, [[1; 8], [2; 8]], [[3; 8], [4; 8]], fee, 0), Action::None));
        l.apply_block(&signed_block(&l, vec![tx.clone()], &a, 1), &StubExecutor).unwrap();
        assert_eq!(l.validators()[&p].rewards, 0);
        assert_eq!(l.unsealed_fees().get(&tx.hash()), Some(&(60, p, 3)));
        l.apply_block(&signed_block(&l, vec![], &a, 2), &StubExecutor).unwrap();
        l.apply_block(&signed_block(&l, vec![], &a, 3), &StubExecutor).unwrap();
        assert!(l.unsealed_fees().is_empty());
        assert_eq!(l.validators()[&p].rewards, 60, "the recorded proposer takes the excess");
        assert_eq!(l.supply().fees_paid, 60);
        assert_eq!((l.supply().burned, l.base_fees_burned()), (gas::BUNDLE_BASE, gas::BUNDLE_BASE));
        assert!(l.audit().invariant_holds(), "{:?}", l.audit());
    }

    /// Issue #135, `fees.burn_floor` on an aggregating chain: a Deploy's whole floor,
    /// `BUNDLE_BASE + deploy_fee(words)`, is destroyed at inclusion, the proposer keeps nothing, and
    /// the bucket holds `fee − floor` — not `fee − BUNDLE_BASE`, which would pay the aggregator the per-word
    /// term the chain just burned. The covering aggregate's note and the sweep each pay exactly
    /// that excess, and the audit holds throughout.
    #[test]
    fn burn_floor_on_an_aggregating_chain_buckets_fee_less_the_floor() {
        let burning = |window: u64| {
            let mut l = gated(window);
            l.set_fees(crate::ledger::fees::FeesConfig { burn_base: Some(true), subsidy_net_of_fees: None, burn_floor: Some(true), proposer_share_bps: None, prove_base: None, usd_subsidy: None });
            let staked = l.supply().genesis_staked;
            l.set_genesis_supply(1_000 * crate::types::UNITS_PER_RAND, staked);
            l
        };
        let deploy = |w: u32| Action::Deploy { base_pc: 0, words: vec![w; 6], public: vec![] };
        let floor = gas::fee_floor(&deploy(0x13));
        assert_eq!(floor, gas::BUNDLE_BASE + gas::deploy_fee(6));
        let fee = floor + 60;

        // Inclusion: the floor burned, nothing to the proposer, `fee − floor` bucketed.
        let mut l = burning(256);
        let (kp, _) = keys();
        register(&mut l, &kp, 10);
        l.record_anchor(1);
        let p = proposer(&l);
        let (rewards, before, burned_before) = (l.validators()[&p].rewards, l.supply(), l.base_fees_burned());
        let covered_tx = StubExecutor::bound(Transaction::shielded(7, bundle(&l, [[21; 8], [22; 8]], [[23; 8], [24; 8]], fee, 0), deploy(0x13)));
        assert_eq!(l.settled_floor(&covered_tx, None), floor);
        l.apply_tx(&covered_tx, &p, &StubExecutor).unwrap();
        assert_eq!(l.validators()[&p].rewards, rewards, "the proposer keeps nothing at inclusion");
        assert_eq!(l.supply().fees_paid, before.fees_paid);
        assert_eq!(l.supply().burned, before.burned + floor, "the whole floor is destroyed");
        assert_eq!(l.base_fees_burned(), burned_before + floor);
        assert_eq!(l.unsealed_fees()[&covered_tx.hash()].0, 60, "the bucket holds fee − floor");
        assert!(l.audit().invariant_holds(), "{:?}", l.audit());

        // The covered exit: subsidy(n) plus the 60, nothing of the burned per-word term.
        let tx = aggregate_tx(&l, &kp, 0, 1, vec![covered_tx.hash()], b"ok".to_vec());
        let covered = covered_records(&[1]);
        let v = l.validate_aggregate(&tx, &covered, &StubExecutor).unwrap();
        let subsidy = gas::subsidy(0, &cfg_with_window(256));
        let want_cm = StubExecutor.note_commitment(&payout_addr().pk, &[0; 8], subsidy + 60, 0, 1, &[9; 8]);
        assert_eq!(v.payout_cm, want_cm, "the aggregator is paid fee − floor");
        l.apply_aggregate(&tx, &covered, &StubExecutor).unwrap();
        assert!(l.has_commitment(&want_cm));
        assert!(l.audit().invariant_holds(), "{:?}", l.audit());

        // The expiry exit: the sweep pays the recorded proposer the 60, and only the 60.
        let mut l = burning(2);
        let (a, _) = keys();
        let p = proposer(&l);
        let tx = StubExecutor::bound(Transaction::shielded(7, bundle(&l, [[1; 8], [2; 8]], [[3; 8], [4; 8]], fee, 0), deploy(0x17)));
        l.apply_block(&signed_block(&l, vec![tx.clone()], &a, 1), &StubExecutor).unwrap();
        assert_eq!(l.validators()[&p].rewards, 0);
        assert_eq!(l.unsealed_fees().get(&tx.hash()), Some(&(60, p, 3)));
        l.apply_block(&signed_block(&l, vec![], &a, 2), &StubExecutor).unwrap();
        l.apply_block(&signed_block(&l, vec![], &a, 3), &StubExecutor).unwrap();
        assert!(l.unsealed_fees().is_empty());
        assert_eq!(l.validators()[&p].rewards, 60, "the recorded proposer takes the excess");
        assert_eq!(l.supply().fees_paid, 60);
        assert_eq!((l.supply().burned, l.base_fees_burned()), (floor, floor));
        assert!(l.audit().invariant_holds(), "{:?}", l.audit());
    }

    /// A gated chain under `fees.subsidy_net_of_fees` whose schedule starts at `subsidy_base`.
    fn net_of_fees(window: u64, subsidy_base: u64) -> Ledger {
        let mut l = gated(window);
        l.set_aggregation(Some(AggregationConfig { subsidy_base, ..cfg_with_window(window) }));
        l.set_fees(crate::ledger::fees::FeesConfig { burn_base: None, subsidy_net_of_fees: Some(true), burn_floor: None, proposer_share_bps: None, prove_base: None, usd_subsidy: None });
        l
    }

    /// Fee feedback, `fees.subsidy_net_of_fees` (`docs/fees.md` §1.3, `docs/aggregation.md`
    /// §3.3): the covered proving shares pay the schedule first and only the shortfall is minted.
    /// With shares below the schedule the note carries exactly the schedule, `subsidy` is
    /// `schedule − shares`, and `subsidised` moves by that minted part alone. Admission's note and
    /// apply's are one note (apply's `debug_assert_eq!` runs here, under the flag), and the audit
    /// holds.
    #[test]
    fn subsidy_net_of_fees_mints_only_the_shortfall() {
        let mut l = net_of_fees(256, 100 * crate::types::UNITS_PER_RAND);
        let (kp, _) = keys();
        register(&mut l, &kp, 10);
        l.record_anchor(1);
        let p = proposer(&l);
        let covered_tx = StubExecutor::bound(Transaction::shielded(7, bundle(&l, [[21; 8], [22; 8]], [[23; 8], [24; 8]], gas::BUNDLE_BASE + 60, 0), Action::None));
        l.apply_tx(&covered_tx, &p, &StubExecutor).unwrap();
        let before = l.supply();

        let schedule = gas::subsidy(0, l.aggregation().unwrap());
        let cfg = l.aggregation().unwrap().clone();
        let payment = l.aggregate_payment(&[covered_tx.hash()], &cfg, 1, &[9; 8], &payout_addr(), &StubExecutor).unwrap();
        assert_eq!(
            (payment.subsidy, payment.proving_shares, payment.total),
            (schedule - 60, 60, schedule),
            "the shares pay first; the mint is the shortfall; the aggregator receives the schedule"
        );

        let tx = aggregate_tx(&l, &kp, 0, 1, vec![covered_tx.hash()], b"ok".to_vec());
        let covered = covered_records(&[1]);
        let v = l.validate_aggregate(&tx, &covered, &StubExecutor).unwrap();
        let want_cm = StubExecutor.note_commitment(&payout_addr().pk, &[0; 8], schedule, 0, 1, &[9; 8]);
        assert_eq!(v.payout_cm, want_cm, "admission derives the note for max(schedule, shares)");
        l.apply_aggregate(&tx, &covered, &StubExecutor).unwrap();
        assert!(l.has_commitment(&want_cm), "apply appends the same note");
        assert_eq!(l.supply().subsidised, before.subsidised + schedule - 60, "only the shortfall is minted");
        assert_eq!(l.supply().sealed_blocks, before.sealed_blocks + 1);
        assert_eq!(l.supply().fees_paid, before.fees_paid, "the payout is not a fee movement");
        assert!(l.audit().invariant_holds(), "{:?}", l.audit());
    }

    /// `fees.subsidy_net_of_fees` with shares at or above the schedule: nothing is minted, the
    /// aggregator is paid the shares alone, and the schedule's index still advances — the
    /// aggregate sealed, it simply cost the supply nothing. Through the block path, so the
    /// replica's root and the proposer's agree under the flag.
    #[test]
    fn subsidy_net_of_fees_mints_nothing_when_shares_cover_the_schedule() {
        // A 50-unit schedule against a 60-unit share.
        let (a, _) = keys();
        let mut l = net_of_fees(256, 50);
        let (kp, _) = keys();
        register(&mut l, &kp, 10);
        let covered_tx = StubExecutor::bound(Transaction::shielded(7, bundle(&l, [[21; 8], [22; 8]], [[23; 8], [24; 8]], gas::BUNDLE_BASE + 60, 0), Action::None));
        l.apply_block(&signed_block(&l, vec![covered_tx.clone()], &a, 1), &StubExecutor).unwrap();
        let before = l.supply();

        let cfg = l.aggregation().unwrap().clone();
        let payment = l.aggregate_payment(&[covered_tx.hash()], &cfg, 1, &[9; 8], &payout_addr(), &StubExecutor).unwrap();
        assert_eq!((payment.subsidy, payment.proving_shares, payment.total), (0, 60, 60));

        let tx = aggregate_tx(&l, &kp, 0, 1, vec![covered_tx.hash()], b"ok".to_vec());
        let mut sidecar: BTreeMap<usize, Vec<CoveredBundle>> = BTreeMap::new();
        sidecar.insert(0, covered_records(&[1]));
        l.apply_block_with_covered(&signed_block_with_covered(&l, vec![tx], &a, 2, &sidecar), &sidecar, &StubExecutor)
            .unwrap();
        let want_cm = StubExecutor.note_commitment(&payout_addr().pk, &[0; 8], 60, 0, 1, &[9; 8]);
        assert!(l.has_commitment(&want_cm), "the note pays the shares alone");
        assert_eq!(l.supply().subsidised, before.subsidised, "nothing is minted");
        assert_eq!(l.supply().sealed_blocks, before.sealed_blocks + 1, "the schedule's index still advances");
        assert!(l.audit().invariant_holds(), "{:?}", l.audit());

        // The boundary: shares exactly equal to the schedule mint nothing and pay the schedule.
        let schedule = gas::subsidy(l.supply().sealed_blocks, &cfg);
        let p = proposer(&l);
        l.bucket_excess(Hash::digest(b"exact"), schedule, p, u64::MAX);
        let payment = l.aggregate_payment(&[Hash::digest(b"exact")], &cfg, 2, &[9; 8], &payout_addr(), &StubExecutor).unwrap();
        assert_eq!((payment.subsidy, payment.proving_shares, payment.total), (0, schedule, schedule));
    }

    /// `fees.subsidy_net_of_fees` at the end of the schedule: with `sealed_blocks` at the 64th
    /// halving (`gas::subsidy` is 0 from there on) a covering aggregate is paid exactly its
    /// shares, mints nothing (`subsidised` stays put), still advances `sealed_blocks`, and the
    /// audit holds. Schedule 0 makes the flag a no-op, so the same aggregate with the flag off
    /// pays the same note and leaves the same root — pins `minted_subsidy`'s saturating
    /// subtraction at its floor and the halving's 64-shift cut-off together.
    #[test]
    fn subsidy_net_of_fees_past_the_last_halving_pays_the_shares_alone_flag_or_not() {
        let run = |net: bool| {
            let mut l = gated(256);
            if net {
                l.set_fees(crate::ledger::fees::FeesConfig { burn_base: None, subsidy_net_of_fees: Some(true), burn_floor: None, proposer_share_bps: None, prove_base: None, usd_subsidy: None });
            }
            let (kp, _) = keys();
            register(&mut l, &kp, 10);
            l.record_anchor(1);
            let p = proposer(&l);
            let covered_tx = StubExecutor::bound(Transaction::shielded(7, bundle(&l, [[21; 8], [22; 8]], [[23; 8], [24; 8]], gas::BUNDLE_BASE + 60, 0), Action::None));
            l.apply_tx(&covered_tx, &p, &StubExecutor).unwrap();
            let cfg = l.aggregation().unwrap().clone();
            let mut s = l.supply();
            s.sealed_blocks = 64 * cfg.halving_blocks;
            l.set_supply(s);
            assert_eq!(gas::subsidy(l.supply().sealed_blocks, &cfg), 0, "the schedule has ended");
            assert!(gas::subsidy(0, &cfg) > 60, "at its start the schedule would have outpaid the shares");
            let before = l.supply();

            let payment = l.aggregate_payment(&[covered_tx.hash()], &cfg, 1, &[9; 8], &payout_addr(), &StubExecutor).unwrap();
            assert_eq!((payment.subsidy, payment.proving_shares, payment.total), (0, 60, 60), "net {net}: the shares alone");
            let tx = aggregate_tx(&l, &kp, 0, 1, vec![covered_tx.hash()], b"ok".to_vec());
            l.apply_aggregate(&tx, &covered_records(&[1]), &StubExecutor).unwrap();
            assert!(l.has_commitment(&payment.note), "net {net}: the note is appended");
            assert_eq!(l.supply().subsidised, before.subsidised, "net {net}: nothing is minted");
            assert_eq!(l.supply().sealed_blocks, before.sealed_blocks + 1, "net {net}: the index still advances");
            assert!(l.audit().invariant_holds(), "net {net}: {:?}", l.audit());
            (payment.note, l.state_root())
        };
        let (net_note, net_root) = run(true);
        let (plain_note, plain_root) = run(false);
        assert_eq!(net_note, plain_note, "schedule 0 makes the flag a no-op: one note");
        assert_eq!(net_root, plain_root, "and one root");
    }

    /// The dollar-indexed subsidy's section for these tests: $0.004791 a sealed block, a
    /// 0.3 RAND cap, prices usable for 10 blocks.
    fn usd_section() -> crate::ledger::fees::UsdSubsidy {
        crate::ledger::fees::UsdSubsidy { usd_micros_per_sealed_block: 4_791, max_subsidy_per_block: 300_000_000, price_max_age_blocks: 10, initial_price_micros: 150_000 }
    }

    /// An aggregating ledger under `fees.usd_subsidy` (and `subsidy_net_of_fees` when `net`), at
    /// height 1, holding `price` set at `set_at`, with a registered aggregator and one covered
    /// bundle whose proving share is 60. Returns the ledger, the aggregator key and the cover.
    fn usd_chain(net: bool, price: Option<(u64, u64)>) -> (Ledger, Keypair, Hash) {
        let mut l = gated_with_stake(256, crate::ledger::staking::MIN_STAKE);
        l.set_fees(crate::ledger::fees::FeesConfig {
            subsidy_net_of_fees: net.then_some(true),
            usd_subsidy: Some(usd_section()),
            ..Default::default()
        });
        l.set_rand_price(price.map(|(p, at)| crate::ledger::rand_price::RandPrice { price_micros_per_rand: p, set_at_height: at, nonce: 0 }));
        let (kp, _) = keys();
        register(&mut l, &kp, 10);
        l.record_anchor(1);
        let p = proposer(&l);
        let covered_tx = StubExecutor::bound(Transaction::shielded(7, bundle(&l, [[21; 8], [22; 8]], [[23; 8], [24; 8]], gas::BUNDLE_BASE + 60, 0), Action::None));
        l.apply_tx(&covered_tx, &p, &StubExecutor).unwrap();
        (l, kp, covered_tx.hash())
    }

    /// Admit and apply one aggregate over `cover` and return `(subsidy, total)` of its payment,
    /// checking admission's note is apply's, `subsidised` moves by the minted part and the audit
    /// holds.
    fn seal(l: &mut Ledger, kp: &Keypair, cover: Hash) -> (u64, u64) {
        let cfg = l.aggregation().unwrap().clone();
        let payment = l.aggregate_payment(&[cover], &cfg, 1, &[9; 8], &payout_addr(), &StubExecutor).unwrap();
        let before = l.supply();
        let tx = aggregate_tx(l, kp, 0, 1, vec![cover], b"ok".to_vec());
        let covered = covered_records(&[1]);
        let v = l.validate_aggregate(&tx, &covered, &StubExecutor).unwrap();
        assert_eq!(v.payout_cm, payment.note, "admission derives the payment's note");
        l.apply_aggregate(&tx, &covered, &StubExecutor).unwrap();
        assert!(l.has_commitment(&payment.note), "apply appends the same note");
        assert_eq!(l.supply().subsidised, before.subsidised + payment.subsidy);
        assert_eq!(l.supply().sealed_blocks, before.sealed_blocks + 1);
        assert!(l.audit().invariant_holds(), "{:?}", l.audit());
        (payment.subsidy, payment.total)
    }

    /// `fees.usd_subsidy` with a fresh price: the schedule is the dollar target at that price,
    /// `⌊4 791 · 10⁹ / 150 000⌋ = 31 940 000` units, not `gas::subsidy(n)`; the note pays it plus
    /// the shares, and the mint is the schedule.
    #[test]
    fn a_fresh_price_pays_the_dollar_target_converted() {
        let (mut l, kp, cover) = usd_chain(false, Some((150_000, 0)));
        let cfg = l.aggregation().unwrap().clone();
        assert_ne!(gas::subsidy(0, &cfg), 31_940_000, "the RAND schedule is another number");
        assert_eq!(l.schedule_subsidy(0, &cfg), 31_940_000);
        assert_eq!(seal(&mut l, &kp, cover), (31_940_000, 31_940_000 + 60));
    }

    /// At $0.01 the target is 0.4791 RAND a block, over the 0.3 RAND cap: the cap binds.
    #[test]
    fn the_cap_binds_at_a_low_price() {
        let (mut l, kp, cover) = usd_chain(false, Some((10_000, 0)));
        assert_eq!(usd_section().amount_at(10_000), 300_000_000);
        assert_eq!(seal(&mut l, &kp, cover), (300_000_000, 300_000_060));
    }

    /// A stale price (older than `price_max_age_blocks`) and no price at all both fall back to the
    /// RAND schedule **capped** at `max_subsidy_per_block` (ruling 2026-10-09): here the RAND
    /// schedule is 100 RAND, so the fallback is the 0.3 RAND cap — a lapsed quorum never mints
    /// above it. Below the cap the fallback is the RAND schedule itself; without the section it is
    /// never capped.
    #[test]
    fn a_stale_or_absent_price_falls_back_to_the_rand_schedule_capped() {
        let cfg = gated(256).aggregation().unwrap().clone();
        let schedule = gas::subsidy(0, &cfg);
        let cap = usd_section().max_subsidy_per_block;
        assert!(schedule > cap, "the RAND schedule is above the cap here");
        // Fresh at the edge: set at 0, height 10 is age 10 = max age.
        let (mut edge, _, _) = usd_chain(false, Some((150_000, 0)));
        edge.set_height(10);
        assert_eq!(edge.schedule_subsidy(0, &cfg), 31_940_000, "age == max age is fresh");
        edge.set_height(11);
        assert_eq!(edge.schedule_subsidy(0, &cfg), cap, "age max + 1 is stale: the RAND schedule, clamped to the cap");
        let (mut stale, kp, cover) = usd_chain(false, Some((150_000, 0)));
        stale.set_height(11);
        assert_eq!(seal(&mut stale, &kp, cover), (cap, cap + 60));
        let (mut absent, kp, cover) = usd_chain(false, None);
        assert_eq!(seal(&mut absent, &kp, cover), (cap, cap + 60));
        // A RAND schedule under the cap is paid as it is.
        let small = AggregationConfig { subsidy_base: 1_000, ..cfg.clone() };
        assert_eq!(schedule_subsidy(0, &small, Some(&usd_section()), None), 1_000);
        // Without the section the RAND schedule is never capped, and a stray price is never read.
        let mut plain = gated(256);
        let (kp2, _) = keys();
        register(&mut plain, &kp2, 10);
        assert_eq!(plain.schedule_subsidy(0, &cfg), schedule, "no section: the RAND schedule, uncapped");
        plain.set_rand_price(Some(crate::ledger::rand_price::RandPrice { price_micros_per_rand: 1, set_at_height: 1, nonce: 0 }));
        assert_eq!(plain.schedule_subsidy(0, &cfg), schedule, "a stray price without the section is never read");
    }

    /// A `SetRandPrice` signed by both validators of the usd chain (the whole voting set).
    fn price_vote(l: &Ledger, price: u64, nonce: u64) -> Transaction {
        let (a, b) = keys();
        let m = crate::types::actions::set_rand_price_message(&l.signing_domain().genesis, price, nonce);
        let mut votes: Vec<(crate::crypto::PublicKey, Signature)> =
            [&a, &b].iter().map(|k| (k.public_key().clone(), k.sign(m.as_bytes()))).collect();
        votes.sort_by_key(|(k, _)| k.address());
        Transaction { chain_id: 7, bundle: None, action: Action::SetRandPrice { price_micros_per_rand: price, nonce, votes } }
    }

    /// Important 1 (review 2026-10-09): a price vote ahead of an aggregate in one block — the
    /// proposer applies ordinary transactions before aggregates, so a same-block vote always
    /// lands first — moves the schedule under an aggregate sealed at the old price. Before the
    /// fix the aggregate applied and its note carried the ledger's new amount, which its envelope
    /// could not open: subsidy and shares lost. Now it is refused `PayoutMismatch`, the block
    /// carrying both is invalid, nothing leaves the bucket; re-sealed at the new amount it applies,
    /// and a replica replaying the two blocks lands on the same root.
    #[test]
    fn a_price_vote_ahead_of_an_aggregate_refuses_it_rather_than_underpaying() {
        let (l, kp, cover) = usd_chain(false, Some((150_000, 0)));
        let (a, _) = keys();
        let sealed = aggregate_tx(&l, &kp, 0, 1, vec![cover], b"ok".to_vec());
        let Action::Aggregate { payout_total, .. } = sealed.action else { unreachable!() };
        assert_eq!(payout_total, 31_940_000 + 60, "sealed at $0.15");
        let vote = price_vote(&l, 300_000, 1);
        let mut sidecar: BTreeMap<usize, Vec<CoveredBundle>> = BTreeMap::new();
        sidecar.insert(1, covered_records(&[1]));

        // The vote first, then the aggregate, in one block: the aggregate is refused.
        let mut after_vote = l.clone();
        after_vote.set_height(2);
        after_vote.apply_tx(&vote, &a.address(), &StubExecutor).unwrap();
        let e = after_vote.validate_aggregate(&sealed, &covered_records(&[1]), &StubExecutor).unwrap_err();
        assert_eq!(e, TxError::Aggregation(AggregationError::PayoutMismatch { expected: 15_970_000 + 60, got: 31_940_060 }));
        let before = after_vote.clone();
        assert!(after_vote.apply_aggregate(&sealed, &covered_records(&[1]), &StubExecutor).is_err());
        assert_eq!(after_vote, before, "a refused aggregate writes nothing");
        assert!(after_vote.unsealed_fees().contains_key(&cover), "the share stays in the bucket");
        assert_eq!(after_vote.supply(), before.supply(), "nothing minted");
        assert_eq!(after_vote.check_aggregate_payout(&sealed), Err(e.clone()), "the pool's check agrees");
        let mut replica = l.clone();
        let mut whole = l.clone();
        whole.set_height(2);
        assert!(
            whole.apply_transactions_with_covered(&[vote.clone(), sealed.clone()], &a.address(), &sidecar, &StubExecutor).is_err(),
            "a block carrying the vote and the stale aggregate is invalid"
        );

        // Block 2 carries the vote alone; block 3 the aggregate re-sealed at the new amount.
        let mut chain = l.clone();
        let b2 = signed_block(&chain, vec![vote.clone()], &a, 2);
        chain.apply_block(&b2, &StubExecutor).unwrap();
        let resealed = aggregate_tx(&chain, &kp, 0, 1, vec![cover], b"ok".to_vec());
        let Action::Aggregate { payout_total, .. } = resealed.action else { unreachable!() };
        assert_eq!(payout_total, 15_970_000 + 60, "re-sealed at $0.30");
        let mut sidecar3: BTreeMap<usize, Vec<CoveredBundle>> = BTreeMap::new();
        sidecar3.insert(0, covered_records(&[1]));
        let b3 = signed_block_with_covered(&chain, vec![resealed.clone()], &a, 3, &sidecar3);
        chain.apply_block_with_covered(&b3, &sidecar3, &StubExecutor).unwrap();
        assert!(!chain.unsealed_fees().contains_key(&cover), "covered once paid");
        assert!(chain.audit().invariant_holds(), "{:?}", chain.audit());
        replica.apply_block(&b2, &StubExecutor).unwrap();
        replica.apply_block_with_covered(&b3, &sidecar3, &StubExecutor).unwrap();
        assert_eq!(replica.state_root(), chain.state_root(), "replica equality across the vote and the aggregate");
    }

    /// The staleness edge: sealed while the price is fresh (age 10 of 10), applied one block later
    /// (age 11) — the schedule fell back to the capped RAND schedule, and the aggregate is
    /// refused, not paid the fallback into its dollar-sealed note.
    #[test]
    fn an_aggregate_sealed_fresh_and_applied_stale_is_refused() {
        let (mut l, kp, cover) = usd_chain(false, Some((150_000, 0)));
        l.set_height(10);
        let sealed = aggregate_tx(&l, &kp, 0, 1, vec![cover], b"ok".to_vec());
        assert_eq!(l.check_aggregate_payout(&sealed), Ok(()));
        l.set_height(11);
        let cap = usd_section().max_subsidy_per_block;
        let e = l.validate_aggregate(&sealed, &covered_records(&[1]), &StubExecutor).unwrap_err();
        assert_eq!(e, TxError::Aggregation(AggregationError::PayoutMismatch { expected: cap + 60, got: 31_940_060 }));
        assert!(l.unsealed_fees().contains_key(&cover));
    }

    /// The halving edge, which predates the dollar subsidy: an aggregate sealed at
    /// `subsidy(n)` and applied after another aggregate moved `sealed_blocks` across a halving
    /// was paid half into a note sealed for the whole. Now refused.
    #[test]
    fn an_aggregate_sealed_before_a_halving_and_applied_after_it_is_refused() {
        let mut l = gated(256);
        let (kp, _) = keys();
        register(&mut l, &kp, 10);
        l.record_anchor(1);
        let p = proposer(&l);
        let covered_tx = StubExecutor::bound(Transaction::shielded(7, bundle(&l, [[21; 8], [22; 8]], [[23; 8], [24; 8]], gas::BUNDLE_BASE + 60, 0), Action::None));
        l.apply_tx(&covered_tx, &p, &StubExecutor).unwrap();
        let cfg = l.aggregation().unwrap().clone();
        let mut s = l.supply();
        s.sealed_blocks = cfg.halving_blocks - 1;
        l.set_supply(s);
        let sealed = aggregate_tx(&l, &kp, 0, 1, vec![covered_tx.hash()], b"ok".to_vec());
        let full = gas::subsidy(cfg.halving_blocks - 1, &cfg);
        let Action::Aggregate { payout_total, .. } = sealed.action else { unreachable!() };
        assert_eq!(payout_total, full + 60);
        let mut s = l.supply();
        s.sealed_blocks = cfg.halving_blocks;
        l.set_supply(s);
        let e = l.validate_aggregate(&sealed, &covered_records(&[1]), &StubExecutor).unwrap_err();
        assert_eq!(e, TxError::Aggregation(AggregationError::PayoutMismatch { expected: full / 2 + 60, got: full + 60 }));
        // Re-sealed on the new state it applies, as an aggregate always did.
        let resealed = aggregate_tx(&l, &kp, 0, 1, vec![covered_tx.hash()], b"ok".to_vec());
        l.apply_aggregate(&resealed, &covered_records(&[1]), &StubExecutor).unwrap();
    }

    /// With `subsidy_net_of_fees` the dollar schedule is netted exactly as the RAND one: the note
    /// is `max(schedule, shares)` and only the shortfall is minted.
    #[test]
    fn under_subsidy_net_of_fees_the_dollar_schedule_mints_only_the_shortfall() {
        let (mut l, kp, cover) = usd_chain(true, Some((150_000, 0)));
        assert_eq!(seal(&mut l, &kp, cover), (31_940_000 - 60, 31_940_000), "shares pay first");
        // Shares above a tiny dollar schedule: nothing minted, the shares paid alone.
        let (mut big, kp, cover) = usd_chain(true, Some((150_000, 0)));
        big.set_fees(crate::ledger::fees::FeesConfig {
            subsidy_net_of_fees: Some(true),
            usd_subsidy: Some(crate::ledger::fees::UsdSubsidy { max_subsidy_per_block: 50, ..usd_section() }),
            ..Default::default()
        });
        assert_eq!(seal(&mut big, &kp, cover), (0, 60));
    }

    // ---- The proposer/aggregator split and `prove_base` (docs/compute-optimization.md §6.2–§6.3) --

    /// A gated chain with the audit's genesis deposit set, an aggregator registered (at the old
    /// floor, before the rules), then `fees` installed — the split tests' fixture.
    fn split_chain(window: u64, fees: crate::ledger::fees::FeesConfig) -> (Ledger, Keypair) {
        let mut l = gated(window);
        let staked = l.supply().genesis_staked;
        l.set_genesis_supply(1_000 * crate::types::UNITS_PER_RAND, staked);
        let (kp, _) = keys();
        register(&mut l, &kp, 10);
        l.record_anchor(1);
        l.set_fees(fees);
        (l, kp)
    }

    fn share_rules(burn_base: bool, burn_floor: bool, prove_base: Option<u64>) -> crate::ledger::fees::FeesConfig {
        crate::ledger::fees::FeesConfig {
            burn_base: burn_base.then_some(true),
            subsidy_net_of_fees: None,
            burn_floor: burn_floor.then_some(true),
            proposer_share_bps: Some(4000),
            prove_base,
            usd_subsidy: None,
        }
    }

    /// `proposer_share_bps = 4000` (§6.2): a transfer paying the base plus a 200 000 tip pays
    /// the proposer 40 % of the base at inclusion (`fees_paid` moves by it alone) and buckets the
    /// tip plus the other 60 %; the covering aggregate's proving share is that whole entry.
    #[test]
    fn under_a_proposer_share_the_cover_is_paid_the_tip_and_sixty_percent_of_the_base() {
        let (mut l, kp) = split_chain(256, share_rules(false, false, None));
        let p = proposer(&l);
        let tip = 200_000;
        let fee = gas::BUNDLE_BASE + tip;
        let (rewards, before) = (l.validators()[&p].rewards, l.supply());
        let covered_tx = StubExecutor::bound(Transaction::shielded(7, bundle(&l, [[21; 8], [22; 8]], [[23; 8], [24; 8]], fee, 0), Action::None));
        l.apply_tx(&covered_tx, &p, &StubExecutor).unwrap();
        assert_eq!(l.validators()[&p].rewards - rewards, 400_000, "40 % of the base to the proposer");
        assert_eq!(l.supply().fees_paid - before.fees_paid, 400_000, "fees_paid moves by the proposer part");
        assert_eq!(l.unsealed_fees()[&covered_tx.hash()].0, tip + 600_000, "the tip and 60 % of the base bucketed");
        assert!(l.audit().invariant_holds(), "{:?}", l.audit());

        let tx = aggregate_tx(&l, &kp, 0, 1, vec![covered_tx.hash()], b"ok".to_vec());
        let covered = covered_records(&[1]);
        let cfg = l.aggregation().unwrap().clone();
        let payment = l.aggregate_payment(&[covered_tx.hash()], &cfg, 1, &[9; 8], &payout_addr(), &StubExecutor).unwrap();
        assert_eq!(payment.proving_shares, tip + 600_000, "the proving share is the tip plus 60 % of the base");
        let v = l.validate_aggregate(&tx, &covered, &StubExecutor).unwrap();
        let subsidy = gas::subsidy(0, &cfg);
        let want_cm = StubExecutor.note_commitment(&payout_addr().pk, &[0; 8], subsidy + tip + 600_000, 0, 1, &[9; 8]);
        assert_eq!(v.payout_cm, want_cm);
        let fees_paid = l.supply().fees_paid;
        l.apply_aggregate(&tx, &covered, &StubExecutor).unwrap();
        assert!(l.has_commitment(&want_cm));
        assert!(!l.unsealed_fees().contains_key(&covered_tx.hash()), "the entry left the bucket whole");
        assert_eq!(l.supply().fees_paid, fees_paid, "the cover is not a fee movement");
        assert!(l.audit().invariant_holds(), "{:?}", l.audit());
    }

    /// The uncovered exit under the share: the sweep pays the recorded proposer the bucketed 60 %
    /// and the tip, so in the end it has the whole fee and `fees_paid` has caught up with it —
    /// through the block path, so every step is a replica's apply of a signed block (the root is
    /// checked against the proposer's), and the audit holds after each.
    #[test]
    fn under_a_proposer_share_the_sweep_pays_the_proposer_the_rest_of_the_base() {
        let (mut l, _) = split_chain(2, share_rules(false, false, Some(600_000)));
        let (a, _) = keys();
        let p = a.address();
        let tip = 200_000;
        let fee = gas::BUNDLE_BASE + 600_000 + tip;
        let (rewards, fees_paid) = (l.validators()[&p].rewards, l.supply().fees_paid);
        let tx = StubExecutor::bound(Transaction::shielded(7, bundle(&l, [[1; 8], [2; 8]], [[3; 8], [4; 8]], fee, 0), Action::None));
        l.apply_block(&signed_block(&l, vec![tx.clone()], &a, 2), &StubExecutor).unwrap();
        assert_eq!(l.validators()[&p].rewards - rewards, 400_000);
        assert_eq!(l.unsealed_fees().get(&tx.hash()), Some(&(600_000 + 600_000 + tip, p, 4)), "prove_base, 60 % of the base and the tip");
        assert!(l.audit().invariant_holds(), "{:?}", l.audit());
        l.apply_block(&signed_block(&l, vec![], &a, 3), &StubExecutor).unwrap();
        assert_eq!(l.unsealed_fees().len(), 1, "still coverable at 3");
        assert!(l.audit().invariant_holds(), "{:?}", l.audit());
        l.apply_block(&signed_block(&l, vec![], &a, 4), &StubExecutor).unwrap();
        assert!(l.unsealed_fees().is_empty(), "the window passed at 4");
        assert_eq!(l.validators()[&p].rewards - rewards, fee, "an uncovered bundle pays the proposer the whole fee in the end");
        assert_eq!(l.supply().fees_paid - fees_paid, fee, "fees_paid catches up at the sweep");
        assert!(l.audit().invariant_holds(), "{:?}", l.audit());
    }

    /// Under `burn_base` the base is burned, so there is no base to split: the share changes
    /// nothing, the proposer keeps nothing at inclusion and the bucket holds the tip alone.
    #[test]
    fn under_burn_base_the_proposer_share_has_nothing_to_split() {
        let (mut l, _) = split_chain(256, share_rules(true, false, None));
        let p = proposer(&l);
        let tip = 200_000;
        let (rewards, before, burned) = (l.validators()[&p].rewards, l.supply(), l.base_fees_burned());
        let tx = StubExecutor::bound(Transaction::shielded(7, bundle(&l, [[21; 8], [22; 8]], [[23; 8], [24; 8]], gas::BUNDLE_BASE + tip, 0), Action::None));
        l.apply_tx(&tx, &p, &StubExecutor).unwrap();
        assert_eq!(l.validators()[&p].rewards, rewards, "nothing to the proposer");
        assert_eq!(l.supply().fees_paid, before.fees_paid);
        assert_eq!(l.base_fees_burned() - burned, gas::BUNDLE_BASE, "the base burned");
        assert_eq!(l.unsealed_fees()[&tx.hash()].0, tip, "the bucket holds the tip alone");
        assert!(l.audit().invariant_holds(), "{:?}", l.audit());
    }

    /// `burn_floor` with `prove_base` (§6.3): the burned amount is the floor *without*
    /// `prove_base` — for a Deploy, `BUNDLE_BASE + deploy_fee(words)` — and the bucket holds the
    /// tip plus `prove_base` whole, which the covering aggregate is paid. The bundle's floor is
    /// the old one plus `prove_base`: paying the old floor is `FeeTooLow` naming the new minimum.
    #[test]
    fn under_burn_floor_prove_base_is_bucketed_whole_and_never_burned() {
        let (mut l, kp) = split_chain(256, share_rules(true, true, Some(600_000)));
        let p = proposer(&l);
        let deploy = Action::Deploy { base_pc: 0, words: vec![0x13; 6], public: vec![] };
        let old_floor = gas::fee_floor(&deploy);
        let floor = old_floor + 600_000;
        let tip = 200_000;
        let old = StubExecutor::bound(Transaction::shielded(7, bundle(&l, [[21; 8], [22; 8]], [[23; 8], [24; 8]], old_floor, 0), deploy.clone()));
        assert_eq!(l.validate(&old, &StubExecutor), Err(TxError::FeeTooLow { min: floor, fee: old_floor }));
        let covered_tx = StubExecutor::bound(Transaction::shielded(7, bundle(&l, [[21; 8], [22; 8]], [[23; 8], [24; 8]], floor + tip, 0), deploy));
        assert_eq!(l.settled_floor(&covered_tx, None), floor, "settled_floor includes prove_base");
        let (rewards, burned) = (l.validators()[&p].rewards, l.base_fees_burned());
        l.apply_tx(&covered_tx, &p, &StubExecutor).unwrap();
        assert_eq!(l.base_fees_burned() - burned, old_floor, "the floor without prove_base burns");
        assert_eq!(l.validators()[&p].rewards, rewards, "the proposer keeps nothing at inclusion");
        assert_eq!(l.unsealed_fees()[&covered_tx.hash()].0, tip + 600_000, "the tip and prove_base bucketed");
        assert!(l.audit().invariant_holds(), "{:?}", l.audit());

        let tx = aggregate_tx(&l, &kp, 0, 1, vec![covered_tx.hash()], b"ok".to_vec());
        let covered = covered_records(&[1]);
        let subsidy = gas::subsidy(0, l.aggregation().unwrap());
        let want_cm = StubExecutor.note_commitment(&payout_addr().pk, &[0; 8], subsidy + tip + 600_000, 0, 1, &[9; 8]);
        assert_eq!(l.validate_aggregate(&tx, &covered, &StubExecutor).unwrap().payout_cm, want_cm);
        l.apply_aggregate(&tx, &covered, &StubExecutor).unwrap();
        assert!(l.has_commitment(&want_cm));
        assert!(l.audit().invariant_holds(), "{:?}", l.audit());
    }

    /// The 64th halving under `subsidy_net_of_fees` with both split fields: the schedule is 0, so
    /// the aggregate is paid its shares alone — and the shares now carry `prove_base` and the
    /// aggregator's 60 % of the base beside the tip. Nothing is minted; the audit holds.
    #[test]
    fn past_the_last_halving_the_net_subsidy_pays_shares_that_include_prove_base_and_the_base_part() {
        let mut rules = share_rules(false, false, Some(600_000));
        rules.subsidy_net_of_fees = Some(true);
        let (mut l, kp) = split_chain(256, rules);
        let p = proposer(&l);
        let tip = 60;
        let covered_tx =
            StubExecutor::bound(Transaction::shielded(7, bundle(&l, [[21; 8], [22; 8]], [[23; 8], [24; 8]], gas::BUNDLE_BASE + 600_000 + tip, 0), Action::None));
        l.apply_tx(&covered_tx, &p, &StubExecutor).unwrap();
        let cfg = l.aggregation().unwrap().clone();
        let mut s = l.supply();
        s.sealed_blocks = 64 * cfg.halving_blocks;
        l.set_supply(s);
        let before = l.supply();
        let shares = tip + 600_000 + 600_000;
        let payment = l.aggregate_payment(&[covered_tx.hash()], &cfg, 1, &[9; 8], &payout_addr(), &StubExecutor).unwrap();
        assert_eq!((payment.subsidy, payment.proving_shares, payment.total), (0, shares, shares));
        let tx = aggregate_tx(&l, &kp, 0, 1, vec![covered_tx.hash()], b"ok".to_vec());
        l.apply_aggregate(&tx, &covered_records(&[1]), &StubExecutor).unwrap();
        assert!(l.has_commitment(&payment.note));
        assert_eq!(l.supply().subsidised, before.subsidised, "nothing minted");
        assert!(l.audit().invariant_holds(), "{:?}", l.audit());
        // And at the schedule's start, the shares net against it: the mint is the shortfall.
        assert_eq!(minted_subsidy(gas::subsidy(0, &cfg), shares, l.fees()), gas::subsidy(0, &cfg) - shares);
    }

    /// `sealed_blocks` is the subsidy schedule's index: it counts included aggregates, never
    /// blocks — an idle chain consumes nothing of the schedule (spec §5.1).
    #[test]
    fn sealed_blocks_counts_aggregates_not_blocks() {
        let mut l = gated(256);
        let (a, _) = keys();
        let (kp, _) = keys();
        register(&mut l, &kp, 10);
        l.apply_block(&signed_block(&l, vec![], &a, 1), &StubExecutor).unwrap();
        l.apply_block(&signed_block(&l, vec![], &a, 2), &StubExecutor).unwrap();
        assert_eq!(l.supply().sealed_blocks, 0, "empty blocks do not consume the schedule");
        for (i, tag) in [30u8, 40].iter().enumerate() {
            let p = proposer(&l);
            l.bucket_excess(Hash::digest(&[*tag]), 0, p, u64::MAX);
            let tx = aggregate_tx(&l, &kp, i as u64, (i + 1) as u32, vec![Hash::digest(&[*tag])], b"ok".to_vec());
            l.apply_aggregate(&tx, &covered_records(&[1]), &StubExecutor).unwrap();
        }
        assert_eq!(l.supply().sealed_blocks, 2);
        assert_eq!(l.supply().subsidised, 2 * gas::subsidy(0, &cfg_with_window(256)));
        assert!(l.audit().invariant_holds(), "{:?}", l.audit());
    }

    /// The audit across the whole lifecycle (spec §5.3): a register, a fee-paying bundle, an
    /// aggregate covering it, an aggregator withdraw, and a slash (refused since INTERFACE-1) —
    /// after each, the pool plus the register adds up to exactly what the chain issued less what
    /// was slashed.
    #[test]
    fn the_supply_invariant_holds_across_register_aggregate_withdraw_and_slash() {
        let l = lifecycle(crate::ledger::fees::FeesConfig::default());
        assert_eq!(l.supply().subsidised, gas::subsidy(0, &cfg_with_window(2)), "the schedule, minted in full");
    }

    /// The same lifecycle under `fees.subsidy_net_of_fees` (`docs/fees.md` §1.3): the covering
    /// aggregate mints only the schedule's shortfall over its 60-unit proving share, and the
    /// audit holds after every step with `subsidised` carrying the minted part alone.
    #[test]
    fn the_supply_invariant_holds_across_the_lifecycle_under_subsidy_net_of_fees() {
        let l = lifecycle(crate::ledger::fees::FeesConfig { burn_base: None, subsidy_net_of_fees: Some(true), burn_floor: None, proposer_share_bps: None, prove_base: None, usd_subsidy: None });
        assert_eq!(l.supply().subsidised, gas::subsidy(0, &cfg_with_window(2)) - 60, "only the shortfall is minted");
        assert_eq!(l.supply().sealed_blocks, 1);
    }

    /// The lifecycle the two tests above audit, on a chain with the given `fees` section.
    fn lifecycle(fees: crate::ledger::fees::FeesConfig) -> Ledger {
        let (a, b) = keys();
        let validators: BTreeMap<Address, ValidatorEntry> = [entry(&a, 10), entry(&b, 10)].into_iter().collect();
        let mut l = Ledger::new(7, HC, validators, &StubExecutor);
        l.set_faucet(true);
        l.set_confidential(true);
        l.set_height(1);
        l.set_aggregation(Some(cfg_with_window(2)));
        l.set_fees(fees);
        let issued = 300 * crate::types::UNITS_PER_RAND;
        l.set_genesis_supply(issued - 20, 20);
        let check = |l: &Ledger, what: &str| {
            let audit = l.audit();
            assert!(audit.invariant_holds(), "{what}: {audit:?}");
        };
        check(&l, "genesis");

        // Register two aggregators: bonds leave the pool for the register, counted both sides.
        register(&mut l, &a, 10);
        register(&mut l, &b, 20);
        l.record_anchor(1);
        check(&l, "two registers");
        assert_eq!(l.supply().aggregator_bonds, 2 * cfg_with_window(2).bond);

        // A fee-paying bundle, then the aggregate covering it: subsidy minted, excess paid.
        let p = proposer(&l);
        let covered_tx = StubExecutor::bound(Transaction::shielded(
            7,
            bundle(&l, [[31; 8], [32; 8]], [[33; 8], [34; 8]], gas::BUNDLE_BASE + 60, 0),
            Action::None,
        ));
        l.apply_tx(&covered_tx, &p, &StubExecutor).unwrap();
        check(&l, "a fee-paying bundle");
        let agg_tx = aggregate_tx(&l, &a, 0, 1, vec![covered_tx.hash()], b"ok".to_vec());
        l.apply_aggregate(&agg_tx, &covered_records(&[1]), &StubExecutor).unwrap();
        check(&l, "the covering aggregate");

        // Unbond then withdraw `a`'s bond once the (window-2) release passes: the bond comes
        // back into the pool as a note, less the base the proposer takes.
        let unbond = Transaction {
            chain_id: 7,
            bundle: None,
            action: Action::UnbondAggregator {
                aggregator: a.public_key().address(),
                nonce: 1,
                signature: a.sign(
                    crate::types::actions::aggregator_unbond_message(7, &a.public_key().address(), 1).as_bytes()
                ),
            },
        };
        l.apply_tx(&unbond, &p, &StubExecutor).unwrap();
        check(&l, "unbond");
        l.set_height(1 + 2);
        let withdraw = Transaction {
            chain_id: 7,
            bundle: None,
            action: Action::WithdrawAggregator {
                aggregator: a.public_key().address(),
                nonce: 2,
                time: 3,
                r: [5; 8],
                envelope: env(),
                signature: a.sign(
                    crate::types::actions::aggregator_withdraw_message(
                        7,
                        &a.public_key().address(),
                        2,
                        3,
                        &[5; 8],
                        &env(),
                    )
                    .as_bytes(),
                ),
            },
        };
        l.apply_tx(&withdraw, &p, &StubExecutor).unwrap();
        check(&l, "withdraw");

        // A slash of `b` is refused (INTERFACE-1): nothing is destroyed, `slashed` stays 0, and
        // `b`'s bond is still in the register — the audit holds either way.
        let slash = Transaction {
            chain_id: 7,
            bundle: None,
            action: Action::SlashAggregator {
                a: Box::new(signed_header(&b, 0, vec![Hash::digest(b"x")])),
                b: Box::new(signed_header(&b, 0, vec![Hash::digest(b"y")])),
            },
        };
        assert!(matches!(
            l.apply_tx(&slash, &p, &StubExecutor),
            Err(crate::ledger::TxError::Aggregation(AggregationError::SlashingRetired))
        ));
        check(&l, "a refused slash");
        assert_eq!(l.supply().slashed, 0);
        assert_eq!(l.supply().aggregator_bonds, cfg_with_window(2).bond, "b's bond is still registered");
        l
    }

    /// The T4 interim closes (spec §4's admission, run at apply): a block carrying an
    /// `Aggregate` applies through the covered-carrying path — the payment lands, the counters
    /// move — and the same block without the records is refused at the aggregate's index with
    /// the signpost error.
    #[test]
    fn a_block_carrying_an_aggregate_applies_through_the_covered_carrying_path() {
        let (a, _) = keys();
        let mut l = gated(256);
        let (kp, _) = keys();
        register(&mut l, &kp, 10);
        let fee = gas::BUNDLE_BASE + 60;
        let covered_tx = StubExecutor::bound(Transaction::shielded(7, bundle(&l, [[21; 8], [22; 8]], [[23; 8], [24; 8]], fee, 0), Action::None));
        l.apply_block(&signed_block(&l, vec![covered_tx.clone()], &a, 1), &StubExecutor).unwrap();

        let tx = aggregate_tx(&l, &kp, 0, 1, vec![covered_tx.hash()], b"ok".to_vec());
        let mut sidecar: BTreeMap<usize, Vec<CoveredBundle>> = BTreeMap::new();
        sidecar.insert(0, covered_records(&[1]));
        let block = signed_block_with_covered(&l, vec![tx.clone()], &a, 2, &sidecar);
        // Without the records: the signpost, at the aggregate's index.
        match l.apply_block(&block, &StubExecutor) {
            Err(crate::ledger::BlockError::InvalidTx { index: 0, error: TxError::AggregateNeedsCovered }) => {}
            other => panic!("expected the signpost at index 0, got {other:?}"),
        }
        l.apply_block_with_covered(&block, &sidecar, &StubExecutor).unwrap();
        assert_eq!(l.supply().sealed_blocks, 1);
        assert!(!l.unsealed_fees().contains_key(&covered_tx.hash()), "the covered excess was paid out");
        let subsidy = gas::subsidy(0, &cfg_with_window(256));
        let want_cm = StubExecutor.note_commitment(&payout_addr().pk, &[0; 8], subsidy + 60, 0, 1, &[9; 8]);
        assert!(l.has_commitment(&want_cm), "the payout note is in the tree");
        assert!(l.audit().invariant_holds(), "{:?}", l.audit());
    }

    /// A block whose validity is decided before its root is compared: the header carries the
    /// pre-apply root, so a refusal must come from the transactions, never from the root check.
    fn unchecked_block(l: &Ledger, txs: Vec<Transaction>, key: &Keypair, height: u64) -> Block {
        let header = BlockHeader {
            height,
            view: height,
            parent: Hash::ZERO,
            proposer: key.public_key().clone(),
            timestamp_ms: height,
            tx_root: Block::tx_root(&txs),
            state_root: l.state_root(),
            justify: QuorumCertificate::genesis(Hash::ZERO),
        };
        Block::sign(&crate::types::SigningDomain::v0(Hash::ZERO), header, txs, key)
    }

    /// Two covered bundles in block 1, on a chain of `window`; the aggregator registered.
    fn two_covered(window: u64) -> (Ledger, Keypair, Keypair, Transaction, Transaction) {
        let (a, _) = keys();
        let mut l = gated(window);
        let (kp, _) = keys();
        register(&mut l, &kp, 10);
        let fee = gas::BUNDLE_BASE + 60;
        let c1 = StubExecutor::bound(Transaction::shielded(7, bundle(&l, [[21; 8], [22; 8]], [[23; 8], [24; 8]], fee, 0), Action::None));
        let c2 = StubExecutor::bound(Transaction::shielded(7, bundle(&l, [[31; 8], [32; 8]], [[33; 8], [34; 8]], fee, 0), Action::None));
        l.apply_block(&signed_block(&l, vec![c1.clone(), c2.clone()], &a, 1), &StubExecutor).unwrap();
        (l, a, kp, c1, c2)
    }

    /// "At most one `Aggregate` per block" is a block-validity rule, not proposer selection
    /// (the pre-v0.1 review's H1): a replica refuses the second, by index, before any root work.
    #[test]
    fn a_block_carrying_two_aggregates_is_refused_at_the_second() {
        let (mut l, a, kp, c1, c2) = two_covered(256);
        let t1 = aggregate_tx(&l, &kp, 0, 1, vec![c1.hash()], b"ok".to_vec());
        let t2 = aggregate_tx(&l, &kp, 1, 2, vec![c2.hash()], b"ok2".to_vec());
        let mut sidecar: BTreeMap<usize, Vec<CoveredBundle>> = BTreeMap::new();
        sidecar.insert(0, covered_records(&[1]));
        sidecar.insert(1, covered_records(&[2]));
        let block = unchecked_block(&l, vec![t1, t2], &a, 2);
        match l.apply_block_with_covered(&block, &sidecar, &StubExecutor) {
            Err(crate::ledger::BlockError::SecondAggregate { index: 1 }) => {}
            other => panic!("expected the second aggregate refused at index 1, got {other:?}"),
        }
        assert_eq!(l.supply().sealed_blocks, 0, "nothing applied");
    }

    /// A covered bundle is never coverable again, at apply (H1): the same proof bytes re-signed
    /// under the register's next nonce name a cover the ledger no longer holds, and the block
    /// is refused — no second subsidy, no second `sealed_blocks`.
    #[test]
    fn an_aggregate_over_an_already_covered_bundle_is_refused_under_a_fresh_nonce() {
        let (mut l, a, kp, c1, _) = two_covered(256);
        let mut sidecar: BTreeMap<usize, Vec<CoveredBundle>> = BTreeMap::new();
        sidecar.insert(0, covered_records(&[1]));
        let first = aggregate_tx(&l, &kp, 0, 1, vec![c1.hash()], b"ok".to_vec());
        l.apply_block_with_covered(&signed_block_with_covered(&l, vec![first], &a, 2, &sidecar), &sidecar, &StubExecutor)
            .unwrap();
        assert_eq!(l.supply().sealed_blocks, 1);
        let subsidised = l.supply().subsidised;
        let replay = aggregate_tx(&l, &kp, 1, 1, vec![c1.hash()], b"ok".to_vec());
        // Admission's half first (audit v6 HB-4): `validate_aggregate` is the pool's entry and
        // must name the sealed cover itself, not only the block apply below. (Step 4's explicit
        // membership check and step 5's payout derivation read the same set and refuse with the
        // same error, so this pins the refusal, not which of the two lines makes it.)
        match l.validate_aggregate(&replay, &sidecar[&0], &StubExecutor) {
            Err(TxError::Aggregation(AggregationError::CoverNotCoverable(h))) if h == c1.hash() => {}
            other => panic!("expected admission to refuse the sealed cover by name, got {:?}", other.map(|_| ())),
        }
        let block = unchecked_block(&l, vec![replay], &a, 3);
        match l.apply_block_with_covered(&block, &sidecar, &StubExecutor) {
            Err(crate::ledger::BlockError::InvalidTx {
                index: 0,
                error: TxError::Aggregation(AggregationError::CoverNotCoverable(h)),
            }) if h == c1.hash() => {}
            other => panic!("expected the sealed cover refused by name, got {other:?}"),
        }
        assert_eq!(l.supply().sealed_blocks, 1, "no second seal");
        assert_eq!(l.supply().subsidised, subsidised, "no second subsidy");
    }

    /// The window is a block-validity rule too (H1): once the bundle's window passed and the
    /// sweep resolved it, an aggregate naming it is refused at apply.
    #[test]
    fn an_aggregate_over_an_expired_cover_is_refused_at_apply() {
        let (mut l, a, kp, c1, _) = two_covered(2);
        // Block 1 carried the bundles, coverable until 3: the empty blocks 2 and 3 pass the window.
        l.apply_block(&signed_block(&l, vec![], &a, 2), &StubExecutor).unwrap();
        l.apply_block(&signed_block(&l, vec![], &a, 3), &StubExecutor).unwrap();
        assert!(l.unsealed_fees().is_empty(), "the window passed: both entries resolved");
        let mut sidecar: BTreeMap<usize, Vec<CoveredBundle>> = BTreeMap::new();
        sidecar.insert(0, covered_records(&[1]));
        let late = aggregate_tx(&l, &kp, 0, 4, vec![c1.hash()], b"ok".to_vec());
        let block = unchecked_block(&l, vec![late], &a, 4);
        match l.apply_block_with_covered(&block, &sidecar, &StubExecutor) {
            Err(crate::ledger::BlockError::InvalidTx {
                index: 0,
                error: TxError::Aggregation(AggregationError::CoverNotCoverable(h)),
            }) if h == c1.hash() => {}
            other => panic!("expected the expired cover refused by name, got {other:?}"),
        }
    }

    /// A bundle at exactly the floor has no excess but is a bundle all the same: it is recorded
    /// as coverable (excess 0) so an aggregate over it applies and pays the subsidy alone.
    #[test]
    fn a_bundle_at_the_base_fee_is_coverable_and_pays_the_subsidy_alone() {
        let (a, _) = keys();
        let mut l = gated(256);
        let (kp, _) = keys();
        register(&mut l, &kp, 10);
        let floor = StubExecutor::bound(Transaction::shielded(7, bundle(&l, [[21; 8], [22; 8]], [[23; 8], [24; 8]], gas::BUNDLE_BASE, 0), Action::None));
        l.apply_block(&signed_block(&l, vec![floor.clone()], &a, 1), &StubExecutor).unwrap();
        assert_eq!(l.unsealed_fees().get(&floor.hash()).map(|e| e.0), Some(0), "coverable, with no excess");
        let tx = aggregate_tx(&l, &kp, 0, 1, vec![floor.hash()], b"ok".to_vec());
        let mut sidecar: BTreeMap<usize, Vec<CoveredBundle>> = BTreeMap::new();
        sidecar.insert(0, covered_records(&[1]));
        l.apply_block_with_covered(&signed_block_with_covered(&l, vec![tx], &a, 2, &sidecar), &sidecar, &StubExecutor)
            .unwrap();
        let subsidy = gas::subsidy(0, &cfg_with_window(256));
        let want_cm = StubExecutor.note_commitment(&payout_addr().pk, &[0; 8], subsidy, 0, 1, &[9; 8]);
        assert!(l.has_commitment(&want_cm), "the payout note is the subsidy alone");
        assert!(!l.unsealed_fees().contains_key(&floor.hash()), "covered: never coverable again");
        assert!(l.audit().invariant_holds(), "{:?}", l.audit());
    }

    /// The sealed form binds the whole pruned transaction, not only its digest fields (the
    /// pre-v0.1 review's M1): a transaction hashes its bundle proof by digest, so the marker
    /// form hashes to the raw hash the certified tx root commits to, and a sync peer that
    /// substitutes an envelope (or anything else outside the proof) fails that root.
    #[test]
    fn a_sealed_block_binds_its_pruned_transactions_beyond_the_digest_fields() {
        use crate::consensus::PrunedBundle;
        let (a, _) = keys();
        let l = gated(256);
        let tx = StubExecutor::bound(Transaction::shielded(7, bundle(&l, [[1; 8], [2; 8]], [[3; 8], [4; 8]], gas::BUNDLE_BASE, 0), Action::None));
        let digest = StubExecutor.bundle_digest(&tx.bundle.as_ref().unwrap().digest_input());
        let mut pv = [0u64; crate::types::pv::NUM];
        // The covered proof's H_PUB is its transaction's binding (INTERFACE-6 checks it).
        let hpub = StubExecutor.public_digest(&tx.binding(&crate::types::BindingDomain::ChainId));
        for k in 0..8 {
            pv[pv::OUT0 + k] = digest[k] as u64;
            pv[pv::PUB0 + k] = hpub[k] as u64;
        }
        let proof_hash = Hash::digest(&tx.bundle.as_ref().unwrap().proof);
        let mut marker = crate::notes::PRUNED_PROOF_MARKER.to_vec();
        marker.extend_from_slice(proof_hash.as_bytes());
        let mut pruned_tx = tx.clone();
        pruned_tx.bundle.as_mut().unwrap().proof = marker;
        let side = PrunedBundle { tx_hash: tx.hash(), proof_hash, public_values: pv.to_vec(), shape: shape() };
        assert_eq!(pruned_tx.hash(), tx.hash(), "the marker form hashes to the raw hash");
        let mut forged = pruned_tx.clone();
        forged.bundle.as_mut().unwrap().envelopes[0].body = vec![0xEE; 16];
        assert_ne!(forged.hash(), tx.hash(), "a substituted envelope changes the hash");
        let block = Block::sign(&crate::types::SigningDomain::v0(Hash::ZERO), 
            BlockHeader {
                height: 1,
                view: 1,
                parent: Hash::ZERO,
                proposer: a.public_key().clone(),
                timestamp_ms: 1,
                tx_root: crate::crypto::merkle_root(&[tx.hash()]),
                state_root: Hash::ZERO,
                justify: QuorumCertificate::genesis(Hash::ZERO),
            },
            vec![forged],
            &a,
        );
        let mut after = l.clone();
        match after.apply_block_for_sync(&block, &BTreeMap::new(), std::slice::from_ref(&side), &StubExecutor) {
            Err(crate::ledger::BlockError::TxRootMismatch) => {}
            other => panic!("expected the substituted envelope refused by the tx root, got {other:?}"),
        }
    }

    /// The sealed form's ledger half (spec §7): a pruned bundle applies on the marker's
    /// membership and the digest binding — the public fields hash to the digest the covering
    /// aggregate's verified pv commits to — and every malformed variation is refused by name.
    #[test]
    fn a_pruned_bundle_applies_on_membership_and_the_digest_binding() {
        use crate::consensus::PrunedBundle;
        let (a, _) = keys();
        let l = gated(256);
        let p = proposer(&l);
        // A bundle whose "proof" is the marker form: the side table's pv carries the digest
        // its own public fields hash to.
        let tx = StubExecutor::bound(Transaction::shielded(7, bundle(&l, [[1; 8], [2; 8]], [[3; 8], [4; 8]], gas::BUNDLE_BASE, 0), Action::None));
        let digest = StubExecutor.bundle_digest(&tx.bundle.as_ref().unwrap().digest_input());
        let mut pv = [0u64; crate::types::pv::NUM];
        // The covered proof's H_PUB is its transaction's binding (INTERFACE-6 checks it).
        let hpub = StubExecutor.public_digest(&tx.binding(&crate::types::BindingDomain::ChainId));
        for k in 0..8 {
            pv[pv::OUT0 + k] = digest[k] as u64;
            pv[pv::PUB0 + k] = hpub[k] as u64;
        }
        // The marker carries the raw proof's digest — what the raw hash commits the proof by.
        let proof_hash = Hash::digest(&tx.bundle.as_ref().unwrap().proof);
        let mut marker = crate::notes::PRUNED_PROOF_MARKER.to_vec();
        marker.extend_from_slice(proof_hash.as_bytes());
        let mut pruned_tx = tx.clone();
        pruned_tx.bundle.as_mut().unwrap().proof = marker;
        let side = PrunedBundle {
            tx_hash: tx.hash(),
            proof_hash,
            public_values: pv.to_vec(),
            shape: shape(),
        };
        // The block carries the marker form; its root is over the *raw* hashes, as the table
        // attests.
        let root = crate::crypto::merkle_root(&[tx.hash()]);
        let block = Block::sign(&crate::types::SigningDomain::v0(Hash::ZERO), 
            BlockHeader {
                height: 1,
                view: 1,
                parent: Hash::ZERO,
                proposer: a.public_key().clone(),
                timestamp_ms: 1,
                tx_root: root,
                state_root: Hash::ZERO,
                justify: QuorumCertificate::genesis(Hash::ZERO),
            },
            vec![pruned_tx.clone()],
            &a,
        );
        // The ledger root must be computed by the same path: apply the pruned tx with the side
        // table, over a fresh clone.
        let root_after = {
            let mut after = l.clone();
            after.set_height(1);
            after.set_timestamp_ms(1);
            after.apply_transactions_for_sync(&[pruned_tx.clone()], &p, &BTreeMap::new(), std::slice::from_ref(&side), &StubExecutor).unwrap();
            after.sweep_expired_excesses(1, &p);
            after.record_anchor(1);
            after.state_root()
        };
        let mut header = block.header.clone();
        header.state_root = root_after;
        let block = Block::sign(&crate::types::SigningDomain::v0(Hash::ZERO), header, vec![pruned_tx.clone()], &a);

        let mut m = l.clone();
        m.apply_block_for_sync(&block, &BTreeMap::new(), std::slice::from_ref(&side), &StubExecutor)
            .expect("the pruned bundle applies on the table's attestation");
        assert!(m.is_spent(&[1; 8]) && m.has_commitment(&[3; 8]), "the public-field effects land");
        // And the fee split treats it like any bundle.
        assert_eq!(m.validators()[&p].rewards, gas::BUNDLE_BASE);
        // The pruned bundle's excess is bucketed under the *raw* hash — the hash an aggregate's
        // covers name — not the marker form's (spec §6.2's byte-identical replay).
        let mut rich_tx = StubExecutor::bound(Transaction::shielded(7, bundle(&l, [[5; 8], [6; 8]], [[7; 8], [8; 8]], gas::BUNDLE_BASE + 60, 0), Action::None));
        let rich_digest = StubExecutor.bundle_digest(&rich_tx.bundle.as_ref().unwrap().digest_input());
        let mut rich_pv = [0u64; crate::types::pv::NUM];
        let rich_hpub = StubExecutor.public_digest(&rich_tx.binding(&crate::types::BindingDomain::ChainId));
        for k in 0..8 {
            rich_pv[pv::OUT0 + k] = rich_digest[k] as u64;
            rich_pv[pv::PUB0 + k] = rich_hpub[k] as u64;
        }
        let rich_marker = {
            let mut m2 = crate::notes::PRUNED_PROOF_MARKER.to_vec();
            m2.extend_from_slice(Hash::digest(b"the rich raw proof").as_bytes());
            m2
        };
        rich_tx.bundle.as_mut().unwrap().proof = rich_marker;
        let rich_side = PrunedBundle {
            tx_hash: {
                // The raw hash: recompute the tx with a placeholder raw proof (any bytes —
                // the hash covers them, which is the point of the side table attesting it).
                let mut raw = StubExecutor::bound(Transaction::shielded(7, bundle(&l, [[5; 8], [6; 8]], [[7; 8], [8; 8]], gas::BUNDLE_BASE + 60, 0), Action::None));
                raw.bundle.as_mut().unwrap().proof = b"the rich raw proof".to_vec();
                raw.hash()
            },
            proof_hash: Hash::digest(b"the rich raw proof"),
            public_values: rich_pv.to_vec(),
            shape: shape(),
        };
        let mut m2 = l.clone();
        m2.set_height(1);
        m2.set_timestamp_ms(1);
        m2.apply_transactions_for_sync(&[rich_tx], &p, &BTreeMap::new(), std::slice::from_ref(&rich_side), &StubExecutor)
            .unwrap();
        assert!(
            m2.unsealed_fees().contains_key(&rich_side.tx_hash),
            "the excess is bucketed under the raw hash"
        );
        assert_eq!(m2.unsealed_fees().len(), 1, "and under no second key");

        // Without any side table the root still holds (the marker form hashes to the raw
        // hash), but the marker has no entry: the malformed-marker refusal, at its index.
        match l.clone().apply_block_for_sync(&block, &BTreeMap::new(), &[], &StubExecutor) {
            Err(crate::ledger::BlockError::InvalidTx { index: 0, error: TxError::InvalidBundleProof(_) }) => {}
            other => panic!("expected the unattested-marker refusal, got {other:?}"),
        }
        // And a table that simply does not attest this proof: the malformed-marker refusal,
        // at its index.
        let other_side = PrunedBundle {
            tx_hash: Hash::digest(b"some other tx"),
            proof_hash: Hash::digest(b"some other proof"),
            public_values: pv.to_vec(),
            shape: shape(),
        };
        match l.clone().apply_block_for_sync(&block, &BTreeMap::new(), std::slice::from_ref(&other_side), &StubExecutor) {
            Err(crate::ledger::BlockError::InvalidTx { index: 0, error: TxError::InvalidBundleProof(_) }) => {}
            other => panic!("expected the unattested-marker refusal, got {other:?}"),
        }
        // A table whose pv does not match the bundle's own fields: the binding refuses it.
        let mut forged = side.clone();
        forged.public_values[pv::OUT0] += 1;
        match l.clone().apply_block_for_sync(&block, &BTreeMap::new(), std::slice::from_ref(&forged), &StubExecutor) {
            Err(crate::ledger::BlockError::InvalidTx { index: 0, error: TxError::BadDigest }) => {}
            other => panic!("expected the binding's BadDigest, got {other:?}"),
        }
        // (A side-table raw hash that lies is not the ledger's check: the *coverage* rule is
        // the caller's, and the digest binding above is what anchors the content.)
    }

    /// The sealed form under the burn flags (spec §7, `docs/fees.md` §1.3): a block whose
    /// bundles — a transfer, a Deploy and a tier-14 Call under a `gas` section, each over its
    /// floor — are served in marker form with the side table replays under `burn_base +
    /// burn_floor` to exactly the raw block's `base_fees_burned`, `fees_paid`, `burned`, bucket
    /// and root. The Call is the leg that matters: its floor is `circuit_call_floor` at the
    /// proof's declared limit, which `settled_floor` reads only off the decoded `CallOutcome` —
    /// on `None` it falls back to the pre-verify `fee_floor`, which is smaller. So both paths
    /// must burn the tier-exact floor; a sync path that stopped handing the outcome to the burn
    /// would burn less than the raw block and fail here. (Only `bundle.proof` is pruned; a call's
    /// own proof is in the action.)
    #[test]
    fn a_pruned_block_replays_the_burn_floor_split_of_the_raw_block() {
        use crate::consensus::PrunedBundle;
        let (a, _) = keys();
        let mut l = gated(256);
        let p = proposer(&l);
        let prices = pruned_gas();
        l.set_gas(Some(prices.clone()));
        l.set_fees(crate::ledger::fees::FeesConfig { burn_base: Some(true), subsidy_net_of_fees: None, burn_floor: Some(true), proposer_share_bps: None, prove_base: None, usd_subsidy: None });
        let staked = l.supply().genesis_staked;
        l.set_genesis_supply(1_000 * crate::types::UNITS_PER_RAND, staked);
        // The program the Call runs, deployed before the block.
        let words = vec![0x17u32; 4];
        let program_deploy = Action::Deploy { base_pc: 0, words: words.clone(), public: vec![] };
        let d = StubExecutor::bound(Transaction::shielded(7, bundle(&l, [[90; 8], [91; 8]], [[92; 8], [93; 8]], gas::fee_floor(&program_deploy), 0), program_deploy));
        l.apply_tx(&d, &p, &StubExecutor).unwrap();
        l.record_anchor(1);
        let id = crate::program::program_id(0, &words);

        let deploy = Action::Deploy { base_pc: 0, words: vec![0x13; 6], public: vec![] };
        let deploy_floor = gas::fee_floor(&deploy);
        let limit = gas::gas_max(14, 0, 0);
        let call_proof = StubExecutor::make_proof_with_gas(&id, 14, [7; 8], limit);
        let call = Action::Call { program: id, proof: call_proof.clone(), input_envelope: None };
        let call_floor = gas::circuit_call_floor(prices.gas_price, prices.byte_price, limit, call_proof.len());
        assert!(call_floor > gas::fee_floor(&call), "the tier-exact floor exceeds the pre-verify fallback");
        let raw = vec![
            StubExecutor::bound(Transaction::shielded(7, bundle(&l, [[1; 8], [2; 8]], [[3; 8], [4; 8]], gas::BUNDLE_BASE + 40, 0), Action::None)),
            StubExecutor::bound(Transaction::shielded(7, bundle(&l, [[5; 8], [6; 8]], [[7; 8], [8; 8]], deploy_floor + 60, 0), deploy)),
            StubExecutor::bound(Transaction::shielded(7, bundle(&l, [[9; 8], [10; 8]], [[11; 8], [12; 8]], call_floor + 80, 0), call)),
        ];
        // Each bundle's marker form and its side-table entry, exactly as the pruned-bundle test
        // builds them.
        let (pruned, sides): (Vec<Transaction>, Vec<PrunedBundle>) = raw
            .iter()
            .map(|tx| {
                let digest = StubExecutor.bundle_digest(&tx.bundle.as_ref().unwrap().digest_input());
                let hpub = StubExecutor.public_digest(&tx.binding(&crate::types::BindingDomain::ChainId));
                let mut pv = [0u64; crate::types::pv::NUM];
                for k in 0..8 {
                    pv[pv::OUT0 + k] = digest[k] as u64;
                    pv[pv::PUB0 + k] = hpub[k] as u64;
                }
                let proof_hash = Hash::digest(&tx.bundle.as_ref().unwrap().proof);
                let mut marker = crate::notes::PRUNED_PROOF_MARKER.to_vec();
                marker.extend_from_slice(proof_hash.as_bytes());
                let mut m = tx.clone();
                m.bundle.as_mut().unwrap().proof = marker;
                assert_eq!(m.hash(), tx.hash(), "the marker form hashes to the raw hash");
                (m, PrunedBundle { tx_hash: tx.hash(), proof_hash, public_values: pv.to_vec(), shape: shape() })
            })
            .unzip();

        let raw_block = signed_block(&l, raw.clone(), &a, 1);
        let marker_block = Block::sign(&crate::types::SigningDomain::v0(Hash::ZERO), raw_block.header.clone(), pruned, &a);
        let mut from_raw = l.clone();
        from_raw.apply_block(&raw_block, &StubExecutor).expect("the raw block applies");
        let mut from_marker = l.clone();
        from_marker
            .apply_block_for_sync(&marker_block, &BTreeMap::new(), &sides, &StubExecutor)
            .expect("the marker block applies on the side table at the raw block's root");

        let floors = gas::BUNDLE_BASE + deploy_floor + call_floor;
        for (path, after) in [("raw", &from_raw), ("pruned", &from_marker)] {
            assert_eq!(after.base_fees_burned() - l.base_fees_burned(), floors, "{path}: the base, the Deploy's floor and the Call's circuit_call_floor burn");
            assert_eq!(after.supply().burned - l.supply().burned, floors, "{path}: burned moves by the floors alone");
            assert_eq!(after.supply().fees_paid, l.supply().fees_paid, "{path}: an aggregating chain under burn_floor pays the proposer nothing at inclusion");
            assert_eq!(after.validators()[&a.address()].rewards, l.validators()[&a.address()].rewards, "{path}: the proposer keeps nothing");
            let tips: u64 = raw.iter().map(|t| after.unsealed_fees()[&t.hash()].0).sum();
            assert_eq!(tips, 40 + 60 + 80, "{path}: each bundle's tip is bucketed");
            assert!(after.audit().invariant_holds(), "{path}: {:?}", after.audit());
        }
        assert_eq!(from_marker.unsealed_fees(), from_raw.unsealed_fees(), "the bucket");
        assert_eq!(from_marker.state_root(), from_raw.state_root(), "the root");
    }

    /// A `gas` section at chain 18's fixed prices (100 per gas, 800 per KiB, the tier-14 bundle
    /// pin), for the pruned-replay test's Call.
    fn pruned_gas() -> gas::GasConfig {
        gas::GasConfig { gas_price: 100, byte_price: 800, bundle_gas_limit: gas::gas_max(14, 0, 0), metering: gas::GasMetering::Circuit, dynamic: None }
    }

    /// The proposer–validator invariant for an aggregate-carrying block: the root a proposer
    /// computes by trial-applying the aggregate onto the parent's ledger is the root every
    /// validator recomputes through `apply_block_with_covered` — the same txs, the same order,
    /// the same covered records.
    #[test]
    fn the_proposers_trial_apply_and_the_validators_block_apply_compute_one_root() {
        let (a, _) = keys();
        let mut l = gated(256);
        let (kp, _) = keys();
        register(&mut l, &kp, 10);
        let covered_tx = StubExecutor::bound(Transaction::shielded(7, bundle(&l, [[21; 8], [22; 8]], [[23; 8], [24; 8]], gas::BUNDLE_BASE + 60, 0), Action::None));
        l.apply_block(&signed_block(&l, vec![covered_tx.clone()], &a, 1), &StubExecutor).unwrap();

        let tx = aggregate_tx(&l, &kp, 0, 2, vec![covered_tx.hash()], b"ok".to_vec());
        let covered = covered_records(&[1]);
        let mut sidecar: BTreeMap<usize, Vec<CoveredBundle>> = BTreeMap::new();
        sidecar.insert(0, covered.clone());

        // The proposer's computation (HotStuff::propose's shape): clone the parent ledger, set
        // height and timestamp, trial-apply the aggregate onto it, read the root.
        let parent = l.clone();
        let mut trial = parent.clone();
        trial.set_height(2);
        trial.set_timestamp_ms(2);
        trial.apply_aggregate(&tx, &covered, &StubExecutor).unwrap();
        let header_root = trial.state_root();

        // The validators' computation: apply_block_with_covered of a block built over that root.
        let block = signed_block_with_covered(&parent, vec![tx.clone()], &a, 2, &sidecar);
        let mut v = parent.clone();
        v.apply_block_with_covered(&block, &sidecar, &StubExecutor).unwrap();
        assert_eq!(v.state_root(), header_root, "the proposer's root is the validators' root");
        assert_eq!(block.header.state_root, header_root, "and the block carries it");
    }

    fn signed_header(kp: &Keypair, nonce: u64, covers: Vec<Hash>) -> crate::types::SignedAggregateHeader {
        let aggregator = kp.public_key().address();
        let proof_hash = Hash::digest(b"p");
        let signature = kp.sign(aggregate_signing_hash(7, nonce, 9, &[1; 8], &covers, &proof_hash, &Hash::ZERO, 0).as_bytes());
        crate::types::SignedAggregateHeader { aggregator, nonce, time: 9, r: [1; 8], covers, proof_hash, signature }
    }
}
