//! Pending transaction pool: validated against the tip ledger and offered to the proposer by
//! fee.
//!
//! A redacted chain has no senders and no nonces, so there is no per-sender ordering left to
//! do: a bundle is admissible or it is not, and two bundles are only related to each other when
//! they touch the same note. What replaces the old nonce bookkeeping is *conflict* tracking —
//! the pool never holds two transactions that spend the same nullifier, create the same
//! commitment, or consume the same bridge attestation digest, because at most one of them could
//! ever be included and carrying the other only wastes the proposer's block space and a
//! (~20 ms) proof verification per gossip round. Some of those commitments are not in the
//! transaction at all: the notes the *ledger* creates — a `Withdraw`'s deposit, whose owner is
//! the payout address in the register, a `BridgeAttest`'s, whose amount and asset come from
//! the attestation and the registry, and an `Aggregate`'s payout (spec §4 step 5), whose amount
//! is the subsidy the block would pay. Two of either can collide over one note just as two
//! bundles can collide over an output, so `Ledger::derived_commitment` answers for all three
//! and the pool claims what it answers — through `Ledger::derived_commitments`, which adds the
//! up to four notes an RPL-2 `Invoke` pays out.
//!
//! **Two pooled invokes on one cell are not a pool conflict.** An `Invoke` reads and writes
//! program cells, and two of them that write the same `(program, key)`, or where one reads a
//! cell the other writes, cannot both be mined — yet the pool holds both. A cell is not a
//! one-shot resource like a nullifier: which of the two applies depends on the order the
//! proposer packs them in and on the state at that moment, and either may be the one that fits
//! (a transition that read what the other writes is *valid* after it). Refusing the second at
//! the door would let anyone park a cheap invoke on a contended cell and keep every other
//! caller of that program out of the pool until it mined. So the rule is the ledger's alone:
//! the proposer trial-applies candidates in fee order and skips one that fails against the
//! state an earlier one left (`HotStuff::propose`'s packing loop), and after the block the
//! loser's read no longer matches — [`Mempool::applies`] asks `program_state::still_applies` —
//! so it is pruned at that tip, not re-offered. The cost of a loser is one trial apply on a
//! clone, with both proofs' verdicts already in the verify cache.

use randprotocol_core::bridge::BridgeError;
use randprotocol_core::confidential::ConfidentialExecutor;
use randprotocol_core::ledger::bridge_notes;
use randprotocol_core::ledger::staking::StakingError;
use randprotocol_core::ledger::tokens::TokenError;
use randprotocol_core::notes::{word8_from_bytes, word8_to_hex};
use randprotocol_core::{Action, Address, Hash, Ledger, Transaction, TxError, Word8};
use serde::Serialize;
use std::collections::{BTreeSet, HashMap};
use std::time::Instant;

#[derive(Debug, thiserror::Error, PartialEq, Eq, Clone)]
pub enum MempoolError {
    #[error("{0}")]
    Invalid(TxError),
    #[error("already in mempool")]
    Duplicate,
    #[error("conflicts with a pending transaction over {}", word8_to_hex(.0))]
    Conflict(Word8),
    /// Two relayers raced the same bridge attestation. Their transactions share no nullifier and
    /// no commitment *of their own*, so the digest is what tells them apart — unless the two
    /// happened to choose the same blinding for the deposit, in which case the note they both
    /// derive collides first and the conflict is reported over that note instead.
    #[error("conflicts with a pending transaction over bridge attestation {0}")]
    AttestationConflict(Hash),
    #[error("mempool full")]
    Full,
    /// Private multisig phase 4 (spec §3.5): a multisig auth proof arrived before this node's
    /// multisig auth verifier key is ready. Retryable — not `Invalid`, so never judged permanent,
    /// never `RefusedCache`d, and no peer is penalised for it.
    #[error("{0}")]
    Warming(&'static str),
    /// Audit v10, PERP-1 (a): this pool already holds [`MAX_PERP_ACCOUNT_POOLED`] fee-less perp
    /// actions (orders, cancels, withdrawal requests) of the named account. A `Full`-class
    /// verdict about this node's pool, never about the transaction: retryable, not cached, no
    /// peer penalised.
    #[error("mempool holds {MAX_PERP_ACCOUNT_POOLED} fee-less perp actions of account {0} already; it waits for them to mine")]
    PerpAccountFull(String),
    /// Audit v10, PERP-1 (b): this pool holds its cap of fee-less perp actions over every
    /// account ([`MAX_PERP_POOLED`]), so one more cannot crowd a fee-paying bundle. `Full`-class.
    #[error("mempool full of fee-less perp actions ({MAX_PERP_POOLED}); it waits for a block or a proof")]
    PerpPoolFull,
    /// Audit v10, PERP-1 (e) / PERP-101: the chain has `unproved` recorded block digests no state
    /// proof has covered — [`PERP_BACKPRESSURE_WINDOWS`] windows' worth or more — so this node
    /// admits no new order until a prover catches up. Deposits, cancels, withdrawals, oracle
    /// prices and state proofs are unaffected. `Full`-class: retryable, never cached.
    #[error("the exchange has {unproved} unproved block digests ({max} is this node's limit for new orders); retry once a state proof lands")]
    PerpBackpressure { unproved: usize, max: usize },
    /// PERP-101: under `sparse_windows`, the tip is `behind` heights past the proved height —
    /// [`PERP_BACKPRESSURE_WINDOWS`] × `max_window_heights` or more — so this node admits no new
    /// order until a prover catches up. The same scope and class as `PerpBackpressure`.
    #[error("the exchange is {behind} heights past its proved height ({max} is this node's limit for new orders); retry once a state proof lands")]
    PerpHeightBackpressure { behind: u64, max: u64 },
    /// I-4: a `PerpCancel` whose target nonce no order of the account took — neither accepted in
    /// its nonce window nor pooled here. Retryable (the order may yet arrive), never cached.
    #[error("the cancel names order nonce {0}, which no order of this account has taken")]
    PerpCancelUnknownOrder(u64),
    /// CON-60 (b): a state proof whose shape this node holds no verifier key for, while the
    /// [`ColdKeyBudget`] is spent. Retryable, never cached, no peer penalised; a proof of a shape
    /// the node has a key for always passes.
    #[error("this node is at its limit of verifier-key builds for new state-proof shapes; retry later")]
    StateProofBusy,
    /// CON-601: a state proof above this node's tier cap ([`Mempool::set_state_proof_tier_cap`],
    /// `--max-state-proof-tier`, by default sized from the host's memory) whose shape this node
    /// holds no verifier key for. The key build alone would take more memory than the node
    /// allows it, so the proof is refused before any work on it: not verified, pooled, relayed
    /// or proposed here. A statement about this node, never the proof: not cached, no peer
    /// penalised; a node with more memory admits it, and a block carrying it applies as always.
    #[error("this node admits no state proof above tier {cap} to its pool (a tier-{tier} verifier-key build exceeds its memory); submit it to a node with more memory")]
    StateProofAboveNodeTier { tier: u8, cap: u8 },
    /// PERP-6, node policy on every chain: a state proof whose payouts total more collateral
    /// than the exchange can hold on this tip ([`Mempool::payout_ceiling`]). The ledger refuses
    /// such a proof itself only under genesis `perps.bound_payouts` (`PayoutExceedsCollateral`);
    /// on a chain without it (chain 21) the proof is valid, so this is a statement about what
    /// this node pools, relays and proposes, never about the message: not cached, no peer
    /// penalised, and a block carrying one still applies.
    #[error("the state proof pays {want} collateral units, more than the {ceiling} the exchange can hold; this node does not pool it")]
    StateProofOverpays { want: u128, ceiling: u128 },
    /// MSA-4, node policy: a `CreateMultisig` while the register already holds this node's
    /// `--max-multisig-accounts` ([`Mempool::set_multisig_account_cap`]). The ledger refuses a
    /// create itself only past genesis `multisig.max_accounts` (`RegisterFull`), which chain 21
    /// does not set; this is what this node pools, relays and proposes, never a verdict on the
    /// transaction: not cached, no peer penalised, and a block carrying one still applies.
    #[error("the multisig register holds {held} accounts, this node's limit of {cap} for new ones; it does not pool a CreateMultisig")]
    MultisigAtNodeCap { held: u64, cap: u64 },
    /// Issue #157: the admission byte budget ([`crate::admission::AdmissionBudget`]) cannot take
    /// this transaction now. Retryable, never cached, no peer penalised; `rand_sendTransaction`
    /// answers it as `-32005`.
    #[error("{0}")]
    AdmissionBusy(crate::admission::AdmissionBusy),
}

/// The refusal a `Warming` deferral carries, as `rand_sendTransaction` reports it.
pub const MSAUTH_WARMING: &str = "the multisig auth key is still warming; retry in a minute";

/// Audit v10, PERP-1 (a): the most fee-less perp actions (`PerpOrder`, `PerpCancel`,
/// `PerpWithdraw`) one account may have pooled at once. An order pays no fee, so without a count
/// one trading key could fill the pool's 10 000 slots for nothing; a block takes at most
/// `MAX_ACCOUNT_INPUTS_PER_BLOCK` (8) of an account's inputs, so sixteen is two blocks' worth in
/// flight — plenty for a market maker, nothing for a flood. Node policy, never a validity rule.
pub const MAX_PERP_ACCOUNT_POOLED: usize = 16;
/// Audit v10, PERP-1 (b): the most fee-less perp actions the pool holds over every account, so
/// they can never crowd out fee-paying bundles whatever the account cap allows. With the ledger's
/// 15 accounts at 16 each the account cap already binds first (240); this is the backstop for an
/// engine with more slots.
pub const MAX_PERP_POOLED: usize = 1024;
/// Audit v10, PERP-1 (e): with this many `max_window_blocks` of recorded digests unproved, the
/// prover is too far behind for new orders to settle in reasonable time, and this node admits
/// none (`MempoolError::PerpBackpressure`) until a state proof lands. Four windows at chain 21's
/// 64 is 256 digests.
pub const PERP_BACKPRESSURE_WINDOWS: usize = 4;

impl MempoolError {
    /// Whether the same transaction may succeed if sent again later, unchanged: a deferral
    /// (`Warming`, `StateProofBusy`) or a full pool (`Full` and the perp caps). Everything
    /// else is a verdict on the transaction or its conflicts.
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            MempoolError::Warming(_)
                | MempoolError::Full
                | MempoolError::PerpAccountFull(_)
                | MempoolError::PerpPoolFull
                | MempoolError::PerpBackpressure { .. }
                | MempoolError::PerpHeightBackpressure { .. }
                | MempoolError::PerpCancelUnknownOrder(_)
                | MempoolError::StateProofBusy
                | MempoolError::AdmissionBusy(_)
        )
    }
}

/// The account a fee-less perp input is from (audit v10, PERP-1): an order's, a cancel's or a
/// withdrawal request's. `None` for every other action — a `PerpDeposit` rides a fee-paying
/// bundle and is bounded by it, an oracle and a state proof are no input.
fn fee_less_perp_account(action: &Action) -> Option<&randprotocol_core::ledger::perps::AccountId> {
    match action {
        Action::PerpOrder { account, .. } | Action::PerpCancel { account, .. } | Action::PerpWithdraw { account, .. } => {
            Some(account)
        }
        _ => None,
    }
}

/// What a transaction claims of the pool, as [`Mempool::precheck`] worked it out: the commitments
/// it creates — including the note the *ledger* would derive for a `Withdraw`, a `BridgeAttest`
/// or an `Aggregate`'s payout, which is not on the wire — and the register nonce slot it takes,
/// if any.
///
/// Returned rather than recomputed because the derivation costs a note hash and a registry lookup,
/// and because the caller that pools the transaction is not always the one that screened it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claims {
    pub commitments: Vec<Word8>,
    /// See [`claimed_nonce`]: `None` for every action but a bundle-less `Unbond` or `Withdraw`,
    /// or an `Aggregate`.
    pub claim: Option<(Address, u64)>,
    /// See [`claimed_token_slot`]: a token's `mint_nonce` for a `TokenMint` or `SetAuthority`,
    /// the registry index for a `RegisterToken`, `None` otherwise.
    pub token: Option<TokenClaim>,
    /// The floor this transaction was admitted against (spec 2026-09-28 §7's ordering key).
    pub floor: u64,
    /// A call's declared `GAS_LIMIT` on a chain with the genesis `gas` section, else `None`
    /// (audit v6, CH-9): what the pool re-prices the call from at selection, when the prices
    /// have moved since it was admitted.
    pub gas_limit: Option<u64>,
    /// Pooled transactions to drop so this one fits under the pool's byte cap (audit v6, CH-7;
    /// [`MAX_POOL_BLOCKS`]): each ranked strictly below it, cheapest per KiB first. Empty while
    /// the pool is under the cap, and always for a governance action.
    pub evict: Vec<Hash>,
    /// For a `BridgeAttest`, the bridge's `rotation_nonce` on the ledger it was screened against
    /// (audit v6, BRG-12); `None` for everything else. The attestation's post-quantum
    /// co-signatures were verified against the PQ guardian set of that moment, and a
    /// `RotatePqGuardians` replaces the set: once the nonce has moved the pooled verdict is no
    /// longer the ledger's, and the transaction leaves ([`Mempool::still_applies`]).
    pub bridge_rotation: Option<u64>,
}

/// A token-registry slot at most one pooled transaction may hold (H4 review minor): the ledger
/// accepts exactly one transaction per slot, so two pooled holders are a block that dies on its
/// own candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TokenClaim {
    /// Token `asset`'s `mint_nonce` — consumed by a `TokenMint` *and* by a `SetAuthority`,
    /// which share the counter.
    Nonce { asset: u32, nonce: u64 },
    /// The registry index a `RegisterToken` is held to (`TokenError::IndexMismatch`).
    Index(u32),
}

impl TokenClaim {
    /// A display key for the conflict, through the same `Conflict(Word8)` the other maps use:
    /// a tag word (`"tokn"` or `"tidx"`), the index, and the nonce's two halves.
    fn conflict_key(&self) -> Word8 {
        match *self {
            TokenClaim::Nonce { asset, nonce } => {
                [u32::from_le_bytes(*b"tokn"), asset, nonce as u32, (nonce >> 32) as u32, 0, 0, 0, 0]
            }
            TokenClaim::Index(index) => [u32::from_le_bytes(*b"tidx"), index, 0, 0, 0, 0, 0, 0],
        }
    }
}

/// The token-registry slot `action` consumes, if any — see [`TokenClaim`].
fn claimed_token_slot(action: &Action) -> Option<TokenClaim> {
    match action {
        Action::TokenMint { asset, nonce, .. } | Action::SetAuthority { asset, nonce, .. } => {
            Some(TokenClaim::Nonce { asset: *asset, nonce: *nonce })
        }
        Action::RegisterToken { index, .. } => Some(TokenClaim::Index(*index)),
        _ => None,
    }
}

/// A pooled transaction and the commitments it claims.
///
/// The claims are remembered rather than recomputed because one of them is not on the wire: the
/// note a `Withdraw`, a `BridgeAttest` or an `Aggregate` makes the ledger create comes from the
/// register or the asset registry, via `Ledger::derived_commitment`, so a transaction leaving
/// the pool could not name it again without a ledger to hand.
struct Pooled {
    tx: Transaction,
    commitments: Vec<Word8>,
    /// The register nonce this transaction claims, for an `Unbond`, a `Withdraw` or an
    /// `Aggregate` — see [`claimed_nonce`].
    claim: Option<(Address, u64)>,
    /// The token-registry slot it claims — see [`claimed_token_slot`].
    token: Option<TokenClaim>,
    /// When this transaction entered the pool, for `Mempool::info`'s oldest-entry age.
    since: Instant,
    /// `tx.encoded_len()`, taken once at admission: that is a full re-encode (a ~1.2 MB proof
    /// included), and `info` and `candidates_within` would otherwise pay it per entry per call.
    len: usize,
    /// The floor this transaction was admitted against — see [`Claims::floor`].
    floor: u64,
    /// See [`Claims::gas_limit`].
    gas_limit: Option<u64>,
    /// See [`Claims::bridge_rotation`].
    bridge_rotation: Option<u64>,
    /// This entry's place in the pool's arrival order (audit v10, PERP-1 (c)): the tie-break
    /// among candidates of equal rank, surplus and fee, ahead of the hash — so grinding a
    /// transaction's hash buys no place in a block, and the eviction mirror takes the latest
    /// arrival first. Per pool, never on the wire: two nodes may order a tie differently, which
    /// only the proposer's choice decides.
    seq: u64,
}

/// The register nonce a bundle-less `Unbond` or `Withdraw` claims — and the aggregator
/// register's nonce-consuming actions, one register over: an `Aggregate`'s (spec §4 step 5)
/// and an `UnbondAggregator`'s or `WithdrawAggregator`'s `(aggregator, nonce)`. `None` for
/// every other action. Two pooled transactions can never both apply at the same nonce — the
/// register accepts only the one matching its current nonce — so this is a pool-level claim
/// exactly like a commitment: at most one pooled transaction may hold it.
fn claimed_nonce(action: &Action) -> Option<(Address, u64)> {
    match action {
        Action::Unbond { validator, nonce, .. } | Action::Withdraw { validator, nonce, .. } => {
            Some((*validator, *nonce))
        }
        Action::Aggregate { aggregator, nonce, .. }
        | Action::UnbondAggregator { aggregator, nonce, .. }
        | Action::WithdrawAggregator { aggregator, nonce, .. } => Some((*aggregator, *nonce)),
        // Bridge hardening B1: the bridge's one `pause_nonce`, which a pause and an unpause share.
        // There is no address to key it on — the bridge is one register of one — so the zero
        // address stands in, and `claim_key`'s role keeps it apart from every validator's.
        Action::PauseMints { nonce, .. } | Action::UnpauseMints { nonce, .. } => Some((Address([0; 32]), *nonce)),
        // B4: the bridge's `list_nonce`, shared the same way by a registration and a listing.
        Action::RegisterBridgedToken { nonce, .. } | Action::ListBacking { nonce, .. } => Some((Address([0; 32]), *nonce)),
        // Bridge rules v2: the bridge's `rotation_nonce`, shared by the two rotations.
        Action::RotatePqGuardians { nonce, .. } | Action::RotatePauseKey { nonce, .. } => Some((Address([0; 32]), *nonce)),
        // Audit v6, BRG-14: the same `rotation_nonce`, which a possession-carrying rotation and a
        // cancel spend too.
        Action::RotatePqGuardiansV2 { nonce, .. }
        | Action::RotatePauseKeyV2 { nonce, .. }
        | Action::CancelRotation { nonce, .. }
        | Action::CancelRotationQuorum { nonce, .. } => Some((Address([0; 32]), *nonce)),
        // Genesis vesting: the entry's nonce, which the beneficiary's three actions share, and
        // the revokers' own (`Entry::revoke_nonce`, audit v6 STAKE-4) — both keyed on the entry's
        // 32-byte id, kept apart from every address and from each other by `claim_key`'s role.
        Action::ClaimVested { entry, nonce, .. }
        | Action::RevokeVesting { entry, nonce, .. }
        | Action::BondVested { entry, nonce, .. }
        | Action::UnbondVested { entry, nonce, .. } => Some((Address(*entry), *nonce)),
        // Audit v6, STAKE-2: an admission's candidate. The ledger admits a key once
        // (`AlreadyAdmitted` the second time), so two pooled votes for one candidate — two voter
        // sets, two transaction ids — are a block that dies on its own second candidate. There
        // is no nonce; the slot is the candidate's address under `claim_key`'s own role.
        Action::AdmitValidator { candidate, .. } => Some((candidate.address(), 0)),
        // The second hardening fork: a ceiling vote claims its row — the ledger takes one ceiling
        // per row at a time (a second, lower or equal, is `CeilingNotRaised`), so two pooled votes
        // for one row are a block that dies on its second. Role 12, under the row's address.
        Action::AdmitStake { validator, .. } => Some((*validator, 0)),
        // Audit v6, STAKE-1: evidence claims `(offender, view)` — one slash per offender per
        // jail at the ledger, so two pooled pairs for one view (a third header, another order)
        // are a block that dies on its second. Role 8 keeps it apart from the offender's own
        // `Unbond` at that nonce.
        Action::SlashEquivocation { first, .. } => Some((first.header.proposer.address(), first.header.view)),
        // Multisig: the account's one nonce, which a pay and a rotate share — keyed on the
        // account's 32-byte id, kept apart from every address and entry id by `claim_key`'s role.
        Action::MultisigPay { account, nonce, .. } | Action::MultisigRotate { account, nonce, .. } => {
            Some((Address(*account), *nonce))
        }
        // The RAND price vote (`fees.usd_subsidy`): the ledger's one price nonce, which every
        // update spends — a register of one, so the zero address under role 10, like the
        // bridge's counters under theirs.
        Action::SetRandPrice { nonce, .. } => Some((Address([0; 32]), *nonce)),
        // The randomness beacon (genesis `beacon`): a validator's commit nonce, its own counter
        // in the beacon's state — role 11 keeps it apart from the validator's `Unbond` nonce. A
        // `BeaconReveal` claims nothing: validation refuses it, so it is never pooled.
        Action::BeaconCommit { validator, nonce, .. } => Some((*validator, *nonce)),
        _ => None,
    }
}

/// A display key for a `(validator, nonce)` conflict: the validator's address bytes, reported
/// through the same `Conflict(Word8)` the commitment and nullifier maps use. The nonce itself is
/// not part of the key — for a given validator, at most one nonce is ever claimed at a time.
fn claim_conflict_key(validator: &Address) -> Word8 {
    word8_from_bytes(validator.as_bytes()).expect("an address is exactly 32 bytes, like a Word8")
}

/// The claims map's key: the register the nonce belongs to, so one keypair's two roles — a
/// validator's `Unbond` and an aggregator's `Aggregate` at the same nonce — never collide over
/// a slot the two registers do not share (chain-9 runs both roles on the same ops keys).
/// The six bridge governance actions (bridge hardening B1/B4, bridge rules v2): the emergency
/// pause, its lifting, the two listings and the two rotations. They are exempt from the pool's
/// capacity refusal and ordered ahead of fee order among a block's candidates (node I4) — a
/// brake that can be crowded out is not a brake, and a key rotation after a compromise is the
/// same kind of thing. All are safe only because [`claimed_nonce`]/[`claim_key`] already bound
/// roles 2, 3 and 4 to one pooled transaction each, which tests assert.
///
/// Audit v6, STAKE-2 adds the validator set's own vote, `AdmitValidator`: bundle-less and
/// fee-less, so fee order would sort it behind everything that pays. Its exemption is bounded
/// differently — one pooled admission per candidate (role 7), each of which passed a quorum of
/// the voting set's signatures at admission, and at most `staking::MAX_ADMITTED` of them before
/// the ledger refuses the next. STAKE-1's `SlashEquivocation` is the same kind of thing — fee-less
/// evidence that must reach a block while the offender still leads — bounded by one pooled pair
/// per `(offender, view)` (role 8), each admitted only with two of a registered validator's own
/// signatures. The RAND price vote, `SetRandPrice`, is the same vote over the next price nonce:
/// one pooled update per nonce (role 10), each admitted only with a quorum of the voting set.
fn is_governance(action: &Action) -> bool {
    matches!(
        action,
        Action::PauseMints { .. }
            | Action::UnpauseMints { .. }
            | Action::RegisterBridgedToken { .. }
            | Action::ListBacking { .. }
            | Action::RotatePqGuardians { .. }
            | Action::RotatePauseKey { .. }
            | Action::AdmitValidator { .. }
            | Action::SlashEquivocation { .. }
            | Action::RotatePqGuardiansV2 { .. }
            | Action::RotatePauseKeyV2 { .. }
            | Action::CancelRotation { .. }
            // The second hardening fork's quorum cancel (role 4, the rotation nonce) and the
            // set's ceiling vote (role 12, one per row, each a quorum of the voting set).
            | Action::CancelRotationQuorum { .. }
            | Action::AdmitStake { .. }
            | Action::SetRandPrice { .. }
            // The beacon's commit: fee-less, and what a validator needs in a block to get its
            // slots back. One pooled commit per validator and nonce (role 11), each admitted only
            // with that registered validator's own signature.
            | Action::BeaconCommit { .. }
    )
}

/// The pool holds at most this many blocks' worth of transaction bytes (audit v6, CH-7): eight
/// times the ledger's `max_block_bytes` — 160 MiB on a 20 MiB-block chain. The count cap alone
/// (10 000) bounded nothing in bytes when a transaction runs from 1.3 MB to over 12 MB. Eight
/// blocks is more than a proposer can use before the pool is refilled by gossip; past it an
/// entry that pays more per KiB displaces the cheapest (see [`Mempool::make_room`]).
pub const MAX_POOL_BLOCKS: usize = 8;

/// A transaction's fee above its floor, per KiB of its encoding (spec 2026-09-28 §7): the key the
/// proposer ranks candidates by under a price, and the key the byte cap evicts by (audit v6,
/// CH-7) — what a byte of this transaction pays beyond what it must.
fn surplus_per_kib(fee: u64, floor: u64, len: usize) -> u128 {
    (fee.saturating_sub(floor) as u128 * 1024) / len.max(1) as u128
}

fn claim_key(action: &Action, claim: &(Address, u64)) -> (u8, Address, u64) {
    let role = match action {
        Action::Aggregate { .. } | Action::UnbondAggregator { .. } | Action::WithdrawAggregator { .. } => 1u8,
        Action::PauseMints { .. } | Action::UnpauseMints { .. } => 2,
        Action::RegisterBridgedToken { .. } | Action::ListBacking { .. } => 3,
        Action::RotatePqGuardians { .. } | Action::RotatePauseKey { .. } => 4,
        Action::RotatePqGuardiansV2 { .. }
        | Action::RotatePauseKeyV2 { .. }
        | Action::CancelRotation { .. }
        | Action::CancelRotationQuorum { .. } => 4,
        Action::ClaimVested { .. } | Action::BondVested { .. } | Action::UnbondVested { .. } => 5,
        // STAKE-4: a revoke's nonce is the revokers' counter, so its slot is its own — a pooled
        // claim never holds it.
        Action::RevokeVesting { .. } => 6,
        Action::AdmitValidator { .. } => 7,
        Action::SlashEquivocation { .. } => 8,
        Action::MultisigPay { .. } | Action::MultisigRotate { .. } => 9,
        Action::SetRandPrice { .. } => 10,
        Action::BeaconCommit { .. } => 11,
        Action::AdmitStake { .. } => 12,
        _ => 0,
    };
    (role, claim.0, claim.1)
}

pub struct Mempool {
    txs: HashMap<Hash, Pooled>,
    /// Which pooled transaction spends each nullifier — one owner per nullifier, always.
    nullifiers: HashMap<Word8, Hash>,
    /// Which pooled transaction creates each commitment: a bundle's two output slots, a mint's
    /// single note, or the deposit a `Withdraw` or a `BridgeAttest` will make the ledger create.
    commitments: HashMap<Word8, Hash>,
    /// Which pooled transaction claims each register's next action — an `Unbond` or `Withdraw`'s
    /// `(validator, nonce)`, an `Aggregate`'s `(aggregator, nonce)` — keyed by register and
    /// address the same way `commitments` claims a note (see [`claim_key`]).
    claims: HashMap<(u8, Address, u64), Hash>,
    /// Which pooled transaction holds each token-registry slot: a token's `mint_nonce`, or the
    /// next registration index (see [`TokenClaim`]).
    token_claims: HashMap<TokenClaim, Hash>,
    /// Which pooled transaction consumes each bridge attestation digest. A digest is spendable
    /// once, like a nullifier, but it is not a field of the transaction — see
    /// `Transaction::bridge_digests`.
    digests: HashMap<Hash, Hash>,
    /// The sum of every pooled entry's `len`, kept on insert and on `remove_one` — the only two
    /// places `txs` changes — so `info` reads it rather than summing the pool on the node loop.
    bytes: usize,
    max_size: usize,
    /// The keys whose faucet `Mint`s this pool admits (`admission::faucet_minters`,
    /// RESCAN-LEDGER-1), set once by the node from its genesis. `None` — a pool nobody configured,
    /// every unit test's — is no policy, the ledger's rule alone.
    faucet_minters: Option<BTreeSet<Address>>,
    /// This node's gas policy (spec 2026-09-28 §4.1, Phase 0), set once from its
    /// `--gas-price`/`--byte-price`. `None` — a pool nobody configured, every unit test's — is no
    /// policy, the ledger's own `fee_floor` alone.
    gas_policy: Option<randprotocol_core::gas::GasPolicy>,
    /// RPL-3 (final fix wave, I1): the pooled `PerpStateProof` holding the pool's one reserved
    /// slot ([`Mempool::takes_reserved_slot`]), if any.
    reserved_proof: Option<Hash>,
    /// Audit v10, PERP-1 (a): how many fee-less perp actions each account has pooled, kept on
    /// `admit` and `remove_one` like `bytes`; an account leaves the map at zero.
    perp_accounts: HashMap<randprotocol_core::ledger::perps::AccountId, usize>,
    /// PERP-1 (b): the sum of `perp_accounts`, against `perp_pool_cap`.
    perp_pooled: usize,
    /// [`MAX_PERP_POOLED`], lowered by a test to reach it with the ledger's fifteen accounts.
    perp_pool_cap: usize,
    /// PERP-1 (c): the next [`Pooled::seq`].
    next_seq: u64,
    /// N-1: pooled `PerpOrder`s by (account, nonce), kept on `admit`/`remove_one`.
    perp_orders: HashMap<(randprotocol_core::ledger::perps::AccountId, u64), usize>,
    /// N-1: `PerpOrder`s queued for or in verification on this node ([`Mempool::verify_queued`]).
    queued_perp_orders: HashMap<(randprotocol_core::ledger::perps::AccountId, u64), usize>,
    /// CON-60 (b): the bucket over cold state-proof key builds of foreign shapes ([`ColdKeyBudget`]).
    cold_keys: ColdKeyBudget,
    /// CON-60 (b): the separate reserve for cold canonical shapes, which no other shape drains.
    lineage_keys: ColdKeyBudget,
    /// CON-60: the cost the gate just computed, keyed by transaction hash and the tip's height,
    /// for the `state_proof_queued` that follows it ([`Mempool::cost_once`]).
    last_cost: std::sync::Mutex<Option<(Hash, u64, ProofCost)>>,
    /// CON-601: the highest state-proof tier this node verifies for its pool when the key is not
    /// built ([`MempoolError::StateProofAboveNodeTier`]); `u8::MAX`, no cap, unless set.
    state_proof_tier_cap: u8,
    /// MSA-4: the register size at which this node stops pooling `CreateMultisig`
    /// ([`MempoolError::MultisigAtNodeCap`], `--max-multisig-accounts`); `None`, no cap.
    multisig_account_cap: Option<u64>,
}

/// CON-60 (b): the burst of verifier-key builds for state-proof shapes this node has no key for
/// ("cold" shapes) — and one more every [`COLD_KEY_BUILD_INTERVAL`] after. A tier-18 key build is
/// over a minute in a debug build and gigabytes, so this bounds what junk proofs of fresh shapes
/// cost a node: at most `burst + elapsed / interval` builds, whatever is sent.
pub const COLD_KEY_BUILD_BURST: u32 = 2;
/// CON-60 (b): the refill interval of [`COLD_KEY_BUILD_BURST`]'s bucket.
pub const COLD_KEY_BUILD_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);

/// CON-601: the heap one state-proof verifier-key build at `tier` peaks at, as documented and
/// rounded up: 14 MB at tier 10, 53 MB at 12, 209 MB at 14, ~0.84 GB at 16 (a counting
/// allocator), 3.3–4 GB at 18 (3.56 GB resident measured; msauth's tier-18 build 4.0 GB), growing
/// 4× a tier step — so 16 MiB · 4^((tier − 10) / 2), which is 1 GiB at 16, 4 GiB at 18 and 16 GiB
/// at 20 (`docs/perps.md`, "State-proof verifier keys"; `executor::PERP_GENERAL_KEYS`).
pub fn state_proof_key_build_peak_bytes(tier: u8) -> u64 {
    let steps = u32::from(tier.saturating_sub(10) / 2);
    (16u64 << 20).saturating_mul(4u64.saturating_pow(steps))
}

/// CON-601: the share of the host's memory one state-proof key build may take,
/// [`default_state_proof_tier_cap`]'s budget: three quarters. A node is ~1.4 GB resident at rest
/// on a 2 GB host, so even that leans on swap at tier 16; past it the kernel kills the node.
pub const STATE_PROOF_KEY_BUILD_RAM_SHARE: (u64, u64) = (3, 4);

/// CON-601: the default `--max-state-proof-tier`: the highest perps proof tier whose key build
/// ([`state_proof_key_build_peak_bytes`]) fits in [`STATE_PROOF_KEY_BUILD_RAM_SHARE`] of
/// `total_ram_bytes` — 16 on a 2 GB or 4 GB host, 18 from about 5.73 GB, 20 from about 22.9 GB —
/// and never below the lowest tier. `0` (the OS did not say) sets no cap (`u8::MAX`). The node's
/// default is [`state_proof_tier_cap_for`], which counts the cgroup ceiling and the node's own
/// resident size as well (audit v13, CON-701); this is that rule with neither.
pub fn default_state_proof_tier_cap(total_ram_bytes: u64) -> u8 {
    if total_ram_bytes == 0 {
        return u8::MAX;
    }
    tier_cap_within(total_ram_bytes)
}

/// Audit v13, CON-701: the default `--max-state-proof-tier` sized from the memory this node can
/// still take, not the host's total alone: the host's RAM, or its cgroup's ceiling
/// (`memory.high`/`memory.max`, [`cgroup_memory_limit_bytes`]) when that is lower, less what the
/// node already holds resident (`rss`). [`STATE_PROOF_KEY_BUILD_RAM_SHARE`] of that headroom must
/// hold the build's documented peak ([`state_proof_key_build_peak_bytes`]). On host e — 7.9 GB,
/// `MemoryHigh=85%` (6.7 GB), the node ~5 GB resident — that is 16, where the host total gave 18.
/// With neither a cgroup ceiling nor a resident size (macOS) it is
/// [`default_state_proof_tier_cap`] of the total. `total_ram_bytes == 0` sets no cap.
pub fn state_proof_tier_cap_for(total_ram_bytes: u64, cgroup_limit: Option<u64>, rss: Option<u64>) -> u8 {
    if total_ram_bytes == 0 {
        return u8::MAX;
    }
    let ceiling = cgroup_limit.map_or(total_ram_bytes, |l| l.min(total_ram_bytes));
    tier_cap_within(ceiling.saturating_sub(rss.unwrap_or(0)))
}

/// The highest tier whose key-build peak fits in [`STATE_PROOF_KEY_BUILD_RAM_SHARE`] of
/// `headroom_bytes`, never below the lowest tier.
fn tier_cap_within(headroom_bytes: u64) -> u8 {
    let (num, den) = STATE_PROOF_KEY_BUILD_RAM_SHARE;
    let budget = (u128::from(headroom_bytes) * u128::from(num) / u128::from(den)) as u64;
    let tiers = randprotocol_core::ledger::perps::TIERS;
    tiers.iter().copied().filter(|t| state_proof_key_build_peak_bytes(*t) <= budget).max().unwrap_or(tiers[0])
}

/// Audit v14, CON-701: the cap a node without `--max-state-proof-tier` holds from its start until
/// its first re-reading (`node::STATE_PROOF_TIER_CAP_REFRESH` later): the v0.8.5 rule's value on
/// every host that can build a tier-16 key at all. The memory-left rule read at startup sees a
/// process that has not grown yet (under ~1 GB resident), so a 7.9 GB host read 18 for its first
/// minute and a free forged tier-18 header still bought the 3.56 GB key build while the node grew.
pub const STATE_PROOF_TIER_CAP_AT_START: u8 = 16;

/// Audit v14, CON-701: the default cap at startup — the lower of the memory-left rule's reading
/// (`measured`, [`host_state_proof_tier_cap`]) and [`STATE_PROOF_TIER_CAP_AT_START`]. The startup
/// reading can lower the cap (a 1 GB host is 14) and never raises it past the held value; only a
/// re-reading taken once the node has run for a while does.
pub fn startup_state_proof_tier_cap(measured: u8) -> u8 {
    measured.min(STATE_PROOF_TIER_CAP_AT_START)
}

/// CON-701: where the memory-left rule reads this process's cgroup v2 ceiling and resident size.
/// [`HostMemorySources::linux`] is the real one; a test points it at a fixture tree (audit v14,
/// CON-752: the readers run nowhere but Linux, so they are testable only this way elsewhere).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostMemorySources {
    /// The cgroup v2 mount.
    pub cgroup_root: std::path::PathBuf,
    /// This process's cgroup membership (its `0::` line is the v2 path).
    pub proc_self_cgroup: std::path::PathBuf,
    /// This process's status (`VmRSS`).
    pub proc_self_status: std::path::PathBuf,
}

impl HostMemorySources {
    /// The kernel's own files.
    pub fn linux() -> Self {
        HostMemorySources {
            cgroup_root: "/sys/fs/cgroup".into(),
            proc_self_cgroup: "/proc/self/cgroup".into(),
            proc_self_status: "/proc/self/status".into(),
        }
    }

    /// The least finite `memory.high` or `memory.max` over this process's cgroup v2 and its
    /// ancestors; `None` when there is none or it cannot be read (macOS, cgroup v1).
    pub fn cgroup_memory_limit_bytes(&self) -> Option<u64> {
        let cg = std::fs::read_to_string(&self.proc_self_cgroup).ok()?;
        cgroup_memory_limit_under(&self.cgroup_root, cgroup_v2_path(&cg)?)
    }

    /// This process's resident size; `None` where the status file is not (macOS).
    pub fn process_rss_bytes(&self) -> Option<u64> {
        parse_vm_rss(&std::fs::read_to_string(&self.proc_self_status).ok()?)
    }

    /// [`state_proof_tier_cap_for`] of `total_ram_bytes` and these sources' two readings.
    pub fn state_proof_tier_cap(&self, total_ram_bytes: u64) -> u8 {
        state_proof_tier_cap_for(total_ram_bytes, self.cgroup_memory_limit_bytes(), self.process_rss_bytes())
    }
}

/// CON-701: [`state_proof_tier_cap_for`] on this host now — its RAM, this process's cgroup
/// ceiling and its resident size. Read at startup (where [`startup_state_proof_tier_cap`] holds
/// it down) and again on the node's status tick (the node grows to its working size after the
/// start).
pub fn host_state_proof_tier_cap() -> u8 {
    HostMemorySources::linux().state_proof_tier_cap(randprotocol_prover::memory::total_bytes())
}

/// CON-701: the cgroup v2 path in `/proc/self/cgroup` (the `0::` line); `None` without one
/// (cgroup v1 only, or not Linux).
fn cgroup_v2_path(proc_self_cgroup: &str) -> Option<&str> {
    proc_self_cgroup.lines().find_map(|l| l.strip_prefix("0::")).map(str::trim).filter(|p| p.starts_with('/'))
}

/// CON-701: a `memory.high` or `memory.max` value; `max` (no limit) and junk are `None`.
fn parse_cgroup_memory_limit(s: &str) -> Option<u64> {
    s.trim().parse().ok()
}

/// CON-701: `VmRSS` from `/proc/self/status`, in bytes.
fn parse_vm_rss(status: &str) -> Option<u64> {
    let kb = status.lines().find_map(|l| l.strip_prefix("VmRSS:"))?.trim().strip_suffix("kB")?.trim();
    kb.parse::<u64>().ok().map(|k| k.saturating_mul(1024))
}

/// CON-701: the least finite `memory.high` or `memory.max` over the cgroup at `cgroup_path` (as
/// `/proc/self/cgroup` names it, `/a/b`) under the cgroup v2 mount `root`, and over every
/// ancestor up to the mount itself (a slice's limit binds the services under it too); `None`
/// when no level sets one. The walk never leaves `root`.
pub fn cgroup_memory_limit_under(root: &std::path::Path, cgroup_path: &str) -> Option<u64> {
    let mut dir = root.join(cgroup_path.trim_start_matches('/'));
    let mut least: Option<u64> = None;
    loop {
        for f in ["memory.high", "memory.max"] {
            if let Some(v) = std::fs::read_to_string(dir.join(f)).ok().as_deref().and_then(parse_cgroup_memory_limit) {
                least = Some(least.map_or(v, |l| l.min(v)));
            }
        }
        if dir.as_path() == root || !dir.starts_with(root) || !dir.pop() {
            return least;
        }
    }
}

/// CON-701: [`HostMemorySources::cgroup_memory_limit_bytes`] of the kernel's files.
pub fn cgroup_memory_limit_bytes() -> Option<u64> {
    HostMemorySources::linux().cgroup_memory_limit_bytes()
}

/// CON-701: this process's resident size; `None` where `/proc` is not (macOS).
pub fn process_rss_bytes() -> Option<u64> {
    HostMemorySources::linux().process_rss_bytes()
}

/// CON-60 (b): what verifying a transaction costs in verifier-key builds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProofCost {
    /// No build: not a state proof, its key is built, or it is refused before any key.
    Free,
    /// A build of this chain's canonical shape (the reserve).
    Canonical,
    /// A build of any other shape (the general bucket).
    Foreign,
}

/// CON-60 (b), node policy (never a validity rule): a token bucket over the verifier-key builds
/// state proofs make this node do. A proof whose shape's key is built — the engine's, which the
/// node pins once a proof of it verifies, warms at startup from its chain's committed proofs, and
/// keeps when a committed block carries one — never needs a token, so junk of any shape cannot
/// delay it. A proof of a cold shape takes a token when it is queued; with none left it is
/// `StateProofBusy` (retryable, never cached, no peer penalised, no timing in the message).
/// Nothing a refusal does moves the bucket: a junk proof costs one token, its own build.
#[derive(Debug)]
pub struct ColdKeyBudget {
    tokens: f64,
    at: Option<Instant>,
}

impl Default for ColdKeyBudget {
    fn default() -> ColdKeyBudget {
        ColdKeyBudget { tokens: COLD_KEY_BUILD_BURST as f64, at: None }
    }
}

impl ColdKeyBudget {
    fn level(&self, now: Instant) -> f64 {
        let gained = self.at.map_or(0.0, |at| now.saturating_duration_since(at).as_secs_f64() / COLD_KEY_BUILD_INTERVAL.as_secs_f64());
        (self.tokens + gained).min(COLD_KEY_BUILD_BURST as f64)
    }

    /// Whether a cold build may be queued at `now` (no token taken).
    pub fn available(&self, now: Instant) -> bool {
        self.level(now) >= 1.0
    }

    /// Take a token at `now`; `false` (nothing taken) when there is none.
    pub fn take(&mut self, now: Instant) -> bool {
        self.tokens = self.level(now);
        self.at = Some(now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Every commitment `tx` claims: the ones it carries, plus the deposit `ledger` would derive for
/// it. Two transactions claiming one commitment can never both be included, so the pool holds at
/// most one of them — which is what makes a second `Withdraw` paying the same note, or a second
/// relayer's `BridgeAttest` deriving it, a conflict here rather than a transaction the proposer
/// silently drops at its trial apply.
fn claimed_commitments(tx: &Transaction, ledger: &Ledger, executor: &dyn ConfidentialExecutor) -> Vec<Word8> {
    let mut v = tx.commitments();
    // The plural form: an RPL-2 `Invoke` pays out up to four notes, each a leaf two pooled
    // transactions could collide over exactly as they could over a mint's one.
    v.extend(ledger.derived_commitments(tx, executor));
    v
}

/// A snapshot of the pool's occupancy for `rand_getMempoolInfo`: how many transactions it
/// holds, their combined encoded size, and how long the oldest of them has waited — `None` when
/// the pool is empty, since there is no entry to date it against.
#[derive(Clone, Debug, Serialize)]
pub struct MempoolInfo {
    pub count: usize,
    pub bytes: usize,
    pub oldest_ms: Option<u64>,
    pub max_count: usize,
}

impl Mempool {
    pub fn new(max_size: usize) -> Mempool {
        Mempool {
            txs: HashMap::new(),
            nullifiers: HashMap::new(),
            commitments: HashMap::new(),
            claims: HashMap::new(),
            token_claims: HashMap::new(),
            digests: HashMap::new(),
            bytes: 0,
            max_size,
            faucet_minters: None,
            gas_policy: None,
            reserved_proof: None,
            perp_accounts: HashMap::new(),
            perp_pooled: 0,
            perp_pool_cap: MAX_PERP_POOLED,
            next_seq: 0,
            perp_orders: HashMap::new(),
            queued_perp_orders: HashMap::new(),
            cold_keys: ColdKeyBudget::default(),
            lineage_keys: ColdKeyBudget::default(),
            last_cost: std::sync::Mutex::new(None),
            state_proof_tier_cap: u8::MAX,
            multisig_account_cap: None,
        }
    }

    /// MSA-4: refuse, at the pre-screen and the direct insert, every `CreateMultisig` while the
    /// ledger's multisig register holds `cap` accounts or more
    /// ([`MempoolError::MultisigAtNodeCap`]); `None`, the default, is no cap. Node policy, never
    /// a validity rule: for a chain whose genesis sets no `multisig.max_accounts`.
    pub fn set_multisig_account_cap(&mut self, cap: Option<u64>) {
        self.multisig_account_cap = cap;
    }

    /// MSA-4: `Err` for a `CreateMultisig` on a register at this node's cap — one length read.
    fn multisig_create_gate(&self, tx: &Transaction, ledger: &Ledger) -> Result<(), MempoolError> {
        let (Some(cap), Action::CreateMultisig { .. }) = (self.multisig_account_cap, &tx.action) else { return Ok(()) };
        let held = ledger.multisig().map_or(0, |r| r.len() as u64);
        if held >= cap {
            return Err(MempoolError::MultisigAtNodeCap { held, cap });
        }
        Ok(())
    }

    /// CON-601: refuse, at the pre-screen, every state proof above `tier` whose key this node has
    /// not built ([`MempoolError::StateProofAboveNodeTier`]). Node policy, never a validity rule.
    pub fn set_state_proof_tier_cap(&mut self, tier: u8) {
        self.state_proof_tier_cap = tier;
    }

    /// CON-601: the cap [`Self::set_state_proof_tier_cap`] set (`u8::MAX` for none).
    pub fn state_proof_tier_cap(&self) -> u8 {
        self.state_proof_tier_cap
    }

    /// CON-601: `Err` for a state proof whose declared tier — read off its header alone, no
    /// ledger, segment or verifier work — is above this node's cap while its shape has no key
    /// built here. First in [`Self::precheck`], so such a proof never reaches the cold-build gate,
    /// the verify queue or a key build.
    fn state_proof_tier_gate(&self, tx: &Transaction, executor: &dyn ConfidentialExecutor) -> Result<(), MempoolError> {
        let Action::PerpStateProof { proof, .. } = &tx.action else { return Ok(()) };
        let Some(shape) = executor.perp_proof_shape(proof) else { return Ok(()) };
        if shape.tier > self.state_proof_tier_cap && !executor.perp_key_ready(&shape) {
            return Err(MempoolError::StateProofAboveNodeTier { tier: shape.tier, cap: self.state_proof_tier_cap });
        }
        Ok(())
    }

    /// PERP-6: the most collateral the exchange can hold on `ledger`, from consensus state alone
    /// — an upper bound on what an honest engine could pay out, on every chain:
    ///
    /// - under genesis `bound_payouts`, the chain's own count ([`Perps::collateral_held`]:
    ///   `initial_collateral + collateral_in − collateral_out`), the ledger's rule;
    /// - RAND collateral without it: `initial_collateral + rand_in − rand_out`, the pair the
    ///   supply audit reads, counted from genesis on every node;
    /// - a token without it: the token's total supply. A deposit moves no supply, so whatever the
    ///   exchange holds is part of it. (The `collateral_in`/`collateral_out` counters are not
    ///   used here: off `bound_payouts` they start at a node's v0.8.2 roll, not at genesis, and
    ///   would refuse honest payouts of earlier deposits.)
    ///
    /// `None` without a perps section, or for a collateral token the registry does not list (the
    /// ledger's own rules decide then).
    ///
    /// [`Perps::collateral_held`]: randprotocol_core::ledger::perps::Perps::collateral_held
    pub fn payout_ceiling(ledger: &Ledger) -> Option<u128> {
        let p = ledger.perps()?;
        if p.config.bound_payouts {
            return Some(p.collateral_held());
        }
        match p.config.collateral_asset {
            0 => Some((p.config.initial_collateral as u128 + p.rand_in as u128).saturating_sub(p.rand_out as u128)),
            asset => ledger.tokens()?.get(asset).map(|t| t.total_supply as u128),
        }
    }

    /// PERP-6: `Err` for a state proof whose payouts total more than [`Self::payout_ceiling`] —
    /// sums and one lookup, before the ledger's segment, any key or the verify queue. On a chain
    /// with `bound_payouts` the ledger's `PayoutExceedsCollateral` says the same; elsewhere this
    /// keeps a proof that mints collateral nobody deposited out of this node's pool, gossip and
    /// proposals. Node policy, never a validity rule.
    fn state_proof_payout_gate(tx: &Transaction, ledger: &Ledger) -> Result<(), MempoolError> {
        let Action::PerpStateProof { payouts, .. } = &tx.action else { return Ok(()) };
        let Some(ceiling) = Self::payout_ceiling(ledger) else { return Ok(()) };
        let want: u128 = payouts.iter().map(|po| po.amount as u128).sum();
        if want > ceiling {
            return Err(MempoolError::StateProofOverpays { want, ceiling });
        }
        Ok(())
    }

    /// CON-60 (b): what verifying `tx` would cost this node in verifier keys ([`ProofCost`]).
    /// Cold only when the shape has no key built *and* the proof passes every rule the ledger and
    /// the executor apply before a key is touched — the ledger's cheap state-proof rules (which
    /// build the tip's segment), then `perp_proof_admissible` (the executor's header rules and the
    /// verifier's own pre-key prefix against the genesis `engine_hc`, the segment's public digest,
    /// the genesis pin) — so a proof refused for free never spends a token. A cold proof of this
    /// chain's canonical shape is `Canonical`; any other cold proof `Foreign`.
    fn state_proof_cost(tx: &Transaction, ledger: &Ledger, executor: &dyn ConfidentialExecutor) -> ProofCost {
        let (Action::PerpStateProof { proof, to_height, .. }, Some(p)) = (&tx.action, ledger.perps()) else { return ProofCost::Free };
        let Some(shape) = executor.perp_proof_shape(proof) else { return ProofCost::Free };
        if executor.perp_key_ready(&shape) {
            return ProofCost::Free;
        }
        let Ok(segment) = randprotocol_core::ledger::perps::state_proof_segment_on(ledger, tx, executor) else {
            return ProofCost::Free;
        };
        let c = &p.config;
        // Engine v2 fork: the image this window is verified against (the fork's from its height on).
        let Some((engine_hc, plh)) = randprotocol_core::ledger::perps::engine_for_window(ledger, *to_height) else {
            return ProofCost::Free;
        };
        let plh = if c.engine_program_log_height == 0 { 0 } else { plh };
        if !executor.perp_proof_admissible(proof, &engine_hc, c.max_tier, &segment, plh) {
            return ProofCost::Free;
        }
        if executor.perp_shape_canonical(&shape) {
            ProofCost::Canonical
        } else {
            ProofCost::Foreign
        }
    }

    /// [`Self::state_proof_cost`] once per queued transaction. The gate (`fresh`) always computes
    /// it and leaves it for the `state_proof_queued` that follows it on the same tip, which reads
    /// it back only for the same transaction at the same tip height (`fresh` false) and takes it.
    /// A precheck that fails after the gate drops it ([`Mempool::precheck`]), so a cost is never
    /// reused across a tip, a change in key readiness or a later resubmission.
    fn cost_once(&self, tx: &Transaction, ledger: &Ledger, executor: &dyn ConfidentialExecutor, fresh: bool) -> ProofCost {
        if !matches!(tx.action, Action::PerpStateProof { .. }) {
            return ProofCost::Free;
        }
        let (h, at) = (tx.hash(), ledger.height());
        let mut last = self.last_cost.lock().unwrap_or_else(|e| e.into_inner());
        if !fresh {
            if let Some((lh, lat, c)) = last.take() {
                if (lh, lat) == (h, at) {
                    return c;
                }
            }
            return Self::state_proof_cost(tx, ledger, executor);
        }
        let c = Self::state_proof_cost(tx, ledger, executor);
        *last = Some((h, at, c));
        c
    }

    fn forget_cost(&self) {
        *self.last_cost.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// CON-60 (b): `Ok` unless `tx` is a state proof that would cost a key build and its bucket
    /// — the reserve for the chain's canonical shapes, the general one otherwise — is spent.
    fn state_proof_gate(&self, tx: &Transaction, ledger: &Ledger, executor: &dyn ConfidentialExecutor) -> Result<(), MempoolError> {
        let now = Instant::now();
        let ok = match self.cost_once(tx, ledger, executor, true) {
            ProofCost::Free => true,
            ProofCost::Canonical => self.lineage_keys.available(now),
            ProofCost::Foreign => self.cold_keys.available(now),
        };
        if ok {
            Ok(())
        } else {
            Err(MempoolError::StateProofBusy)
        }
    }

    /// CON-60 (b): `tx` passed [`Mempool::precheck`] and is queued for verification; a state proof
    /// that will cost a key build takes a token from its bucket.
    pub fn state_proof_queued(&mut self, tx: &Transaction, ledger: &Ledger, executor: &dyn ConfidentialExecutor) {
        let now = Instant::now();
        match self.cost_once(tx, ledger, executor, false) {
            ProofCost::Free => {}
            ProofCost::Canonical => {
                self.lineage_keys.take(now);
            }
            ProofCost::Foreign => {
                self.cold_keys.take(now);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn lineage_keys_mut(&mut self) -> &mut ColdKeyBudget {
        &mut self.lineage_keys
    }

    #[cfg(test)]
    pub(crate) fn cold_keys_mut(&mut self) -> &mut ColdKeyBudget {
        &mut self.cold_keys
    }

    /// [`MAX_PERP_POOLED`] lowered, so a test reaches the pool-wide cap before the account cap
    /// (15 accounts × 16) does.
    #[cfg(test)]
    pub(crate) fn with_perp_pool_cap(mut self, cap: usize) -> Mempool {
        self.perp_pool_cap = cap;
        self
    }

    /// How many fee-less perp actions `account` has pooled (audit v10, PERP-1 (a)).
    pub fn perp_pooled_for(&self, account: &randprotocol_core::ledger::perps::AccountId) -> usize {
        self.perp_accounts.get(account).copied().unwrap_or(0)
    }

    /// How many fee-less perp actions the pool holds in all (PERP-1 (b)).
    pub fn perp_pooled(&self) -> usize {
        self.perp_pooled
    }

    /// Audit v10, PERP-1 (a), (b) and (e): the pool's policies over fee-less perp actions, asked
    /// in [`Mempool::pool_conflicts`] before the general capacity check so the refusal names the
    /// cap that binds. An order, a cancel or a withdrawal request past the account's
    /// [`MAX_PERP_ACCOUNT_POOLED`] or the pool's [`MAX_PERP_POOLED`] is `Full`-class; a new order
    /// while [`PERP_BACKPRESSURE_WINDOWS`] × `max_window_blocks` recorded digests wait for a
    /// proof is `PerpBackpressure` — orders are what the lagging prover must run the engine over,
    /// so only they are held back; a deposit, a cancel, a withdrawal, an oracle price or the proof
    /// itself is never. Every verdict is about this node, none is cached and no peer is penalised.
    fn perp_policy(&self, tx: &Transaction, ledger: &Ledger) -> Result<(), MempoolError> {
        let Some(account) = fee_less_perp_account(&tx.action) else { return Ok(()) };
        if self.perp_pooled_for(account) >= MAX_PERP_ACCOUNT_POOLED {
            return Err(MempoolError::PerpAccountFull(word8_to_hex(account)));
        }
        if self.perp_pooled >= self.perp_pool_cap {
            return Err(MempoolError::PerpPoolFull);
        }
        // PERP-1 (e) / I-3: only on a chain whose genesis sets `sparse_windows` (chain 22 on). A
        // dense chain records a digest every block, so with proving slower than the block rate
        // the limit would hold every new order for good; chain 21 keeps accepting them.
        // I-4: a cancel names an order — one the account's nonce window has accepted (or one
        // older than the window remembers), or one this pool holds — never a nonce no order took,
        // so free cancels cannot stand in for inputs. Retryable: the order may still arrive.
        // N-1: only on a `sparse_windows` chain (chain 22 on); chain 21's cancels are v0.8.0's.
        // A target the window has not seen is let through when it is above the account's highest
        // nonce (an order still on its way) or an order this node holds or is verifying — a
        // gossiped order's cancel can reach precheck while the order waits in the verify queue.
        if let (Action::PerpCancel { account, nonce, target, .. }, Some(p)) =
            (&tx.action, ledger.perps().filter(|p| p.config.sparse_windows))
        {
            let seen = match p.account(account) {
                Some(a) => !matches!(a.nonce_seen(*target), Some(false)) || *target > a.nonce_high,
                None => false,
            };
            if target == nonce || !(seen || self.knows_perp_order(account, *target)) {
                return Err(MempoolError::PerpCancelUnknownOrder(*target));
            }
        }
        // I-4: a cancel is a block input as an order is, so both are held back alike.
        if let (Action::PerpOrder { .. } | Action::PerpCancel { .. }, Some(p)) =
            (&tx.action, ledger.perps().filter(|p| p.config.sparse_windows))
        {
            let max = (p.config.max_window_blocks as usize).saturating_mul(PERP_BACKPRESSURE_WINDOWS);
            let unproved = p.pending_digests();
            if unproved >= max {
                return Err(MempoolError::PerpBackpressure { unproved, max });
            }
            // PERP-101: a sparse window is bounded by heights too, so the prover is as far behind
            // when the tip is that many windows' heights past the proved one, however few digests
            // those heights recorded.
            let max = p.config.max_window_heights.saturating_mul(PERP_BACKPRESSURE_WINDOWS as u64);
            let behind = ledger.height().saturating_sub(p.proved_height);
            if behind >= max {
                return Err(MempoolError::PerpHeightBackpressure { behind, max });
            }
        }
        Ok(())
    }

    /// Whether this pool holds, or this node is verifying, `account`'s order of nonce `nonce`
    /// (I-4, N-1): two counted indexes, no scan.
    fn knows_perp_order(&self, account: &randprotocol_core::ledger::perps::AccountId, nonce: u64) -> bool {
        self.perp_orders.contains_key(&(*account, nonce)) || self.queued_perp_orders.contains_key(&(*account, nonce))
    }

    fn order_key(tx: &Transaction) -> Option<(randprotocol_core::ledger::perps::AccountId, u64)> {
        match &tx.action {
            Action::PerpOrder { account, body, .. } => Some((*account, body.nonce)),
            _ => None,
        }
    }

    fn bump(map: &mut HashMap<(randprotocol_core::ledger::perps::AccountId, u64), usize>, k: (randprotocol_core::ledger::perps::AccountId, u64), up: bool) {
        if up {
            *map.entry(k).or_insert(0) += 1;
        } else if let Some(n) = map.get_mut(&k) {
            *n -= 1;
            if *n == 0 {
                map.remove(&k);
            }
        }
    }

    /// N-1: `tx` passed precheck and waits for (or is in) verification on this node; its verdict
    /// comes back through [`Mempool::verify_done`].
    pub fn verify_queued(&mut self, tx: &Transaction) {
        if let Some(k) = Self::order_key(tx) {
            Self::bump(&mut self.queued_perp_orders, k, true);
        }
    }

    /// N-1: `tx`'s verification finished (before it is pooled, if it is).
    pub fn verify_done(&mut self, tx: &Transaction) {
        if let Some(k) = Self::order_key(tx) {
            Self::bump(&mut self.queued_perp_orders, k, false);
        }
    }

    /// Whether `tx` is admitted into the pool's reserved slot (RPL-3 final fix wave, I1): a
    /// `PerpStateProof` while no other holds it. A state proof is bundle-less and fee-less, as an
    /// order is, so under the caps it tied with every free order — a pool full of them refused
    /// the one transaction that settles the exchange (and pays its withdrawals). The slot's
    /// proof is outside the count and byte caps, as a governance action is, and never evicted to
    /// make room; it is one entry, and it verified before it was pooled. A second proof while
    /// the slot is held is pooled like anything else.
    fn takes_reserved_slot(&self, tx: &Transaction) -> bool {
        matches!(tx.action, Action::PerpStateProof { .. }) && self.reserved_proof.is_none()
    }

    /// Admit faucet `Mint`s only from `minters` (`admission::faucet_minters`). The node calls this
    /// once, with what its genesis names; the set never changes while the process runs.
    pub fn set_faucet_minters(&mut self, minters: BTreeSet<Address>) {
        self.faucet_minters = Some(minters);
    }

    /// Price calls by their proof header (spec 2026-09-28 §4.1, Phase 0). The node calls this
    /// once from its `--gas-price`/`--byte-price`; the policy never changes while it runs.
    pub fn set_gas_policy(&mut self, policy: randprotocol_core::gas::GasPolicy) {
        self.gas_policy = Some(policy);
    }

    /// The floor `tx` must pay here: on a chain with the genesis `gas` section, the ledger's own
    /// rule for a call (spec §4.2 — the policy is not read there); else the gas policy's for a
    /// call under one, the schedule's otherwise — refusing below it.
    fn gas_policy_floor(
        &self,
        tx: &Transaction,
        ledger: &Ledger,
        executor: &dyn ConfidentialExecutor,
    ) -> Result<crate::admission::CallPricing, TxError> {
        use crate::admission::{call_pricing, CallPricing};
        let pricing = match (&self.gas_policy, ledger.gas()) {
            (Some(p), _) => call_pricing(tx, ledger, executor, p)?,
            // `call_pricing` answers the ledger rule under the section whatever policy it is handed.
            (None, Some(_)) => call_pricing(tx, ledger, executor, &randprotocol_core::gas::GasPolicy::DEFAULT)?,
            (None, None) => CallPricing {
                floor: randprotocol_core::gas::fee_floor(&tx.action).saturating_add(ledger.prove_base_for(tx)),
                gas_limit: None,
            },
        };
        match crate::admission::fee_below_floor(tx, pricing.floor) {
            Some(e) => Err(e),
            None => Ok(pricing),
        }
    }

    /// The floor a pooled transaction must pay on top of `ledger` (audit v6, CH-9). For a call
    /// admitted under the genesis `gas` section that is the ledger's rule at the prices in force
    /// *now* — `BUNDLE_BASE + gas_price·GAS_LIMIT + byte_price·KiB`, from the limit remembered at
    /// admission and the call's own bytes — and for everything else the floor it was admitted
    /// at, which does not move.
    ///
    /// An RPL-2 `Invoke` is a call plus its cell fee, and the cell fee moves too: it is charged
    /// per cell the transition *creates*, which another transaction creating (or deleting) one
    /// of those cells first changes. So it is re-read here against this tip, as the ledger's own
    /// floor reads it.
    ///
    /// Both re-priced floors add the genesis `fees.prove_base` (`Ledger::prove_base_for`), as the
    /// ledger's own does, so it is never counted as surplus; `p.floor` already carries it.
    fn current_floor(p: &Pooled, ledger: &Ledger) -> u64 {
        let prove_base = ledger.prove_base_for(&p.tx);
        match (&p.tx.action, p.gas_limit) {
            (Action::Call { proof, input_envelope, .. }, Some(limit)) => ledger
                .gas_call_floor(limit, randprotocol_core::gas::call_bytes(proof, input_envelope.as_ref()))
                .map(|f| f.saturating_add(prove_base))
                .unwrap_or(p.floor),
            (a @ (Action::Invoke { proof, input_envelope, .. } | Action::InvokeAt { proof, input_envelope, .. }), Some(limit)) => ledger
                .gas_call_floor(limit, randprotocol_core::gas::call_bytes(proof, input_envelope.as_ref()))
                .map(|f| f.saturating_add(randprotocol_core::ledger::program_state::cell_fee_of(ledger, a)).saturating_add(prove_base))
                .unwrap_or(p.floor),
            _ => p.floor,
        }
    }

    pub fn len(&self) -> usize {
        self.txs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.txs.is_empty()
    }

    pub fn contains(&self, hash: &Hash) -> bool {
        self.txs.contains_key(hash)
    }

    /// The pool's occupancy as of `now`: count, combined encoded size, and the oldest entry's
    /// age in milliseconds (`None` when the pool is empty).
    pub fn info(&self, now: Instant) -> MempoolInfo {
        MempoolInfo {
            count: self.txs.len(),
            bytes: self.bytes,
            oldest_ms: self.txs.values().map(|p| now.saturating_duration_since(p.since).as_millis() as u64).max(),
            max_count: self.max_size,
        }
    }

    pub fn get(&self, hash: &Hash) -> Option<&Transaction> {
        self.txs.get(hash).map(|p| &p.tx)
    }

    /// Validate against `ledger` (the state the next block will build on) and insert.
    ///
    /// Cheap admission decisions come first: `Ledger::validate` clones nothing but does verify
    /// the bundle's STARK, so a duplicate, a conflict or a full pool has to be answered before
    /// paying that cost for every gossiped transaction. Those are [`Mempool::pool_conflicts`], and
    /// `validate` answers everything else — including the staleness [`Mempool::applies`] screens
    /// pre-pool, so that a transaction refused for two reasons at once is refused with the
    /// *ledger's* first one. A wrong-chain wallet whose anchor has also scrolled out hears
    /// `WrongChain`, which is a statement about its bytes and which it can act on, rather than
    /// `UnknownAnchor`, which is a statement about this node.
    pub fn insert(
        &mut self,
        tx: Transaction,
        ledger: &Ledger,
        executor: &dyn ConfidentialExecutor,
    ) -> Result<Hash, MempoolError> {
        let c = self.pool_conflicts(&tx, ledger, executor)?;
        ledger.validate_for_admission(&tx, executor).map_err(MempoolError::Invalid)?;
        // PERP-6: after the ledger's own verdict, so a `bound_payouts` chain answers by its rule.
        Self::state_proof_payout_gate(&tx, ledger)?;
        // MSA-4: after the ledger's own verdict (a chain with `max_accounts` answers by its rule).
        self.multisig_create_gate(&tx, ledger)?;
        // The pool's policies (the faucet minter rule, COV-2's call screen) after the ledger's own
        // verdict: this path runs no `precheck`, and it is the one a local `rand_mint` takes.
        self.pool_policy(&tx, ledger).map_err(MempoolError::Invalid)?;
        let mut c = c;
        let pricing = self.gas_policy_floor(&tx, ledger, executor).map_err(MempoolError::Invalid)?;
        (c.floor, c.gas_limit) = (pricing.floor, pricing.gas_limit);
        c.evict = self.make_room(&tx, c.floor, ledger)?;
        Ok(self.admit(tx, c))
    }

    /// Room for `tx` under the byte cap (audit v6, CH-7): `MAX_POOL_BLOCKS` × the ledger's
    /// `max_block_bytes`, read from the ledger each time so it follows the chain's genesis. Under
    /// the cap, nothing to drop. Over it, the pooled entries ranked strictly below `tx` — by
    /// [`surplus_per_kib`] over each one's floor on this tip, then fee — are taken cheapest first
    /// until `tx` fits; if they are not enough, `tx` is the one that does not belong: `Full`.
    /// A tie is not "below", so an equal newcomer never churns the pool. Governance actions are
    /// exempt from the cap as from the count cap — admitted past it and never taken to make room
    /// — and their bytes still count, as their entries count towards the count cap.
    fn make_room(&self, tx: &Transaction, floor: u64, ledger: &Ledger) -> Result<Vec<Hash>, MempoolError> {
        if is_governance(&tx.action) || self.takes_reserved_slot(tx) {
            return Ok(Vec::new());
        }
        let cap = ledger.max_block_bytes().saturating_mul(MAX_POOL_BLOCKS);
        let len = tx.encoded_len();
        let over = self.bytes.saturating_add(len).saturating_sub(cap);
        if over == 0 {
            return Ok(Vec::new());
        }
        let key = (surplus_per_kib(tx.fee(), floor, len), tx.fee());
        let mut below: Vec<((u128, u64), u64, &Hash, usize)> = self
            .txs
            .iter()
            .filter(|(h, p)| !is_governance(&p.tx.action) && self.reserved_proof != Some(**h))
            .map(|(h, p)| ((surplus_per_kib(p.tx.fee(), Self::current_floor(p, ledger), p.len), p.tx.fee()), p.seq, h, p.len))
            .filter(|(k, _, _, _)| *k < key)
            .collect();
        // Cheapest first; among equals the latest arrival goes first, then the higher hash — the
        // mirror of the proposer's earliest-arrival, lower-hash-first tie break
        // (`candidates_within`; audit v10, PERP-1 (c)), so the entry evicted is the one a block
        // would have taken last.
        below.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)).then_with(|| b.2.cmp(a.2)));
        let (mut freed, mut evict) = (0usize, Vec::new());
        for (_, _, h, l) in below {
            if freed >= over {
                break;
            }
            freed += l;
            evict.push(*h);
        }
        if freed < over {
            return Err(MempoolError::Full);
        }
        Ok(evict)
    }

    /// The pool's own half of admission: this transaction against the ones already held, and
    /// against the capacity. Nothing here reads the ledger except to derive the commitments the
    /// transaction claims, and nothing here costs a proof verification.
    ///
    /// Returns those commitments — including the note the ledger would derive for a `Withdraw`
    /// **or a `BridgeAttest`**, which is why the executor is a parameter — and the
    /// `(validator, nonce)` it claims, so no caller recomputes either.
    fn pool_conflicts(
        &self,
        tx: &Transaction,
        ledger: &Ledger,
        executor: &dyn ConfidentialExecutor,
    ) -> Result<Claims, MempoolError> {
        let hash = tx.hash();
        if self.txs.contains_key(&hash) {
            return Err(MempoolError::Duplicate);
        }
        for nf in tx.nullifiers() {
            if self.nullifiers.contains_key(&nf) {
                return Err(MempoolError::Conflict(nf));
            }
        }
        let commitments = claimed_commitments(tx, ledger, executor);
        for cm in &commitments {
            if self.commitments.contains_key(cm) {
                return Err(MempoolError::Conflict(*cm));
            }
        }
        let claim = claimed_nonce(&tx.action);
        if let Some(claim) = claim {
            if self.claims.contains_key(&claim_key(&tx.action, &claim)) {
                return Err(MempoolError::Conflict(claim_conflict_key(&claim.0)));
            }
        }
        let token = claimed_token_slot(&tx.action);
        if let Some(t) = token {
            if self.token_claims.contains_key(&t) {
                return Err(MempoolError::Conflict(t.conflict_key()));
            }
        }
        for mu in tx.bridge_digests() {
            if self.digests.contains_key(&mu) {
                return Err(MempoolError::AttestationConflict(mu));
            }
        }
        // The capacity check is last, and the four governance actions are outside it (node I4).
        // `PauseMints` is the brake for a guardian-key compromise: bundle-less, fee-less, and
        // the one transaction that must reach a block while an attacker is minting. It used to
        // enter the pool like anything else — refused `Full` at 10 000 entries — and `rand_mint`
        // hands out a free, fee-less pooled transaction per call, so filling every reachable
        // validator's pool and keeping the pause out cost an attacker nothing. Exempting them is
        // safe because their nonce claims, checked above, already bound each of the two roles to
        // **one** pooled transaction at a time: the exemption can add at most two entries past
        // the cap, not an unbounded flood.
        // RPL-3's reserved slot is outside it too (I1, [`Mempool::takes_reserved_slot`]): one
        // state proof, so a pool full of free orders cannot keep out the proof that settles them.
        // Audit v10, PERP-1: the fee-less perp caps and the order back-pressure first, so a
        // refusal names the cap that binds.
        self.perp_policy(tx, ledger)?;
        if !is_governance(&tx.action) && !self.takes_reserved_slot(tx) && self.txs.len() >= self.max_size {
            return Err(MempoolError::Full);
        }
        let bridge_rotation = match &tx.action {
            Action::BridgeAttest { .. } => ledger.bridge().map(|b| b.rotation_nonce),
            _ => None,
        };
        let floor = randprotocol_core::gas::fee_floor(&tx.action).saturating_add(ledger.prove_base_for(tx));
        Ok(Claims { commitments, claim, token, floor, gas_limit: None, evict: Vec::new(), bridge_rotation })
    }

    /// Everything the pool can decide about a transaction without verifying a proof: the pool
    /// conflicts and the capacity [`Mempool::insert`] also answers, plus the state-dependent half of
    /// `Ledger::validate` (anchor, time, nullifiers, commitments, attestation digests, the register
    /// nonce) — which `insert` leaves to `validate` itself, so that a submitter hears the ledger's
    /// own first refusal. Returns what
    /// [`Mempool::pool_conflicts`] worked out — the claimed commitments and the claimed
    /// `(validator, nonce)` — so the caller that pools the transaction afterwards computes neither
    /// again.
    ///
    /// This is a *pre-screen*, not a verdict: it is for a caller deciding whether to spend ~20 ms
    /// verifying a proof, so it answers with the cheapest refusal it can see and leaves the ledger's
    /// own ordering of the rest to `validate`. Safe to run twice — once before a verification is
    /// scheduled, once against the tip it will actually be pooled on. It takes `&self`, so a caller
    /// may ask before it holds the pool mutably.
    pub fn precheck(
        &self,
        tx: &Transaction,
        ledger: &Ledger,
        executor: &dyn ConfidentialExecutor,
    ) -> Result<Claims, MempoolError> {
        // Crypto agility (issue #213) first: a key or signature of a scheme its role may not use
        // in the block the transaction would land in (the tip's next, as
        // `Ledger::validate_for_admission` judges it) is refused here, on the loop, before any
        // gate that decodes a proof and long before the verify worker. `admission::is_permanent`
        // caches the refusal only when the policy allows that scheme for that role at no height
        // (`PqPolicyError::never`) — chain 22's case, where the same bytes were refused by a
        // length or verify rule that is cached too; a scheme waiting for a scheduled height is
        // not cached, since the same bytes become valid.
        randprotocol_core::pq_policy::check_transaction(&ledger.pq_policy(), tx, ledger.height().saturating_add(1))
            .map_err(|e| MempoolError::Invalid(e.into()))?;
        self.state_proof_tier_gate(tx, executor)?;
        Self::state_proof_payout_gate(tx, ledger)?;
        self.multisig_create_gate(tx, ledger)?;
        let c = self.pool_conflicts(tx, ledger, executor)?;
        Self::applies(tx, &c.commitments, c.claim, ledger).map_err(MempoolError::Invalid)?;
        self.pool_policy(tx, ledger).map_err(MempoolError::Invalid)?;
        let mut c = c;
        let pricing = self.gas_policy_floor(tx, ledger, executor).map_err(MempoolError::Invalid)?;
        (c.floor, c.gas_limit) = (pricing.floor, pricing.gas_limit);
        Self::defer_until_msauth_warm(tx, ledger, executor)?;
        self.state_proof_gate(tx, ledger, executor).inspect_err(|_| self.forget_cost())?;
        // Before any proof is verified for it: a transaction the byte cap would refuse costs no
        // verification (audit v6, CH-7).
        c.evict = self.make_room(tx, c.floor, ledger).inspect_err(|_| self.forget_cost())?;
        Ok(c)
    }

    /// Private multisig phase 4 (spec §3.5): on a chain whose genesis names `hc_auth_multisig`,
    /// a multisig-shaped auth proof waits — `Warming`, retryable — until the executor's multisig
    /// key is ready, so admission never makes the verify thread wait on it (block validation
    /// does wait: it never defers). Only on such a chain: elsewhere a multisig proof is the
    /// ledger's permanent `InvalidAuthProof`, and deferring it would have it retried forever. A
    /// header that does not decode is left to the ledger's verdict too.
    ///
    /// Readiness first: once the key is ready — always, on a node that loaded its blob — no auth
    /// proof is decoded here at all. This runs on the node loop for every gossiped or submitted
    /// transaction, and the ledger's `check_auth_fields` decodes the header on the verify worker
    /// anyway; a decode here only while the key is cold costs nothing in steady state and gives
    /// no per-message decode lever.
    fn defer_until_msauth_warm(tx: &Transaction, ledger: &Ledger, executor: &dyn ConfidentialExecutor) -> Result<(), MempoolError> {
        if ledger.hc_auth_multisig().is_none() || executor.auth_multisig_key_ready() {
            return Ok(());
        }
        let Some(b) = tx.bundle.as_ref().filter(|b| !b.auth_proof.is_empty()) else { return Ok(()) };
        match executor.auth_header(&b.auth_proof) {
            Ok((randprotocol_core::confidential::AuthShape::Multisig, _, _)) => Err(MempoolError::Warming(MSAUTH_WARMING)),
            _ => Ok(()),
        }
    }

    /// RESCAN-LEDGER-1's admission policy (`admission::minter_not_allowed`) against this pool's
    /// minter set, when the node configured one. Asked here and in [`Mempool::insert`] only, not
    /// at every tip like [`Mempool::applies`]: the set is fixed for the process, so a mint that
    /// passed once passes for as long as it is pooled.
    ///
    /// COV-2's screen rides here too (`admission::call_reveals_private_inputs`), unconditionally:
    /// a call whose proof would disclose its private inputs is not pooled, before any verification
    /// is scheduled for it. Policy like the minter rule — never permanent, never the ledger's.
    ///
    /// CPU-1's (`admission::deploy_uncallable`) too: a deploy no call can hold is not pooled; and
    /// the canonical-proof rules' (`admission::non_canonical_proofs`). Policy on every chain, and
    /// the ledger's own rules only under genesis `hardening_v6`.
    fn pool_policy(&self, tx: &Transaction, ledger: &Ledger) -> Result<(), TxError> {
        if let Some(e) = crate::admission::call_reveals_private_inputs(tx) {
            return Err(e);
        }
        if let Some(e) = crate::admission::deploy_uncallable(tx) {
            return Err(e);
        }
        // PST-1's (`admission::invoke_panicked`): an invoke whose proof publishes the panic
        // sentinel is not pooled, on every chain; the ledger's own rule only under genesis
        // `program_state.refuse_panics`.
        if let Some(e) = crate::admission::invoke_panicked(tx) {
            return Err(e);
        }
        // And the canonical-proof rules (INT-5, VERIFIER-1/-2): a header the honest prover would
        // not write, on the bundle's proof or the call's. The ledger's own rule under
        // `hardening_v6`; policy here on every chain.
        if let Some(e) = crate::admission::non_canonical_proofs(tx) {
            return Err(e);
        }
        match &self.faucet_minters {
            Some(minters) => crate::admission::minter_not_allowed(tx, ledger, minters).map_or(Ok(()), Err),
            None => Ok(()),
        }
    }

    /// Insert a transaction whose proof has already been verified. Re-runs [`Mempool::precheck`],
    /// because the tip has moved since the verification was scheduled — a nullifier spent, a
    /// commitment created or an anchor scrolled out in the meantime is caught here, on the state
    /// the transaction is actually being pooled on.
    ///
    /// **The caller must have just run `Ledger::validate` on this transaction, against a snapshot of
    /// this same chain**, and must treat a failure of it as a refusal. This method re-checks only
    /// what can go *stale*; it does not re-check, and cannot, what `validate` alone looks at — the
    /// bundle and call proofs, the attestation's guardian quorum, the fee floor, the burn shape,
    /// and a `BridgeAttest`'s derived deposit colliding with its own bundle's outputs. (All four
    /// of a bundle's nullifiers and commitments are claimed, through `Transaction::nullifiers`
    /// /`commitments`.) Pool a transaction here whose proof nobody verified and the pool will
    /// offer the proposer a block that dies on its own candidate.
    pub fn insert_verified(
        &mut self,
        tx: Transaction,
        ledger: &Ledger,
        executor: &dyn ConfidentialExecutor,
    ) -> Result<Hash, MempoolError> {
        let c = self.precheck(&tx, ledger, executor)?;
        Ok(self.admit(tx, c))
    }

    /// Take ownership of `tx`'s claims and pool it. Every caller has just run
    /// [`Mempool::pool_conflicts`] for this transaction, so no index entry written here can collide
    /// with one that exists.
    fn admit(&mut self, tx: Transaction, c: Claims) -> Hash {
        let Claims { commitments, claim, token, floor, gas_limit, evict, bridge_rotation } = c;
        // The byte cap's evictions first (audit v6, CH-7), through `remove_one`, which releases
        // every index the entry held; `make_room` chose them on this same pool a moment ago.
        for h in &evict {
            if self.remove_one(h).is_some() {
                tracing::debug!(evicted = %h, "pool at its byte cap: evicted for a transaction paying more per KiB");
            }
        }
        let hash = tx.hash();
        for nf in tx.nullifiers() {
            self.nullifiers.insert(nf, hash);
        }
        for cm in &commitments {
            self.commitments.insert(*cm, hash);
        }
        if let Some(claim) = claim {
            self.claims.insert(claim_key(&tx.action, &claim), hash);
        }
        if let Some(t) = token {
            self.token_claims.insert(t, hash);
        }
        for mu in tx.bridge_digests() {
            self.digests.insert(mu, hash);
        }
        if self.takes_reserved_slot(&tx) {
            self.reserved_proof = Some(hash);
        }
        // Audit v10, PERP-1 (a)/(b): the fee-less perp counts, released in `remove_one`.
        if let Some(account) = fee_less_perp_account(&tx.action) {
            *self.perp_accounts.entry(*account).or_insert(0) += 1;
            self.perp_pooled += 1;
        }
        if let Some(k) = Self::order_key(&tx) {
            Self::bump(&mut self.perp_orders, k, true);
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        let len = tx.encoded_len();
        self.bytes += len;
        // `pool_conflicts` refuses a hash already pooled, so nothing is replaced here; if that
        // ever changes, the replaced entry's bytes must leave the total with it.
        if let Some(old) = self.txs.insert(hash, Pooled { tx, commitments, claim, token, since: Instant::now(), len, floor, gas_limit, bridge_rotation, seq }) {
            self.bytes -= old.len;
        }
        hash
    }

    /// Transactions ready for inclusion on top of `ledger`, highest surplus per KiB first, then
    /// fee, and ties broken by hash so every honest proposer building on the same pool picks the
    /// same block.
    pub fn candidates(&self, ledger: &Ledger, max: usize) -> Vec<Transaction> {
        self.candidates_within(ledger, max, usize::MAX)
    }

    /// Every pooled aggregate's `(tx hash, cover set)` — the commit path's §3.4 rule (a pooled
    /// aggregate whose cover just sealed leaves the pool) reads nothing else of the pool.
    pub fn pooled_aggregate_covers(&self) -> Vec<(Hash, Vec<Hash>)> {
        self.txs
            .values()
            .filter_map(|p| match &p.tx.action {
                Action::Aggregate { covers, .. } => Some((p.tx.hash(), covers.clone())),
                _ => None,
            })
            .collect()
    }

    /// What a proposer packs on top of `ledger`: at most `gas::MAX_BLOCK_TXS` transactions within
    /// the ledger's `max_block_bytes` — this chain's block cap as its genesis set it, the same cap
    /// `Ledger::apply_block_for_sync` enforces on the block.
    pub fn block_candidates(&self, ledger: &Ledger) -> Vec<Transaction> {
        self.candidates_within(ledger, randprotocol_core::gas::MAX_BLOCK_TXS, ledger.max_block_bytes())
    }

    /// Like `candidates`, but keeps the encoded size of the selection within `max_bytes`, skipping
    /// any transaction that would not fit rather than ending the selection at it.
    ///
    /// Only pool-level re-checks happen here (the ledger may have moved since insertion): a
    /// transaction whose anchor has scrolled out, whose nullifier was spent, or whose commitment
    /// now exists is skipped rather than offered. The proposer's own `apply_transactions` is
    /// still the authority; this only avoids proposing a block that would fail.
    pub fn candidates_within(&self, ledger: &Ledger, max: usize, max_bytes: usize) -> Vec<Transaction> {
        // Each entry with the floor it must pay on this tip (audit v6, CH-9): a call whose floor
        // has risen past its fee would fail `FeeTooLow` in the proposer's trial apply, so it is
        // not offered — it stays pooled, the price falls again — and it takes no candidate slot.
        let mut ready: Vec<(&Hash, &Pooled, u64)> = self
            .txs
            .iter()
            .filter(|(_, p)| Self::still_applies(p, ledger))
            .map(|(h, p)| (h, p, Self::current_floor(p, ledger)))
            .filter(|(_, p, floor)| p.tx.fee() >= *floor)
            .collect();
        // Spec 2026-09-28 §7: governance first, then the fee above the admitted floor per KiB of
        // transaction (bytes are what a block is short of), then total fee, then hash so every
        // honest proposer on the same pool picks the same block. A `PauseMints` pays
        // `fee() == 0` by design — it must work from a wallet holding no RAND at all — so fee
        // order sorted the emergency brake behind every transaction that pays, which is the
        // wrong end of a block while a compromised guardian set is minting.
        //
        // The surplus-per-KiB key applies under a gas policy or on a chain whose genesis carries
        // the `gas` section (calls are priced there by the ledger's own rule, and each pooled
        // floor is that rule's): a node without either orders exactly as before the gas work
        // (governance, total fee, hash), so switching the policy off is a true no-op there.
        let priced = self.gas_policy.is_some() || ledger.gas().is_some();
        // The surplus is over the floor on this tip, not the one the entry was admitted at.
        let surplus_per_kib = |p: &Pooled, floor: u64| if priced { surplus_per_kib(p.tx.fee(), floor, p.len) } else { 0 };
        // RPL-3 (I1): a state proof ranks after governance and ahead of fee order — fee-less, it
        // would otherwise sort behind every paying transaction and tie with every free order.
        // Audit v10, PERP-1 (c): a withdrawal request ranks ahead of orders and cancels — it is
        // the one fee-less input a trader needs to get collateral out, and one account holds at
        // most one pending — so a flood of free orders cannot keep a withdrawal out of a block.
        let rank = |a: &Action| {
            if is_governance(a) {
                3u8
            } else if matches!(a, Action::PerpStateProof { .. }) {
                2
            } else if matches!(a, Action::PerpWithdraw { .. }) {
                1
            } else {
                0
            }
        };
        // Ties among equal rank, surplus and fee break by arrival (`Pooled::seq`) first and by
        // hash last (PERP-1 (c)): the hash is the sender's to grind, the arrival order is not.
        ready.sort_by(|a, b| {
            rank(&b.1.tx.action)
                .cmp(&rank(&a.1.tx.action))
                .then_with(|| surplus_per_kib(b.1, b.2).cmp(&surplus_per_kib(a.1, a.2)))
                .then_with(|| b.1.tx.fee().cmp(&a.1.tx.fee()))
                .then_with(|| a.1.seq.cmp(&b.1.seq))
                .then_with(|| a.0.cmp(b.0))
        });
        Self::interleave_perp_accounts(&mut ready);
        // Audit v6, POOL-2 (option 4, node policy — never a validity rule): only a `Call` pays
        // the byte price, and a transfer out-ranks it on surplus per KiB whenever it pays a
        // little over its flat base, so a stream of transfers could fill every block and keep a
        // ready Call out for as long as it lasted. While a Call is ready, the flat-fee
        // transactions (everything but a Call; governance is exempt, as everywhere) take at most
        // three quarters of the block's bytes in the first pass; what that quarter leaves once
        // the Calls have been placed is filled with the transfers held back, in their order, so
        // the reservation costs no block space. With no Call ready the cap is the block's.
        // An RPL-2 `Invoke` is a call that pays the byte price too, so it counts as one here.
        let call_ready = ready.iter().any(|(_, p, _)| matches!(p.tx.action, Action::Call { .. } | Action::Invoke { .. } | Action::InvokeAt { .. }));
        let flat_cap = if call_ready { max_bytes / 4 * 3 } else { max_bytes };
        let mut out = Vec::new();
        let mut held_back = Vec::new();
        let mut bytes = 0usize;
        let mut flat_bytes = 0usize;
        for (_, p, _) in ready.into_iter().take(max) {
            let len = p.len;
            if bytes + len > max_bytes {
                // Skip it, do not end the block. `break` meant one transaction that cannot fit —
                // sorted first because it pays the highest fee — produced *empty* blocks for as
                // long as it stayed pooled. Admission now refuses a transaction larger than a block
                // outright (`TxError::TransactionTooLarge`), so what reaches here is only a
                // transaction too large for the space *left*, and a smaller one behind it should
                // still travel.
                continue;
            }
            let flat = !matches!(p.tx.action, Action::Call { .. } | Action::Invoke { .. } | Action::InvokeAt { .. }) && !is_governance(&p.tx.action);
            if flat && flat_bytes + len > flat_cap {
                held_back.push(p);
                continue;
            }
            bytes += len;
            if flat {
                flat_bytes += len;
            }
            out.push(p.tx.clone());
        }
        for p in held_back {
            if bytes + p.len <= max_bytes {
                bytes += p.len;
                out.push(p.tx.clone());
            }
        }
        out
    }

    /// Audit v10, PERP-1 (d): among the rank-0 fee-less perp inputs — orders and cancels, the
    /// ones with no fee to rank them — the accounts are interleaved round-robin: the first pooled
    /// input of each account (accounts in the order of their first entry), then every account's
    /// second, and so on, each account's own inputs staying in arrival order. The proposer
    /// trial-applies candidates in this order and a block holds `max_block_inputs`, so the slots
    /// go to distinct accounts before any account's second input: three accounts flooding a
    /// 24-input block hold three slots while the others wait, not twenty-four. Only those entries
    /// move, and only among the positions they held — a fee-paying bundle, a withdrawal, a proof
    /// or a governance action keeps its place in the fee order.
    fn interleave_perp_accounts(ready: &mut [(&Hash, &Pooled, u64)]) {
        let free_input = |a: &Action| matches!(a, Action::PerpOrder { .. } | Action::PerpCancel { .. });
        let slots: Vec<usize> = ready.iter().enumerate().filter(|(_, (_, p, _))| free_input(&p.tx.action)).map(|(i, _)| i).collect();
        if slots.len() < 2 {
            return;
        }
        // Each account's queue of positions, accounts in first-seen order.
        let mut queues: Vec<(randprotocol_core::ledger::perps::AccountId, std::collections::VecDeque<usize>)> = Vec::new();
        for &i in &slots {
            let account = *fee_less_perp_account(&ready[i].1.tx.action).expect("an order or a cancel names its account");
            match queues.iter_mut().find(|(a, _)| *a == account) {
                Some((_, q)) => q.push_back(i),
                None => queues.push((account, std::collections::VecDeque::from([i]))),
            }
        }
        let mut order = Vec::with_capacity(slots.len());
        while order.len() < slots.len() {
            for (_, q) in queues.iter_mut() {
                if let Some(i) = q.pop_front() {
                    order.push(ready[i]);
                }
            }
        }
        for (slot, entry) in slots.into_iter().zip(order) {
            ready[slot] = entry;
        }
    }

    /// The cheap half of `Ledger::validate` — everything that can go stale between insertion and
    /// the next block, and nothing that costs a proof verification.
    ///
    /// Shared by [`Mempool::precheck`], before a transaction is pooled, and
    /// [`Mempool::still_applies`], after: the two ask the same question a block apart. It reports
    /// the `TxError` each check stands for, because the pre-pool caller answers a submitter and the
    /// post-pool one only needs a yes or no.
    fn applies(
        tx: &Transaction,
        commitments: &[Word8],
        claim: Option<(Address, u64)>,
        ledger: &Ledger,
    ) -> Result<(), TxError> {
        // An `Aggregate`'s byte-level checks (spec §4 step 1) come before any register state,
        // here exactly as they do in the worker's `validate_for_pool`: a wrong chain id or an
        // oversized part is a verdict about the bytes — cacheable the moment it is answered
        // (`admission::is_permanent`) — and it must not be pre-empted by the register's
        // state-dependent answers below. The same argument the attestation size cap makes for
        // running in this pre-screen at all.
        if matches!(tx.action, Action::Aggregate { .. }) {
            ledger.preflight_aggregate(tx)?;
            // Review 2026-10-09, Important 1: the signed `payout_total` against the ledger's own
            // payment on this tip — a pooled aggregate whose schedule moved (a price vote, the
            // price going stale, a halving) is evicted at the next tip rather than offered to,
            // and refused by, every block; the daemon re-seals. State, never cached.
            ledger.check_aggregate_payout(tx)?;
        }
        // A pooled attestation whose guardian set the chain has retired can never be admitted
        // again, and nothing else in this function looks at the bridge's sets — so before this it
        // sat in the pool until a restart, taking a slot and being offered to every block
        // (fullnode issue #4). Checked at every tip change through `prune`, which is where a
        // rotation becomes visible. The size cap runs first, as everywhere: an oversized blob must
        // not buy a decode.
        if let Action::BridgeAttest { attestation, .. } = &tx.action {
            if attestation.len() > randprotocol_core::gas::MAX_ATTESTATION_BYTES {
                return Err(TxError::AttestationTooLarge);
            }
            if let Some(bridge) = ledger.bridge() {
                if let Ok(att) = randprotocol_core::bridge::Attestation::decode(attestation) {
                    if !bridge.guardian_sets.contains_key(&att.guardian_set_index) {
                        return Err(TxError::Bridge(randprotocol_core::bridge::BridgeError::Verify(
                            randprotocol_core::bridge::VerifyError::UnknownGuardianSet(att.guardian_set_index),
                        )));
                    }
                }
            }
        }
        if let Some(b) = &tx.bundle {
            if !ledger.is_anchor(&b.anchor) {
                return Err(TxError::UnknownAnchor { window: ledger.proof_window() });
            }
            if !ledger.time_in_window(b.time) {
                return Err(TxError::TimeOutOfWindow { time: b.time, height: ledger.height(), window: ledger.proof_window() });
            }
        }
        // A bundle-less `Withdraw` (S2) carries a `time` of its own, under the same window rule —
        // so it goes stale here the same way a bundle does (`Ledger::time_in_window`). An
        // `Aggregate`'s payout note's `time` (spec §4 step 3) is the same promise, one action
        // over, and a `WithdrawAggregator`'s note time is its `Withdraw` twin's, one register over.
        if let Action::Withdraw { time, .. }
        | Action::Aggregate { time, .. }
        | Action::WithdrawAggregator { time, .. }
        | Action::ClaimVested { time, .. }
        | Action::RevokeVesting { time, .. }
        | Action::MultisigPay { time, .. } = &tx.action
        {
            if !ledger.time_in_window(*time) {
                return Err(TxError::TimeOutOfWindow { time: *time, height: ledger.height(), window: ledger.proof_window() });
            }
        }
        // A `BridgeAttest`'s `time` (S3) goes stale by that same rule, and it is not the bundle's:
        // a transaction whose attestation has aged out would be admitted here and then kill the
        // block it was offered to.
        if let Action::BridgeAttest { attestation, time, asset, .. } = &tx.action {
            // The size cap, before the decode below. `validate` applies it at step 1
            // (`TxError::AttestationTooLarge`), but this runs *before* validation — a pre-pool
            // caller screens a gossiped transaction in order to decide whether to validate it at
            // all — so a multi-megabyte blob would otherwise buy a full attestation decode at no
            // fee. `Ledger::derived_commitment` guards the same decode for the same reason
            // (randprotocol-core `staking.rs`, the `BridgeAttest` arm). Nothing admissible is lost: a
            // transaction over the cap is refused, here and there.
            if attestation.len() > randprotocol_core::gas::MAX_ATTESTATION_BYTES {
                return Err(TxError::AttestationTooLarge);
            }
            if !ledger.time_in_window(*time) {
                return Err(TxError::TimeOutOfWindow { time: *time, height: ledger.height(), window: ledger.proof_window() });
            }
            // And its `asset` is screened against the registry the same way: the action names the
            // index its envelope was sealed for, and admission holds it to the index the token
            // registry gives that asset (`TxError::AttestAssetMismatch`). A listed token's index
            // never moves — listing, not first sighting, is what hands one out — so this is a
            // plain compare now rather than a race the pool had to watch; it stays because a
            // transaction built against another chain's registry, or against a node that had not
            // yet seen a listing, would otherwise sit in the pool until restart. Decoding the
            // attestation costs no signature work, and a rotation (which decodes to no transfer)
            // binds no index.
            if let Some((chain, token, _)) = bridge_notes::attested_transfer(attestation) {
                // No bridge is the bridge's own verdict rather than a mismatch — the error
                // `Ledger::validate` gives it, so a caller that prechecks before validating hears
                // the same thing either way. A pooled attest can only exist on a bridged chain, so
                // this arm is unreachable from `still_applies`.
                let Some(bridge) = ledger.bridge() else {
                    return Err(TxError::Bridge(BridgeError::Disabled));
                };
                // A transfer is refused while mints are paused (audit v6, BRG-12) — the ledger's
                // own first verdict on it (`BridgeState::check_attestation`), asked here so a
                // pooled mint leaves at the tip that paused rather than being offered to, and
                // failing, every block until its `time` expires. Rotations are not transfers
                // and stay open under a pause, as the ledger keeps them.
                if bridge.mint_paused {
                    return Err(TxError::Bridge(BridgeError::MintsPaused));
                }
                // A coin nobody listed as a backing deposits nothing at all, and `validate`'s
                // answer for it is the bridge's `UnlistedToken` rather than a mismatched index —
                // the index the action names is not wrong, there is simply nothing to deposit.
                // `validate`'s own pre-screen is silent in that case for the same reason; this
                // one cannot be, because a `false` from `still_applies` is what takes the
                // transaction out of the pool.
                //
                // The pair is destructured out of the same decode, so there is nothing left to
                // re-derive here and no second decode to be surprised by: `attested_transfer`
                // answered `Some`, so the `(chain, token)` in hand is the one this attestation
                // names. (It used to be re-read with an `expect` on gossip-fed bytes.)
                match ledger.tokens().and_then(|t| t.bridged(chain, &token)).map(|info| info.index) {
                    Some(index) if index == *asset => {}
                    Some(index) => {
                        return Err(TxError::AttestAssetMismatch { expected: index, actual: *asset })
                    }
                    None => return Err(TxError::Bridge(BridgeError::UnlistedToken { chain, token })),
                }
            }
        }
        // An `Unbond` or `Withdraw` carries no anchor, nullifier or commitment of its own — the
        // register's nonce is the only thing that can make it stale. Once the validator's nonce
        // has moved past the one this transaction signed over, it can never apply again (the
        // register does not rewind), so it has to leave here rather than sit in every pool
        // (and every proposal's trial-apply) until the node restarts. An `Aggregate`'s claim is
        // the aggregator register's nonce, so it is read there (spec §4 step 5).
        if let Some((addr, nonce)) = claim {
            if matches!(tx.action, Action::PauseMints { .. } | Action::UnpauseMints { .. }) {
                // B1: the bridge's `pause_nonce`, which only moves forward — a pooled pause or
                // unpause signed for a nonce it has passed can never apply again.
                let bridge = ledger.bridge().ok_or(TxError::Bridge(BridgeError::Disabled))?;
                if bridge.pause_nonce != nonce {
                    return Err(TxError::Bridge(BridgeError::BadPauseNonce { expected: bridge.pause_nonce, got: nonce }));
                }
            } else if matches!(
                tx.action,
                Action::RotatePqGuardians { .. }
                    | Action::RotatePauseKey { .. }
                    | Action::RotatePqGuardiansV2 { .. }
                    | Action::RotatePauseKeyV2 { .. }
                    | Action::CancelRotation { .. }
                    | Action::CancelRotationQuorum { .. }
            ) {
                // Bridge rules v2: the bridge's `rotation_nonce`, the same rule a counter over.
                let bridge = ledger.bridge().ok_or(TxError::Bridge(BridgeError::Disabled))?;
                if bridge.rotation_nonce != nonce {
                    return Err(TxError::Bridge(BridgeError::BadRotationNonce { expected: bridge.rotation_nonce, got: nonce }));
                }
            } else if matches!(tx.action, Action::RegisterBridgedToken { .. } | Action::ListBacking { .. }) {
                // B4: the bridge's `list_nonce`, the same rule one counter over.
                let bridge = ledger.bridge().ok_or(TxError::Bridge(BridgeError::Disabled))?;
                if bridge.list_nonce != nonce {
                    return Err(TxError::Bridge(BridgeError::BadListNonce { expected: bridge.list_nonce, got: nonce }));
                }
            } else if let Action::SlashEquivocation { first, second } = &tx.action {
                // Audit v6, STAKE-1: evidence stands while its headers are inside the window
                // and the offender has stake and is not jailed — the ledger's state checks,
                // without the two signature verifications. Once the offender is jailed (by
                // this pair or another) or the window has passed, it can never apply and leaves.
                randprotocol_core::ledger::staking::check_slash_open(ledger, &addr, [first.header.height, second.header.height])?;
            } else if matches!(tx.action, Action::BeaconCommit { .. }) {
                // The beacon's commit: it stands while the validator is registered and its nonce
                // is the validator's next commit nonce — the ledger's gate and state checks,
                // without the signature. Never the validator lookup below: that reads the
                // register's own nonce, which is another counter.
                randprotocol_core::ledger::beacon::check_commit_open(ledger, &addr, nonce)?;
            } else if matches!(tx.action, Action::SetRandPrice { .. }) {
                // The RAND price vote: it stands while its nonce is the next one — the ledger's
                // gate and nonce check, without the signature work. Once another update has
                // spent the nonce it can never apply and leaves here.
                randprotocol_core::ledger::rand_price::check_price_open(ledger, nonce)?;
            } else if let Action::AdmitStake { ceiling, .. } = &tx.action {
                // The second hardening fork: a ceiling vote stands while its row is registered or
                // admitted and its ceiling is above the one held — the ledger's state checks,
                // without the signature work. Never the validator lookup below (no nonce).
                randprotocol_core::ledger::staking::check_stake_ceiling_open(ledger, &addr, *ceiling)?;
            } else if matches!(tx.action, Action::AdmitValidator { .. }) {
                // Audit v6, STAKE-2: an admission stands while its candidate is neither
                // registered nor admitted (and the set has room) — the ledger's own state
                // checks, without the signature work. Once the candidate is admitted by another
                // vote, or registered, this one can never apply and leaves here. Never the
                // validator lookup below: a candidate is by definition not in the register.
                randprotocol_core::ledger::staking::check_admission_open(ledger, &addr)?;
            } else if matches!(
                tx.action,
                Action::ClaimVested { .. } | Action::RevokeVesting { .. } | Action::BondVested { .. } | Action::UnbondVested { .. }
            ) {
                // Genesis vesting: the entry's nonce — the revokers' own for a revoke (STAKE-4) —
                // which only moves forward. Never the validator lookup below — an entry id is not
                // a validator address.
                use randprotocol_core::ledger::vesting::VestingError;
                let reg = ledger.vesting().ok_or(TxError::UnsupportedAction("vesting"))?;
                let is_revoke = matches!(tx.action, Action::RevokeVesting { .. });
                match reg.get(&addr.0).map(|e| if is_revoke { e.revoke_nonce } else { e.nonce }) {
                    Some(current) if current == nonce => {}
                    Some(current) => {
                        return Err(TxError::Vesting(VestingError::BadNonce { expected: current, actual: nonce }))
                    }
                    None => return Err(TxError::Vesting(VestingError::UnknownEntry(hex::encode(addr.0)))),
                }
            } else if matches!(tx.action, Action::MultisigPay { .. } | Action::MultisigRotate { .. }) {
                // Multisig: the account's nonce, which only moves forward. Never the validator
                // lookup below — an account id is not a validator address.
                use randprotocol_core::ledger::multisig::MultisigError;
                let reg = ledger.multisig().ok_or(TxError::UnsupportedAction("multisig"))?;
                match reg.get(&addr.0).map(|a| a.nonce) {
                    Some(current) if current == nonce => {}
                    Some(current) => {
                        return Err(TxError::Multisig(MultisigError::BadNonce { expected: current, actual: nonce }))
                    }
                    None => return Err(TxError::Multisig(MultisigError::UnknownAccount(hex::encode(addr.0)))),
                }
            } else if matches!(
                tx.action,
                Action::Aggregate { .. } | Action::UnbondAggregator { .. } | Action::WithdrawAggregator { .. }
            ) {
                use randprotocol_core::ledger::aggregation::AggregationError;
                match ledger.aggregators().get(&addr).map(|e| e.nonce) {
                    Some(current) if current == nonce => {}
                    Some(current) => {
                        return Err(TxError::Aggregation(AggregationError::BadNonce { expected: current, actual: nonce }))
                    }
                    None => return Err(TxError::Aggregation(AggregationError::UnknownAggregator(addr))),
                }
            } else {
                match ledger.validators().get(&addr).map(|e| e.nonce) {
                    Some(current) if current == nonce => {}
                    Some(current) => {
                        return Err(TxError::Staking(StakingError::BadNonce { expected: current, actual: nonce }))
                    }
                    None => return Err(TxError::Staking(StakingError::UnknownValidator(addr))),
                }
            }
        }
        // A token slot goes stale the same way a register nonce does: once the token's
        // `mint_nonce` has moved past the one signed over, or the registry has handed out the
        // index a registration is held to, the transaction can never apply again. On a chain
        // without the tokens gate, and for a token the registry does not hold, `validate` gives
        // its own answer; there is nothing to go stale here.
        if let Some(tokens) = ledger.tokens() {
            match claimed_token_slot(&tx.action) {
                Some(TokenClaim::Nonce { asset, nonce }) => {
                    if let Some(info) = tokens.get(asset) {
                        if info.mint_nonce != nonce {
                            return Err(TxError::Token(TokenError::BadNonce { expected: info.mint_nonce, got: nonce }));
                        }
                    }
                }
                Some(TokenClaim::Index(index)) if index != tokens.next_index() => {
                    return Err(TxError::Token(TokenError::IndexMismatch { expected: tokens.next_index(), got: index }));
                }
                _ => {}
            }
        }
        // RPL-2: an `Invoke` was proved against the cells it read and the vault it pays from.
        // Another transaction writing one of those cells, or draining the vault, makes it
        // inapplicable — the ledger's `StaleRead` / `VaultShort` — and it must leave here rather
        // than be offered to, and fail, every block until its anchor scrolls out. The ledger's
        // own rules, asked through its own function: map lookups and compares, no hash.
        randprotocol_core::ledger::program_state::still_applies(ledger, tx)?;
        // RPL-3: a perp action goes stale the same way — its nonce used by a sibling that
        // committed first, its account's or validator's slot moved, a withdrawal's time out of
        // the window, a state proof's window no longer starting at the proved height or a
        // payout's request already paid. The ledger's own rules again, minus the signature and
        // the proof: map lookups and compares.
        randprotocol_core::ledger::perps::still_applies(ledger, tx)?;
        // Multisig, the same rule one register over: a pooled pay was checked against its
        // account's rows at admission, and a pay those rows no longer cover must leave here
        // rather than be offered to, and fail, every block (`VaultShort`). Today only a pay moves
        // a row down, and it moves the nonce too, so the nonce arm above usually answers first;
        // this is the ledger's own rule asked directly, so the pool cannot drift from it.
        randprotocol_core::ledger::multisig::still_applies(ledger, tx)?;
        // The RAND price vote (review 2026-10-09, Important 2): a pooled update whose voters no
        // longer carry the current voting set — membership and quorum, no signatures — or whose
        // band moved can never apply; it leaves, freeing the price-nonce slot for a replacement.
        randprotocol_core::ledger::rand_price::still_applies(ledger, tx)?;
        // The beacon's commit, the same rule asked of its own module (the nonce arm above
        // answers first; this keeps the pool from drifting from the ledger).
        randprotocol_core::ledger::beacon::still_applies(ledger, tx)?;
        let nullifiers = tx.nullifiers();
        if let Some(nf) = nullifiers.iter().find(|nf| ledger.is_spent(nf)) {
            return Err(TxError::Spent(*nf));
        }
        // The claims include a derived deposit, so a note someone else created in the meantime
        // takes the withdraw or the attest that would have created it out of the pool too.
        if let Some(cm) = commitments.iter().find(|cm| ledger.has_commitment(cm)) {
            return Err(TxError::CommitmentExists(*cm));
        }
        let digests = tx.bridge_digests();
        if digests.iter().any(|mu| ledger.is_digest_spent(mu)) {
            return Err(TxError::Bridge(BridgeError::Replay));
        }
        Ok(())
    }

    fn still_applies(p: &Pooled, ledger: &Ledger) -> bool {
        // A pooled attestation whose PQ co-signatures were checked against a set that has since
        // been rotated (audit v6, BRG-12). Compared by the bridge's rotation nonce rather than by
        // verifying again: six Dilithium2 verifies per pooled attestation per tip change is the
        // cost this avoids, and a pause-key rotation (the same nonce) costs a relayer one resend.
        if p.bridge_rotation.is_some() && p.bridge_rotation != ledger.bridge().map(|b| b.rotation_nonce) {
            return false;
        }
        Self::applies(&p.tx, &p.commitments, p.claim, ledger).is_ok()
    }

    /// Forget these transactions — called with a committed block's hashes.
    pub fn remove(&mut self, hashes: &[Hash]) {
        for h in hashes {
            self.remove_one(h);
        }
    }

    fn remove_one(&mut self, hash: &Hash) -> Option<Transaction> {
        let p = self.txs.remove(hash)?;
        self.bytes -= p.len;
        if self.reserved_proof == Some(*hash) {
            self.reserved_proof = None;
        }
        if let Some(account) = fee_less_perp_account(&p.tx.action) {
            if let Some(n) = self.perp_accounts.get_mut(account) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    self.perp_accounts.remove(account);
                }
            }
            self.perp_pooled = self.perp_pooled.saturating_sub(1);
        }
        if let Some(k) = Self::order_key(&p.tx) {
            Self::bump(&mut self.perp_orders, k, false);
        }
        for nf in p.tx.nullifiers() {
            // Only withdraw the index entries this transaction owns: a conflicting one was never
            // admitted, so an entry pointing elsewhere cannot exist, but checking keeps the two
            // maps honest if that ever changes.
            if self.nullifiers.get(&nf) == Some(hash) {
                self.nullifiers.remove(&nf);
            }
        }
        for cm in &p.commitments {
            if self.commitments.get(cm) == Some(hash) {
                self.commitments.remove(cm);
            }
        }
        if let Some(claim) = p.claim {
            let key = claim_key(&p.tx.action, &claim);
            if self.claims.get(&key) == Some(hash) {
                self.claims.remove(&key);
            }
        }
        if let Some(t) = p.token {
            if self.token_claims.get(&t) == Some(hash) {
                self.token_claims.remove(&t);
            }
        }
        for mu in p.tx.bridge_digests() {
            if self.digests.get(&mu) == Some(hash) {
                self.digests.remove(&mu);
            }
        }
        Some(p.tx)
    }

    /// Drop txs that can no longer apply on `ledger`: a nullifier spent by someone else, a
    /// commitment that now exists, an attestation digest another relayer's transaction already
    /// consumed, an anchor that has scrolled out of the window, or a `time` that has fallen out
    /// of it. Called after every commit.
    pub fn prune(&mut self, ledger: &Ledger) {
        let stale: Vec<Hash> =
            self.txs.iter().filter(|(_, p)| !Self::still_applies(p, ledger)).map(|(h, _)| *h).collect();
        for h in stale {
            self.remove_one(&h);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::fixtures;
    use randprotocol_core::bridge::{digest, sign_digest, Attestation, Body, Payload, Transfer, CHAIN_RAND};
    use randprotocol_core::confidential::StubExecutor;
    use randprotocol_core::ledger::ANCHOR_WINDOW;
    use randprotocol_core::notes::ShieldedAddress;
    use randprotocol_core::types::Action;
    use std::time::Duration;

    /// A ledger at the fixtures' genesis, with the faucet on and a height past 0 so bundles can
    /// carry a `time` inside the window.
    fn ledger() -> Ledger {
        let gs = fixtures::genesis(1);
        let mut l = gs.ledger.clone();
        l.set_faucet(true);
        l
    }

    fn nf(n: u8) -> Word8 {
        [n as u32 + 1000; 8]
    }

    fn cm(n: u8) -> Word8 {
        [n as u32 + 2000; 8]
    }

    #[test]
    fn inserts_validates_and_orders_by_fee() {
        let l = ledger();
        let mut m = Mempool::new(100);
        let cheap = fixtures::bundle_tx(&l, [nf(1), nf(2)], [cm(1), cm(2)], fixtures::bundle_fee());
        let dear = fixtures::bundle_tx(&l, [nf(3), nf(4)], [cm(3), cm(4)], fixtures::bundle_fee() * 3);
        m.insert(cheap.clone(), &l, &StubExecutor).unwrap();
        m.insert(dear.clone(), &l, &StubExecutor).unwrap();
        assert_eq!(m.len(), 2);
        // Highest fee first, regardless of insertion order.
        assert_eq!(m.candidates(&l, 10), vec![dear.clone(), cheap.clone()]);
        assert_eq!(m.candidates(&l, 1), vec![dear.clone()]);
        // The byte budget keeps the selection inside a block rather than overflowing it.
        let one = dear.encoded_len();
        assert_eq!(m.candidates_within(&l, 10, one).len(), 1);
        assert_eq!(m.candidates_within(&l, 10, 1).len(), 0);
        assert_eq!(m.candidates_within(&l, 10, usize::MAX).len(), 2);
    }

    /// The proposer's selection (spec §4, proposer packing) is bounded by the ledger's
    /// `max_block_bytes` and `MAX_BLOCK_TXS`, not the default block constant.
    #[test]
    fn block_candidates_pack_to_the_ledgers_block_cap() {
        let mut l = ledger();
        let mut m = Mempool::new(100);
        let cheap = fixtures::bundle_tx(&l, [nf(1), nf(2)], [cm(1), cm(2)], fixtures::bundle_fee());
        let dear = fixtures::bundle_tx(&l, [nf(3), nf(4)], [cm(3), cm(4)], fixtures::bundle_fee() * 3);
        m.insert(cheap.clone(), &l, &StubExecutor).unwrap();
        m.insert(dear.clone(), &l, &StubExecutor).unwrap();
        assert_eq!(m.block_candidates(&l), vec![dear.clone(), cheap.clone()], "a default block carries both");
        l.set_max_block_bytes(dear.encoded_len() + cheap.encoded_len() - 1);
        assert_eq!(m.block_candidates(&l), vec![dear.clone()], "the ledger's cap, not the constant");
        l.set_max_block_bytes(dear.encoded_len() + cheap.encoded_len());
        assert_eq!(m.block_candidates(&l), vec![dear, cheap]);
    }

    #[test]
    fn info_counts_bytes_and_the_oldest_entry() {
        let l = ledger();
        let mut pool = Mempool::new(100);
        let tx = fixtures::bundle_tx(&l, [nf(1), nf(2)], [cm(1), cm(2)], fixtures::bundle_fee());
        pool.insert(tx.clone(), &l, &StubExecutor).unwrap();
        let t0 = Instant::now();
        let empty = Mempool::new(10).info(t0);
        assert_eq!((empty.count, empty.bytes, empty.oldest_ms, empty.max_count), (0, 0, None, 10));
        let info = pool.info(t0 + Duration::from_millis(1_500));
        assert_eq!(info.count, 1);
        assert_eq!(info.bytes, tx.encoded_len());
        assert!(info.oldest_ms.unwrap() >= 1_500);
    }

    /// The running byte total: two entries sum, the older one dates the pool, and removing
    /// both — one committed, one pruned — brings the total back to zero rather than leaving
    /// either's bytes behind.
    #[test]
    fn info_keeps_a_running_byte_total_across_insert_remove_and_prune() {
        let l = ledger();
        let mut pool = Mempool::new(100);
        let a = fixtures::bundle_tx(&l, [nf(1), nf(2)], [cm(1), cm(2)], fixtures::bundle_fee());
        let b = fixtures::bundle_tx(&l, [nf(3), nf(4)], [cm(3), cm(4)], fixtures::bundle_fee() * 2);
        pool.insert(a.clone(), &l, &StubExecutor).unwrap();
        pool.insert(b.clone(), &l, &StubExecutor).unwrap();
        // `a` has waited ten seconds longer; `since` is only ever set by admission, so move it.
        let older = Instant::now().checked_sub(Duration::from_secs(10)).expect("the clock is past ten seconds");
        pool.txs.get_mut(&a.hash()).unwrap().since = older;
        let now = Instant::now();
        let info = pool.info(now);
        assert_eq!(info.count, 2);
        assert_eq!(info.bytes, a.encoded_len() + b.encoded_len());
        assert_eq!(info.oldest_ms, Some(now.duration_since(older).as_millis() as u64), "the older entry dates the pool");
        assert!(info.oldest_ms.unwrap() >= 10_000);

        // Asked about an instant before either entry arrived, the age saturates at zero.
        let before = older.checked_sub(Duration::from_secs(1)).unwrap();
        assert_eq!(pool.info(before).oldest_ms, Some(0));

        pool.remove(&[a.hash()]);
        assert_eq!(pool.info(now).bytes, b.encoded_len());
        // `b` lands on the ledger by some other route: its nullifiers are spent, so it is pruned.
        let mut spent = l.clone();
        spent.apply_tx(&b, &fixtures::key(1).address(), &StubExecutor).unwrap();
        pool.prune(&spent);
        let info = pool.info(now);
        assert_eq!((info.count, info.bytes, info.oldest_ms), (0, 0, None));
    }

    /// A transaction larger than a block never enters the pool.
    ///
    /// The RPC body limit admits one — two `MAX_PROOF_BYTES` proofs each pass the per-part caps and
    /// together exceed `MAX_BLOCK_BYTES` — so without this the pool would hold a transaction no
    /// block could ever carry, and `candidates_within` would meet it on every proposal.
    #[test]
    fn a_transaction_larger_than_a_block_is_refused_at_insert() {
        let l = ledger();
        let mut m = Mempool::new(100);
        let mut big = fixtures::bundle(&l, [nf(1), nf(2)], [cm(1), cm(2)], fixtures::bundle_fee());
        // A proof inside its own cap, twice over once the action carries one too.
        big.proof = vec![3u8; randprotocol_core::gas::MAX_PROOF_BYTES];
        let tx = randprotocol_core::confidential::StubExecutor::bound(Transaction::shielded(
            l.chain_id(),
            big,
            Action::Call {
                program: randprotocol_core::Hash::digest(b"program"),
                proof: vec![4u8; randprotocol_core::gas::MAX_PROOF_BYTES],
                input_envelope: None,
            },
        ));
        assert!(
            tx.encoded_len() > randprotocol_core::gas::MAX_BLOCK_BYTES,
            "the fixture must be unminable: {} B",
            tx.encoded_len()
        );

        let err = m.insert(tx, &l, &StubExecutor).unwrap_err();
        match err {
            MempoolError::Invalid(randprotocol_core::ledger::TxError::TransactionTooLarge { size: n, max }) => {
                assert!(n > randprotocol_core::gas::MAX_BLOCK_BYTES, "the error should carry the size: {n}");
                assert_eq!(max, randprotocol_core::gas::MAX_BLOCK_BYTES, "and the ledger's cap");
            }
            other => panic!("expected TransactionTooLarge, got {other}"),
        }
        assert_eq!(m.len(), 0, "nothing should have been pooled");
    }

    /// A transaction that does not fit is skipped, not treated as the end of the block.
    ///
    /// It used to `break`: a transaction too big for the budget, sorted first because it paid the
    /// most, produced *empty* blocks for as long as it stayed pooled — one poisoned entry stalling
    /// throughput for every other sender.
    #[test]
    fn a_candidate_that_does_not_fit_is_skipped_so_a_smaller_one_behind_it_still_travels() {
        let l = ledger();
        let mut m = Mempool::new(100);
        // The dear one pays more, so it sorts first and is met first by the byte budget — and it is
        // bigger, so it is the one that does not fit. The padding goes in the envelopes, which the
        // bundle digest does not cover, so the fixture's stub proof still verifies.
        let cheap = fixtures::bundle_tx(&l, [nf(1), nf(2)], [cm(1), cm(2)], fixtures::bundle_fee());
        let mut big = fixtures::bundle(&l, [nf(3), nf(4)], [cm(3), cm(4)], fixtures::bundle_fee() * 3);
        for e in &mut big.envelopes {
            e.body = vec![7u8; 512];
        }
        let dear = randprotocol_core::confidential::StubExecutor::bound(Transaction::shielded(l.chain_id(), big, Action::None));
        m.insert(cheap.clone(), &l, &StubExecutor).unwrap();
        m.insert(dear.clone(), &l, &StubExecutor).unwrap();
        assert_eq!(m.candidates(&l, 10), vec![dear.clone(), cheap.clone()], "the dear one sorts first");

        // A budget that fits the cheap one but not the dear one.
        let budget = dear.encoded_len() - 1;
        assert!(cheap.encoded_len() <= budget, "the cheap one has to fit for this test to mean anything");
        assert_eq!(
            m.candidates_within(&l, 10, budget),
            vec![cheap],
            "the block should carry the transaction that fits, not come back empty"
        );
    }

    #[test]
    fn a_tie_on_fee_is_broken_by_arrival_then_hash_so_grinding_buys_nothing() {
        // Audit v10, PERP-1 (c): equal rank, surplus and fee sort by the pool's arrival order
        // first — whichever hash is lower — and by hash only between entries that arrived in
        // the same order, which cannot happen in one pool. Both insertion orders are tried.
        let l = ledger();
        let a = fixtures::bundle_tx(&l, [nf(1), nf(2)], [cm(1), cm(2)], fixtures::bundle_fee());
        let b = fixtures::bundle_tx(&l, [nf(3), nf(4)], [cm(3), cm(4)], fixtures::bundle_fee());
        for (first, second) in [(&a, &b), (&b, &a)] {
            let mut m = Mempool::new(100);
            m.insert(first.clone(), &l, &StubExecutor).unwrap();
            m.insert(second.clone(), &l, &StubExecutor).unwrap();
            assert_eq!(m.candidates(&l, 10), vec![first.clone(), second.clone()], "arrival order, not hash order");
        }
    }

    #[test]
    fn rejects_duplicates_and_nullifier_conflicts() {
        let l = ledger();
        let mut m = Mempool::new(100);
        let tx = fixtures::bundle_tx(&l, [nf(1), nf(2)], [cm(1), cm(2)], fixtures::bundle_fee());
        m.insert(tx.clone(), &l, &StubExecutor).unwrap();
        assert_eq!(m.insert(tx.clone(), &l, &StubExecutor), Err(MempoolError::Duplicate));
        // A different transaction spending one of the same notes is a conflict, named by the
        // nullifier they disagree over.
        let same_nf = fixtures::bundle_tx(&l, [nf(2), nf(9)], [cm(7), cm(8)], fixtures::bundle_fee());
        assert_eq!(m.insert(same_nf, &l, &StubExecutor), Err(MempoolError::Conflict(nf(2))));
        // So is one that would create a commitment another pending transaction already creates.
        let same_cm = fixtures::bundle_tx(&l, [nf(5), nf(6)], [cm(2), cm(9)], fixtures::bundle_fee());
        assert_eq!(m.insert(same_cm, &l, &StubExecutor), Err(MempoolError::Conflict(cm(2))));
        assert_eq!(m.len(), 1);
        // Removing the owner frees both notes again.
        m.remove(&[tx.hash()]);
        assert_eq!(m.len(), 0);
        let now_fine = fixtures::bundle_tx(&l, [nf(2), nf(9)], [cm(7), cm(8)], fixtures::bundle_fee());
        m.insert(now_fine, &l, &StubExecutor).unwrap();
    }

    #[test]
    fn an_invalid_transaction_is_refused_with_the_ledger_s_own_error() {
        let l = ledger();
        let mut m = Mempool::new(100);
        let mut wrong_chain = fixtures::bundle_tx(&l, [nf(1), nf(2)], [cm(1), cm(2)], fixtures::bundle_fee());
        wrong_chain.chain_id = 99;
        assert!(matches!(
            m.insert(wrong_chain, &l, &StubExecutor),
            Err(MempoolError::Invalid(TxError::WrongChain { .. }))
        ));
        let underpaid = fixtures::bundle_tx(&l, [nf(1), nf(2)], [cm(1), cm(2)], 1);
        assert!(matches!(m.insert(underpaid, &l, &StubExecutor), Err(MempoolError::Invalid(TxError::FeeTooLow { .. }))));
        // A refused transaction leaves no trace in the conflict indexes.
        assert_eq!(m.len(), 0);
        let good = fixtures::bundle_tx(&l, [nf(1), nf(2)], [cm(1), cm(2)], fixtures::bundle_fee());
        m.insert(good, &l, &StubExecutor).unwrap();
    }

    #[test]
    fn prune_drops_spent_and_stale() {
        let l = ledger();
        let mut m = Mempool::new(100);
        let a = fixtures::bundle_tx(&l, [nf(1), nf(2)], [cm(1), cm(2)], fixtures::bundle_fee());
        // `b` double-spends one of `a`'s notes; the pool never holds both, so it is only
        // reachable after `a` is committed and removed.
        let b = fixtures::bundle_tx(&l, [nf(2), nf(9)], [cm(7), cm(8)], fixtures::bundle_fee());
        let far = fixtures::bundle_tx(&l, [nf(5), nf(6)], [cm(5), cm(6)], fixtures::bundle_fee());
        m.insert(a.clone(), &l, &StubExecutor).unwrap();
        m.insert(far.clone(), &l, &StubExecutor).unwrap();

        // Apply `a` to the ledger the way a commit would, then re-admit `b`.
        let mut after = l.clone();
        after.apply_tx(&a, &fixtures::key(1).address(), &StubExecutor).unwrap();
        m.remove(&[a.hash()]);
        m.insert(b.clone(), &l, &StubExecutor).unwrap();
        assert_eq!(m.len(), 2);

        // `b`'s nullifier is now spent and its commitments are untouched; `far` still applies.
        m.prune(&after);
        assert!(!m.contains(&b.hash()), "a transaction double-spending a committed nullifier survived");
        assert!(m.contains(&far.hash()));

        // Scroll the anchor window past `far`'s anchor: it is no longer provable against.
        let mut scrolled = after.clone();
        for h in 1..=(ANCHOR_WINDOW as u64 + 2) {
            scrolled.set_height(h);
            scrolled.record_anchor(h);
        }
        assert!(!scrolled.is_anchor(&far.bundle.as_ref().unwrap().anchor));
        m.prune(&scrolled);
        assert_eq!(m.len(), 0, "a transaction anchored outside the window survived");
    }

    /// The split the off-loop verification needs: `precheck` decides everything that does not cost
    /// a proof verification, and `insert_verified` does the rest without paying for one. Together
    /// they must accept and reject exactly what `insert` does.
    #[test]
    fn precheck_and_insert_verified_agree_with_insert() {
        let gs = fixtures::genesis_with(1, vec![fixtures::alloc_note(20, 5 * randprotocol_core::UNITS_PER_RAND)]);
        let ledger = gs.ledger.clone();
        let tx = fixtures::bundle_tx(&ledger, [[1; 8], [2; 8]], [[3; 8], [4; 8]], fixtures::bundle_fee());

        let mut a = Mempool::new(10);
        let mut b = Mempool::new(10);
        let claims = a.precheck(&tx, &ledger, &StubExecutor).unwrap();
        assert_eq!(claims.commitments, tx.commitments(), "a bundle claims exactly its own output slots");
        assert_eq!(claims.claim, None, "and no register nonce");
        let via_split = b.insert_verified(tx.clone(), &ledger, &StubExecutor).unwrap();
        let via_insert = a.insert(tx.clone(), &ledger, &StubExecutor).unwrap();
        assert_eq!(via_split, via_insert);
        assert_eq!((a.len(), b.len()), (1, 1));

        // A duplicate is refused by both halves, with the same error.
        assert_eq!(b.precheck(&tx, &ledger, &StubExecutor).unwrap_err(), MempoolError::Duplicate);
        assert_eq!(b.insert_verified(tx.clone(), &ledger, &StubExecutor).unwrap_err(), MempoolError::Duplicate);

        // And a state change between the precheck and the insert is caught at the insert: this is
        // the race the off-loop verification opens, and re-running precheck is what closes it.
        let mut moved = ledger.clone();
        let rival = fixtures::bundle_tx(&ledger, [[1; 8], [9; 8]], [[7; 8], [8; 8]], fixtures::bundle_fee());
        moved.apply_tx(&rival, &fixtures::key(1).address(), &StubExecutor).unwrap();
        assert!(moved.is_spent(&[1; 8]), "the rival spent the note this transaction spends");
        let mut c = Mempool::new(10);
        assert!(c.precheck(&tx, &ledger, &StubExecutor).is_ok(), "fine against the tip it was scheduled on");
        assert!(moved.is_anchor(&tx.bundle.as_ref().unwrap().anchor), "and stale for exactly one reason");
        assert_eq!(
            c.insert_verified(tx, &moved, &StubExecutor).unwrap_err(),
            MempoolError::Invalid(TxError::Spent([1; 8])),
            "and refused against the tip it would be pooled on"
        );
        assert_eq!(c.len(), 0, "and it left no trace in the conflict indexes");
    }

    /// `insert` answers with the *ledger's* first refusal, not the pre-screen's.
    ///
    /// A wallet built against the wrong chain whose anchor has also scrolled out is refused for two
    /// reasons at once. `WrongChain` is the one it can act on — and the one a refused-hash cache may
    /// hold, since it is a statement about the transaction's bytes — while `UnknownAnchor` is a
    /// statement about this node at this moment and is deliberately never cached. So the staleness
    /// screen must not run ahead of `Ledger::validate` inside `insert`.
    #[test]
    fn insert_answers_a_doubly_invalid_transaction_with_the_ledger_s_own_verdict() {
        let l = ledger();
        let mut m = Mempool::new(10);
        let mut tx = fixtures::bundle_tx(&l, [nf(1), nf(2)], [cm(1), cm(2)], fixtures::bundle_fee());
        tx.chain_id = 99;
        tx.bundle.as_mut().unwrap().anchor = [0xdead; 8];
        assert!(matches!(
            m.insert(tx.clone(), &l, &StubExecutor),
            Err(MempoolError::Invalid(TxError::WrongChain { .. })),
        ));
        assert_eq!(m.len(), 0);
        // The cheap pre-screen still refuses it, on the staleness it is there to see.
        assert_eq!(
            m.precheck(&tx, &l, &StubExecutor).unwrap_err(),
            MempoolError::Invalid(TxError::UnknownAnchor { window: 256 })
        );
    }

    /// `precheck` must refuse a stale anchor without ever reaching a proof — that is the whole
    /// point of the split.
    #[test]
    fn precheck_refuses_a_stale_anchor_before_any_proof_work() {
        let gs = fixtures::genesis_with(1, vec![fixtures::alloc_note(20, 5 * randprotocol_core::UNITS_PER_RAND)]);
        let ledger = gs.ledger.clone();
        let mut tx = fixtures::bundle_tx(&ledger, [[1; 8], [2; 8]], [[3; 8], [4; 8]], fixtures::bundle_fee());
        tx.bundle.as_mut().unwrap().anchor = [0xdead; 8];
        let pool = Mempool::new(10);
        assert_eq!(
            pool.precheck(&tx, &ledger, &StubExecutor).unwrap_err(),
            MempoolError::Invalid(TxError::UnknownAnchor { window: 256 })
        );
    }

    /// Audit v6, CH-7: at the byte cap (eight blocks of the ledger's `max_block_bytes`) a
    /// newcomer paying more per KiB evicts the cheapest entry; one paying less is refused
    /// `Full`; one paying the same churns nothing. Every index follows the eviction: the evicted
    /// transaction's nullifiers are free again, so it can re-enter once there is room, and the
    /// byte total is the entries'.
    #[test]
    fn at_the_byte_cap_the_cheapest_per_kib_is_evicted_for_a_better_payer() {
        let mut l = ledger();
        let tx = |n: u8, mult: u64| fixtures::bundle_tx(&l, [nf(n), nf(n + 100)], [cm(n), cm(n + 100)], fixtures::bundle_fee() * mult);
        let len = tx(1, 2).encoded_len();
        let pooled: Vec<Transaction> = (0..MAX_POOL_BLOCKS as u8).map(|i| tx(i + 1, 2 + i as u64)).collect();
        assert!(pooled.iter().all(|t| t.encoded_len() == len));
        l.set_max_block_bytes(len);
        let mut m = Mempool::new(10_000);
        for t in &pooled {
            m.insert(t.clone(), &l, &StubExecutor).unwrap();
        }
        assert_eq!(m.info(Instant::now()).bytes, MAX_POOL_BLOCKS * len, "exactly at the cap");

        let worse = fixtures::bundle_tx(&l, [nf(50), nf(150)], [cm(50), cm(150)], fixtures::bundle_fee());
        assert_eq!(m.insert(worse.clone(), &l, &StubExecutor), Err(MempoolError::Full), "a newcomer ranked lowest is refused");
        assert_eq!(m.precheck(&worse, &l, &StubExecutor).map(|_| ()), Err(MempoolError::Full), "before any proof is verified");
        let equal = fixtures::bundle_tx(&l, [nf(51), nf(151)], [cm(51), cm(151)], fixtures::bundle_fee() * 2);
        assert_eq!(m.insert(equal, &l, &StubExecutor), Err(MempoolError::Full), "a tie is not below: nothing churns");

        let better = fixtures::bundle_tx(&l, [nf(60), nf(160)], [cm(60), cm(160)], fixtures::bundle_fee() * 50);
        m.insert(better.clone(), &l, &StubExecutor).unwrap();
        assert_eq!(m.len(), MAX_POOL_BLOCKS);
        assert!(!m.contains(&pooled[0].hash()), "the cheapest per KiB made room");
        assert!(m.contains(&better.hash()));
        assert!(pooled[1..].iter().all(|t| m.contains(&t.hash())), "and nothing else did");
        let sum: usize = m.txs.values().map(|p| p.len).sum();
        assert_eq!(m.info(Instant::now()).bytes, sum, "the byte total is the entries' after the eviction");
        assert_eq!(sum, MAX_POOL_BLOCKS * len);
        // The evicted entry's indices went with it: its nullifiers are claimable again, and with
        // room made it re-enters.
        assert!(pooled[0].nullifiers().iter().all(|nf| !m.nullifiers.contains_key(nf)));
        assert!(pooled[0].commitments().iter().all(|cm| !m.commitments.contains_key(cm)));
        m.remove(&[better.hash()]);
        m.insert(pooled[0].clone(), &l, &StubExecutor).unwrap();
    }

    /// A governance action is admitted at the byte cap, as at the count cap, and never taken to
    /// make room: a better-paying newcomer displaces fee-payers around it.
    #[test]
    fn a_governance_action_passes_the_byte_cap_and_is_never_evicted() {
        let (mut l, _) = bridged_ledger();
        let pause_key = fixtures::key(0x7f);
        let brake = Transaction {
            chain_id: l.chain_id(),
            bundle: None,
            action: Action::PauseMints { nonce: 0, signature: pause_key.sign(&randprotocol_core::bridge::gov::pause_message(l.chain_id(), 0)) },
        };
        // Blocks as large as the brake (a Dilithium2 signature outweighs a stub bundle), and the
        // pool filled with fee-payers to the last one that fits under eight of them.
        l.set_max_block_bytes(brake.encoded_len());
        let cap = MAX_POOL_BLOCKS * brake.encoded_len();
        let tx = |l: &Ledger, n: u8, mult: u64| fixtures::bundle_tx(l, [nf(n), nf(n + 100)], [cm(n), cm(n + 100)], fixtures::bundle_fee() * mult);
        let len = tx(&l, 1, 2).encoded_len();
        let mut m = Mempool::new(10_000);
        let pooled: Vec<Transaction> = (0..(cap / len) as u8).map(|i| tx(&l, i + 1, 2 + i as u64)).collect();
        for t in &pooled {
            m.insert(t.clone(), &l, &StubExecutor).unwrap();
        }
        let worse = tx(&l, 90, 1);
        assert_eq!(m.insert(worse, &l, &StubExecutor), Err(MempoolError::Full), "the pool is at its byte cap");
        m.insert(brake.clone(), &l, &StubExecutor).unwrap();
        assert!(m.info(Instant::now()).bytes > cap, "the brake is admitted past the byte cap");

        let better = tx(&l, 95, 500);
        m.insert(better.clone(), &l, &StubExecutor).unwrap();
        assert!(m.contains(&brake.hash()) && m.contains(&better.hash()), "the brake is never evicted");
        // The fee-payers that made room are the cheapest, in order; the brake's bytes count, so
        // more of them went than the newcomer alone would need.
        let gone = pooled.iter().take_while(|t| !m.contains(&t.hash())).count();
        assert!(gone * len >= len + brake.encoded_len() - (cap - pooled.len() * len), "enough went to fit both");
        assert!(pooled[gone..].iter().all(|t| m.contains(&t.hash())), "only the cheapest went");
        let sum: usize = m.txs.values().map(|p| p.len).sum();
        assert_eq!(m.info(Instant::now()).bytes, sum);
        assert!(sum - brake.encoded_len() <= cap, "the fee-payers are back under the cap");
    }

    #[test]
    fn full_pool_rejects() {
        let l = ledger();
        let mut m = Mempool::new(1);
        let a = fixtures::bundle_tx(&l, [nf(1), nf(2)], [cm(1), cm(2)], fixtures::bundle_fee());
        let b = fixtures::bundle_tx(&l, [nf(3), nf(4)], [cm(3), cm(4)], fixtures::bundle_fee());
        m.insert(a, &l, &StubExecutor).unwrap();
        assert_eq!(m.insert(b, &l, &StubExecutor), Err(MempoolError::Full));
    }

    /// The fixtures' ledger with validator 1 holding more rewards than the bundle base, so it has
    /// something to withdraw: two applied bundles, whose fees are its own as their proposer.
    fn ledger_with_rewards() -> Ledger {
        let mut l = ledger();
        let v = fixtures::key(1);
        for (height, n) in [(1u64, 30u8), (2, 34)] {
            l.set_height(height);
            let t = fixtures::bundle_tx(&l, [nf(n), nf(n + 1)], [cm(n), cm(n + 1)], fixtures::bundle_fee());
            l.apply_tx(&t, &v.address(), &StubExecutor).unwrap();
            l.record_anchor(height);
        }
        assert_eq!(l.released(&v.address()), 2 * fixtures::bundle_fee());
        l
    }

    /// A `Withdraw` claims the note the *ledger* will create for it, which the wire does not
    /// carry: without that claim the pool would hold two withdraws that pay one note, or a
    /// withdraw beside a bundle creating the same note, and only one of each pair could ever be
    /// included.
    #[test]
    fn a_withdraw_claims_the_deposit_the_ledger_will_derive() {
        let l = ledger_with_rewards();
        let mut m = Mempool::new(100);
        let v = fixtures::key(1);
        let amount = 2 * fixtures::bundle_fee();
        let w = |nonce: u64, r: Word8| fixtures::withdraw_tx(l.chain_id(), &v, amount, nonce, l.height() as u32, r);

        let first = w(0, [3; 8]);
        let derived = l.derived_commitment(&first.action, &StubExecutor).expect("a withdraw derives one note");
        assert!(!first.commitments().contains(&derived), "and the transaction itself does not carry it");
        m.insert(first.clone(), &l, &StubExecutor).unwrap();

        // Another withdraw that would pay that same note — a different nonce, the same blinding —
        // is a conflict, named by the note the two disagree over.
        assert_eq!(m.insert(w(1, [3; 8]), &l, &StubExecutor), Err(MempoolError::Conflict(derived)));
        // So is a bundle whose output slot is that note.
        let clash = fixtures::bundle_tx(&l, [nf(1), nf(2)], [derived, cm(2)], fixtures::bundle_fee());
        assert_eq!(m.insert(clash.clone(), &l, &StubExecutor), Err(MempoolError::Conflict(derived)));
        // A withdraw paying a *different* note — the same nonce, a fresh blinding — is *also* a
        // conflict now: `(validator, nonce)` is a pool-level claim of its own (item 2), and the
        // register can only ever apply one signed action at nonce 0.
        assert_eq!(
            m.insert(w(0, [4; 8]), &l, &StubExecutor),
            Err(MempoolError::Conflict(claim_conflict_key(&v.address())))
        );
        assert_eq!(m.len(), 1);

        // And removing the owner frees the note and the nonce again.
        m.remove(&[first.hash()]);
        m.insert(clash, &l, &StubExecutor).unwrap();
    }

    /// A bundle-less validator action is pooled, ordered and offered exactly as a mint is. An
    /// unbond creates no note and spends no nullifier, but its `(validator, nonce)` is a pool
    /// claim just like a commitment: only one pooled unbond may sit at a given nonce, and it
    /// applies as long as the register's nonce has not moved past it.
    #[test]
    fn a_bundle_less_validator_action_is_pooled_like_a_mint() {
        let l = ledger();
        let mut m = Mempool::new(100);
        let v = fixtures::key(1);
        let unbond = |amount: u64, nonce: u64| {
            let signature =
                v.sign(randprotocol_core::unbond_message(l.chain_id(), &v.address(), amount, nonce).as_bytes());
            Transaction {
                chain_id: l.chain_id(),
                bundle: None,
                action: Action::Unbond { validator: v.address(), amount, nonce, signature },
            }
        };
        let first = unbond(1000, 0);
        m.insert(first.clone(), &l, &StubExecutor).unwrap();
        assert_eq!(m.candidates(&l, 10), vec![first.clone()]);
        assert_eq!(m.insert(first.clone(), &l, &StubExecutor), Err(MempoolError::Duplicate));
        // A different unbond at the *same* nonce is a conflict: the register can only ever apply
        // one of them.
        assert_eq!(
            m.insert(unbond(2000, 0), &l, &StubExecutor),
            Err(MempoolError::Conflict(claim_conflict_key(&v.address())))
        );
        assert_eq!(m.len(), 1);
        // Nothing else about it goes stale — the register's nonce is still 0, matching what
        // `first` signed over — so a commit that touches nothing else does not drop it.
        m.prune(&l);
        assert_eq!(m.len(), 1);
    }

    /// Once the register's nonce has moved past a pooled unbond, `still_applies` throws it out:
    /// it can never apply again, so it must not sit in the pool (and be trial-applied on every
    /// proposal) until the node restarts.
    #[test]
    fn a_pooled_unbond_dies_with_its_nonce() {
        let l = ledger();
        let mut m = Mempool::new(100);
        let v = fixtures::key(1);
        let signature = v.sign(randprotocol_core::unbond_message(l.chain_id(), &v.address(), 1000, 0).as_bytes());
        let tx = Transaction {
            chain_id: l.chain_id(),
            bundle: None,
            action: Action::Unbond { validator: v.address(), amount: 1000, nonce: 0, signature },
        };
        m.insert(tx.clone(), &l, &StubExecutor).unwrap();
        assert_eq!(m.len(), 1);

        // Apply it to the ledger the way a commit would: the register's nonce for `v` moves to 1.
        let mut after = l.clone();
        after.apply_tx(&tx, &v.address(), &StubExecutor).unwrap();
        assert_eq!(after.validators().get(&v.address()).unwrap().nonce, 1);

        m.prune(&after);
        assert!(m.is_empty(), "an unbond whose nonce the register has moved past survived prune");
    }

    /// Genesis vesting: a claim holds its entry's nonce in the pool — one pooled action per
    /// entry nonce, whichever of the four — and once the entry's nonce moves past it, it leaves
    /// at prune with the vesting verdict, never falling through to the validator lookup (an
    /// entry id is not an address).
    #[test]
    fn a_vesting_claim_holds_its_entry_nonce_and_dies_with_it() {
        use randprotocol_core::ledger::vesting::{Class, VestingConfig, VestingEntryConfig, VestingError, VestingRegister};
        use randprotocol_core::types::actions::{claim_vested_message, unbond_vested_message};
        let holder = fixtures::key(40);
        let mut l = ledger();
        let entry = |id: u8| VestingEntryConfig {
            id: [id; 32],
            class: Class::Investor,
            beneficiary: holder.public_key().clone(),
            revokers: Vec::new(),
            threshold: None,
            treasury: None,
            amount: 10 * randprotocol_core::UNITS_PER_RAND,
            start_ms: 0,
            cliff_ms: 0,
            linear_ms: 1,
            step_ms: None,
        };
        l.set_vesting(Some(VestingRegister::from_config(&VestingConfig { entries: vec![entry(1), entry(2)] })));
        l.set_timestamp_ms(10);
        let genesis = l.signing_domain().genesis;
        let claim = |id: u8, nonce: u64, r: u32| {
            let to = ShieldedAddress { pk: [r; 8], kem_ek: vec![3; randprotocol_core::notes::KEM_EK_BYTES] };
            let (time, r, envelope) = (l.height() as u32, [r; 8], fixtures::env(1));
            let amount = randprotocol_core::UNITS_PER_RAND;
            let m = claim_vested_message(&genesis, l.chain_id(), &[id; 32], amount, nonce, &to, time, &r, &envelope);
            Transaction {
                chain_id: l.chain_id(),
                bundle: None,
                action: Action::ClaimVested { entry: [id; 32], amount, nonce, to, time, r, envelope, signature: holder.sign(m.as_bytes()) },
            }
        };
        let mut m = Mempool::new(100);
        m.insert(claim(1, 0, 1), &l, &StubExecutor).unwrap();
        // Another entry's nonce 0 is its own slot.
        m.insert(claim(2, 0, 2), &l, &StubExecutor).unwrap();
        // The same entry's nonce 0 is taken, whichever action wants it.
        let unbond_sig = holder.sign(unbond_vested_message(&genesis, l.chain_id(), &[1; 32], 5, 0).as_bytes());
        let unbond = Transaction {
            chain_id: l.chain_id(),
            bundle: None,
            action: Action::UnbondVested { entry: [1; 32], amount: 5, nonce: 0, signature: unbond_sig },
        };
        assert!(matches!(m.insert(unbond, &l, &StubExecutor), Err(MempoolError::Conflict(_))));
        assert_eq!(m.len(), 2);

        // Entry 1's nonce moves on (a claim committed elsewhere): its pooled claim is stale.
        let mut after = l.clone();
        after.apply_tx(&claim(1, 0, 9), &fixtures::key(1).address(), &StubExecutor).unwrap();
        let stale = claim(1, 0, 1);
        assert_eq!(
            Mempool::applies(&stale, &[], claimed_nonce(&stale.action), &after).unwrap_err(),
            TxError::Vesting(VestingError::BadNonce { expected: 1, actual: 0 })
        );
        m.prune(&after);
        assert_eq!(m.len(), 1, "entry 1's claim left, entry 2's stayed");
    }

    /// The multisig fixture chain's genesis ledger (a 2-of-3 account holding 10 RAND) and the
    /// account's id.
    fn multisig_ledger() -> (Ledger, [u8; 32]) {
        (fixtures::multisig_genesis(1).ledger.clone(), fixtures::multisig_id(1))
    }

    /// Multisig accounts: a pay and a rotate share the account's one nonce, so they share one
    /// pool slot (role 9, keyed on the account id) — at most one pooled pay-or-rotate per
    /// account. Once the account's nonce moves past it, a pooled one leaves at prune with the
    /// multisig verdict, never falling through to the validator lookup (an account id is not an
    /// address); on a chain without the section the verdict is the gate's.
    #[test]
    fn a_multisig_pay_holds_its_account_nonce_and_a_rotate_cannot_share_the_slot() {
        use randprotocol_core::ledger::multisig::MultisigError;
        let (l, id) = multisig_ledger();
        let u = randprotocol_core::UNITS_PER_RAND;
        let pay = |amount: u64, n: u32| fixtures::multisig_pay_tx(&l, id, 0, vec![fixtures::rpl2_payout(0, amount, n)], &[0, 1]);
        let mut m = Mempool::new(100);
        let first = pay(u, 1);
        m.insert(first.clone(), &l, &StubExecutor).unwrap();
        assert_eq!(m.candidates(&l, 10), vec![first.clone()]);
        let slot = MempoolError::Conflict(claim_conflict_key(&Address(id)));
        // Another pay at the account's nonce 0 — other notes, other signers — is a conflict.
        let other = fixtures::multisig_pay_tx(&l, id, 0, vec![fixtures::rpl2_payout(0, 2 * u, 2)], &[1, 2]);
        assert_eq!(m.insert(other, &l, &StubExecutor), Err(slot.clone()));
        // So is a rotate at that nonce: only one of them can ever apply.
        let rotate = fixtures::multisig_rotate_tx(&l, id, 0, &[71, 72], 1, &[0, 2]);
        assert_eq!(m.insert(rotate.clone(), &l, &StubExecutor), Err(slot.clone()));
        assert_eq!(m.len(), 1);
        // And the other way round: a pooled rotate holds the slot against a pay.
        let mut r = Mempool::new(100);
        r.insert(rotate.clone(), &l, &StubExecutor).unwrap();
        assert_eq!(r.insert(first.clone(), &l, &StubExecutor), Err(slot));
        // Nothing has moved, so a prune keeps it.
        m.prune(&l);
        assert_eq!(m.len(), 1);

        // The rotate commits elsewhere: the account is at nonce 1 and the pooled pay is stale.
        let mut after = l.clone();
        after.apply_tx(&rotate, &fixtures::key(1).address(), &StubExecutor).unwrap();
        assert_eq!(
            Mempool::applies(&first, &[], claimed_nonce(&first.action), &after).unwrap_err(),
            TxError::Multisig(MultisigError::BadNonce { expected: 1, actual: 0 })
        );
        m.prune(&after);
        assert!(m.is_empty(), "a pay whose nonce the account has moved past survived prune");
        // An account the register does not hold, and a chain without the register.
        let mut unknown = first.clone();
        if let Action::MultisigPay { account, .. } = &mut unknown.action {
            *account = [9; 32];
        }
        assert_eq!(
            Mempool::applies(&unknown, &[], claimed_nonce(&unknown.action), &l).unwrap_err(),
            TxError::Multisig(MultisigError::UnknownAccount(hex::encode([9u8; 32])))
        );
        let mut plain = l.clone();
        plain.set_multisig(None);
        assert_eq!(
            Mempool::applies(&first, &[], claimed_nonce(&first.action), &plain).unwrap_err(),
            TxError::UnsupportedAction("multisig")
        );
    }

    /// Review focus 1: two pooled pays cannot both drain one row because they cannot both be
    /// pooled (one slot per account) — but the row can still fall under a pooled pay without its
    /// nonce moving, and such a pay must not be offered to (and fail) every block. Selection
    /// re-checks it against the vault (`multisig::still_applies`) and prune drops it.
    #[test]
    fn a_pooled_pay_whose_row_was_drained_is_pruned_at_selection() {
        use randprotocol_core::ledger::multisig::{MultisigConfig, MultisigError, MultisigRegister};
        let (l, id) = multisig_ledger();
        let u = randprotocol_core::UNITS_PER_RAND;
        let pay = fixtures::multisig_pay_tx(&l, id, 0, vec![fixtures::rpl2_payout(0, 6 * u, 1)], &[0, 1]);
        let mut m = Mempool::new(100);
        m.insert(pay.clone(), &l, &StubExecutor).unwrap();
        assert_eq!(m.candidates(&l, 10), vec![pay.clone()]);

        // The same account (same id, same nonce 0) now holding 5 RAND.
        let mut drained = l.clone();
        let config = MultisigConfig { create_fee: fixtures::MULTISIG_CREATE_FEE, accounts: vec![fixtures::multisig_account_config(5 * u)], max_accounts: None };
        drained.set_multisig(Some(MultisigRegister::from_config(&config, drained.chain_id())));
        assert_eq!(drained.multisig().unwrap().get(&id).unwrap().nonce, 0, "the nonce did not move");
        assert!(m.candidates(&drained, 10).is_empty(), "a pay its row cannot cover is not offered");
        assert_eq!(
            Mempool::applies(&pay, &[], claimed_nonce(&pay.action), &drained).unwrap_err(),
            TxError::Multisig(MultisigError::VaultShort { asset: 0, have: 5 * u, want: 6 * u + randprotocol_core::gas::BUNDLE_BASE })
        );
        m.prune(&drained);
        assert!(m.is_empty(), "and it leaves at prune");
    }

    /// A pay's `time` is the payout notes' timestamp and is held to the window a claim's is: a
    /// pay whose `time` has aged out is refused by the pre-pool screen, before any of its
    /// signatures is verified.
    #[test]
    fn a_pay_with_a_stale_time_is_refused_before_pooling() {
        let (mut l, id) = multisig_ledger();
        let pay = fixtures::multisig_pay_tx(&l, id, 0, vec![fixtures::rpl2_payout(0, 1, 1)], &[0, 1]);
        let Action::MultisigPay { time, .. } = pay.action else { unreachable!() };
        assert_eq!(time, 0);
        l.set_height(300);
        let pool = Mempool::new(10);
        assert_eq!(
            pool.precheck(&pay, &l, &StubExecutor).unwrap_err(),
            MempoolError::Invalid(TxError::TimeOutOfWindow { time: 0, height: 300, window: 256 })
        );
    }

    /// Audit v6, STAKE-4, the pool's half: a revoke claims the entry's *revoke* nonce, its own
    /// slot. While claims, revokes, bonds and unbonds shared one counter — and so one pool slot —
    /// a beneficiary who pooled a dust claim first kept the revoke out of the pool (`Conflict`),
    /// and a claim committing first pruned a pooled revoke as stale. Now a pooled claim and a
    /// pooled revoke of one entry sit side by side, a committed claim leaves the revoke pooled,
    /// and only a committed revoke retires it.
    #[test]
    fn a_pooled_claim_does_not_hold_a_revokes_slot() {
        use randprotocol_core::ledger::vesting::{Class, VestingConfig, VestingEntryConfig, VestingError, VestingRegister};
        use randprotocol_core::types::actions::{claim_vested_message, revoke_vesting_message, RevokerSignature};
        let holder = fixtures::key(40);
        let revokers = [fixtures::key(41), fixtures::key(42), fixtures::key(43)];
        let treasury = ShieldedAddress { pk: [7; 8], kem_ek: vec![7; randprotocol_core::notes::KEM_EK_BYTES] };
        let rand = randprotocol_core::UNITS_PER_RAND;
        let mut l = ledger();
        l.set_vesting(Some(VestingRegister::from_config(&VestingConfig {
            entries: vec![VestingEntryConfig {
                id: [1; 32],
                class: Class::Team,
                beneficiary: holder.public_key().clone(),
                revokers: revokers.iter().map(|k| k.public_key().clone()).collect(),
                threshold: Some(2),
                treasury: Some(treasury.to_string()),
                amount: 10 * rand,
                start_ms: 0,
                cliff_ms: 0,
                linear_ms: 100,
                step_ms: None,
            }],
        })));
        l.set_timestamp_ms(50); // half vested
        let genesis = l.signing_domain().genesis;
        let claim = |nonce: u64, r: u32| {
            let to = ShieldedAddress { pk: [r; 8], kem_ek: vec![3; randprotocol_core::notes::KEM_EK_BYTES] };
            let (time, r, envelope) = (l.height() as u32, [r; 8], fixtures::env(1));
            let m = claim_vested_message(&genesis, l.chain_id(), &[1; 32], rand, nonce, &to, time, &r, &envelope);
            Transaction {
                chain_id: l.chain_id(),
                bundle: None,
                action: Action::ClaimVested { entry: [1; 32], amount: rand, nonce, to, time, r, envelope, signature: holder.sign(m.as_bytes()) },
            }
        };
        let revoke = |amount: u64, nonce: u64, r: u32| {
            let (time, r, envelope) = (l.height() as u32, [r; 8], fixtures::env(2));
            let m = revoke_vesting_message(&genesis, l.chain_id(), &[1; 32], amount, nonce, &treasury, time, &r, &envelope);
            let signatures = (0..2u8).map(|i| RevokerSignature { index: i, signature: revokers[i as usize].sign(m.as_bytes()) }).collect();
            Transaction {
                chain_id: l.chain_id(),
                bundle: None,
                action: Action::RevokeVesting { entry: [1; 32], unvested: amount, nonce, to: treasury.clone(), time, r, envelope, signatures },
            }
        };
        let mut m = Mempool::new(100);
        // The holder's dust claim is pooled first, at the entry's nonce 0 …
        m.insert(claim(0, 1), &l, &StubExecutor).unwrap();
        // … and the revoke, at the revokers' nonce 0, is pooled beside it.
        let pooled = revoke(4 * rand, 0, 5);
        m.insert(pooled.clone(), &l, &StubExecutor).expect("a pooled claim must not keep a revoke out of the pool");
        assert_eq!(m.len(), 2);
        // A second revoke at the same revoke nonce is the same slot.
        assert!(matches!(m.insert(revoke(3 * rand, 0, 6), &l, &StubExecutor), Err(MempoolError::Conflict(_))));
        // The claim commits: the entry's nonce moves, the revokers' does not — the revoke stays.
        let mut after = l.clone();
        after.apply_tx(&claim(0, 1), &fixtures::key(1).address(), &StubExecutor).unwrap();
        m.prune(&after);
        assert!(m.contains(&pooled.hash()), "a committed claim must not prune a pooled revoke");
        assert_eq!(m.len(), 1);
        // A revoke commits (another one, elsewhere): now the pooled one is spent.
        after.apply_tx(&revoke(4 * rand, 0, 9), &fixtures::key(1).address(), &StubExecutor).unwrap();
        assert_eq!(
            Mempool::applies(&pooled, &[], claimed_nonce(&pooled.action), &after).unwrap_err(),
            TxError::Vesting(VestingError::BadNonce { expected: 1, actual: 0 })
        );
        m.prune(&after);
        assert_eq!(m.len(), 0);
    }

    /// The same `(validator, nonce)` claimed by an unbond and a withdraw is still one claim: the
    /// register can only ever apply one signed action at a given nonce, whichever shape it is.
    #[test]
    fn a_same_nonce_pair_conflicts_at_insert() {
        let l = ledger_with_rewards();
        let mut m = Mempool::new(100);
        let v = fixtures::key(1);
        let unbond_sig = v.sign(randprotocol_core::unbond_message(l.chain_id(), &v.address(), 1000, 0).as_bytes());
        let unbond = Transaction {
            chain_id: l.chain_id(),
            bundle: None,
            action: Action::Unbond { validator: v.address(), amount: 1000, nonce: 0, signature: unbond_sig },
        };
        let withdraw =
            fixtures::withdraw_tx(l.chain_id(), &v, 3 * fixtures::bundle_fee() / 2, 0, l.height() as u32, [9; 8]);
        m.insert(unbond.clone(), &l, &StubExecutor).unwrap();
        assert_eq!(
            m.insert(withdraw.clone(), &l, &StubExecutor),
            Err(MempoolError::Conflict(claim_conflict_key(&v.address())))
        );
        assert_eq!(m.len(), 1);
        // Removing the owner frees the nonce again.
        m.remove(&[unbond.hash()]);
        m.insert(withdraw, &l, &StubExecutor).unwrap();
    }

    #[test]
    fn a_mint_takes_its_commitment_slot_like_any_other_note() {
        let l = ledger();
        let mut m = Mempool::new(100);
        let mint = fixtures::mint_tx(l.chain_id(), cm(1), 5, &fixtures::key(1));
        let minted = mint.commitments()[0];
        m.insert(mint.clone(), &l, &StubExecutor).unwrap();
        // A bundle that would create the same note is a conflict, not a second copy of it.
        let clash = fixtures::bundle_tx(&l, [nf(1), nf(2)], [minted, cm(2)], fixtures::bundle_fee());
        assert_eq!(m.insert(clash, &l, &StubExecutor), Err(MempoolError::Conflict(minted)));
        assert_eq!(m.candidates(&l, 10), vec![mint]);
    }

    /// Bridge hardening B1: a pause and an unpause are bundle-less and share the bridge's one
    /// `pause_nonce`, so it is a pool claim like a validator's: one pooled governance message per
    /// nonce, and it dies once the bridge's nonce moves past it.
    #[test]
    fn a_pause_is_pooled_bundle_less_and_claims_the_pause_nonce() {
        let (l, _) = bridged_ledger();
        let mut m = Mempool::new(100);
        let pause_key = fixtures::key(0x7f);
        let pause = |nonce: u64| Transaction {
            chain_id: l.chain_id(),
            bundle: None,
            action: Action::PauseMints {
                nonce,
                signature: pause_key.sign(&randprotocol_core::bridge::gov::pause_message(l.chain_id(), nonce)),
            },
        };
        let first = pause(0);
        m.insert(first.clone(), &l, &StubExecutor).unwrap();
        assert_eq!(m.candidates(&l, 10), vec![first.clone()]);
        // An unpause at the same nonce claims the same slot: only one can ever apply.
        let keys = fixtures::pq_keys();
        let msg = randprotocol_core::bridge::gov::unpause_message(l.chain_id(), 0);
        let unpause = Transaction {
            chain_id: l.chain_id(),
            bundle: None,
            action: Action::UnpauseMints {
                nonce: 0,
                pq_signatures: (0..5u8)
                    .map(|i| randprotocol_core::bridge::PqSignature {
                        index: i,
                        signature: keys[i as usize].sign(&msg).as_bytes().to_vec(),
                    })
                    .collect(),
            },
        };
        assert_eq!(m.precheck(&unpause, &l, &StubExecutor).map(|_| ()), Err(MempoolError::Conflict(claim_conflict_key(&Address([0; 32])))));
        // Once the pause commits, the bridge's nonce is 1 and the pooled pause is dropped.
        let mut after = l.clone();
        after.apply_tx(&first, &fixtures::key(1).address(), &StubExecutor).unwrap();
        assert!(after.bridge().unwrap().mint_paused);
        m.prune(&after);
        assert!(m.is_empty());
    }

    /// The RAND price vote (`SetRandPrice`, `fees.usd_subsidy`) is pooled like an admission —
    /// past a full pool, ahead of fee order — and claims the price nonce: two updates at one
    /// nonce do not both pool, and once one commits the other can never apply and leaves.
    #[test]
    fn two_price_updates_at_one_nonce_do_not_both_pool() {
        let vals: Vec<randprotocol_core::Keypair> = (1..=4u8).map(fixtures::key).collect();
        let gs = fixtures::usd_genesis(&vals.iter().collect::<Vec<_>>());
        let l = gs.ledger.clone();
        let first = fixtures::set_price_tx(&l, 200_000, 1, &[&vals[0], &vals[1], &vals[2]]);
        let second = fixtures::set_price_tx(&l, 100_000, 1, &[&vals[0], &vals[1], &vals[2]]);

        let mut m = Mempool::new(1);
        let paid = fixtures::bundle_tx(&l, [nf(1), nf(2)], [cm(1), cm(2)], fixtures::bundle_fee() * 5);
        m.insert(paid.clone(), &l, &StubExecutor).unwrap();
        m.insert(first.clone(), &l, &StubExecutor).unwrap();
        assert_eq!(m.len(), 2, "one past the cap");
        assert_eq!(m.candidates(&l, 10).iter().map(|t| t.hash()).collect::<Vec<_>>(), vec![first.hash(), paid.hash()]);
        assert_eq!(m.insert(second, &l, &StubExecutor), Err(MempoolError::Conflict(claim_conflict_key(&Address([0; 32])))));
        // Short of a quorum: the ledger's refusal, not pooled (asked of an empty pool, where the
        // nonce is not already claimed).
        let short = fixtures::set_price_tx(&l, 200_000, 1, &[&vals[0]]);
        assert!(matches!(
            Mempool::new(10).insert(short, &l, &StubExecutor),
            Err(MempoolError::Invalid(TxError::Price(randprotocol_core::ledger::rand_price::PriceError::NoQuorum { .. })))
        ));
        // Once the update commits the price nonce is 1, and the pooled entry leaves.
        let mut after = l.clone();
        after.apply_tx(&first, &vals[0].address(), &StubExecutor).unwrap();
        m.prune(&after);
        assert_eq!(m.candidates(&after, 10).iter().map(|t| t.hash()).collect::<Vec<_>>(), vec![paid.hash()]);
    }

    /// Review 2026-10-09, Important 2: a pooled `SetRandPrice` whose voters lost the quorum after
    /// pooling — here one of its three voters unbonds, leaving the voting set at once — is evicted
    /// at the next tip (membership and quorum re-checked without signatures), freeing the one
    /// price-nonce slot: a replacement vote at the same nonce by voters who carry the new set pools.
    #[test]
    fn a_pooled_price_update_leaves_once_its_quorum_is_lost() {
        let vals: Vec<randprotocol_core::Keypair> = (1..=4u8).map(fixtures::key).collect();
        let gs = fixtures::usd_genesis(&vals.iter().collect::<Vec<_>>());
        let l = gs.ledger.clone();
        let first = fixtures::set_price_tx(&l, 200_000, 1, &[&vals[0], &vals[1], &vals[2]]);
        let mut m = Mempool::new(10);
        m.insert(first.clone(), &l, &StubExecutor).unwrap();

        // Validator 3 unbonds its whole stake: out of the voting set from this state on.
        let leaving = &vals[2];
        let amount = randprotocol_core::ledger::staking::MIN_STAKE;
        let unbond = Transaction {
            chain_id: l.chain_id(),
            bundle: None,
            action: Action::Unbond {
                validator: leaving.address(),
                amount,
                nonce: 0,
                signature: leaving.sign(randprotocol_core::types::unbond_message(l.chain_id(), &leaving.address(), amount, 0).as_bytes()),
            },
        };
        let mut moved = l.clone();
        moved.set_height(1);
        moved.apply_tx(&unbond, &vals[0].address(), &StubExecutor).unwrap();
        let replacement = fixtures::set_price_tx(&moved, 200_000, 1, &[&vals[0], &vals[1], &vals[3]]);
        assert!(matches!(m.insert(replacement.clone(), &moved, &StubExecutor), Err(MempoolError::Conflict(_))), "the slot is held");
        m.prune(&moved);
        assert!(!m.contains(&first.hash()), "a vote that no longer carries the set leaves");
        m.insert(replacement.clone(), &moved, &StubExecutor).unwrap();
        assert!(m.contains(&replacement.hash()));
    }

    /// Audit v6, STAKE-2: the validator set's vote (`AdmitValidator`) is pooled like a governance
    /// action — past a full pool, ahead of fee order — and claims its candidate: the ledger
    /// admits a key once, so a second vote for the same candidate (another voter set, another
    /// transaction id) would be a block that dies on its own candidate. Once the ledger has
    /// admitted the key the pooled vote can never apply and leaves.
    #[test]
    fn two_admissions_of_one_candidate_do_not_both_pool() {
        let vals: Vec<randprotocol_core::Keypair> = (1..=4u8).map(fixtures::key).collect();
        let gs = fixtures::admission_genesis(&vals.iter().collect::<Vec<_>>());
        let l = gs.ledger.clone();
        let newcomer = fixtures::key(9);
        let first = fixtures::admit_tx(&l, &newcomer, &[&vals[0], &vals[1], &vals[2]]);
        let second = fixtures::admit_tx(&l, &newcomer, &[&vals[1], &vals[2], &vals[3]]);
        assert_ne!(first.hash(), second.hash(), "two voter sets are two transactions");

        // A pool at its cap still takes the vote, and offers it first.
        let mut m = Mempool::new(1);
        let paid = fixtures::bundle_tx(&l, [nf(1), nf(2)], [cm(1), cm(2)], fixtures::bundle_fee() * 5);
        m.insert(paid.clone(), &l, &StubExecutor).unwrap();
        let extra = fixtures::bundle_tx(&l, [nf(9), nf(10)], [cm(9), cm(10)], fixtures::bundle_fee());
        assert_eq!(m.insert(extra, &l, &StubExecutor), Err(MempoolError::Full));
        m.insert(first.clone(), &l, &StubExecutor).unwrap();
        assert_eq!(m.len(), 2, "one past the cap");
        assert_eq!(m.candidates(&l, 10).iter().map(|t| t.hash()).collect::<Vec<_>>(), vec![first.hash(), paid.hash()]);

        // The second vote for the same candidate is a conflict, not a second pooled entry.
        assert_eq!(
            m.insert(second.clone(), &l, &StubExecutor),
            Err(MempoolError::Conflict(claim_conflict_key(&newcomer.address())))
        );
        // A vote for another candidate is its own claim.
        let other = fixtures::admit_tx(&l, &fixtures::key(10), &[&vals[0], &vals[1], &vals[2]]);
        m.insert(other.clone(), &l, &StubExecutor).unwrap();
        // A vote short of a quorum is the ledger's refusal, and is not pooled.
        let short = fixtures::admit_tx(&l, &fixtures::key(11), &[&vals[0]]);
        assert!(matches!(
            m.insert(short, &l, &StubExecutor),
            Err(MempoolError::Invalid(TxError::Staking(randprotocol_core::ledger::StakingError::AdmissionNoQuorum { .. })))
        ));

        // The ledger admits the candidate: the pooled vote is spent, and so is the other one.
        let mut after = l.clone();
        after.apply_tx(&first, &vals[0].address(), &StubExecutor).unwrap();
        m.remove(&[first.hash()]);
        assert_eq!(
            m.precheck(&second, &after, &StubExecutor).map(|_| ()),
            Err(MempoolError::Invalid(TxError::Staking(randprotocol_core::ledger::StakingError::AlreadyAdmitted(newcomer.address()))))
        );
        after.apply_tx(&other, &vals[0].address(), &StubExecutor).unwrap();
        m.prune(&after);
        assert!(!m.contains(&other.hash()), "a vote whose candidate is admitted leaves the pool");
    }

    /// Audit v6, STAKE-1: equivocation evidence is pooled like a governance action — past a full
    /// pool, offered first — and claims `(offender, view)`: a second pair for the same offence (a
    /// third header) does not pool beside it, and once the offender is jailed every pooled pair
    /// against it can never apply and leaves.
    #[test]
    fn one_pair_of_evidence_pools_per_offence_and_leaves_once_the_offender_is_jailed() {
        let keys: Vec<randprotocol_core::Keypair> = (1..=4u8).map(fixtures::key).collect();
        let gs = fixtures::slashing_genesis(&keys.iter().collect::<Vec<_>>());
        let mut l = gs.ledger.clone();
        l.set_height(5);
        let offender = &keys[1];
        let first = fixtures::slash_tx(&l, offender, 3, 3);
        let mut m = Mempool::new(1);
        let paid = fixtures::bundle_tx(&l, [nf(1), nf(2)], [cm(1), cm(2)], fixtures::bundle_fee() * 5);
        m.insert(paid.clone(), &l, &StubExecutor).unwrap();
        m.insert(first.clone(), &l, &StubExecutor).unwrap();
        assert_eq!(m.len(), 2, "past the cap");
        assert_eq!(m.candidates(&l, 10)[0].hash(), first.hash(), "offered first");
        // Another pair for the same (offender, view): a conflict.
        let mut third = first.clone();
        if let Action::SlashEquivocation { second, .. } = &mut third.action {
            second.header.timestamp_ms = 9;
            second.signature = offender.sign(l.signing_domain().block_message(&second.header).as_bytes());
        }
        assert!(matches!(m.insert(third, &l, &StubExecutor), Err(MempoolError::Conflict(_))));
        // A pair for another view is another claim — but once the slash applies, it is spent.
        let other = fixtures::slash_tx(&l, offender, 4, 4);
        m.insert(other.clone(), &l, &StubExecutor).unwrap();
        let mut after = l.clone();
        after.apply_tx(&first, &keys[0].address(), &StubExecutor).unwrap();
        m.remove(&[first.hash()]);
        m.prune(&after);
        assert!(!m.contains(&other.hash()), "a pair against a jailed offender leaves the pool");
        // A tampered pair is the ledger's refusal, and a permanent one.
        let mut forged = fixtures::slash_tx(&l, &keys[2], 3, 3);
        if let Action::SlashEquivocation { second, .. } = &mut forged.action {
            second.header.timestamp_ms += 7;
        }
        match m.insert(forged, &l, &StubExecutor) {
            Err(MempoolError::Invalid(e)) => assert!(crate::admission::is_permanent(&e), "{e:?}"),
            other => panic!("{other:?}"),
        }
    }

    /// Node I4: the emergency brake cannot be crowded out. A `PauseMints` is bundle-less and
    /// `fee() == 0` by design — it must work from a wallet holding no RAND at all — so it used to
    /// be refused `Full` at the pool's cap and sorted *last* among candidates, behind everything
    /// that pays. With `rand_mint` handing out free, fee-less pooled transactions, an attacker
    /// minting with stolen guardian keys could fill every reachable validator's pool and keep the
    /// pause out for nothing.
    ///
    /// The exemption is bounded by the claim the pause already takes: role 2's one nonce, so at
    /// most one pooled pause-or-unpause, and role 3's one, so at most one pooled
    /// register-or-listing. Two entries past the cap, not a flood — asserted here.
    #[test]
    fn a_governance_message_is_exempt_from_a_full_pool_and_ordered_first() {
        let (l, _) = bridged_ledger();
        let pause_key = fixtures::key(0x7f);
        let pause = |nonce: u64| Transaction {
            chain_id: l.chain_id(),
            bundle: None,
            action: Action::PauseMints {
                nonce,
                signature: pause_key.sign(&randprotocol_core::bridge::gov::pause_message(l.chain_id(), nonce)),
            },
        };

        // A pool at its cap, filled with fee-paying bundles.
        let mut m = Mempool::new(2);
        let paid: Vec<Transaction> = [(1u8, 3u64), (3, 2)]
            .iter()
            .map(|&(n, mult)| {
                fixtures::bundle_tx(&l, [nf(n), nf(n + 1)], [cm(n), cm(n + 1)], fixtures::bundle_fee() * mult)
            })
            .collect();
        for t in &paid {
            m.insert(t.clone(), &l, &StubExecutor).unwrap();
        }
        let extra = fixtures::bundle_tx(&l, [nf(9), nf(10)], [cm(9), cm(10)], fixtures::bundle_fee());
        assert_eq!(m.insert(extra, &l, &StubExecutor), Err(MempoolError::Full), "an ordinary transaction is refused");

        // The pause is not.
        let brake = pause(0);
        m.insert(brake.clone(), &l, &StubExecutor).unwrap();
        assert_eq!(m.len(), 3, "one past the cap, which is what the exemption is worth");
        // And a second one is refused by its nonce claim, not by the cap — so the exemption
        // cannot be turned into a flood.
        // A second pause never lands, whatever nonce it names — the same one is a `Duplicate`,
        // another nonce is the bridge's own (its `pause_nonce` is 0 and nothing else is
        // admissible), and an *unpause* at the live nonce takes role 2's one claim. None of the
        // three is `Full`, which is the point: the exemption is bounded by the claim, not by the
        // cap it steps past.
        assert_eq!(m.precheck(&pause(0), &l, &StubExecutor).map(|_| ()), Err(MempoolError::Duplicate));
        assert_eq!(
            m.precheck(&pause(1), &l, &StubExecutor).map(|_| ()),
            Err(MempoolError::Invalid(TxError::Bridge(randprotocol_core::bridge::BridgeError::BadPauseNonce {
                expected: 0,
                got: 1
            })))
        );
        let msg = randprotocol_core::bridge::gov::unpause_message(l.chain_id(), 0);
        let keys = fixtures::pq_keys();
        let unpause = Transaction {
            chain_id: l.chain_id(),
            bundle: None,
            action: Action::UnpauseMints {
                nonce: 0,
                pq_signatures: (0..5u8)
                    .map(|i| randprotocol_core::bridge::PqSignature {
                        index: i,
                        signature: keys[i as usize].sign(&msg).as_bytes().to_vec(),
                    })
                    .collect(),
            },
        };
        assert_eq!(
            m.precheck(&unpause, &l, &StubExecutor).map(|_| ()),
            Err(MempoolError::Conflict(claim_conflict_key(&Address([0; 32])))),
            "role 2 holds exactly one pooled slot"
        );

        // And it leads the block, ahead of both fee-payers — which are themselves still in fee
        // order behind it.
        let picked = m.candidates(&l, 10);
        assert_eq!(picked[0], brake, "the fee-less brake is first");
        assert_eq!(picked[1..].iter().map(|t| t.fee()).collect::<Vec<_>>(), vec![
            fixtures::bundle_fee() * 3,
            fixtures::bundle_fee() * 2
        ]);
    }

    /// Bridge rules v2 (audit v4): a rotation is pooled bundle-less, is governance (exempt from
    /// the cap, first among the candidates), claims the bridge's one `rotation_nonce` — a PQ
    /// rotation and a pause-key rotation at the same nonce conflict — and is dropped once the
    /// nonce moves past it. On a chain-14-shaped ledger it is refused `RulesV2Disabled`.
    #[test]
    fn a_rotation_is_governance_and_claims_the_rotation_nonce() {
        let (gs, _) = fixtures::bridged_genesis_v2(1);
        let l = gs.ledger.clone();
        let mut m = Mempool::new(1);
        let pay = fixtures::bundle_tx(&l, [[1; 8], [2; 8]], [[3; 8], [4; 8]], fixtures::bundle_fee() * 2);
        m.insert(pay.clone(), &l, &StubExecutor).unwrap();
        let rotate = fixtures::rotate_pause_tx(&l, &fixtures::key(0x99), 0);
        assert_eq!(rotate.bundle, None);
        m.insert(rotate.clone(), &l, &StubExecutor).unwrap_or_else(|e| panic!("governance is exempt from the cap: {e:?}"));
        assert_eq!(m.candidates(&l, 10), vec![rotate.clone(), pay.clone()], "the rotation leads");
        // A PQ rotation at the same nonce claims the same slot.
        let keys = fixtures::pq_keys();
        let new: Vec<randprotocol_core::PublicKey> = (0..6u8).map(|i| fixtures::key(0xa0 + i).public_key().clone()).collect();
        let msg = randprotocol_core::bridge::gov::rotate_pq_message(l.chain_id(), 0, &new);
        let rotate_pq = Transaction {
            chain_id: l.chain_id(),
            bundle: None,
            action: Action::RotatePqGuardians {
                new_pq_guardians: new,
                nonce: 0,
                pq_signatures: (0..5u8)
                    .map(|i| randprotocol_core::bridge::PqSignature { index: i, signature: keys[i as usize].sign(&msg).as_bytes().to_vec() })
                    .collect(),
            },
        };
        assert_eq!(m.precheck(&rotate_pq, &l, &StubExecutor).map(|_| ()), Err(MempoolError::Conflict(claim_conflict_key(&Address([0; 32])))));
        // A rotation signed for a nonce the bridge has passed is refused on the nonce.
        assert_eq!(
            m.precheck(&fixtures::rotate_pause_tx(&l, &fixtures::key(0x98), 1), &l, &StubExecutor).map(|_| ()),
            Err(MempoolError::Invalid(TxError::Bridge(randprotocol_core::bridge::BridgeError::BadRotationNonce { expected: 0, got: 1 })))
        );
        // Once it commits, the nonce is 1 and the pooled rotation is dropped.
        let mut after = l.clone();
        after.apply_tx(&rotate, &fixtures::key(1).address(), &StubExecutor).unwrap();
        assert_eq!(after.bridge().unwrap().rotation_nonce, 1);
        m.prune(&after);
        assert_eq!(m.candidates(&after, 10), vec![pay]);
        // Chain 14's shape: the ledger's gate refuses it before anything is pooled.
        let (v1, _) = bridged_ledger();
        let mut m1 = Mempool::new(100);
        assert_eq!(
            m1.insert(fixtures::rotate_pause_tx(&v1, &fixtures::key(0x99), 0), &v1, &StubExecutor).map(|_| ()),
            Err(MempoolError::Invalid(TxError::Bridge(randprotocol_core::bridge::BridgeError::RulesV2Disabled)))
        );
        assert!(m1.is_empty());
    }

    /// A ledger on a bridged chain, plus the guardian secrets that can attest to it.
    fn bridged_ledger() -> (Ledger, Vec<[u8; 32]>) {
        let (gs, secrets) = fixtures::bridged_genesis(1);
        (gs.ledger.clone(), secrets)
    }

    /// Full-length `kem_ek`: every mint recipient is held to `KEM_EK_BYTES` (core I-1).
    fn recipient() -> ShieldedAddress {
        ShieldedAddress { pk: [4; 8], kem_ek: vec![6; randprotocol_core::notes::KEM_EK_BYTES] }
    }

    /// The one attestation both relayers see: 1,000 of chain 2's token to `recipient()`,
    /// signed by a quorum of five of the six guardians.
    fn attestation(secrets: &[[u8; 32]]) -> Vec<u8> {
        attestation_of(secrets, [0xaa; 32], 0)
    }

    /// [`attestation`] for a chosen `token` and `sequence`, so an attestation can name a token
    /// the chain has not listed as easily as the one it has.
    fn attestation_of(secrets: &[[u8; 32]], token: [u8; 32], sequence: u64) -> Vec<u8> {
        let body = Body {
            timestamp: 1,
            nonce: 0,
            emitter_chain: 2,
            emitter_address: [2; 32],
            sequence,
            consistency_level: 0,
            payload: Payload::Transfer(Transfer {
                amount: Transfer::u256_from_u128(1_000),
                token_address: token,
                token_chain: 2,
                to: recipient().recipient_hash(),
                to_chain: CHAIN_RAND,
                fee: Transfer::u256_from_u128(0),
            })
            .encode(),
        };
        let d = digest(&body.encode());
        let signatures = (0..5).map(|i| sign_digest(&secrets[i], i as u8, &d)).collect();
        Attestation { guardian_set_index: 0, signatures, body }.encode()
    }

    /// One relayer's submission of `attestation`: its own fee bundle and its own blinding `r`,
    /// so two relayers' transactions have nothing in common but the attestation itself. The
    /// `asset` word is the index `l`'s registry would deposit under, as a wallet would fill it in.
    fn attest_tx(l: &Ledger, attestation: Vec<u8>, seed: u8) -> Transaction {
        let r = randprotocol_core::ledger::bridge_notes::deposit_r(&attestation).unwrap_or([seed as u32; 8]);
        attest_tx_with_r(l, attestation, seed, r)
    }

    /// [`attest_tx`] with the blinding spelled out, for the pool's own rules — admission requires
    /// the attestation digest's (F1), so anything else here is a transaction the ledger refuses.
    /// Two submitters of one attestation at one `time` derive the very same note, which is a
    /// collision no field of either transaction shows.
    fn attest_tx_with_r(l: &Ledger, attestation: Vec<u8>, seed: u8, r: Word8) -> Transaction {
        let b = fixtures::bundle(l, [nf(seed), nf(seed + 1)], [cm(seed), cm(seed + 1)], fixtures::bundle_fee());
        let asset = fixtures::deposit_index(l, &attestation);
        let pq_signatures = fixtures::pq_quorum(l.chain_id(), &attestation);
        randprotocol_core::confidential::StubExecutor::bound(Transaction::shielded(
            l.chain_id(),
            b,
            Action::BridgeAttest {
                attestation,
                recipient: recipient(),
                r,
                time: l.height() as u32,
                asset,
                envelope: fixtures::env(seed),
                pq_signatures,
            },
        ))
    }

    /// [`bridged_ledger`] with validator 1 holding more rewards than the bundle base, so it has
    /// something to withdraw beside an attestation: two applied bundles whose fees are its own as
    /// their proposer, exactly as [`ledger_with_rewards`] does it on the unbridged chain.
    fn bridged_ledger_with_rewards() -> (Ledger, Vec<[u8; 32]>) {
        let (mut l, secrets) = bridged_ledger();
        let v = fixtures::key(1);
        for (height, n) in [(1u64, 40u8), (2, 44)] {
            l.set_height(height);
            let t = fixtures::bundle_tx(&l, [nf(n), nf(n + 1)], [cm(n), cm(n + 1)], fixtures::bundle_fee());
            l.apply_tx(&t, &v.address(), &StubExecutor).unwrap();
            l.record_anchor(height);
        }
        assert_eq!(l.released(&v.address()), 2 * fixtures::bundle_fee());
        (l, secrets)
    }

    /// A `SetAuthority` of `asset` at `nonce`, signed by the fixture issuer, handing the token to
    /// `key(new)`; its fee bundle keyed at `seed..seed + 3`.
    fn set_authority_tx(l: &Ledger, asset: u32, nonce: u64, new: u8, seed: u32) -> Transaction {
        let id = l.tokens().and_then(|t| t.get(asset)).map(|i| i.id).unwrap();
        let new = Some(fixtures::key(new).public_key().clone());
        let msg = randprotocol_core::types::actions::set_authority_message(l.chain_id(), &id, nonce, &new);
        let signature = fixtures::issuer().sign(msg.as_bytes());
        StubExecutor::bound(Transaction::shielded(
            l.chain_id(),
            fixtures::bundle(l, [[seed; 8], [seed + 1; 8]], [[seed + 2; 8], [seed + 3; 8]], randprotocol_core::gas::BUNDLE_BASE),
            Action::SetAuthority { asset, new, nonce, signature },
        ))
    }

    /// Two pooled transactions at one token's `mint_nonce` — two `TokenMint`s, or a mint and a
    /// `SetAuthority`, which share the counter — and two `RegisterToken`s at one registry index
    /// can never both apply, so the pool holds one of each pair (H4 review minor). Removing the
    /// owner frees the slot; once the ledger has moved past it, a pooled rival is stale and
    /// pruned, and a new one is refused before any proof is verified.
    #[test]
    fn a_token_nonce_and_a_registration_index_are_claimed_once_in_the_pool() {
        let (gs, _secrets) = fixtures::bridged_genesis(1);
        let mut l = gs.ledger.clone();
        let register = fixtures::register_token_tx(&l, 5_000, 210);
        l.apply_tx(&register, &fixtures::key(1).address(), &StubExecutor).unwrap();
        l.record_anchor(0);

        // Two mints at nonce 0, and a rotation at nonce 0.
        let mint_a = fixtures::token_mint_tx(&l, 2, 700, 0, 300);
        let mint_b = fixtures::token_mint_tx(&l, 2, 800, 0, 320);
        let rotate = set_authority_tx(&l, 2, 0, 22, 340);
        for t in [&mint_a, &mint_b, &rotate] {
            assert_eq!(l.validate(t, &StubExecutor), Ok(()), "each alone is valid: a race, not a bad tx");
        }
        let mut m = Mempool::new(100);
        m.insert(mint_a.clone(), &l, &StubExecutor).unwrap();
        assert!(matches!(m.insert(mint_b.clone(), &l, &StubExecutor), Err(MempoolError::Conflict(_))));
        assert!(matches!(m.precheck(&rotate, &l, &StubExecutor), Err(MempoolError::Conflict(_))));
        m.remove(&[mint_a.hash()]);
        m.insert(rotate.clone(), &l, &StubExecutor).unwrap();
        assert!(matches!(m.insert(mint_b.clone(), &l, &StubExecutor), Err(MempoolError::Conflict(_))));

        // Two registrations at the next index (3), neither with an initial mint, so no commitment
        // is shared: only the index makes them rivals.
        let reg_a = fixtures::register_token_tx(&l, 0, 400);
        let reg_b = fixtures::register_token_tx(&l, 0, 420);
        assert_ne!(reg_a.hash(), reg_b.hash());
        for t in [&reg_a, &reg_b] {
            assert_eq!(l.validate(t, &StubExecutor), Ok(()));
        }
        m.insert(reg_a.clone(), &l, &StubExecutor).unwrap();
        assert!(matches!(m.insert(reg_b.clone(), &l, &StubExecutor), Err(MempoolError::Conflict(_))));
        assert_eq!(m.len(), 2, "the rotation and the first registration");

        // The chain applies a mint at nonce 0 and a registration at index 3 from elsewhere: the
        // pooled rotation and registration can never apply and leave at the next prune.
        l.apply_tx(&mint_b, &fixtures::key(1).address(), &StubExecutor).unwrap();
        l.apply_tx(&reg_b, &fixtures::key(1).address(), &StubExecutor).unwrap();
        m.prune(&l);
        assert_eq!(m.len(), 0, "a spent nonce and a taken index are stale");
        let stale = fixtures::token_mint_tx(&l, 2, 900, 0, 500);
        assert!(matches!(
            m.precheck(&stale, &l, &StubExecutor),
            Err(MempoolError::Invalid(TxError::Token(TokenError::BadNonce { expected: 1, got: 0 })))
        ));
    }

    /// Every bundle-carrying kind the hidden-asset bundle reshaped — a plain transfer (`None`), a
    /// holder's `TokenBurn` and a `BridgeBurn` — claims all four of its nullifiers and all four
    /// of its commitments, no more and no fewer, and each of the eight blocks a rival that shares
    /// only it. The rival is a plain transfer, so the claim is by word and not by kind. Slots 2
    /// and 3 are the fixture's derived words, standing for an honest bundle's dummies: the chain
    /// cannot tell a dummy from a real note (that is the point of the shape), so a dummy's
    /// nullifier and commitment are claimed exactly like a real one's — a dummy commitment
    /// reused by a second transaction would die on `CommitmentExists` in the proposer's block.
    /// Removing the owner frees all eight.
    #[test]
    fn every_bundle_kind_claims_its_four_nullifiers_and_four_commitments() {
        let (gs, secrets) = fixtures::bridged_genesis(1);
        let mut l = gs.ledger.clone();
        // Supply for both burns: 1 000 of the bridged token (index 1), 5 000 of a native one (2).
        let deposit = fixtures::attest_tx(&l, fixtures::attestation(&secrets, &fixtures::recipient(), 1_000, 0), 200);
        l.apply_tx(&deposit, &fixtures::key(1).address(), &StubExecutor).unwrap();
        let register = fixtures::register_token_tx(&l, 5_000, 210);
        l.apply_tx(&register, &fixtures::key(1).address(), &StubExecutor).unwrap();
        l.record_anchor(0);

        let rival = |slot: usize, nf_of: Option<Word8>, cm_of: Option<Word8>, seed: u32| {
            let mut t = fixtures::transfer_tx(&l, seed);
            {
                let b = t.bundle.as_mut().unwrap();
                if let Some(x) = nf_of {
                    b.nullifiers[slot] = x;
                }
                if let Some(x) = cm_of {
                    b.commitments[slot] = x;
                }
                b.proof = StubExecutor::make_bundle_proof(&fixtures::HC, &StubExecutor.bundle_digest(&b.digest_input()), &[0; 8]);
            }
            StubExecutor::bound(t)
        };

        let kinds = [
            ("none", fixtures::transfer_tx(&l, 10)),
            ("token_burn", fixtures::token_burn_tx(&l, 2, 300, 20)),
            ("bridge_burn", fixtures::burn_tx(&l, 1, 400, 100, 30)),
        ];
        for (kind, owner) in kinds {
            assert_eq!(l.validate(&owner, &StubExecutor), Ok(()), "{kind}");
            let (nfs, cms) = (owner.nullifiers(), owner.commitments());
            assert_eq!((nfs.len(), cms.len()), (4, 4), "{kind}: four and four, dummies included");
            let mut m = Mempool::new(100);
            let claims = m.precheck(&owner, &l, &StubExecutor).unwrap();
            assert_eq!(claims.commitments, cms, "{kind}: exactly its four output slots");
            m.insert(owner.clone(), &l, &StubExecutor).unwrap();
            for slot in 0..4 {
                let seed = 1_000 + 16 * slot as u32;
                let by_nf = rival(slot, Some(nfs[slot]), None, seed);
                assert_eq!(l.validate(&by_nf, &StubExecutor), Ok(()), "{kind} slot {slot}: a race, not a bad tx");
                assert_eq!(m.insert(by_nf, &l, &StubExecutor), Err(MempoolError::Conflict(nfs[slot])), "{kind} nf {slot}");
                let by_cm = rival(slot, None, Some(cms[slot]), seed + 8);
                assert_eq!(l.validate(&by_cm, &StubExecutor), Ok(()), "{kind} slot {slot}: a race, not a bad tx");
                assert_eq!(m.insert(by_cm, &l, &StubExecutor), Err(MempoolError::Conflict(cms[slot])), "{kind} cm {slot}");
            }
            assert_eq!(m.len(), 1, "{kind}");
            m.remove(&[owner.hash()]);
            for slot in 0..4 {
                let seed = 2_000 + 16 * slot as u32;
                m.insert(rival(slot, Some(nfs[slot]), None, seed), &l, &StubExecutor).unwrap();
                m.insert(rival(slot, None, Some(cms[slot]), seed + 8), &l, &StubExecutor).unwrap();
            }
            assert_eq!(m.len(), 8, "{kind}: its removal freed all eight words");
        }
    }

    /// A transfer — of RAND or of any token, the same bundle since the hidden-asset bundle —
    /// claims all four of its nullifiers and all four of its commitments in the pool's conflict
    /// index, the dummy slots' included: two transfers sharing any one of them do not both enter
    /// the pool. Without it the pool would offer the proposer a block whose second transfer dies
    /// on `Spent` or `CommitmentExists`.
    #[test]
    fn two_transfers_sharing_any_slot_do_not_both_enter_the_pool() {
        let (l, _) = bridged_ledger();
        let first = fixtures::transfer_tx_with(&l, [nf(10), nf(11)], [cm(10), cm(11)]);
        assert_eq!(first.nullifiers().len(), 4);
        assert_eq!(first.commitments().len(), 4);
        let mut m = Mempool::new(100);
        m.insert(first.clone(), &l, &StubExecutor).unwrap();
        // Sharing slot 0's nullifier, slot 3's (a dummy's) nullifier, slot 0's commitment and
        // slot 3's commitment: each is refused on exactly that word.
        let shared_nf0 = fixtures::transfer_tx_with(&l, [nf(10), nf(12)], [cm(12), cm(13)]);
        assert_eq!(l.validate(&shared_nf0, &StubExecutor), Ok(()), "a race, not a validation failure");
        assert_eq!(m.insert(shared_nf0, &l, &StubExecutor), Err(MempoolError::Conflict(nf(10))));
        let mut shared_nf3 = fixtures::transfer_tx_with(&l, [nf(14), nf(15)], [cm(14), cm(15)]);
        {
            let b = shared_nf3.bundle.as_mut().unwrap();
            b.nullifiers[3] = first.nullifiers()[3];
            b.proof = StubExecutor::make_bundle_proof(&fixtures::HC, &StubExecutor.bundle_digest(&b.digest_input()), &[0; 8]);
        }
        StubExecutor::bind(&mut shared_nf3);
        assert_eq!(m.insert(shared_nf3, &l, &StubExecutor), Err(MempoolError::Conflict(first.nullifiers()[3])));
        let shared_cm0 = fixtures::transfer_tx_with(&l, [nf(16), nf(17)], [cm(10), cm(16)]);
        assert_eq!(m.insert(shared_cm0, &l, &StubExecutor), Err(MempoolError::Conflict(cm(10))));
        let mut shared_cm3 = fixtures::transfer_tx_with(&l, [nf(18), nf(19)], [cm(18), cm(19)]);
        {
            let b = shared_cm3.bundle.as_mut().unwrap();
            b.commitments[3] = first.commitments()[3];
            b.proof = StubExecutor::make_bundle_proof(&fixtures::HC, &StubExecutor.bundle_digest(&b.digest_input()), &[0; 8]);
        }
        StubExecutor::bind(&mut shared_cm3);
        assert_eq!(m.insert(shared_cm3, &l, &StubExecutor), Err(MempoolError::Conflict(first.commitments()[3])));
        assert_eq!(m.len(), 1);
        assert_eq!(m.candidates(&l, 10), vec![first]);
    }

    /// A bridge is permissionless, so two relayers racing one attestation is the normal case,
    /// not an attack. Their transactions share no nullifier and no commitment *on the wire* —
    /// the deposit note is computed by the ledger and never appears there — so what says they
    /// collide is the derived note (at one `time`, since F1 fixes the blinding) or, failing
    /// that, the attestation digest. Without claiming the digest the pool would hold two
    /// submissions at two `time`s, offer both, and the proposer's block would die on the second
    /// with `Bridge(Replay)`.
    #[test]
    fn two_relayers_racing_one_attestation_do_not_both_enter_the_pool() {
        let (mut l, secrets) = bridged_ledger();
        // Two heights in the window, so a submitter has a `time` to differ on: the one word F1
        // leaves it (the derived blinding takes every other).
        l.set_height(5);
        l.record_anchor(5);
        let l = l;
        let a = attestation(&secrets);
        let first = attest_tx(&l, a.clone(), 10);
        let second = attest_tx(&l, a.clone(), 20);
        // Nothing the old indexes track connects them.
        assert_ne!(first.hash(), second.hash());
        assert!(first.nullifiers().iter().all(|x| !second.nullifiers().contains(x)));
        assert!(first.commitments().iter().all(|x| !second.commitments().contains(x)));
        // Both are independently valid: the race is real, not a validation failure.
        assert_eq!(l.validate(&second, &StubExecutor), Ok(()));

        let mut m = Mempool::new(100);
        let mu = first.bridge_digests()[0];
        m.insert(first.clone(), &l, &StubExecutor).unwrap();
        // Two claims collide now, not one: since F1 both submissions derive the *same* deposit
        // note (one attestation, one `time`, one blinding), which is the griefing this rule
        // closes — the copier cannot mint a note of its own. The commitment index is consulted
        // before the digest index, so that is the conflict reported; the digest claim below is
        // still the one that catches two relayers at two different `time`s.
        assert_eq!(
            m.insert(second.clone(), &l, &StubExecutor),
            Err(MempoolError::Conflict(l.derived_commitment(&first.action, &StubExecutor).unwrap())),
            "one attestation at one time is one note"
        );
        let mut later = attest_tx(&l, a.clone(), 20);
        let Action::BridgeAttest { time, .. } = &mut later.action else { panic!("an attest") };
        *time = l.height() as u32 - 1;
        let later = StubExecutor::bound(later);
        assert_ne!(
            l.derived_commitment(&later.action, &StubExecutor),
            l.derived_commitment(&first.action, &StubExecutor),
            "another `time` is another note"
        );
        assert_eq!(
            m.insert(later, &l, &StubExecutor),
            Err(MempoolError::AttestationConflict(mu)),
            "and then the digest is the only thing that tells them apart"
        );
        assert_eq!(m.len(), 1);
        assert_eq!(m.candidates(&l, 10), vec![first.clone()]);

        // Once the first is mined, the digest is consumed on chain: the second can never apply,
        // and `prune` drops it rather than leaving it to kill a block.
        let mut mined = l.clone();
        mined.apply_tx(&first, &fixtures::key(1).address(), &StubExecutor).unwrap();
        assert!(mined.is_digest_spent(&mu));
        let mut m2 = Mempool::new(100);
        m2.insert(second.clone(), &l, &StubExecutor).unwrap();
        assert!(m2.candidates(&mined, 10).is_empty(), "not offered to the proposer");
        m2.prune(&mined);
        assert_eq!(m2.len(), 0);

        // And removing the first releases its claim, so a genuine retry can take its place.
        m.remove(&[first.hash()]);
        assert!(m.insert(second, &l, &StubExecutor).is_ok());
    }

    /// The race this test used to describe is gone. Two *different* tokens, both seen for the
    /// first time, used to predict the same next index and one of them had to lose it — so a
    /// pooled attest could go stale on an index that moved under it. Bridged tokens are listed
    /// now (in genesis, or by a governance message), so an index is a fact before any attestation
    /// of it exists and nothing can take it from a transaction being proved.
    ///
    /// What is left is the refusal that replaced the race — an attestation of a token nobody
    /// listed never enters the pool — and the stability: a pooled attest of a listed token is
    /// still a candidate after other transactions commit.
    #[test]
    fn an_attest_of_an_unlisted_token_is_refused_and_a_listed_ones_index_cannot_move() {
        let (l, secrets) = bridged_ledger();
        // The fixture genesis lists chain 2's `[0xaa; 32]` at index 1, and nothing else.
        let unlisted = attest_tx(&l, attestation_of(&secrets, [0xbb; 32], 1), 20);
        assert_eq!(
            l.validate(&unlisted, &StubExecutor),
            Err(TxError::Bridge(BridgeError::UnlistedToken { chain: 2, token: [0xbb; 32] })),
            "no listing, no index, no deposit"
        );
        let mut m = Mempool::new(100);
        assert!(m.insert(unlisted, &l, &StubExecutor).is_err(), "and so it never reaches the pool");
        assert_eq!(m.len(), 0);

        let mine = attest_tx(&l, attestation_of(&secrets, [0xaa; 32], 0), 10);
        let Action::BridgeAttest { asset, .. } = &mine.action else { panic!("an attest") };
        assert_eq!(*asset, 1, "the index the genesis listing gave it");
        assert_eq!(l.validate(&mine, &StubExecutor), Ok(()));
        m.insert(mine.clone(), &l, &StubExecutor).unwrap();
        assert_eq!(m.candidates(&l, 10), vec![mine.clone()]);

        // Another transaction commits while it waits. Nothing it spends is spent, its digest is
        // untouched — and, unlike the old first sighting, its index cannot have moved, because
        // no transaction of any kind hands one out.
        let mut after = l.clone();
        let other = fixtures::bundle_tx(&after, [nf(60), nf(61)], [cm(60), cm(61)], fixtures::bundle_fee());
        after.apply_tx(&other, &fixtures::key(1).address(), &StubExecutor).unwrap();
        assert_eq!(after.tokens().unwrap().bridged(2, &[0xaa; 32]).unwrap().index, 1);
        assert_eq!(after.validate(&mine, &StubExecutor), Ok(()));
        assert_eq!(m.candidates(&after, 10), vec![mine.clone()], "still offered to the proposer");
        m.prune(&after);
        assert_eq!(m.len(), 1);
    }

    /// Two attestations of one transfer, with two different digests — a different `sequence`, so
    /// nothing the digest index tracks connects them — submitted by relayers that happened to
    /// choose the same blinding and the same `time`. The note the *ledger* derives is then one
    /// note, and only one of the two can ever be included. Before the derivation covered an
    /// attest, both pooled and the second died at the proposer's trial apply with
    /// `CommitmentExists`, costing a block's worth of space and a proof verification per gossip
    /// round; now they collide at insert, over the note itself.
    #[test]
    fn two_attests_deriving_one_note_conflict_at_insert() {
        let (l, secrets) = bridged_ledger();
        let a = attestation_of(&secrets, [0xaa; 32], 0);
        let r = randprotocol_core::ledger::bridge_notes::deposit_r(&a).unwrap();
        let first = attest_tx_with_r(&l, a, 10, r);
        // A *second* attestation of the same transfer (another `sequence`, so another digest)
        // whose submitter reuses the first's blinding: inadmissible since F1 — the ledger takes
        // only the blinding its own digest derives — but the pool screens before it validates, so
        // this is exactly the pair its note claim must still catch.
        let second = attest_tx_with_r(&l, attestation_of(&secrets, [0xaa; 32], 1), 20, r);
        // Nothing the other indexes track connects them, and both are independently admissible:
        // the collision is between the two transactions, not inside either.
        assert_ne!(first.bridge_digests(), second.bridge_digests(), "two digests, so two attestations");
        assert!(first.nullifiers().iter().all(|x| !second.nullifiers().contains(x)));
        assert!(first.commitments().iter().all(|x| !second.commitments().contains(x)));
        assert_eq!(l.validate(&first, &StubExecutor), Ok(()));
        assert_eq!(
            l.validate(&second, &StubExecutor),
            Err(randprotocol_core::ledger::TxError::Bridge(randprotocol_core::bridge::BridgeError::WrongDepositBlinding)),
            "the ledger's own answer to a reused blinding"
        );

        let derived = l.derived_commitment(&first.action, &StubExecutor).expect("an attest derives one note");
        assert_eq!(
            l.derived_commitment(&second.action, &StubExecutor),
            Some(derived),
            "the same recipient, amount, asset, time and blinding is the same note"
        );
        assert!(!first.commitments().contains(&derived), "and neither transaction carries it");

        let mut m = Mempool::new(100);
        m.insert(first.clone(), &l, &StubExecutor).unwrap();
        assert_eq!(
            m.insert(second.clone(), &l, &StubExecutor),
            Err(MempoolError::Conflict(derived)),
            "named by the note the two disagree over"
        );
        // A bundle whose output slot is that same note collides with it too, exactly as it does
        // with a withdraw's derived deposit.
        let clash = fixtures::bundle_tx(&l, [nf(1), nf(2)], [derived, cm(2)], fixtures::bundle_fee());
        assert_eq!(m.insert(clash, &l, &StubExecutor), Err(MempoolError::Conflict(derived)));
        assert_eq!(m.len(), 1);
        assert_eq!(m.candidates(&l, 10), vec![first.clone()]);

        // And removing the owner frees the note, so another submission can take its place: a
        // second relayer's transaction over the *same* attestation, which since F1 derives the
        // very same note (its blinding is that attestation's digest, not the submitter's).
        m.remove(&[first.hash()]);
        let other_relayer = attest_tx(&l, attestation_of(&secrets, [0xaa; 32], 0), 30);
        assert_ne!(other_relayer.hash(), first.hash());
        assert_eq!(l.derived_commitment(&other_relayer.action, &StubExecutor), Some(derived));
        m.insert(other_relayer, &l, &StubExecutor).unwrap();
    }

    /// Fullnode issue #4: a pooled attestation whose guardian set the chain has retired is
    /// dropped at the next tip change. Nothing else in the pool's rules reads the bridge's sets,
    /// so before this the transaction sat there until a restart — holding a slot and being offered
    /// to every block, for a verdict that can now only be a refusal.
    #[test]
    fn a_pooled_attest_leaves_when_its_guardian_set_is_retired() {
        let (mut l, secrets) = bridged_ledger();
        let tx = attest_tx(&l, attestation(&secrets), 10);
        let mut m = Mempool::new(100);
        m.insert(tx.clone(), &l, &StubExecutor).unwrap();
        assert_eq!(m.len(), 1);
        // A tip where nothing about the bridge changed keeps it.
        m.prune(&l);
        assert_eq!(m.len(), 1, "an attestation on a live set stays pooled");

        // Retire the set it names. (On chain this is a guardian-set rotation past its grace
        // window; here the state is edited directly, which is what the pool sees either way.)
        let index = randprotocol_core::bridge::Attestation::decode(match &tx.action {
            Action::BridgeAttest { attestation, .. } => attestation,
            _ => panic!("an attest"),
        })
        .unwrap()
        .guardian_set_index;
        let mut bridge = l.bridge().expect("a bridged chain").clone();
        bridge.guardian_sets.remove(&index);
        l.set_bridge(Some(bridge));

        m.prune(&l);
        assert_eq!(m.len(), 0, "the attestation outlived the set that signed it");
    }

    /// Audit v6, BRG-12: the two other things that can turn a pooled attestation's verdict and
    /// that the pool did not look at — a pause, and a rotation of the post-quantum guardian set
    /// its co-signatures were verified against (rotation exists since chain 15). It stayed
    /// pooled and was offered to every block until its `time` left the window, failing each
    /// trial apply. A relayer resubmits after an unpause or with the new set's co-signatures.
    #[test]
    fn a_pooled_attest_leaves_on_a_pause_and_on_a_post_quantum_rotation() {
        let pooled = || {
            let (l, secrets) = bridged_ledger();
            let tx = attest_tx(&l, attestation(&secrets), 10);
            let mut m = Mempool::new(100);
            m.insert(tx, &l, &StubExecutor).unwrap();
            m.prune(&l);
            assert_eq!(m.len(), 1, "nothing about the bridge moved: it stays");
            (m, l)
        };
        let (mut m, mut l) = pooled();
        let mut bridge = l.bridge().unwrap().clone();
        bridge.mint_paused = true;
        l.set_bridge(Some(bridge));
        m.prune(&l);
        assert_eq!(m.len(), 0, "a transfer attest does not wait out a pause in the pool");

        let (mut m, mut l) = pooled();
        let mut bridge = l.bridge().unwrap().clone();
        bridge.rotation_nonce += 1;
        l.set_bridge(Some(bridge));
        assert!(m.candidates(&l, 10).is_empty(), "not offered once the set it was verified against has rotated");
        m.prune(&l);
        assert_eq!(m.len(), 0, "and gone at the tip change");

        // While paused a new one is refused at the pre-screen with the ledger's own verdict.
        let (l0, secrets) = bridged_ledger();
        let tx = attest_tx(&l0, attestation(&secrets), 10);
        let mut paused = l0.clone();
        let mut bridge = paused.bridge().unwrap().clone();
        bridge.mint_paused = true;
        paused.set_bridge(Some(bridge));
        assert_eq!(
            Mempool::new(4).precheck(&tx, &paused, &StubExecutor).map(|_| ()),
            Err(MempoolError::Invalid(TxError::Bridge(BridgeError::MintsPaused)))
        );
    }

    /// Issue #216: a pooled attestation co-signed by six custody-hybrid guardians costs its six
    /// SLH-DSA verifies once, at admission. Every re-verdict after it runs none: `prune` at a tip
    /// change compares the rotation nonce (BRG-12) and verifies nothing, `candidates` likewise,
    /// and the proposer's trial apply (`Ledger::validate`, also a replica's validation of the
    /// block) verifies the same key, message and signature again — a hit in the process-wide
    /// hybrid verdict memo (`crypto::hybrid_verdicts`).
    #[test]
    fn a_pooled_hybrid_attestation_runs_its_slh_dsa_verifies_once() {
        use randprotocol_core::crypto::{hybrid_verdicts, Keypair, SigScheme};
        let (mut l, secrets) = bridged_ledger();
        let hybrid: Vec<Keypair> =
            (0..6u8).map(|i| Keypair::from_seed_with(SigScheme::HybridMlDsa65SlhDsa128s, [0xc0 + i; 32]).unwrap()).collect();
        l.bridge_mut().unwrap().pq_guardians = hybrid.iter().map(|k| k.public_key().clone()).collect();
        l.set_pq_policy(randprotocol_core::pq_policy::PqPolicy::with_activation(Some(0)));
        let a = attestation(&secrets);
        let mu = randprotocol_core::bridge::digest(randprotocol_core::bridge::Attestation::body_bytes(&a).unwrap());
        let mut tx = attest_tx(&l, a, 10);
        let Action::BridgeAttest { pq_signatures, .. } = &mut tx.action else { unreachable!() };
        *pq_signatures = hybrid.iter().enumerate().map(|(i, k)| randprotocol_core::bridge::pq_cosign(k, i as u8, l.chain_id(), &mu)).collect();
        let tx = StubExecutor::bound(tx);
        let mut m = Mempool::new(100);
        let n0 = hybrid_verdicts::slh_verifies();
        m.insert(tx.clone(), &l, &StubExecutor).unwrap();
        let at_admission = hybrid_verdicts::slh_verifies() - n0;
        assert!((1..=6).contains(&at_admission), "admission verified the co-signatures: {at_admission}");
        m.prune(&l);
        assert_eq!(m.len(), 1);
        assert_eq!(m.candidates(&l, 10).len(), 1);
        assert_eq!(l.validate(&tx, &StubExecutor), Ok(()));
        assert_eq!(hybrid_verdicts::slh_verifies() - n0, at_admission, "no SLH-DSA verify after admission");
    }

    /// Audit v6, BRG-14: under `bridge.rotation.delay_secs` a PQ rotation is accepted pending and
    /// takes effect later, at a block's end (`BridgeState::activate_due_rotations`). A pooled
    /// attestation co-signed by the old set must stay while the rotation is only pending — the
    /// old set still signs — and leave the moment it takes effect: the activation spends a
    /// `rotation_nonce`, which is what the BRG-12 stamp compares.
    #[test]
    fn a_pooled_attest_stays_while_a_rotation_pends_and_leaves_when_it_takes_effect() {
        use randprotocol_core::bridge::{PendingPqRotation, RotationRules};
        let (mut l, secrets) = bridged_ledger();
        let mut bridge = l.bridge().unwrap().clone();
        bridge.rotation_rules = Some(RotationRules { delay_secs: Some(100), needs_possession: None });
        bridge.pending_pq = Some(PendingPqRotation { keys: bridge.pq_guardians.iter().rev().cloned().collect(), effective_at_secs: 1_000 });
        l.set_bridge(Some(bridge));
        let tx = attest_tx(&l, attestation(&secrets), 10);
        let mut m = Mempool::new(100);
        m.insert(tx, &l, &StubExecutor).unwrap();
        // Pending, not yet due: nothing the pool compares has moved.
        let mut early = l.clone();
        assert!(!early.bridge_mut().unwrap().activate_due_rotations(999));
        m.prune(&early);
        assert_eq!(m.len(), 1, "the old set still signs while the rotation pends");
        // Due: the set changes and the nonce moves with it.
        let mut due = l.clone();
        assert!(due.bridge_mut().unwrap().activate_due_rotations(1_000));
        assert_eq!(due.bridge().unwrap().rotation_nonce, l.bridge().unwrap().rotation_nonce + 1);
        assert!(m.candidates(&due, 10).is_empty(), "not offered under the set that replaced its signers");
        m.prune(&due);
        assert_eq!(m.len(), 0, "and gone at the tip change");
    }

    /// An oversized attestation must not buy a decode from the pre-screen.
    ///
    /// `precheck` runs on a transaction nobody has validated yet — that is its whole purpose — and
    /// decoding an attestation is work. So the 16 KiB cap has to be applied before the decode,
    /// exactly as `Ledger::validate` applies it at step 1 and `Ledger::derived_commitment` applies
    /// it before deriving a deposit. Without it every gossiped copy of an oversized blob buys a full
    /// parse at a zero fee.
    #[test]
    fn precheck_refuses_an_oversized_attestation_before_decoding_it() {
        let (l, secrets) = bridged_ledger();
        let mut tx = attest_tx(&l, attestation(&secrets), 10);
        let Action::BridgeAttest { attestation: blob, .. } = &mut tx.action else { panic!("an attest") };
        *blob = vec![0u8; randprotocol_core::gas::MAX_ATTESTATION_BYTES + 1];
        let mut m = Mempool::new(100);
        assert_eq!(
            m.precheck(&tx, &l, &StubExecutor).unwrap_err(),
            MempoolError::Invalid(TxError::AttestationTooLarge)
        );
        // And `insert` says the same, because `validate` caps it at step 1: one verdict, from two
        // paths that must not disagree about a transaction this cheap to refuse.
        assert_eq!(
            m.insert(tx, &l, &StubExecutor),
            Err(MempoolError::Invalid(TxError::AttestationTooLarge))
        );
        assert_eq!(m.len(), 0);
    }

    /// The claim is one note, not one *kind* of note: an attest and a withdraw that derive
    /// different notes are unrelated, and the pool has to hold both — a bridged chain whose
    /// validator is also withdrawing is the ordinary case, and dropping either would cost a
    /// transaction that is perfectly includable.
    #[test]
    fn an_attest_and_a_withdraw_deriving_different_notes_both_pool() {
        let (l, secrets) = bridged_ledger_with_rewards();
        let v = fixtures::key(1);
        let attest = attest_tx(&l, attestation(&secrets), 10);
        let withdraw =
            fixtures::withdraw_tx(l.chain_id(), &v, 2 * fixtures::bundle_fee(), 0, l.height() as u32, [3; 8]);
        let deposited = l.derived_commitment(&attest.action, &StubExecutor).expect("the attest derives a note");
        let withdrawn = l.derived_commitment(&withdraw.action, &StubExecutor).expect("the withdraw derives a note");
        assert_ne!(deposited, withdrawn, "different owners, different amounts, different assets");

        let mut m = Mempool::new(100);
        m.insert(attest.clone(), &l, &StubExecutor).unwrap();
        m.insert(withdraw.clone(), &l, &StubExecutor).unwrap();
        assert_eq!(m.len(), 2);
        assert_eq!(m.candidates(&l, 10).len(), 2, "and both are offered to the proposer");
    }

    /// The aggregate's pool claims (spec §4 step 5): the derived payout note is claimed the way
    /// a `BridgeAttest`'s is, and the `(aggregator, nonce)` the way an `Unbond`'s register nonce
    /// is — keyed by register, so one keypair's two roles never collide over a shared slot.
    #[test]
    fn an_aggregate_claims_its_payout_note_and_its_aggregator_nonce() {
        use randprotocol_core::ledger::aggregation::{AdmittedShape, AggregationConfig};
        use randprotocol_core::types::actions::{aggregate_signing_hash, aggregator_register_message, AggregatorRegistration};
        use randprotocol_core::types::{DeclaredShape, FriProfile};

        let kp = fixtures::key(1); // the fixture chain's one validator — and its aggregator.
        let addr = kp.public_key().address();
        let shape = DeclaredShape {
            profile: FriProfile::Test,
            tier: 14,
            program_log_height: 13,
            input_log_height: 12,
            keccak_log_height: 0,
            sha256_log_height: 0,
            public_log_height: 2,
            mem_log_height: 18,
        };
        let bond = 100 * randprotocol_core::UNITS_PER_RAND;
        let mut l = ledger();
        l.set_aggregation(Some(AggregationConfig {
            bond,
            max_covers: 3,
            subsidy_base: 100 * randprotocol_core::UNITS_PER_RAND,
            halving_blocks: 210_000,
            window: 256,
            admitted_shapes: vec![AdmittedShape { shape, hc: Hash::digest(b"guest"), aggregate_program_digest: StubExecutor.aggregate_program_digest(&shape).unwrap() }],
        }));
        // Register the aggregator, through a bond-burning bundle with a stub proof.
        let mut b = randprotocol_core::notes::Bundle {
            anchor: l.root(),
            nullifiers: crate::storage::fixtures::pad4([nf(1), nf(2)]),
            commitments: crate::storage::fixtures::pad4([cm(1), cm(2)]),
            fee: fixtures::bundle_fee(),
            burn_a: 0,
            burn_r: bond,
            burn_asset: 0,
            time: l.height() as u32,
            envelopes: [fixtures::env(1), fixtures::env(2), fixtures::env(1), fixtures::env(2)],
            proof: vec![],
            auth_commit: [0; 8],
            auth_proof: Vec::new(),
        };
        let d = StubExecutor.bundle_digest(&b.digest_input());
        b.proof = StubExecutor::make_bundle_proof(&fixtures::HC, &d, &[0; 8]);
        let payout = ShieldedAddress { pk: [7; 8], kem_ek: vec![8; randprotocol_core::notes::KEM_EK_BYTES] };
        let registration = AggregatorRegistration {
            public_key: kp.public_key().clone(),
            payout: payout.clone(),
            signature: kp.sign(aggregator_register_message(1, &payout).as_bytes()),
        };
        let register = randprotocol_core::confidential::StubExecutor::bound(Transaction::shielded(1, b, Action::RegisterAggregator { registration }));
        l.apply_tx(&register, &fixtures::key(1).address(), &StubExecutor).unwrap();

        // The covers below are excess-free, so every aggregate here is paid the schedule alone.
        let payout_total = l.payout_total_for(&[]).unwrap();
        let aggregate = |covers: Vec<Hash>, nonce: u64, r: Word8| {
            let proof = b"ok".to_vec();
            Transaction {
                chain_id: 1,
                bundle: None,
                action: Action::Aggregate {
                    covers: covers.clone(),
                    proof: proof.clone(),
                    aggregator: addr,
                    nonce,
                    time: 0,
                    r,
                    envelope: fixtures::env(3),
                    signature: kp.sign(
                        aggregate_signing_hash(1, nonce, 0, &r, &covers, &Hash::digest(&proof), &randprotocol_core::types::actions::envelope_digest(&fixtures::env(3)), payout_total)
                            .as_bytes(),
                    ),
                    payout_total,
                    layout: randprotocol_core::types::AggregateLayout::Flat,
                },
            }
        };

        // The synthetic covers in the ledger's coverable set (H1's block rule), excess-free.
        l.set_unsealed_fees(
            [Hash::digest(b"cover a"), Hash::digest(b"cover b")]
                .into_iter()
                .map(|c| (c, (0, fixtures::key(1).address(), u64::MAX)))
                .collect(),
        );
        let mut m = Mempool::new(10);
        let tx1 = aggregate(vec![Hash::digest(b"cover a")], 0, [9; 8]);
        let claims = m.precheck(&tx1, &l, &StubExecutor).unwrap();
        assert_eq!(claims.claim, Some((addr, 0)), "the aggregator's nonce slot is claimed");
        let payout_cm = l.derived_commitment(&tx1.action, &StubExecutor).expect("the payout note derives");
        assert_eq!(claims.commitments, vec![payout_cm], "and the payout note is the commitment claim");
        m.insert_verified(tx1.clone(), &l, &StubExecutor).unwrap();

        // The same aggregator at the same nonce, whatever it covers: a conflict over the slot.
        let tx2 = aggregate(vec![Hash::digest(b"cover b")], 0, [10; 8]);
        assert_eq!(
            m.precheck(&tx2, &l, &StubExecutor),
            Err(MempoolError::Conflict(claim_conflict_key(&addr)))
        );
        // The same keypair's *validator* unbond at nonce 0: a different register, no collision.
        let unbond = Transaction {
            chain_id: 1,
            bundle: None,
            action: Action::Unbond {
                validator: addr,
                amount: randprotocol_core::ledger::staking::MIN_STAKE,
                nonce: 0,
                signature: kp.sign(
                    randprotocol_core::types::unbond_message(1, &addr, randprotocol_core::ledger::staking::MIN_STAKE, 0).as_bytes(),
                ),
            },
        };
        assert!(
            m.precheck(&unbond, &l, &StubExecutor).is_ok(),
            "one keypair's two roles must not collide over a shared address and nonce"
        );

        // The register's other nonce consumers claim the same slot: an `UnbondAggregator` at
        // the same nonce conflicts with the pooled aggregate, and so does a
        // `WithdrawAggregator` — one register, one nonce, one claim.
        let agg_unbond = Transaction {
            chain_id: 1,
            bundle: None,
            action: Action::UnbondAggregator {
                aggregator: addr,
                nonce: 0,
                signature: kp.sign(
                    randprotocol_core::types::actions::aggregator_unbond_message(1, &addr, 0).as_bytes(),
                ),
            },
        };
        assert_eq!(
            m.precheck(&agg_unbond, &l, &StubExecutor),
            Err(MempoolError::Conflict(claim_conflict_key(&addr)))
        );
        let agg_withdraw = Transaction {
            chain_id: 1,
            bundle: None,
            action: Action::WithdrawAggregator {
                aggregator: addr,
                nonce: 0,
                time: 0,
                r: [4; 8],
                envelope: fixtures::env(5),
                signature: kp.sign(
                    randprotocol_core::types::actions::aggregator_withdraw_message(1, &addr, 0, 0, &[4; 8], &fixtures::env(5))
                        .as_bytes(),
                ),
            },
        };
        assert_eq!(
            m.precheck(&agg_withdraw, &l, &StubExecutor),
            Err(MempoolError::Conflict(claim_conflict_key(&addr)))
        );

        // Review 2026-10-09, Important 1: the schedule moving under the pooled aggregate (here a
        // halving: another aggregate sealed `halving_blocks` blocks' worth) means the signed
        // `payout_total` is no longer what the ledger pays. The pool re-asks at the tip and evicts
        // it — never offered to, and refused by, every block — and refuses it outright on the
        // moved state; re-sealed for the moved state it is admitted.
        let mut moved = l.clone();
        let mut supply = moved.supply();
        supply.sealed_blocks = moved.aggregation().unwrap().halving_blocks;
        moved.set_supply(supply);
        assert!(matches!(
            moved.check_aggregate_payout(&tx1),
            Err(TxError::Aggregation(randprotocol_core::ledger::aggregation::AggregationError::PayoutMismatch { .. }))
        ));
        assert!(m.contains(&tx1.hash()));
        m.prune(&l);
        assert!(m.contains(&tx1.hash()), "still paid as signed on the unmoved tip");
        m.prune(&moved);
        assert!(!m.contains(&tx1.hash()), "evicted at the tip where its payout moved");
        assert!(matches!(
            Mempool::new(10).precheck(&tx1, &moved, &StubExecutor),
            Err(MempoolError::Invalid(TxError::Aggregation(randprotocol_core::ledger::aggregation::AggregationError::PayoutMismatch { .. })))
        ), "and refused outright on the moved state");
        let half = moved.payout_total_for(&[Hash::digest(b"cover a")]).unwrap();
        assert_eq!(half, payout_total / 2);
    }

    /// A `WithdrawAggregator`'s note time goes stale by the same rule as a `Withdraw`'s: out of
    /// the window, the pre-screen refuses it before any register work.
    #[test]
    fn a_withdraw_aggregator_whose_time_is_outside_the_window_is_refused() {
        use randprotocol_core::ledger::aggregation::AggregationConfig;
        use randprotocol_core::types::actions::aggregator_withdraw_message;

        let kp = fixtures::key(1);
        let addr = kp.public_key().address();
        let mut l = ledger();
        l.set_aggregation(Some(AggregationConfig {
            bond: 100 * randprotocol_core::UNITS_PER_RAND,
            max_covers: 3,
            subsidy_base: 100 * randprotocol_core::UNITS_PER_RAND,
            halving_blocks: 210_000,
            window: 256,
            admitted_shapes: vec![],
        }));
        // Height 1, so a future time is outside the window.
        l.set_height(1);
        let tx = Transaction {
            chain_id: 1,
            bundle: None,
            action: Action::WithdrawAggregator {
                aggregator: addr,
                nonce: 0,
                time: 2,
                r: [4; 8],
                envelope: fixtures::env(5),
                signature: kp.sign(aggregator_withdraw_message(1, &addr, 0, 2, &[4; 8], &fixtures::env(5)).as_bytes()),
            },
        };
        match l.validate(&tx, &StubExecutor) {
            Err(TxError::TimeOutOfWindow { time: 2, height: 1, window: 256 }) => {}
            other => panic!("a stale note time must be refused, got {other:?}"),
        }
        // And the pre-screen reports it the same way.
        let m = Mempool::new(10);
        match m.precheck(&tx, &l, &StubExecutor) {
            Err(MempoolError::Invalid(TxError::TimeOutOfWindow { time: 2, height: 1, window: 256 })) => {}
            other => panic!("the pre-screen must report it too, got {other:?}"),
        }
    }

    /// A ledger with a four-word program deployed, its id, and a call to it at `tier` paying
    /// `fee`, on fresh nullifiers `n..n+4`.
    fn program_and_call(tier: u8, fee: u64, n: u8) -> (Ledger, randprotocol_core::program::ProgramId, Transaction) {
        use randprotocol_core::confidential::StubExecutor;
        let gs = fixtures::genesis(1);
        let mut ledger = gs.ledger.clone();
        let words = vec![0x13u32; 4];
        let pid = randprotocol_core::program::program_id(0, &words);
        let with_bundle = |l: &Ledger, a: u8, fee: u64, action| {
            let a = a as u32;
            let b = fixtures::bundle_tx(l, [[a; 8], [a + 1; 8]], [[a + 2; 8], [a + 3; 8]], fee).bundle.expect("bundle");
            StubExecutor::bound(Transaction::shielded(gs.chain_id, b, action))
        };
        let deploy = Action::Deploy { base_pc: 0, words: words.clone(), public: vec![] };
        let deploy = with_bundle(&ledger, 40, randprotocol_core::gas::fee_floor(&deploy), deploy);
        ledger.apply_tx(&deploy, &fixtures::key(1).address(), &StubExecutor).unwrap();
        ledger.record_anchor(ledger.height());
        let call = with_bundle(
            &ledger,
            n,
            fee,
            Action::Call { program: pid, proof: StubExecutor::make_proof_with_public(&pid, tier, [7; 8], &[]), input_envelope: None },
        );
        (ledger, pid, call)
    }

    /// Spec 2026-09-28 §4.1: under a policy a call must pay `GasPolicy::call_floor` of its
    /// header; at the ledger's old floor it is refused, naming the policy's minimum, and the
    /// verdict is not permanent.
    #[test]
    fn a_call_under_the_policy_floor_is_refused_at_precheck() {
        use randprotocol_core::gas::{self, GasPolicy};
        // Tier 14, not the brief's 12: at tier 12 (gas_max 5 119, GAS_PRICE_DEFAULT 100) the
        // gas-priced floor is 1 512 700 against the old schedule's 2 100 000 — the ledger's own
        // floor dominates the `max` in `GasPolicy::call_floor` and `want == old`, so the refusal
        // this test exists to demonstrate cannot happen there. Tier 14 (gas_max 20 479) is the
        // first step where the gas price's `100 × gas_max` term overtakes the flat per-tier-step
        // schedule; verified against the built `GasPolicy::DEFAULT` before writing this in.
        let stub_len = StubExecutor::make_proof_with_public(&Hash::ZERO, 14, [0; 8], &[]).len();
        let old = gas::BUNDLE_BASE + gas::call_fee(14, stub_len);
        let want = GasPolicy::DEFAULT.call_floor(14, 0, 0, stub_len);
        assert!(want > old);
        let (ledger, _, call) = program_and_call(14, old, 50);
        let mut m = Mempool::new(64);
        m.set_gas_policy(GasPolicy::DEFAULT);
        assert_eq!(
            m.precheck(&call, &ledger, &StubExecutor).unwrap_err(),
            MempoolError::Invalid(TxError::FeeTooLow { min: want, fee: old })
        );
        assert!(!crate::admission::is_permanent(&TxError::FeeTooLow { min: want, fee: old }));
        // `insert` (the local `rand_sendTransaction` path) applies it too.
        assert_eq!(m.insert(call, &ledger, &StubExecutor).unwrap_err(), MempoolError::Invalid(TxError::FeeTooLow { min: want, fee: old }));
        // At the policy floor it pools, and its claims carry that floor.
        let (ledger, _, paid) = program_and_call(14, want, 60);
        let c = m.precheck(&paid, &ledger, &StubExecutor).unwrap();
        assert_eq!(c.floor, want);
        m.insert(paid, &ledger, &StubExecutor).unwrap();
        // Without a policy the old floor pools, and the claims carry the ledger's floor.
        let (ledger, _, call) = program_and_call(14, old, 70);
        let n = Mempool::new(64);
        assert_eq!(n.precheck(&call, &ledger, &StubExecutor).unwrap().floor, gas::fee_floor(&call.action));
    }

    /// C1 of the final review: under genesis `hardening_v6` a call to a program without a public
    /// input proves over its `call_binding` (INT-4), so the policy's header read must decode it the
    /// hardened way, as the ledger does — the plain decoder compares `H_PUB` against the empty
    /// segment and refused every such call `InvalidProof("PublicValues")`, permanently.
    #[test]
    fn a_hardened_call_paying_the_policy_floor_passes_precheck() {
        use randprotocol_core::gas::GasPolicy;
        let (mut ledger, pid, _) = program_and_call(14, 0, 50);
        ledger.set_hardening_v6(true);
        let stub_len = StubExecutor::make_proof_with_public(&Hash::ZERO, 14, [0; 8], &[]).len();
        let want = GasPolicy::DEFAULT.call_floor(14, 0, 0, stub_len);
        let b = fixtures::bundle_tx(&ledger, [[60; 8], [61; 8]], [[62; 8], [63; 8]], want).bundle.expect("bundle");
        let mut call = Transaction::shielded(ledger.chain_id(), b, Action::Call { program: pid, proof: vec![], input_envelope: None });
        let proof = StubExecutor::make_proof_with_public(&pid, 14, [7; 8], &call.call_binding(&randprotocol_core::BindingDomain::ChainId));
        let Action::Call { proof: p, .. } = &mut call.action else { unreachable!() };
        *p = proof;
        let call = StubExecutor::bound(call);
        assert_eq!(ledger.validate(&call, &StubExecutor), Ok(()), "the ledger accepts the bound call");
        let mut m = Mempool::new(64);
        m.set_gas_policy(GasPolicy::DEFAULT);
        assert_eq!(m.precheck(&call, &ledger, &StubExecutor).unwrap().floor, want);
    }

    /// Chain 16 hotfix: `admission::call_floor` used to read a hardened call's header over just
    /// `tx.call_binding()`, but the ledger's own hardened-call rule (`hardened_call_segment`,
    /// issue #55) proves over the program's deploy-time public words *then* the binding — for a
    /// program deployed with a public input that segment is longer than the binding alone, so
    /// the policy's decode failed `InvalidProof("PublicValues")` (permanent) for every valid call
    /// to it, even though the ledger itself would have accepted the same proof. The fix reads the
    /// segment the same way the ledger does.
    #[test]
    fn a_hardened_call_to_a_public_input_program_is_priced_not_refused_under_a_node_policy() {
        use randprotocol_core::gas::GasPolicy;
        use randprotocol_core::program::{hardened_call_segment, program_id_with_public};

        let gs = fixtures::genesis(1);
        let mut ledger = gs.ledger.clone();
        ledger.set_hardening_v6(true);
        ledger.set_max_program_public_words(8);
        let words = vec![0x13u32; 4];
        let public = vec![1u32, 2, 3];
        let pid = program_id_with_public(0, &words, &public);
        let with_bundle = |l: &Ledger, a: u8, fee: u64, action| {
            let a = a as u32;
            let b = fixtures::bundle_tx(l, [[a; 8], [a + 1; 8]], [[a + 2; 8], [a + 3; 8]], fee).bundle.expect("bundle");
            StubExecutor::bound(Transaction::shielded(gs.chain_id, b, action))
        };
        let deploy = Action::Deploy { base_pc: 0, words: words.clone(), public: public.clone() };
        let deploy = with_bundle(&ledger, 40, randprotocol_core::gas::fee_floor(&deploy), deploy);
        ledger.apply_tx(&deploy, &fixtures::key(1).address(), &StubExecutor).unwrap();
        ledger.record_anchor(ledger.height());

        let stub_len = StubExecutor::make_proof_with_public(&Hash::ZERO, 12, [0; 8], &[]).len();
        let want = GasPolicy::DEFAULT.call_floor(12, 0, 0, stub_len);
        let call = with_bundle(&ledger, 60, want, Action::Call { program: pid, proof: vec![], input_envelope: None });
        let binding = call.call_binding(&randprotocol_core::BindingDomain::ChainId);
        let segment = hardened_call_segment(&public, &binding);
        let proof = StubExecutor::make_proof_with_public(&pid, 12, [7; 8], &segment);
        let mut call = call;
        let Action::Call { proof: p, .. } = &mut call.action else { unreachable!() };
        *p = proof;
        let call = StubExecutor::bound(call);

        assert_eq!(ledger.validate(&call, &StubExecutor), Ok(()), "the ledger accepts the bound call");
        assert_eq!(
            crate::admission::call_floor(&call, &ledger, &StubExecutor, &GasPolicy::DEFAULT),
            Ok(want),
            "the pool prices the call over the ledger's own segment instead of refusing it"
        );
        let mut m = Mempool::new(64);
        m.set_gas_policy(GasPolicy::DEFAULT);
        assert_eq!(m.precheck(&call, &ledger, &StubExecutor).unwrap().floor, want);
    }

    /// Spec 2026-09-28 §4.2: on a chain whose genesis carries the `gas` section the pool's floor
    /// for a call IS the ledger's rule — `BUNDLE_BASE + gas_price·GAS_LIMIT + byte_price·KiB` at
    /// the ledger's current prices over the proof's declared limit — with or without a node
    /// policy, and never the schedule's `fee_floor` (which would refuse a call the chain admits).
    #[test]
    fn under_the_gas_section_the_pools_call_floor_is_the_ledger_rule() {
        use randprotocol_core::gas::{self, GasConfig, GasMetering, GasPolicy, GasPrices};
        let section = GasConfig { gas_price: 100, byte_price: 800, bundle_gas_limit: 22_527, metering: GasMetering::Circuit, dynamic: None };
        let stub_len = StubExecutor::make_proof_with_public(&Hash::ZERO, 12, [0; 8], &[]).len();
        // A stub tier-12 proof declares gas_max(12, 0, 0) = 5 119 (4 095 cycles + the 2^10 absorb term).
        let want = gas::circuit_call_floor(100, 800, gas::gas_max(12, 0, 0), stub_len);
        assert!(want < gas::fee_floor(&Action::Call { program: Hash::ZERO, proof: vec![], input_envelope: None }), "cheaper than the schedule's pre-verify floor");
        for policy in [None, Some(GasPolicy::DEFAULT), GasPolicy::from_prices(1_000, 8_000)] {
            let (mut ledger, _, short) = program_and_call(12, want - 1, 50);
            ledger.set_gas(Some(section.clone()));
            let mut m = Mempool::new(64);
            if let Some(p) = policy {
                m.set_gas_policy(p);
            }
            assert_eq!(
                m.precheck(&short, &ledger, &StubExecutor).unwrap_err(),
                MempoolError::Invalid(TxError::FeeTooLow { min: want, fee: want - 1 }),
                "{policy:?}"
            );
            let (mut ledger, _, paid) = program_and_call(12, want, 60);
            ledger.set_gas(Some(section.clone()));
            assert_eq!(ledger.validate(&paid, &StubExecutor), Ok(()), "the ledger admits it at the rule's floor");
            assert_eq!(m.precheck(&paid, &ledger, &StubExecutor).unwrap().floor, want, "{policy:?}");
            m.insert(paid, &ledger, &StubExecutor).unwrap();
            // `call_floor` itself answers the rule, at the ledger's current prices.
            let (mut ledger, _, call) = program_and_call(12, want, 70);
            ledger.set_gas(Some(section.clone()));
            ledger.set_gas_prices(GasPrices { gas_price: 300, byte_price: 900 });
            assert_eq!(
                crate::admission::call_floor(&call, &ledger, &StubExecutor, &GasPolicy::DEFAULT).unwrap(),
                gas::circuit_call_floor(300, 900, gas::gas_max(12, 0, 0), stub_len)
            );
        }
    }

    /// Audit v6, CH-9. Under `gas.dynamic` a call's floor moves every block; the pool stored the
    /// floor once, at admission, ranked by the fee above *that* floor, and never looked at the
    /// fee again. After a price rise a call that no longer pays its floor fails `FeeTooLow` in
    /// the proposer's trial apply — yet it was offered first, on its old surplus, and counted
    /// against the candidate caps until its anchor left the window: thin or empty blocks for
    /// minutes. Selection re-prices each call at the ledger's current prices: below the floor it
    /// is not offered (it stays pooled — prices fall again), and the rank is the surplus now.
    #[test]
    fn a_pooled_call_is_repriced_at_selection_not_ranked_on_the_floor_it_was_admitted_at() {
        use randprotocol_core::gas::{self, GasConfig, GasMetering, GasPrices};
        let section = GasConfig { gas_price: 100, byte_price: 800, bundle_gas_limit: 22_527, metering: GasMetering::Circuit, dynamic: None };
        let stub_len = StubExecutor::make_proof_with_public(&Hash::ZERO, 12, [0; 8], &[]).len();
        let limit = gas::gas_max(12, 0, 0);
        let at_start = gas::circuit_call_floor(100, 800, limit, stub_len);
        let at_triple = gas::circuit_call_floor(300, 900, limit, stub_len);
        assert!(at_triple > at_start + 1_000_000);
        // `stale` pays a large surplus at the start prices and less than the floor after the rise;
        // `keeps` still pays its floor after it, by 10; a transfer pays 1 000 over its flat base.
        let (mut ledger, pid, stale) = program_and_call(12, at_start + 1_000_000, 50);
        ledger.set_gas(Some(section));
        let second = |n: u32, fee: u64, action| {
            let b = fixtures::bundle_tx(&ledger, [[n; 8], [n + 1; 8]], [[n + 2; 8], [n + 3; 8]], fee).bundle.expect("bundle");
            StubExecutor::bound(Transaction::shielded(ledger.chain_id(), b, action))
        };
        let keeps = second(60, at_triple + 10, Action::Call { program: pid, proof: StubExecutor::make_proof_with_public(&pid, 12, [8; 8], &[]), input_envelope: None });
        let transfer = fixtures::bundle_tx(&ledger, [[80; 8], [81; 8]], [[82; 8], [83; 8]], gas::BUNDLE_BASE + 1_000);
        let mut m = Mempool::new(64);
        let stale_hash = m.insert(stale, &ledger, &StubExecutor).unwrap();
        let keeps_hash = m.insert(keeps, &ledger, &StubExecutor).unwrap();
        let transfer_hash = m.insert(transfer, &ledger, &StubExecutor).unwrap();
        let picked = |l: &Ledger| m.candidates(l, 10).iter().map(|t| t.hash()).collect::<Vec<Hash>>();
        assert_eq!(picked(&ledger), vec![keeps_hash, stale_hash, transfer_hash], "at the start prices: by surplus per KiB");

        let mut risen = ledger.clone();
        risen.set_gas_prices(GasPrices { gas_price: 300, byte_price: 900 });
        let now = picked(&risen);
        assert!(!now.contains(&stale_hash), "a call under the current floor is not offered: {now:?}");
        assert_eq!(now, vec![transfer_hash, keeps_hash], "and the rank is the surplus over the current floor (1 000 against 10)");
        assert_eq!(m.len(), 3, "nothing is evicted: the price falls again");
        assert_eq!(picked(&ledger).len(), 3, "and at the old prices all three are offered once more");
    }

    /// The genesis `fees.prove_base` (`docs/compute-optimization.md` §6.3) in the pool's floors:
    /// the ledger adds it to every bundle's floor, so the pool's must too — at admission
    /// (`Pooled.floor`) and at selection (`current_floor`). A call that pays the re-priced gas
    /// floor after a rise but not `prove_base` on top is priced out and not offered (left out,
    /// it would pass the CH-9 filter, take a candidate slot and fail the trial apply), while one
    /// paying both is offered; and a transfer's floor is the base plus `prove_base`, so
    /// `prove_base` is never surplus.
    #[test]
    fn the_pools_floors_include_prove_base_so_a_priced_out_call_is_not_offered() {
        use randprotocol_core::gas::{self, GasConfig, GasMetering, GasPrices};
        let prove_base = 600_000;
        let section = GasConfig { gas_price: 100, byte_price: 800, bundle_gas_limit: 22_527, metering: GasMetering::Circuit, dynamic: None };
        let stub_len = StubExecutor::make_proof_with_public(&Hash::ZERO, 12, [0; 8], &[]).len();
        let limit = gas::gas_max(12, 0, 0);
        let at_triple = gas::circuit_call_floor(300, 900, limit, stub_len);
        // `short` pays the risen gas floor and half of `prove_base`; `paid` pays both, plus 10.
        let (mut ledger, pid, short) = program_and_call(12, at_triple + prove_base / 2, 50);
        ledger.set_gas(Some(section));
        ledger.set_aggregation(Some(randprotocol_core::ledger::aggregation::AggregationConfig {
            bond: 100 * randprotocol_core::UNITS_PER_RAND,
            max_covers: 3,
            subsidy_base: 100 * randprotocol_core::UNITS_PER_RAND,
            halving_blocks: 210_000,
            window: 256,
            admitted_shapes: vec![],
        }));
        ledger.set_fees(randprotocol_core::ledger::FeesConfig { prove_base: Some(prove_base), ..Default::default() });
        assert_eq!(ledger.prove_base(), prove_base);
        let b = fixtures::bundle_tx(&ledger, [[60; 8], [61; 8]], [[62; 8], [63; 8]], at_triple + prove_base + 10).bundle.expect("bundle");
        let paid = StubExecutor::bound(Transaction::shielded(
            ledger.chain_id(),
            b,
            Action::Call { program: pid, proof: StubExecutor::make_proof_with_public(&pid, 12, [8; 8], &[]), input_envelope: None },
        ));
        let mut m = Mempool::new(64);
        let short_hash = m.insert(short, &ledger, &StubExecutor).unwrap();
        let paid_hash = m.insert(paid, &ledger, &StubExecutor).unwrap();
        // A transfer at the old base is refused at the pool's floor, the base plus prove_base.
        let cheap = fixtures::bundle_tx(&ledger, [[80; 8], [81; 8]], [[82; 8], [83; 8]], gas::BUNDLE_BASE);
        assert!(m.insert(cheap, &ledger, &StubExecutor).is_err(), "the pool's floor includes prove_base");
        let transfer = fixtures::bundle_tx(&ledger, [[84; 8], [85; 8]], [[86; 8], [87; 8]], gas::BUNDLE_BASE + prove_base);
        let transfer_hash = m.insert(transfer, &ledger, &StubExecutor).unwrap();
        assert_eq!(m.txs[&transfer_hash].floor, gas::BUNDLE_BASE + prove_base, "Pooled.floor carries prove_base");

        let mut risen = ledger.clone();
        risen.set_gas_prices(GasPrices { gas_price: 300, byte_price: 900 });
        let now: Vec<Hash> = m.candidates(&risen, 10).iter().map(|t| t.hash()).collect();
        assert!(!now.contains(&short_hash), "a call short of gas floor + prove_base is not offered: {now:?}");
        assert!(now.contains(&paid_hash) && now.contains(&transfer_hash), "{now:?}");
        assert_eq!(Mempool::current_floor(&m.txs[&paid_hash], &risen), at_triple + prove_base);
    }

    /// Audit v6, POOL-2 (option 4, a proposer policy): while a Call is pooled and ready, flat-fee
    /// transactions take at most three quarters of the block's bytes, so a block full of
    /// transfers — which pay no byte price and out-rank a Call on surplus per KiB — cannot crowd
    /// the Call out for as long as they keep coming. What the quarter leaves is filled with the
    /// transfers that were held back, so no block space is wasted; with no Call pooled nothing
    /// changes.
    #[test]
    fn a_pooled_call_is_not_crowded_out_by_a_block_of_transfers() {
        use randprotocol_core::gas;
        let stub_len = StubExecutor::make_proof_with_public(&Hash::ZERO, 12, [0; 8], &[]).len();
        // The call pays a whisker over its floor; every transfer pays 5 000 over its flat base,
        // and carries 4 KiB of envelope so eight of them are a block.
        let (ledger, _, call) = program_and_call(12, gas::GasPolicy::DEFAULT.call_floor(12, 0, 0, stub_len) + 1, 50);
        let mut m = Mempool::new(64);
        m.set_gas_policy(gas::GasPolicy::DEFAULT);
        let transfer = |n: u32| {
            let mut b = fixtures::bundle(&ledger, [[n; 8], [n + 1; 8]], [[n + 2; 8], [n + 3; 8]], gas::BUNDLE_BASE + 5_000);
            for e in &mut b.envelopes {
                e.body = vec![n as u8; 1024];
            }
            StubExecutor::bound(Transaction::shielded(ledger.chain_id(), b, Action::None))
        };
        let transfers: Vec<Transaction> = (0..12).map(|i| transfer(100 + 4 * i)).collect();
        let per = transfers[0].encoded_len();
        let block = 8 * per;
        assert!(call.encoded_len() < block / 4, "the call fits the reserved quarter: {} of {}", call.encoded_len(), block / 4);
        for t in &transfers {
            m.insert(t.clone(), &ledger, &StubExecutor).unwrap();
        }
        // No Call pooled: eight transfers fill the block, nothing is held back.
        let picked = m.candidates_within(&ledger, 100, block);
        assert_eq!(picked.len(), 8);
        assert!(picked.iter().all(|t| matches!(t.action, Action::None)));
        // A Call pooled behind them: it is in the block, and the transfers fill the rest.
        let call_hash = m.insert(call.clone(), &ledger, &StubExecutor).unwrap();
        let picked = m.candidates_within(&ledger, 100, block);
        assert!(picked.iter().any(|t| t.hash() == call_hash), "the Call is crowded out by transfers paying more per KiB");
        let bytes: usize = picked.iter().map(Transaction::encoded_len).sum();
        assert!(bytes <= block);
        assert_eq!(picked.len() - 1, (block - call.encoded_len()) / per, "the space the Call leaves is filled with transfers");
        // The order is the block's: the Call is in it, and the held-back transfers come last.
        assert!(picked.iter().position(|t| t.hash() == call_hash).unwrap() <= 6);
        // A budget with no room past the reserved quarter still carries the Call.
        assert!(m.candidates_within(&ledger, 100, 4 * per).iter().any(|t| t.hash() == call_hash));
    }

    /// Review focus 1 and 2: the policy check never decodes a proof it should not.
    #[test]
    fn an_unknown_programs_call_is_refused_before_its_proof_is_decoded() {
        let (ledger, _, call) = program_and_call(12, u64::MAX / 2, 50);
        let unknown = Hash::digest(b"no such program");
        let Action::Call { proof, .. } = &call.action else { unreachable!() };
        let tx = StubExecutor::bound(Transaction::shielded(
            ledger.chain_id(),
            call.bundle.clone().unwrap(),
            Action::Call { program: unknown, proof: proof.clone(), input_envelope: None },
        ));
        let r = crate::admission::call_floor(&tx, &ledger, &StubExecutor, &randprotocol_core::gas::GasPolicy::DEFAULT);
        assert_eq!(r.unwrap_err(), TxError::UnknownProgram(unknown));
    }

    #[test]
    fn an_oversized_proof_is_refused_before_the_policy_decodes_it() {
        let (ledger, pid, call) = program_and_call(12, u64::MAX / 2, 50);
        let over = vec![0u8; ledger.max_proof_bytes() + 1];
        let tx = StubExecutor::bound(Transaction::shielded(
            ledger.chain_id(),
            call.bundle.clone().unwrap(),
            Action::Call { program: pid, proof: over, input_envelope: None },
        ));
        let r = crate::admission::call_floor(&tx, &ledger, &StubExecutor, &randprotocol_core::gas::GasPolicy::DEFAULT);
        assert_eq!(r.unwrap_err(), TxError::ProofTooLarge);
    }

    /// Review focus 3 (final review I1): no policy is no change. Without a gas policy the pool
    /// orders as it did before the gas work — governance, then total fee, then hash — and only a
    /// node running a policy orders by surplus per KiB. The same two transactions: a call paying
    /// one more than a transfer in total, but less above its floor per KiB.
    #[test]
    fn zero_prices_mean_no_policy() {
        use randprotocol_core::gas::{self, GasPolicy};
        assert!(GasPolicy::from_prices(0, 0).is_none(), "zero prices name no policy");
        let stub_len = StubExecutor::make_proof_with_public(&Hash::ZERO, 12, [0; 8], &[]).len();
        let call_fee = GasPolicy::DEFAULT.call_floor(12, 0, 0, stub_len) + 3_000;
        let (ledger, _, call) = program_and_call(12, call_fee, 50);
        let transfer = fixtures::bundle_tx(&ledger, [[80; 8], [81; 8]], [[82; 8], [83; 8]], call_fee - 1);
        assert!(call.fee() > transfer.fee(), "the call pays more in total");
        assert!(call.encoded_len() > transfer.encoded_len(), "and is the bigger transaction");

        let mut plain = Mempool::new(64);
        let call_hash = plain.insert(call.clone(), &ledger, &StubExecutor).unwrap();
        let transfer_hash = plain.insert(transfer.clone(), &ledger, &StubExecutor).unwrap();
        // Under the schedule's floors the transfer's surplus per KiB is the larger one too, so
        // only the pre-gas key — total fee — puts the call first.
        let per_kib = |t: &Transaction| (t.fee() - gas::fee_floor(&t.action)) as u128 * 1024 / t.encoded_len() as u128;
        assert!(per_kib(&transfer) > per_kib(&call));
        let picked: Vec<Hash> = plain.candidates(&ledger, 10).iter().map(|t| t.hash()).collect();
        assert_eq!(picked, vec![call_hash, transfer_hash], "no policy: total fee first");

        let mut priced = Mempool::new(64);
        priced.set_gas_policy(GasPolicy::DEFAULT);
        priced.insert(call, &ledger, &StubExecutor).unwrap();
        priced.insert(transfer, &ledger, &StubExecutor).unwrap();
        let picked: Vec<Hash> = priced.candidates(&ledger, 10).iter().map(|t| t.hash()).collect();
        assert_eq!(picked, vec![transfer_hash, call_hash], "a policy: surplus per KiB first");
    }

    /// Spec §7: candidates order by fee above the floor per KiB, governance first. A big call
    /// paying a little more in total sorts behind a small transfer paying more per KiB.
    #[test]
    fn candidates_order_by_surplus_per_kib() {
        use randprotocol_core::gas;
        // The stub call proof is ~110 B, so the call is only slightly bigger than the transfer;
        // give it the smaller surplus (3 000 over its floor against the transfer's 5 000) so the
        // per-KiB key, not the total, decides.
        let (ledger, _, call) = program_and_call(12, gas::GasPolicy::DEFAULT.call_floor(12, 0, 0, 200) + 3_000, 50);
        let mut m = Mempool::new(64);
        m.set_gas_policy(gas::GasPolicy::DEFAULT);
        let transfer = fixtures::bundle_tx(&ledger, [[80; 8], [81; 8]], [[82; 8], [83; 8]], gas::BUNDLE_BASE + 5_000);
        let call_hash = m.insert(call.clone(), &ledger, &StubExecutor).unwrap();
        let transfer_hash = m.insert(transfer.clone(), &ledger, &StubExecutor).unwrap();
        assert!(call.encoded_len() > transfer.encoded_len(), "the call is the bigger transaction");
        assert!(call.fee() > transfer.fee(), "and pays more in total");
        let picked: Vec<Hash> = m.candidates(&ledger, 10).iter().map(|t| t.hash()).collect();
        assert_eq!(picked, vec![transfer_hash, call_hash], "more surplus per KiB first");
    }

    /// Final review I3: the key is surplus *per KiB*, not absolute surplus. Here the bigger call
    /// carries MORE surplus above its floor than the transfer, but less per KiB, and the smaller
    /// transfer still sorts first — an absolute-surplus key would have put the call first.
    #[test]
    fn candidates_order_by_surplus_per_kib_not_by_absolute_surplus() {
        use randprotocol_core::gas::{self, GasPolicy};
        let policy = GasPolicy::DEFAULT;
        // Lengths do not depend on the fee (a fixed-width u64), so measure them first.
        let (ledger, _, probe) = program_and_call(12, 0, 50);
        let floor_c = crate::admission::call_floor(&probe, &ledger, &StubExecutor, &policy).unwrap();
        let floor_t = gas::fee_floor(&Action::None);
        let len_t = fixtures::bundle_tx(&ledger, [[80; 8], [81; 8]], [[82; 8], [83; 8]], 0).encoded_len();
        let len_c = probe.encoded_len();
        assert!(len_c > len_t, "the call is the bigger transaction ({len_c} vs {len_t} B)");
        // The transfer's surplus, and a call surplus above it but below it scaled by the size
        // ratio: halfway into that gap.
        let s_t: u64 = 10_000_000;
        let s_c = s_t + (s_t as u128 * (len_c - len_t) as u128 / len_t as u128 / 2) as u64;
        let (ledger, _, call) = program_and_call(12, floor_c + s_c, 50);
        let transfer = fixtures::bundle_tx(&ledger, [[80; 8], [81; 8]], [[82; 8], [83; 8]], floor_t + s_t);
        assert_eq!((call.encoded_len(), transfer.encoded_len()), (len_c, len_t));
        let per_kib = |s: u64, len: usize| s as u128 * 1024 / len as u128;
        assert!(s_c > s_t, "the call has more absolute surplus ({s_c} vs {s_t})");
        assert!(per_kib(s_c, len_c) < per_kib(s_t, len_t), "but less per KiB");
        let mut m = Mempool::new(64);
        m.set_gas_policy(policy);
        let call_hash = m.insert(call, &ledger, &StubExecutor).unwrap();
        let transfer_hash = m.insert(transfer, &ledger, &StubExecutor).unwrap();
        let picked: Vec<Hash> = m.candidates(&ledger, 10).iter().map(|t| t.hash()).collect();
        assert_eq!(picked, vec![transfer_hash, call_hash], "more surplus per KiB first, not more surplus");
    }

    /// Controller ruling (B3 review): under the genesis `gas` section calls are priced, so the
    /// pool orders by surplus per KiB even on a node without a gas policy. The same shape as
    /// `candidates_order_by_surplus_per_kib_not_by_absolute_surplus`, no policy, a fixed section.
    #[test]
    fn under_the_gas_section_candidates_order_by_surplus_per_kib_without_a_policy() {
        use randprotocol_core::gas::{self, GasConfig, GasMetering};
        let section = GasConfig { gas_price: 100, byte_price: 800, bundle_gas_limit: 22_527, metering: GasMetering::Circuit, dynamic: None };
        let with_section = |(mut l, pid, tx): (Ledger, randprotocol_core::program::ProgramId, Transaction)| {
            l.set_gas(Some(section.clone()));
            (l, pid, tx)
        };
        let (ledger, _, probe) = with_section(program_and_call(12, 0, 50));
        let floor_c = ledger.gas_call_floor(gas::gas_max(12, 0, 0), {
            let Action::Call { proof, .. } = &probe.action else { unreachable!() };
            proof.len()
        })
        .unwrap();
        let floor_t = gas::fee_floor(&Action::None);
        let len_t = fixtures::bundle_tx(&ledger, [[80; 8], [81; 8]], [[82; 8], [83; 8]], 0).encoded_len();
        let len_c = probe.encoded_len();
        assert!(len_c > len_t, "the call is the bigger transaction ({len_c} vs {len_t} B)");
        let s_t: u64 = 10_000_000;
        let s_c = s_t + (s_t as u128 * (len_c - len_t) as u128 / len_t as u128 / 2) as u64;
        let (ledger, _, call) = with_section(program_and_call(12, floor_c + s_c, 50));
        let transfer = fixtures::bundle_tx(&ledger, [[80; 8], [81; 8]], [[82; 8], [83; 8]], floor_t + s_t);
        assert!(call.fee() > transfer.fee(), "total-fee order would put the call first");
        let per_kib = |s: u64, len: usize| s as u128 * 1024 / len as u128;
        assert!(per_kib(s_c, len_c) < per_kib(s_t, len_t), "but it has less surplus per KiB");
        let mut m = Mempool::new(64);
        let call_hash = m.insert(call, &ledger, &StubExecutor).unwrap();
        let transfer_hash = m.insert(transfer, &ledger, &StubExecutor).unwrap();
        let picked: Vec<Hash> = m.candidates(&ledger, 10).iter().map(|t| t.hash()).collect();
        assert_eq!(picked, vec![transfer_hash, call_hash], "more surplus per KiB first, with no node policy");
    }

    /// B3 review: `call_floor` decodes a hardened call over the ledger's own segment — a
    /// program's deploy-time public words, then the call binding (issue #55) — so a call to a
    /// program WITH a public input is priced at the rule's floor, not refused `InvalidProof`.
    #[test]
    fn a_hardened_call_to_a_public_input_program_is_priced_not_refused() {
        use randprotocol_core::gas::{self, GasConfig, GasMetering, GasPolicy};
        let gs = fixtures::genesis(1);
        let mut ledger = gs.ledger.clone();
        ledger.set_max_program_public_words(64);
        let words = vec![0x13u32; 4];
        let public = vec![0xdead_beefu32; 3];
        let pid = randprotocol_core::program::program_id_with_public(0, &words, &public);
        let deploy = Action::Deploy { base_pc: 0, words, public: public.clone() };
        let b = fixtures::bundle_tx(&ledger, [[40; 8], [41; 8]], [[42; 8], [43; 8]], gas::fee_floor(&deploy)).bundle.expect("bundle");
        let deploy = StubExecutor::bound(Transaction::shielded(gs.chain_id, b, deploy));
        ledger.apply_tx(&deploy, &fixtures::key(1).address(), &StubExecutor).unwrap();
        ledger.record_anchor(ledger.height());
        ledger.set_hardening_v6(true);
        ledger.set_gas(Some(GasConfig { gas_price: 100, byte_price: 800, bundle_gas_limit: 22_527, metering: GasMetering::Circuit, dynamic: None }));
        let stub_len = StubExecutor::make_proof_with_public(&pid, 12, [7; 8], &public).len();
        let floor = gas::circuit_call_floor(100, 800, gas::gas_max(12, 0, 0), stub_len);
        let b = fixtures::bundle_tx(&ledger, [[60; 8], [61; 8]], [[62; 8], [63; 8]], floor).bundle.expect("bundle");
        let mut call = Transaction::shielded(ledger.chain_id(), b, Action::Call { program: pid, proof: vec![], input_envelope: None });
        let segment = [public.as_slice(), call.call_binding(&randprotocol_core::BindingDomain::ChainId).as_slice()].concat();
        let proof = StubExecutor::make_proof_with_public(&pid, 12, [7; 8], &segment);
        let Action::Call { proof: p, .. } = &mut call.action else { unreachable!() };
        *p = proof;
        let call = StubExecutor::bound(call);
        assert_eq!(ledger.validate(&call, &StubExecutor), Ok(()), "the ledger accepts the call at the floor");
        assert_eq!(crate::admission::call_floor(&call, &ledger, &StubExecutor, &GasPolicy::DEFAULT), Ok(floor));
        assert_eq!(Mempool::new(64).precheck(&call, &ledger, &StubExecutor).unwrap().floor, floor);
    }

    // ---------------------------------- RPL-2: invokes

    /// The RPL-2 fixture chain one block in: the program deployed, token 1 a plain token and
    /// token 2 the program's own.
    fn rpl2_ledger() -> Ledger {
        fixtures::rpl2_chain(7).3
    }

    fn cell_key_hex(k: u32) -> String {
        hex::encode(randprotocol_core::notes::word8_to_bytes(&fixtures::rpl2_cell(k, 0).key))
    }

    /// The pool's rule for two invokes on one cell (the module doc): both are held and both are
    /// offered, the proposer's trial apply mines whichever fits, and at the next tip the other's
    /// read no longer matches — so it leaves at the prune, with the ledger's own verdict, instead
    /// of being offered to every block until its anchor scrolls out.
    #[test]
    fn two_pooled_invokes_on_one_cell_are_both_held_and_the_loser_is_pruned() {
        use fixtures::{rpl2_cell, rpl2_invoke_tx, rpl2_transition, RPL2_FEE};
        use randprotocol_core::ledger::program_state::{ProgramStateError, Transition};
        let l = rpl2_ledger();
        let step = |k, from, to| Transition { reads: vec![rpl2_cell(k, from)], writes: vec![rpl2_cell(k, to)], ..rpl2_transition() };
        let a = rpl2_invoke_tx(&l, 10, RPL2_FEE, (0, 0, 0), step(1, 0, 5));
        let b = rpl2_invoke_tx(&l, 20, RPL2_FEE, (0, 0, 0), step(2, 0, 5));
        let c = rpl2_invoke_tx(&l, 30, RPL2_FEE - 1, (0, 0, 0), step(1, 0, 9));
        let mut m = Mempool::new(100);
        for tx in [&a, &b, &c] {
            m.insert(tx.clone(), &l, &StubExecutor).unwrap();
        }
        assert_eq!(m.len(), 3, "`a` and `c` write the same cell and are both held");
        assert_eq!(m.candidates(&l, 10).len(), 3, "and both offered: the trial apply decides");

        // The block: `a` and `b` are mined (disjoint cells); `c` does not apply on what `a` left.
        let mut after = l.clone();
        after.apply_transactions(&[a.clone(), b.clone()], &fixtures::key(1).address(), &StubExecutor).unwrap();
        m.remove(&[a.hash(), b.hash()]);
        let stale = TxError::ProgramState(ProgramStateError::StaleRead { key: cell_key_hex(1) });
        assert_eq!(Mempool::applies(&c, &c.commitments(), None, &after).unwrap_err(), stale);
        assert_eq!(after.validate(&c, &StubExecutor).unwrap_err(), stale, "the ledger's own verdict");
        assert!(!crate::admission::is_permanent(&stale), "the state moved; the bytes are not wrong");
        // A pre-pool screen on the new tip hears it too, before any proof is looked at.
        assert_eq!(Mempool::new(10).precheck(&c, &after, &StubExecutor).unwrap_err(), MempoolError::Invalid(stale));
        assert_eq!(m.candidates(&after, 10), vec![], "never offered again");
        m.prune(&after);
        assert!(m.is_empty(), "the stale invoke left the pool at the tip that made it stale");
    }

    /// Issue #168: a pooled `InvokeAt` whose reference block has left the window can never
    /// apply again — its proof is over that block's facts — so it leaves the pool at the tip
    /// that made it stale, with the ledger's own verdict, instead of being offered to every
    /// block until its anchor scrolls out. Not a cacheable verdict: it is this node's tip.
    #[test]
    fn a_pooled_invoke_at_is_evicted_when_its_reference_block_leaves_the_window() {
        use fixtures::{ref_block_chain, ref_block_next, rpl2_cell, rpl2_invoke_at_tx, rpl2_transition, REF_WINDOW};
        use randprotocol_core::ledger::program_state::{ProgramStateError, Transition};
        let (_dir, s, _gs, mut l, b1) = ref_block_chain(7);
        let step = |k| Transition { reads: vec![rpl2_cell(k, 0)], writes: vec![rpl2_cell(k, 5)], ..rpl2_transition() };
        // The head is block 1; the transaction names it.
        let tx = rpl2_invoke_at_tx(&l, 10, 1, step(1));
        let mut m = Mempool::new(100);
        m.insert(tx.clone(), &l, &StubExecutor).unwrap();
        assert_eq!(m.candidates(&l, 10).len(), 1);
        // A reference block above the tip is refused at the door, by name.
        let mut ahead = tx.clone();
        if let Action::InvokeAt { ref_height, .. } = &mut ahead.action {
            *ref_height = 2;
        }
        let future = TxError::ProgramState(ProgramStateError::FutureReferenceBlock { ref_height: 2, newest: Some(1) });
        assert_eq!(Mempool::new(10).precheck(&ahead, &l, &StubExecutor).unwrap_err(), MempoolError::Invalid(future.clone()));
        assert!(!crate::admission::is_permanent(&future), "the tip will get there");

        // The chain moves on without it. While block 1 is in the window it stays pooled.
        let mut parent = b1;
        for _ in 0..REF_WINDOW - 1 {
            parent = ref_block_next(&s, &parent, &mut l, vec![]);
        }
        assert_eq!(l.block_facts().front().map(|f| f.height), Some(1), "tip {}: block 1 is the oldest held", parent.block.height());
        assert!(Mempool::applies(&tx, &tx.commitments(), None, &l).is_ok());
        assert_eq!(m.candidates(&l, 10).len(), 1, "still offered at the last block that may include it");
        // One more block and it is out, for good.
        ref_block_next(&s, &parent, &mut l, vec![]);
        let stale = TxError::ProgramState(ProgramStateError::StaleReferenceBlock { ref_height: 1, oldest: 2, window: REF_WINDOW });
        assert_eq!(Mempool::applies(&tx, &tx.commitments(), None, &l).unwrap_err(), stale);
        assert_eq!(l.validate(&tx, &StubExecutor).unwrap_err(), stale, "the ledger's own verdict");
        assert!(!crate::admission::is_permanent(&stale), "a verdict on this node's tip, not on the bytes");
        assert_eq!(m.candidates(&l, 10), vec![], "never offered again");
        m.prune(&l);
        assert!(m.is_empty(), "the expired invoke left the pool");
    }

    // ---------------------------------- RPL-3: perp actions

    /// Two withdrawal requests on one nonce of one account are both valid at the tip, so both
    /// are held; once one is mined the other's nonce is used, and it leaves at the prune with the
    /// ledger's own verdict — not cached, since the nonce is state.
    #[test]
    fn a_perp_action_whose_nonce_a_sibling_used_is_pruned() {
        use fixtures::{key, make_perps_block, perp_deposit_tx, perp_withdraw_tx};
        use randprotocol_core::ledger::perps::PerpError;
        let gs = fixtures::perps_genesis(7);
        let mut l = gs.ledger.clone();
        let trader = key(50);
        let deposit = perp_deposit_tx(&l, &trader, 300, 5_000_000);
        make_perps_block(&gs.block, &mut l, vec![deposit], &key(1));
        let a = perp_withdraw_tx(7, &trader, 1, 1_000, 1);
        let b = perp_withdraw_tx(7, &trader, 1, 2_000, 1);
        let mut m = Mempool::new(100);
        for tx in [&a, &b] {
            m.insert(tx.clone(), &l, &StubExecutor).unwrap();
        }
        assert_eq!(m.len(), 2);
        let mut after = l.clone();
        after.apply_transactions(std::slice::from_ref(&a), &key(1).address(), &StubExecutor).unwrap();
        m.remove(&[a.hash()]);
        let used = TxError::Perps(PerpError::NonceUsed);
        assert_eq!(Mempool::applies(&b, &b.commitments(), None, &after).unwrap_err(), used);
        assert!(!crate::admission::is_permanent(&used));
        assert_eq!(m.candidates(&after, 10), vec![], "never offered again");
        m.prune(&after);
        assert!(m.is_empty(), "the stale request left the pool at the tip that made it stale");
    }

    /// Engine v2 fork: what the pool holds across the fork height and the upgrade. A withdrawal
    /// request pooled below the height is not mined in the drain — the proposer's trial apply
    /// refuses it `UpgradePending`, which is not permanent — and stays pooled; a plain deposit
    /// pooled before the upgrade leaves at the prune of the tip that fixes it
    /// (`RefundableDepositRequired`), and is never offered again. The withdrawal is mined in the
    /// upgrade block.
    #[test]
    fn across_the_engine_v2_upgrade_the_pool_drops_old_deposits_and_holds_drained_withdrawals() {
        use fixtures::{key, make_perps_block, perp_deposit_tx, perp_withdraw_tx};
        use randprotocol_core::ledger::perps::{self, PerpError};
        let mut gs = fixtures::perps_genesis(7);
        gs.ledger.set_perps_engine_v2(Some(perps::EngineV2Fork {
            fork_height: 3,
            hc: perps::ENGINE_V2_HC,
            program_log_height: 14,
            heartbeat_move_bps: 62,
            heartbeat_min_heights: 10,
        }));
        let mut l = gs.ledger.clone();
        let trader = key(50);
        let first = perp_deposit_tx(&l, &trader, 300, 5_000_000);
        let b1 = make_perps_block(&gs.block, &mut l, vec![first], &key(1));
        let b2 = make_perps_block(&b1, &mut l, vec![], &key(1));
        // At tip 2 both are good: the pool's ledger is below the height.
        let w = perp_withdraw_tx(7, &trader, 1, 1_000, 2);
        let d = perp_deposit_tx(&l, &key(51), 400, 5_000_000);
        let mut m = Mempool::new(100);
        m.insert(w.clone(), &l, &StubExecutor).unwrap();
        m.insert(d.clone(), &l, &StubExecutor).unwrap();
        // A second deposit the block 3 proposer leaves out (its block is full, say).
        let left = perp_deposit_tx(&l, &key(53), 600, 5_000_000);
        m.insert(left.clone(), &l, &StubExecutor).unwrap();
        // Block 3, the fork height: the trial apply refuses the withdrawal (the drain) and takes
        // the deposit (V1 still); with nothing pending its close fixes the upgrade for block 4.
        let mut building = l.clone();
        building.set_height(3);
        let mut mined = Vec::new();
        for tx in m.block_candidates(&l).into_iter().filter(|t| t.hash() != left.hash()) {
            let mut trial = building.clone();
            match trial.apply_tx(&tx, &key(1).address(), &StubExecutor) {
                Ok(_) => {
                    building = trial;
                    mined.push(tx.hash());
                }
                Err(e) => {
                    assert_eq!(tx.hash(), w.hash(), "only the withdrawal is refused: {e:?}");
                    assert_eq!(e, TxError::Perps(PerpError::UpgradePending));
                    assert!(!crate::admission::is_permanent(&e));
                }
            }
        }
        assert_eq!(mined, vec![d.hash()]);
        let _ = make_perps_block(&b2, &mut l, vec![d.clone()], &key(1));
        assert_eq!(l.perps().unwrap().upgraded_height(), Some(4));
        m.remove(&mined);
        m.prune(&l);
        assert_eq!(m.len(), 1, "the withdrawal stays pooled; the left-out deposit is gone");
        assert!(m.block_candidates(&l).iter().all(|t| t.hash() != left.hash()));
        // A plain deposit pooled now, or still pooled from before, is gone at the prune.
        let late = perp_deposit_tx(&l, &key(52), 500, 5_000_000);
        assert_eq!(Mempool::applies(&late, &late.commitments(), None, &l).unwrap_err(), TxError::Perps(PerpError::RefundableDepositRequired));
        assert!(m.insert(late, &l, &StubExecutor).is_err(), "not pooled after the upgrade");
        // Block 4, the upgrade block: the withdrawal is mined.
        let offered = m.block_candidates(&l);
        assert_eq!(offered, vec![w.clone()]);
        let mut trial = l.clone();
        trial.set_height(4);
        trial.apply_tx(&w, &key(1).address(), &StubExecutor).expect("the upgrade block takes it");
    }

    /// Engine v2 fork, H1: two refundable deposits by one key are both good at the tip and both
    /// pooled; the proposer's trial apply takes the first and refuses the second
    /// (`RefundPending`), and the prune at the tip that made it stale drops it. Past the cap of 4
    /// pending refunds a fifth key's deposit is refused the same way and left out.
    #[test]
    fn refundable_deposits_past_the_refund_caps_are_left_out_of_the_block() {
        use fixtures::{key, make_perps_block, perp_refundable_tx};
        use randprotocol_core::ledger::perps::{self, PerpError};
        let mut gs = fixtures::perps_genesis(7);
        gs.ledger.set_perps_engine_v2(Some(perps::EngineV2Fork {
            fork_height: 1,
            hc: perps::ENGINE_V2_HC,
            program_log_height: 14,
            heartbeat_move_bps: 62,
            heartbeat_min_heights: 10,
        }));
        let mut l = gs.ledger.clone();
        let b1 = make_perps_block(&gs.block, &mut l, vec![], &key(1));
        assert_eq!(l.perps().unwrap().upgraded_height(), Some(2));
        let trader = key(50);
        let one = perp_refundable_tx(&l, &trader, 300, 5_000_000, 31);
        let two = perp_refundable_tx(&l, &trader, 310, 5_000_000, 32);
        let others: Vec<Transaction> =
            (0..4u8).map(|i| perp_refundable_tx(&l, &key(51 + i), 400 + 10 * u32::from(i), 5_000_000, 40 + u32::from(i))).collect();
        let mut m = Mempool::new(100);
        for tx in std::iter::once(&one).chain(std::iter::once(&two)).chain(&others) {
            m.insert(tx.clone(), &l, &StubExecutor).unwrap();
        }
        let mut building = l.clone();
        building.set_height(2);
        let (mut mined, mut refused) = (Vec::new(), Vec::new());
        for tx in m.block_candidates(&l) {
            let mut trial = building.clone();
            match trial.apply_tx(&tx, &key(1).address(), &StubExecutor) {
                Ok(_) => {
                    building = trial;
                    mined.push(tx);
                }
                Err(e) => refused.push((tx.hash(), e)),
            }
        }
        // Four refunds fit: one of the trader's two, and three of the four other keys (in some
        // order); the other trader deposit is `RefundPending`, the fourth other key's `TooManyRefunds`.
        assert_eq!(mined.len(), perps::MAX_PENDING_REFUNDS);
        assert_eq!(mined.iter().filter(|t| t.hash() == one.hash() || t.hash() == two.hash()).count(), 1, "one per key");
        assert_eq!(refused.len(), 2);
        for (h, e) in &refused {
            let want = if *h == one.hash() || *h == two.hash() { PerpError::RefundPending } else { PerpError::TooManyRefunds };
            assert_eq!(*e, TxError::Perps(want));
            assert!(!crate::admission::is_permanent(e));
        }
        let _ = make_perps_block(&b1, &mut l, mined.clone(), &key(1));
        m.remove(&mined.iter().map(|t| t.hash()).collect::<Vec<_>>());
        m.prune(&l);
        assert!(m.is_empty(), "the refused deposits are stale at the new tip and leave the pool");
    }

    /// A trader's signed order at `nonce` (fee 0, bundle-less), for the RPL-3 pool tests.
    fn perp_order_tx(k: &randprotocol_core::Keypair, nonce: u64) -> Transaction {
        use randprotocol_core::ledger::perps::{account_id, PerpOrderBody};
        let body =
            PerpOrderBody { nonce, market: 0, side: 0, kind: 0, tif: 0, reduce_only: false, price: 2_000_000, size: 1_000_000 };
        fixtures::perp_signed(
            7,
            k,
            Action::PerpOrder { account: account_id(k.public_key()), body, signature: randprotocol_core::Signature::empty() },
        )
    }

    /// RPL-3 final fix wave, I1: a state proof has one reserved slot. A pool full of free orders
    /// admits it past the count cap, never evicts it to make room, and offers it ahead of them;
    /// a second proof while the slot is held is pooled like anything else (here: `Full`), and the
    /// slot is free again once its proof leaves.
    #[test]
    fn a_state_proof_has_a_reserved_slot_above_free_orders() {
        use fixtures::{key, make_perps_block, perp_deposit_tx, perp_state_proof_tx};
        let gs = fixtures::perps_genesis(7);
        let mut l = gs.ledger.clone();
        let trader = key(50);
        let deposit = perp_deposit_tx(&l, &trader, 300, 5_000_000);
        let b1 = make_perps_block(&gs.block, &mut l, vec![deposit], &key(1));
        make_perps_block(&b1, &mut l, vec![], &key(1));
        let mut m = Mempool::new(3);
        for n in 1..=3 {
            m.insert(perp_order_tx(&trader, n), &l, &StubExecutor).unwrap();
        }
        assert_eq!(m.insert(perp_order_tx(&trader, 4), &l, &StubExecutor), Err(MempoolError::Full), "the pool is full");
        let proof = perp_state_proof_tx(&l, 2, [7; 8], vec![], 0);
        assert_eq!(proof.fee(), 0, "as free as the orders it would tie with");
        let claims = m.precheck(&proof, &l, &StubExecutor).expect("the reserved slot");
        assert!(claims.evict.is_empty(), "it takes no order's place");
        m.insert(proof.clone(), &l, &StubExecutor).unwrap();
        assert_eq!(m.len(), 4, "past the count cap, by one");
        assert_eq!(m.candidates(&l, 10).first(), Some(&proof), "offered ahead of fee order");
        // A second proof is not reserved: the pool is full for it.
        let other = perp_state_proof_tx(&l, 1, [8; 8], vec![], 0);
        assert_eq!(m.insert(other.clone(), &l, &StubExecutor), Err(MempoolError::Full));
        // The slot's proof is never taken to make room, whatever pays more.
        assert!(m.make_room(&perp_order_tx(&trader, 5), u64::MAX, &l).map_or(true, |e| !e.contains(&proof.hash())));
        // Mined (or stale), it leaves, and the slot is free for the next proof.
        m.remove(&[proof.hash()]);
        m.insert(other, &l, &StubExecutor).expect("the slot is free again");
    }

    /// RPL-3 final fix wave, C1: a block records at most `max_block_inputs` perp inputs (8 on the
    /// fixture chain). The pool admits more than a block's worth — its ledger is the tip's, whose
    /// block inputs are empty — the proposer's trial apply packs eight, and the ninth is not
    /// stale: it survives the prune and is offered to the next block.
    #[test]
    fn perp_inputs_past_a_blocks_cap_stay_pooled_for_the_next_block() {
        use fixtures::{key, make_perps_block, perp_deposit_tx};
        let gs = fixtures::perps_genesis(7);
        let mut l = gs.ledger.clone();
        let (a, b) = (key(50), key(51));
        let deposits = vec![perp_deposit_tx(&l, &a, 300, 5_000_000), perp_deposit_tx(&l, &b, 400, 5_000_000)];
        make_perps_block(&gs.block, &mut l, deposits, &key(1));
        let orders: Vec<Transaction> =
            (1..=5).map(|n| perp_order_tx(&a, n)).chain((1..=4).map(|n| perp_order_tx(&b, n))).collect();
        let mut m = Mempool::new(100);
        for tx in &orders {
            m.insert(tx.clone(), &l, &StubExecutor).unwrap();
        }
        let offered = m.block_candidates(&l);
        assert_eq!(offered.len(), 9, "all nine offered: the trial apply decides");
        // `HotStuff::propose`'s loop: keep a candidate only when it applies on a clone.
        let mut building = l.clone();
        building.set_height(2);
        let mut mined = Vec::new();
        for tx in &offered {
            let mut trial = building.clone();
            if trial.apply_tx(tx, &key(1).address(), &StubExecutor).is_ok() {
                building = trial;
                mined.push(tx.hash());
            }
        }
        assert_eq!(mined.len(), 8, "the block's cap");
        building.close_block(2, &key(1).address(), 0, 0, &StubExecutor);
        m.remove(&mined);
        m.prune(&building);
        assert_eq!(m.len(), 1, "the ninth is not stale");
        assert_eq!(m.block_candidates(&building).len(), 1, "and goes to the next block");
    }

    /// A trader's signed cancel of `target` at `nonce`, for the PERP-1 pool tests.
    fn perp_cancel_tx(k: &randprotocol_core::Keypair, nonce: u64, target: u64) -> Transaction {
        use randprotocol_core::ledger::perps::account_id;
        fixtures::perp_signed(
            7,
            k,
            Action::PerpCancel { account: account_id(k.public_key()), nonce, target, signature: randprotocol_core::Signature::empty() },
        )
    }

    /// The RPL-3 fixture chain with `traders` accounts opened in block 1, at tip 1.
    fn perps_chain_with(traders: &[&randprotocol_core::Keypair]) -> (randprotocol_core::genesis::GenesisState, Ledger) {
        use fixtures::{key, make_perps_block, perp_deposit_tx};
        let gs = fixtures::perps_genesis(7);
        let mut l = gs.ledger.clone();
        let deposits = traders.iter().enumerate().map(|(i, k)| perp_deposit_tx(&l, k, 300 + 100 * i as u32, 5_000_000)).collect();
        make_perps_block(&gs.block, &mut l, deposits, &key(1));
        (gs, l)
    }

    /// Audit v10, PERP-1 (a): one account pools at most `MAX_PERP_ACCOUNT_POOLED` fee-less perp
    /// actions — orders, cancels and withdrawal requests together. The seventeenth is a
    /// `Full`-class verdict naming the account: retryable, an `Ignore` to gossip, never cached;
    /// another account is not held to it, a deposit (fee-paying, bundle-carried) is not counted,
    /// and a slot frees when one of the sixteen leaves.
    #[test]
    fn an_account_pools_at_most_sixteen_fee_less_perp_actions() {
        use crate::admission::{acceptance_for_pool, Acceptance, RefusedCache};
        use fixtures::{key, perp_deposit_tx, perp_withdraw_tx};
        use randprotocol_core::ledger::perps::account_id;
        let (a, b) = (key(50), key(51));
        let (_gs, l) = perps_chain_with(&[&a, &b]);
        let mut m = Mempool::new(10_000);
        for n in 1..MAX_PERP_ACCOUNT_POOLED as u64 {
            m.insert(perp_order_tx(&a, n), &l, &StubExecutor).unwrap();
        }
        m.insert(perp_cancel_tx(&a, 40, 1), &l, &StubExecutor).expect("a cancel is the sixteenth");
        assert_eq!(m.perp_pooled_for(&account_id(a.public_key())), MAX_PERP_ACCOUNT_POOLED);
        let full = MempoolError::PerpAccountFull(word8_to_hex(&account_id(a.public_key())));
        let seventeenth = perp_order_tx(&a, 17);
        assert_eq!(m.insert(seventeenth.clone(), &l, &StubExecutor), Err(full.clone()));
        assert_eq!(m.precheck(&seventeenth, &l, &StubExecutor).unwrap_err(), full, "the pre-screen says the same");
        assert_eq!(m.insert(perp_withdraw_tx(7, &a, 18, 1_000, 1), &l, &StubExecutor), Err(full.clone()), "a request counts too");
        assert!(full.is_retryable(), "a Full-class verdict");
        let mut refused = RefusedCache::new(16);
        assert_eq!(acceptance_for_pool(&full, seventeenth.hash(), &mut refused), Acceptance::Ignore);
        assert!(refused.is_empty(), "never cached: it is about this pool");
        // Another account, and the same account's fee-paying deposit, are not held to it.
        m.insert(perp_order_tx(&b, 1), &l, &StubExecutor).expect("another account");
        m.insert(perp_deposit_tx(&l, &a, 900, 5_000_000), &l, &StubExecutor).expect("a deposit rides a paying bundle");
        assert_eq!(m.perp_pooled(), MAX_PERP_ACCOUNT_POOLED + 1, "deposits are not counted");
        // A slot frees when one of the sixteen leaves.
        m.remove(&[perp_order_tx(&a, 1).hash()]);
        m.insert(seventeenth, &l, &StubExecutor).expect("room again");
        assert_eq!(m.perp_pooled_for(&account_id(a.public_key())), MAX_PERP_ACCOUNT_POOLED);
    }

    /// Audit v10, PERP-1 (b): the pool-wide cap on fee-less perp actions binds across accounts
    /// (lowered here, since fifteen accounts at sixteen each never reach 1 024), and a fee-paying
    /// bundle is admitted past it — the cap is what keeps free orders from crowding bundles out.
    #[test]
    fn fee_less_perp_actions_have_a_pool_wide_cap_that_spares_paying_bundles() {
        use fixtures::key;
        let (a, b) = (key(50), key(51));
        let (_gs, l) = perps_chain_with(&[&a, &b]);
        let mut m = Mempool::new(10_000).with_perp_pool_cap(3);
        m.insert(perp_order_tx(&a, 1), &l, &StubExecutor).unwrap();
        m.insert(perp_order_tx(&b, 1), &l, &StubExecutor).unwrap();
        m.insert(perp_order_tx(&a, 2), &l, &StubExecutor).unwrap();
        assert_eq!(m.insert(perp_order_tx(&b, 2), &l, &StubExecutor), Err(MempoolError::PerpPoolFull));
        assert!(MempoolError::PerpPoolFull.is_retryable());
        let paying = StubExecutor::bound(Transaction::shielded(
            l.chain_id(),
            fixtures::v3_bundle(&l, 700, fixtures::RPL2_FEE, (0, 0, 0)),
            Action::None,
        ));
        m.insert(paying, &l, &StubExecutor).expect("a paying bundle is outside the perp cap");
        assert_eq!(m.len(), 4);
        m.remove(&[perp_order_tx(&a, 1).hash()]);
        assert_eq!(m.perp_pooled(), 2);
        m.insert(perp_order_tx(&b, 2), &l, &StubExecutor).expect("a slot freed");
    }

    /// Audit v10, PERP-1 (c): among fee-less perp actions a withdrawal request ranks ahead of
    /// orders and cancels, and ties among orders break by arrival, whichever hash is lower.
    #[test]
    fn a_withdrawal_ranks_above_orders_and_order_ties_fall_to_arrival() {
        use fixtures::{key, perp_withdraw_tx};
        let (a, b, c) = (key(50), key(51), key(52));
        let (_gs, l) = perps_chain_with(&[&a, &b, &c]);
        let (b1, a1) = (perp_order_tx(&b, 1), perp_order_tx(&a, 1));
        let w = perp_withdraw_tx(7, &c, 1, 1_000, 1);
        let mut m = Mempool::new(100);
        m.insert(b1.clone(), &l, &StubExecutor).unwrap();
        m.insert(a1.clone(), &l, &StubExecutor).unwrap();
        m.insert(w.clone(), &l, &StubExecutor).unwrap();
        assert_eq!(m.candidates(&l, 10), vec![w.clone(), b1.clone(), a1.clone()], "the request first, then arrival order");
        // The other arrival order gives the other tie: the hash decides nothing.
        let mut m = Mempool::new(100);
        m.insert(a1.clone(), &l, &StubExecutor).unwrap();
        m.insert(b1.clone(), &l, &StubExecutor).unwrap();
        m.insert(w.clone(), &l, &StubExecutor).unwrap();
        assert_eq!(m.candidates(&l, 10), vec![w, a1, b1]);
    }

    /// Audit v10, PERP-1 (d): rank-0 perp inputs are offered account by account, round-robin —
    /// every account's first order, then every second — so the block's `max_block_inputs` (8 on
    /// the fixture chain) go to distinct accounts before any account's second: A's five, B's
    /// four and C's three, inserted account by account, mine as 3 / 3 / 2, not 5 / 3 / 0. A
    /// fee-paying deposit keeps its place ahead of them all.
    #[test]
    fn the_proposer_interleaves_perp_accounts_round_robin() {
        use fixtures::{key, perp_deposit_tx};
        use randprotocol_core::ledger::perps::account_id;
        let (a, b, c) = (key(50), key(51), key(52));
        let (_gs, l) = perps_chain_with(&[&a, &b, &c]);
        let mut m = Mempool::new(100);
        let mut orders = Vec::new();
        for (k, n) in [(&a, 5u64), (&b, 4), (&c, 3)] {
            for i in 1..=n {
                let tx = perp_order_tx(k, i);
                m.insert(tx.clone(), &l, &StubExecutor).unwrap();
                orders.push(tx);
            }
        }
        let deposit = perp_deposit_tx(&l, &a, 900, 5_000_000);
        m.insert(deposit.clone(), &l, &StubExecutor).unwrap();
        let offered = m.block_candidates(&l);
        assert_eq!(offered.len(), 13);
        assert_eq!(offered[0], deposit, "the paying bundle is first");
        let account_of = |tx: &Transaction| match &tx.action {
            Action::PerpOrder { account, .. } => *account,
            _ => unreachable!(),
        };
        let ids = [account_id(a.public_key()), account_id(b.public_key()), account_id(c.public_key())];
        let seq: Vec<usize> = offered[1..].iter().map(|tx| ids.iter().position(|id| *id == account_of(tx)).unwrap()).collect();
        assert_eq!(seq, vec![0, 1, 2, 0, 1, 2, 0, 1, 2, 0, 1, 0], "A B C A B C A B C A B A");
        let nonce_of = |tx: &Transaction| match &tx.action {
            Action::PerpOrder { body, .. } => body.nonce,
            _ => unreachable!(),
        };
        assert!(offered[1..].iter().filter(|t| account_of(t) == ids[0]).map(nonce_of).eq(1..=5), "each account's own order is kept");
        // The proposer's build: the first eight inputs that apply fill the block.
        let mut building = l.clone();
        building.set_height(2);
        let mut mined: Vec<usize> = Vec::new();
        for tx in &offered {
            let mut trial = building.clone();
            if trial.apply_tx(tx, &key(1).address(), &StubExecutor).is_ok() {
                building = trial;
                if matches!(tx.action, Action::PerpOrder { .. }) {
                    mined.push(ids.iter().position(|id| *id == account_of(tx)).unwrap());
                }
            }
        }
        let count = |i| mined.iter().filter(|&&x| x == i).count();
        assert_eq!((count(0), count(1), count(2)), (3, 2, 2), "the deposit took one of the eight slots; the rest went round");
    }

    /// PERP-1 (e), gated on `sparse_windows` (I-3): once four windows of recorded digests wait
    /// for a proof (`PERP_BACKPRESSURE_WINDOWS` × `max_window_blocks`, 32 on the fixture chain)
    /// this node admits no new order — a `Full`-class verdict — while a deposit, a withdrawal and
    /// an oracle price pass; a state proof that covers a window lifts it. A dense chain (chain
    /// 21's rule) never holds an order back, however many digests wait.
    #[test]
    fn new_orders_are_refused_while_four_windows_of_digests_wait_for_a_proof() {
        use fixtures::{key, make_perps_block, perp_deposit_tx, perp_oracle_tx, perp_state_proof_tx, perp_withdraw_tx};
        let a = key(50);
        let chain = |sparse: bool| {
            let mut file = fixtures::perps_genesis_file(7);
            let c = file.perps.as_mut().unwrap();
            c.sparse_windows = sparse;
            c.max_window_heights = if sparse { 16 } else { 0 };
            let gs = file.build(&StubExecutor).unwrap();
            let mut l = gs.ledger.clone();
            let max = l.perps().unwrap().config.max_window_blocks as usize * PERP_BACKPRESSURE_WINDOWS;
            // Every block carries an input (a deposit), so every close records a digest on
            // either kind of chain: `max` wait for a proof.
            let d = perp_deposit_tx(&l, &a, 300, 5_000_000);
            let mut parent = make_perps_block(&gs.block, &mut l, vec![d], &key(1));
            for i in 2..=max {
                let d = perp_deposit_tx(&l, &a, 300 + 10 * i as u32, 5_000_000);
                // Block 2 also records the order a cancel below names.
                let txs = if i == 2 { vec![d, perp_order_tx(&a, 1)] } else { vec![d] };
                parent = make_perps_block(&parent, &mut l, txs, &key(1));
            }
            assert_eq!(l.perps().unwrap().pending_digests(), max);
            (l, max)
        };
        let m = Mempool::new(100);
        let order = perp_order_tx(&a, 3);
        let (dense, _) = chain(false);
        assert!(m.precheck(&order, &dense, &StubExecutor).is_ok(), "chain 21's rule: orders are never held");
        let (l, max) = chain(true);
        let held = MempoolError::PerpBackpressure { unproved: max, max };
        assert_eq!(m.precheck(&order, &l, &StubExecutor).unwrap_err(), held);
        assert!(held.is_retryable());
        // I-4: a cancel (of the order block 2 recorded) is an input too, and held alike.
        assert_eq!(m.precheck(&perp_cancel_tx(&a, 2, 1), &l, &StubExecutor).unwrap_err(), held, "a cancel is held as well");
        assert!(m.precheck(&perp_cancel_tx(&a, 2, 1), &dense, &StubExecutor).is_ok(), "not on a dense chain");
        assert!(m.precheck(&perp_withdraw_tx(7, &a, 3, 1_000, l.height() as u32), &l, &StubExecutor).is_ok(), "a request passes");
        assert!(m.precheck(&perp_deposit_tx(&l, &a, 900, 5_000_000), &l, &StubExecutor).is_ok(), "a deposit passes");
        assert!(m.precheck(&perp_oracle_tx(7, &key(1), 100, 1), &l, &StubExecutor).is_ok(), "an oracle passes");
        let proof = perp_state_proof_tx(&l, 8, [7; 8], vec![], 0);
        assert!(m.precheck(&proof, &l, &StubExecutor).is_ok(), "the proof that lifts it passes");
        // The proof lands: 24 remain, under the limit.
        let mut after = l.clone();
        after.set_height(l.height() + 1);
        after.apply_transactions(std::slice::from_ref(&proof), &key(1).address(), &StubExecutor).unwrap();
        assert_eq!(after.perps().unwrap().pending_digests(), max - 8);
        assert!(m.precheck(&order, &after, &StubExecutor).is_ok(), "orders flow again");
    }

    /// I-4 / N-1: on a `sparse_windows` chain a cancel must name an order — a nonce the account's
    /// window accepted (or one older than it remembers), a nonce above its highest (an order on
    /// its way), an order this pool holds, or one this node is verifying (the gossip race: the
    /// cancel's precheck runs while its order waits in the verify queue). It is never its own
    /// target. On a dense chain (chain 21) a cancel is v0.8.0's: no target rule.
    #[test]
    fn a_cancel_must_name_an_order_on_a_sparse_chain_and_the_verify_queue_counts() {
        use fixtures::{key, make_perps_block, perp_deposit_tx};
        let a = key(50);
        let chain = |sparse: bool| {
            let mut file = fixtures::perps_genesis_file(7);
            let c = file.perps.as_mut().unwrap();
            c.sparse_windows = sparse;
            c.max_window_heights = if sparse { 16 } else { 0 };
            let gs = file.build(&StubExecutor).unwrap();
            let mut l = gs.ledger.clone();
            let d = perp_deposit_tx(&l, &a, 300, 5_000_000);
            let b1 = make_perps_block(&gs.block, &mut l, vec![d], &key(1));
            // Block 2 records a's orders of nonces 1 and 5: nonce_high 5, nonces 2..=4 unused.
            make_perps_block(&b1, &mut l, vec![perp_order_tx(&a, 1), perp_order_tx(&a, 5)], &key(1));
            l
        };
        let l = chain(true);
        let mut m = Mempool::new(100);
        assert!(m.precheck(&perp_cancel_tx(&a, 6, 1), &l, &StubExecutor).is_ok(), "an accepted order");
        let unknown = m.precheck(&perp_cancel_tx(&a, 6, 3), &l, &StubExecutor).unwrap_err();
        assert_eq!(unknown, MempoolError::PerpCancelUnknownOrder(3), "a nonce in the window no order took");
        assert!(unknown.is_retryable());
        assert_eq!(m.precheck(&perp_cancel_tx(&a, 6, 6), &l, &StubExecutor).unwrap_err(), MempoolError::PerpCancelUnknownOrder(6), "its own nonce");
        assert!(m.precheck(&perp_cancel_tx(&a, 6, 9), &l, &StubExecutor).is_ok(), "above the highest: an order on its way");
        // The gossip race: the order of nonce 3 is queued for verification, its cancel arrives.
        let order3 = perp_order_tx(&a, 3);
        m.verify_queued(&order3);
        assert!(m.precheck(&perp_cancel_tx(&a, 7, 3), &l, &StubExecutor).is_ok(), "an order in the verify queue");
        // Its verdict comes back and it is pooled: still known, from the pool's index now.
        m.verify_done(&order3);
        m.insert(order3.clone(), &l, &StubExecutor).unwrap();
        assert!(m.precheck(&perp_cancel_tx(&a, 7, 3), &l, &StubExecutor).is_ok(), "a pooled order");
        m.remove(&[order3.hash()]);
        assert_eq!(m.precheck(&perp_cancel_tx(&a, 7, 3), &l, &StubExecutor).unwrap_err(), MempoolError::PerpCancelUnknownOrder(3), "gone again");
        // Chain 21's rule: no target check at all.
        let dense = chain(false);
        for target in [3, 6, 9] {
            assert!(m.precheck(&perp_cancel_tx(&a, 6, target), &dense, &StubExecutor).is_ok(), "dense: target {target}");
        }
    }

    /// PERP-101: under `sparse_windows` few digests may wait while many heights do, so a new
    /// order is also held back once the tip is four windows' heights (`PERP_BACKPRESSURE_WINDOWS`
    /// × `max_window_heights`, 64 here) past the proved height; a dense chain (chain 21's rule)
    /// holds none back, the same tip included.
    #[test]
    fn under_sparse_windows_new_orders_are_held_once_four_windows_of_heights_pass() {
        use fixtures::{key, make_perps_block, perp_deposit_tx};
        let a = key(50);
        let m = Mempool::new(100);
        let order = perp_order_tx(&a, 1);
        let run = |sparse: bool| {
            let mut file = fixtures::perps_genesis_file(7);
            let c = file.perps.as_mut().unwrap();
            c.sparse_windows = sparse;
            c.max_window_heights = if sparse { 16 } else { 0 };
            let gs = file.build(&StubExecutor).unwrap();
            let mut l = gs.ledger.clone();
            let deposit = perp_deposit_tx(&l, &a, 300, 5_000_000);
            let mut parent = make_perps_block(&gs.block, &mut l, vec![deposit], &key(1));
            for _ in 2..64 {
                parent = make_perps_block(&parent, &mut l, vec![], &key(1));
            }
            let at_63 = l.clone();
            make_perps_block(&parent, &mut l, vec![], &key(1));
            (at_63, l)
        };
        let (at_63, at_64) = run(true);
        assert_eq!(at_64.perps().unwrap().pending_digests(), 4, "1, 17, 33 and 49: far under the digest limit");
        assert!(m.precheck(&order, &at_63, &StubExecutor).is_ok(), "63 heights behind");
        let held = MempoolError::PerpHeightBackpressure { behind: 64, max: 64 };
        assert_eq!(m.precheck(&order, &at_64, &StubExecutor).unwrap_err(), held);
        assert!(held.is_retryable());
        // Dense (chain 21's rule): 64 digests wait and the head is 64 past the proved height, and
        // the order still passes — back-pressure is a sparse-chain policy (I-3).
        let (_, dense) = run(false);
        assert!(m.precheck(&order, &dense, &StubExecutor).is_ok());
    }

    /// PERP-6, node policy on a chain without `bound_payouts` (chain 21's rule): a request is
    /// bounded by the note bound alone, so a state proof paying 2^62 against a 5·10^6 deposit is
    /// valid to the ledger — and this node still does not pool it, at the pre-screen (before the
    /// segment, a key or the verify queue) or on the direct insert: it pays more than the
    /// exchange was ever given. The refusal is this node's policy, never the transaction's
    /// fault: `Ignore` to gossip, not cached, not retryable. A proof paying exactly what the
    /// exchange holds is pooled, and with `bound_payouts` set the ledger's own rule answers.
    #[test]
    fn perp6_a_state_proof_paying_more_than_the_exchange_can_hold_is_not_pooled() {
        use fixtures::{key, make_perps_block, perp_deposit_tx, perp_state_proof_tx, perp_withdraw_tx};
        use randprotocol_core::ledger::perps::{PerpError, PerpPayout};
        const DEPOSIT: u64 = 5_000_000;
        let chain = |amount: u64, bound: bool| {
            let mut g = fixtures::perps_genesis_file(7);
            g.perps.as_mut().unwrap().bound_payouts = bound;
            let gs = g.build(&StubExecutor).unwrap();
            let mut l = gs.ledger.clone();
            let trader = key(50);
            let deposit = perp_deposit_tx(&l, &trader, 300, DEPOSIT);
            let b1 = make_perps_block(&gs.block, &mut l, vec![deposit], &key(1));
            let withdraw = perp_withdraw_tx(7, &trader, 1, amount, 1);
            let request = randprotocol_core::notes::word8_from_bytes(withdraw.hash().as_bytes()).unwrap();
            make_perps_block(&b1, &mut l, vec![withdraw], &key(1));
            (l, request)
        };
        let huge = 1u64 << 62;
        let (l, request) = chain(huge, false);
        assert!(!l.perps().unwrap().config.bound_payouts, "the fixture chain is chain 21's shape");
        assert_eq!(Mempool::payout_ceiling(&l), Some(DEPOSIT as u128), "RAND collateral: what was deposited");
        let over = perp_state_proof_tx(&l, 2, [7; 8], vec![PerpPayout { request, amount: huge }], 0);
        let ex = &StubExecutor;
        assert_eq!(l.validate(&over, ex), Ok(()), "the ledger's v0 rule admits it");
        let mut m = Mempool::new(100);
        let refusal = MempoolError::StateProofOverpays { want: huge as u128, ceiling: DEPOSIT as u128 };
        assert_eq!(m.precheck(&over, &l, ex).unwrap_err(), refusal);
        assert!(m.last_cost.lock().unwrap().is_none(), "refused before the cold-build gate");
        assert_eq!(m.insert(over.clone(), &l, ex).unwrap_err(), refusal);
        assert_eq!(m.insert_verified(over.clone(), &l, ex).unwrap_err(), refusal);
        assert!(m.is_empty() && !refusal.is_retryable());
        let mut refused = crate::admission::RefusedCache::new(8);
        assert_eq!(crate::admission::acceptance_for_pool(&refusal, over.hash(), &mut refused), crate::admission::Acceptance::Ignore);
        assert!(refused.get(&over.hash()).is_none(), "not cached: the proof is valid on this chain");
        // The engine can pay what it holds: pooled.
        let (l, request) = chain(DEPOSIT, false);
        let exact = perp_state_proof_tx(&l, 2, [7; 8], vec![PerpPayout { request, amount: DEPOSIT }], 0);
        assert!(m.precheck(&exact, &l, ex).is_ok());
        assert!(m.insert(exact, &l, ex).is_ok());
        // Under `bound_payouts` the ceiling is the chain's own count and the ledger answers.
        let (l, request) = chain(huge, true);
        assert_eq!(Mempool::payout_ceiling(&l), Some(l.perps().unwrap().collateral_held()));
        let over = perp_state_proof_tx(&l, 2, [7; 8], vec![PerpPayout { request, amount: huge }], 0);
        let ledgers = MempoolError::Invalid(PerpError::PayoutExceedsCollateral { want: huge as u128, have: DEPOSIT as u128 }.into());
        assert_eq!(m.insert(over.clone(), &l, ex).unwrap_err(), ledgers, "the direct insert hears the ledger's rule");
        assert!(matches!(m.precheck(&over, &l, ex), Err(MempoolError::StateProofOverpays { .. })), "the pre-screen is cheaper and says the same");
        // A token as collateral (chain 21's zUSD): the ceiling is the token's total supply — a
        // deposit moves no supply, so the exchange never holds more. Nothing minted yet: 0, and
        // a proof paying one unit is not pooled.
        let mut g = fixtures::perps_genesis_file(7);
        g.tokens.as_mut().unwrap().tokens = vec![randprotocol_core::genesis::GenesisToken {
            name: "Rand USD".into(),
            symbol: "zUSD".into(),
            salt: [0x5a; 32],
            backings: vec![randprotocol_core::genesis::GenesisBacking { chain: 2, token: [0x77; 32], decimals: 8, locked: None }],
        }];
        g.bridge = Some(fixtures::bridge_config().0);
        g.faucet = false;
        g.perps.as_mut().unwrap().collateral_asset = 1;
        let gs = g.build(&StubExecutor).unwrap();
        let mut l = gs.ledger.clone();
        make_perps_block(&gs.block, &mut l, vec![], &key(1));
        assert_eq!(Mempool::payout_ceiling(&l), Some(0));
        let minted = perp_state_proof_tx(&l, 1, [7; 8], vec![PerpPayout { request: [9; 8], amount: 1 }], 0);
        assert_eq!(m.precheck(&minted, &l, ex).unwrap_err(), MempoolError::StateProofOverpays { want: 1, ceiling: 0 });
        assert!(m.precheck(&perp_state_proof_tx(&l, 1, [7; 8], vec![], 0), &l, ex).is_ok(), "a proof paying nothing passes");
        // No perps section: no ceiling, nothing to gate.
        assert_eq!(Mempool::payout_ceiling(&fixtures::genesis_with(1, vec![]).ledger), None);
    }

    /// MSA-4, node policy for a chain without genesis `multisig.max_accounts` (chain 21): with
    /// `--max-multisig-accounts` set, a `CreateMultisig` is not pooled once the register holds
    /// that many accounts — at the pre-screen and on the direct insert — while the ledger still
    /// finds it valid. `Ignore` to gossip, not cached, not retryable. Under the cap, or with no
    /// cap (the default), a create is pooled; other multisig actions are never gated.
    #[test]
    fn msa4_a_create_multisig_past_the_node_cap_is_not_pooled() {
        use fixtures::{bundle, key, multisig_genesis, multisig_id, multisig_pay_tx, MULTISIG_CREATE_FEE};
        let gs = multisig_genesis(7);
        let l = gs.ledger.clone();
        assert_eq!(l.multisig().unwrap().len(), 1, "the fixture's one seeded account");
        assert!(l.multisig().unwrap().max_accounts.is_none(), "chain 21's shape: no genesis cap");
        let create = StubExecutor::bound(Transaction::shielded(
            7,
            bundle(&l, [[1; 8], [2; 8]], [[3; 8], [4; 8]], randprotocol_core::gas::BUNDLE_BASE + MULTISIG_CREATE_FEE),
            Action::CreateMultisig { salt: [5; 32], signers: vec![key(71).public_key().clone(), key(72).public_key().clone()], threshold: 1 },
        ));
        let ex = &StubExecutor;
        assert_eq!(l.validate(&create, ex), Ok(()), "valid to the ledger");
        let mut m = Mempool::new(100);
        assert!(m.precheck(&create, &l, ex).is_ok(), "no cap by default");
        m.set_multisig_account_cap(Some(1));
        let refusal = MempoolError::MultisigAtNodeCap { held: 1, cap: 1 };
        assert_eq!(m.precheck(&create, &l, ex).unwrap_err(), refusal);
        assert_eq!(m.insert(create.clone(), &l, ex).unwrap_err(), refusal);
        assert_eq!(m.insert_verified(create.clone(), &l, ex).unwrap_err(), refusal);
        assert!(m.is_empty() && !refusal.is_retryable());
        let mut refused = crate::admission::RefusedCache::new(8);
        assert_eq!(crate::admission::acceptance_for_pool(&refusal, create.hash(), &mut refused), crate::admission::Acceptance::Ignore);
        assert!(refused.get(&create.hash()).is_none(), "not cached: the create is valid on this chain");
        // The existing account still pays: only a create is gated.
        let pay = multisig_pay_tx(&l, multisig_id(7), 0, vec![fixtures::rpl2_payout(0, randprotocol_core::UNITS_PER_RAND, 1)], &[0, 1]);
        assert!(m.insert(pay, &l, ex).is_ok());
        // Under the cap a create is pooled.
        m.set_multisig_account_cap(Some(2));
        assert!(m.insert(create, &l, ex).is_ok());
    }

    /// CON-601: a node's state-proof tier cap refuses a cold proof above it at the pool's
    /// pre-screen — before the ledger's segment, the executor's pre-key rules or a cold-build
    /// token — so it is never queued for verification (the only road to a key build), pooled,
    /// relayed or proposed. The refusal is about this node, never the transaction: `Ignore` to
    /// gossip, not cached. A proof at or under the cap proceeds, and a proof whose key this node
    /// already holds passes at any tier (verifying it builds nothing).
    #[test]
    fn con601_a_cold_state_proof_above_the_node_tier_cap_is_refused_before_any_key_work() {
        use fixtures::{key, make_perps_block, perp_deposit_tx, perp_state_proof_tx};
        let gs = fixtures::perps_genesis(7);
        let mut l = gs.ledger.clone();
        let deposit = perp_deposit_tx(&l, &key(50), 300, 5_000_000);
        let b1 = make_perps_block(&gs.block, &mut l, vec![deposit], &key(1));
        make_perps_block(&b1, &mut l, vec![], &key(1));
        let honest = perp_state_proof_tx(&l, 2, [7; 8], vec![], 0);
        let patched = |tier: u8, h: [u8; 4], salt: u64| {
            let mut tx = honest.clone();
            let Action::PerpStateProof { proof, .. } = &mut tx.action else { unreachable!() };
            proof[4] = tier;
            proof[37..41].copy_from_slice(&h);
            proof[29..37].copy_from_slice(&salt.to_le_bytes());
            tx
        };
        let ex = &StubExecutor;
        let mut m = Mempool::new(100);
        assert_eq!(m.state_proof_tier_cap(), u8::MAX, "no cap unless the node sets one");
        m.set_state_proof_tier_cap(14);
        // Tier 16 (the chain's max_tier), a shape the stub has no key for: refused, and nothing
        // past the header was asked — no token taken, no cost remembered.
        let cold16 = patched(16, [0, 9, 0, 0], 1);
        let refusal = m.precheck(&cold16, &l, ex).unwrap_err();
        assert_eq!(refusal, MempoolError::StateProofAboveNodeTier { tier: 16, cap: 14 });
        let mut refused = crate::admission::RefusedCache::new(8);
        assert_eq!(crate::admission::acceptance_for_pool(&refusal, cold16.hash(), &mut refused), crate::admission::Acceptance::Ignore);
        assert!(refused.get(&cold16.hash()).is_none(), "not cached");
        assert!(m.last_cost.lock().unwrap().is_none(), "the cold-build gate never ran");
        let t0 = Instant::now();
        assert!(m.cold_keys_mut().available(t0) && m.lineage_keys_mut().available(t0), "no token moved");
        // Re-salted, any number of times: each refused the same way, the buckets untouched.
        for salt in 2..50 {
            assert!(matches!(m.precheck(&patched(16, [0, 9, 0, 0], salt), &l, ex), Err(MempoolError::StateProofAboveNodeTier { .. })));
        }
        assert!(m.cold_keys_mut().available(t0 + Duration::from_millis(1)));
        // At the cap: proceeds to the usual gate (a cold shape takes its token there).
        let cold14 = patched(14, [0, 9, 0, 0], 60);
        assert!(m.precheck(&cold14, &l, ex).is_ok(), "a tier within the cap proceeds");
        // A shape whose key is built (the stub's honest shape) passes above the cap: verifying it
        // builds nothing, so the cap has nothing to save.
        assert!(m.precheck(&honest, &l, ex).is_ok());
        // Unset, the pool behaves as before.
        let open = Mempool::new(100);
        assert!(open.precheck(&cold16, &l, ex).is_ok());
    }

    /// CON-601: the host default — the highest tier whose documented key-build peak fits in three
    /// quarters of the host's memory — on the fleet's sizes, and the documented peaks themselves.
    #[test]
    fn con601_the_default_state_proof_tier_cap_follows_host_memory() {
        const GIB: u64 = 1 << 30;
        assert_eq!(state_proof_key_build_peak_bytes(16), GIB);
        assert_eq!(state_proof_key_build_peak_bytes(18), 4 * GIB);
        // A 2 GB droplet reports a little under 2 GiB.
        assert_eq!(default_state_proof_tier_cap(1_985_000_000), 16);
        assert_eq!(default_state_proof_tier_cap(4 * GIB - 100 * (1 << 20)), 16, "a 4 GB guardian cannot build tier 18");
        assert_eq!(default_state_proof_tier_cap(8 * GIB - 200 * (1 << 20)), 18, "the 8 GB build host can");
        assert_eq!(default_state_proof_tier_cap(48 * GIB), 20);
        assert_eq!(default_state_proof_tier_cap(GIB), 14);
        assert_eq!(default_state_proof_tier_cap(64 << 20), 10, "never below the lowest tier");
        assert_eq!(default_state_proof_tier_cap(0), u8::MAX, "an unknown size sets no cap");
    }

    /// Audit v13, CON-701: the default is sized from the memory the node can still take — the
    /// host's RAM or its cgroup's `memory.high`/`memory.max` if lower, less what the node already
    /// holds — not from the host's RAM alone. Host e (7.9 GB, `MemoryHigh=85%` = 6.7 GB, the node
    /// at ~5 GB resident) kept cap 18, so a free forged tier-18 header bought a 3.56 GB key build
    /// on it; it is 16 now. A roomy host keeps 18, and with neither figure (macOS) the old rule
    /// stands.
    #[test]
    fn con701_the_default_tier_cap_follows_the_memory_left_not_the_host_total() {
        const GIB: u64 = 1 << 30;
        let host_e = state_proof_tier_cap_for(7_900_000_000, Some(6_700_000_000), Some(5_000_000_000));
        assert!(host_e <= 16, "host e: 1.7 GB left under MemoryHigh fits no tier-18 build ({host_e})");
        assert_eq!(host_e, 16);
        assert_eq!(state_proof_tier_cap_for(16_000_000_000, None, Some(300_000_000)), 18, "a 16 GB host with little resident");
        assert_eq!(state_proof_tier_cap_for(16_000_000_000, Some(13_600_000_000), Some(300_000_000)), 18, "and under MemoryHigh=85%");
        // Audit v14, CON-701: the rule alone still reads 18 for host e just after its start (the
        // process has not grown), which is why the node does not use the rule alone then:
        // `startup_state_proof_tier_cap` holds 16 until the first re-reading.
        let host_e_at_start = state_proof_tier_cap_for(7_900_000_000, Some(6_700_000_000), Some(400_000_000));
        assert_eq!(host_e_at_start, 18, "the bare rule on a fresh process");
        assert_eq!(startup_state_proof_tier_cap(host_e_at_start), 16, "host e just after its start");
        // The cgroup ceiling counts only when it is the lower one.
        assert_eq!(state_proof_tier_cap_for(48 * GIB, Some(u64::MAX / 2), None), 20);
        assert_eq!(state_proof_tier_cap_for(48 * GIB, Some(6 * GIB), None), 18);
        // Nothing left: the lowest tier, never no cap.
        assert_eq!(state_proof_tier_cap_for(8 * GIB, Some(6 * GIB), Some(7 * GIB)), 10);
        // With neither the cgroup nor the resident size the old rule stands, boundaries and all.
        for total in [1_985_000_000, 4 * GIB - 100 * (1 << 20), 8 * GIB - 200 * (1 << 20), 48 * GIB, GIB, 64 << 20, 0] {
            assert_eq!(state_proof_tier_cap_for(total, None, None), default_state_proof_tier_cap(total), "{total}");
        }
        assert_eq!(state_proof_tier_cap_for(0, Some(GIB), Some(GIB)), u8::MAX, "an unknown host size sets no cap");
        // Tier 18 needs 4 GiB in ¾ of what is left (~5.73 GB); 20 needs 16 GiB in ¾ (~22.9 GB).
        assert_eq!(state_proof_tier_cap_for(5_726_000_000, None, None), 16);
        assert_eq!(state_proof_tier_cap_for(5_727_000_000, None, None), 18);
        assert_eq!(state_proof_tier_cap_for(22_906_000_000, None, None), 18);
        assert_eq!(state_proof_tier_cap_for(22_907_000_000, None, None), 20);
    }

    /// Audit v14, CON-701: from its start until its first re-reading a node holds the lower of
    /// the memory-left reading and 16, so a fresh process's small resident size cannot buy a
    /// tier-18 (or tier-20) build for the first minute; a reading below 16 still lowers it.
    #[test]
    fn con701_the_startup_cap_is_held_at_16_until_the_first_re_reading() {
        const GIB: u64 = 1 << 30;
        assert_eq!(STATE_PROOF_TIER_CAP_AT_START, 16);
        for measured in [18, 20, u8::MAX] {
            assert_eq!(startup_state_proof_tier_cap(measured), 16, "{measured}");
        }
        for measured in [10, 12, 14, 16] {
            assert_eq!(startup_state_proof_tier_cap(measured), measured, "a lower reading stands");
        }
        // The fleet's sizes just after a start (400 MB resident, MemoryHigh=85%).
        for total in [1_985_000_000u64, 4 * GIB, 7_900_000_000, 16_000_000_000, 48 * GIB] {
            let measured = state_proof_tier_cap_for(total, Some(total / 100 * 85), Some(400_000_000));
            assert!(startup_state_proof_tier_cap(measured) <= 16, "{total}");
        }
    }

    /// A cgroup v2 fixture tree and `/proc` files under a temp dir: `levels` are
    /// `(path under the mount, file, contents)`.
    fn memory_fixture(cgroup_line: &str, levels: &[(&str, &str, &str)], status: Option<&str>) -> (tempfile::TempDir, HostMemorySources) {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("cgroup");
        std::fs::create_dir_all(&root).unwrap();
        for (dir, file, contents) in levels {
            let at = root.join(dir);
            std::fs::create_dir_all(&at).unwrap();
            std::fs::write(at.join(file), contents).unwrap();
        }
        let proc_self_cgroup = d.path().join("proc-self-cgroup");
        std::fs::write(&proc_self_cgroup, cgroup_line).unwrap();
        let proc_self_status = d.path().join("proc-self-status");
        if let Some(s) = status {
            std::fs::write(&proc_self_status, s).unwrap();
        }
        (d, HostMemorySources { cgroup_root: root, proc_self_cgroup, proc_self_status })
    }

    /// Audit v14, CON-752: the cgroup walk takes the LEAST finite `memory.high`/`memory.max`
    /// over the service's cgroup and every ancestor up to the mount — whichever level and
    /// whichever file holds it, in whatever order the walk meets them — and never a level
    /// outside the node's own path.
    #[test]
    fn con752_the_cgroup_walk_takes_the_least_limit_on_the_nodes_path() {
        let svc = "system.slice/rand-node.service";
        // The least is the service's own memory.high (MemoryHigh=85% of 7.9 GB).
        let (d, src) = memory_fixture(
            "0::/system.slice/rand-node.service\n",
            &[
                (svc, "memory.high", "6700000256\n"),
                (svc, "memory.max", "max\n"),
                ("system.slice", "memory.high", "max\n"),
                ("system.slice", "memory.max", "7900000000\n"),
                ("", "memory.max", "max\n"),
                // A sibling's tighter limit is not on the node's path.
                ("system.slice/other.service", "memory.max", "1000\n"),
                ("user.slice", "memory.high", "2000\n"),
            ],
            None,
        );
        assert_eq!(src.cgroup_memory_limit_bytes(), Some(6_700_000_256));
        assert_eq!(cgroup_memory_limit_under(&src.cgroup_root, "/system.slice/rand-node.service"), Some(6_700_000_256));
        drop(d);
        // The least is an ancestor's memory.max, met AFTER a larger value at the leaf.
        let (_d, src) = memory_fixture(
            "0::/system.slice/rand-node.service\n",
            &[(svc, "memory.high", "6700000256\n"), (svc, "memory.max", "7000000000\n"), ("system.slice", "memory.max", "3000000000\n")],
            None,
        );
        assert_eq!(src.cgroup_memory_limit_bytes(), Some(3_000_000_000), "a slice's lower ceiling binds the service under it");
        // The least is the leaf's memory.max, below its own memory.high and met after it.
        let (_d, src) = memory_fixture("0::/a/b\n", &[("a/b", "memory.high", "5000\n"), ("a/b", "memory.max", "4000\n"), ("a", "memory.high", "9000\n")], None);
        assert_eq!(src.cgroup_memory_limit_bytes(), Some(4000));
        // The least is the mount's own.
        let (_d, src) = memory_fixture("0::/a/b\n", &[("a/b", "memory.high", "5000\n"), ("", "memory.high", "100\n")], None);
        assert_eq!(src.cgroup_memory_limit_bytes(), Some(100));
        // The root cgroup itself ("0::/").
        assert_eq!(cgroup_memory_limit_under(&src.cgroup_root, "/"), Some(100));
        // No finite limit anywhere, cgroup v1 only, and no file at all: no reading.
        let (_d, src) = memory_fixture("0::/a\n", &[("a", "memory.high", "max\n"), ("a", "memory.max", "max\n")], None);
        assert_eq!(src.cgroup_memory_limit_bytes(), None);
        let (_d, src) = memory_fixture("12:memory:/a\n", &[("a", "memory.high", "5000\n")], None);
        assert_eq!(src.cgroup_memory_limit_bytes(), None, "cgroup v1 only");
        let missing = HostMemorySources { cgroup_root: "/nonexistent-cgroup".into(), proc_self_cgroup: "/nonexistent-a".into(), proc_self_status: "/nonexistent-b".into() };
        assert_eq!((missing.cgroup_memory_limit_bytes(), missing.process_rss_bytes()), (None, None));
    }

    /// Audit v14, CON-752: the host reading is the rule over ALL THREE figures — the host's RAM,
    /// the cgroup ceiling read from the tree and `VmRSS` read from the status file. Each
    /// fixture's answer changes if any one reading is dropped.
    #[test]
    fn con752_the_host_reading_counts_the_cgroup_ceiling_and_the_resident_size() {
        let levels = [("system.slice/rand-node.service", "memory.high", "6700000000\n")];
        let line = "0::/system.slice/rand-node.service\n";
        let status = |kb: u64| format!("Name:\trand-node\nVmPeak:\t 9999999 kB\nVmRSS:\t {kb} kB\nThreads:\t40\n");
        // A 16 GB host, MemoryHigh 6.7 GB, the node at 5 GB: 1.7 GB left is tier 16.
        let (_d, grown) = memory_fixture(line, &levels, Some(&status(5_000_000_000 / 1024)));
        assert_eq!(grown.process_rss_bytes(), Some(5_000_000_000 / 1024 * 1024));
        assert_eq!(grown.state_proof_tier_cap(16_000_000_000), 16);
        // …without the cgroup ceiling it would be 18 (11 GB left)…
        assert_eq!(state_proof_tier_cap_for(16_000_000_000, None, grown.process_rss_bytes()), 18);
        // …and without the resident size 18 as well (6.7 GB left).
        assert_eq!(state_proof_tier_cap_for(16_000_000_000, grown.cgroup_memory_limit_bytes(), None), 18);
        // The host total counts too: the same files on a 48 GB host with no ceiling read 20.
        let (_d, roomy) = memory_fixture("0::/x\n", &[], Some(&status(400_000)));
        assert_eq!(roomy.state_proof_tier_cap(48 << 30), 20);
        assert_eq!(roomy.state_proof_tier_cap(8 << 30), 18);
        assert_eq!(roomy.state_proof_tier_cap(0), u8::MAX, "an unknown host size sets no cap");
        // The node's reading is this, over the kernel's own files and the host's RAM.
        let real = HostMemorySources::linux();
        assert_eq!(
            (real.cgroup_root.to_str(), real.proc_self_cgroup.to_str(), real.proc_self_status.to_str()),
            (Some("/sys/fs/cgroup"), Some("/proc/self/cgroup"), Some("/proc/self/status"))
        );
        assert_eq!(cgroup_memory_limit_bytes(), real.cgroup_memory_limit_bytes());
        // Not `process_rss_bytes() == real.process_rss_bytes()`: two readings a moment apart.
        assert_eq!(process_rss_bytes().is_some(), real.process_rss_bytes().is_some());
        let total = randprotocol_prover::memory::total_bytes();
        assert!(total > 0, "the host reports its memory");
        assert!(host_state_proof_tier_cap() <= state_proof_tier_cap_for(total, None, None), "the two readings only ever lower it");
    }

    /// Audit v14, CON-752, on Linux (where CI runs): the readers read the kernel's real files —
    /// `VmRSS` is there and plausible, and the host reading is the rule over the real figures.
    #[cfg(target_os = "linux")]
    #[test]
    fn con752_on_linux_the_real_readers_read() {
        let rss = process_rss_bytes().expect("/proc/self/status has VmRSS");
        let total = randprotocol_prover::memory::total_bytes();
        assert!(rss > (1 << 20) && rss < total, "{rss} of {total}");
        // A ballast the resident size must show: the reading is live, not a constant.
        // Written page by page and passed through `black_box`: a release build otherwise drops an
        // allocation nothing reads, and the resident size never moves.
        let mut ballast = vec![0u8; 256 << 20];
        for page in ballast.chunks_mut(4096) {
            page[0] = 1;
        }
        std::hint::black_box(&mut ballast);
        let after = process_rss_bytes().unwrap();
        assert!(after >= rss + (128 << 20), "{rss} -> {after}");
        // With a host total just above what is resident, nothing is left: the lowest tier — which
        // only a reading that counts the real resident size gives.
        assert_eq!(HostMemorySources::linux().state_proof_tier_cap(after + (8 << 20)), 10);
        drop(ballast);
        if let Some(limit) = cgroup_memory_limit_bytes() {
            assert!(limit > 0);
        }
    }

    /// CON-701: the cgroup v2 and `/proc/self/status` readings the default is sized from.
    #[test]
    fn con701_the_cgroup_and_resident_readings_parse() {
        assert_eq!(cgroup_v2_path("0::/system.slice/rand-node.service\n"), Some("/system.slice/rand-node.service"));
        assert_eq!(cgroup_v2_path("12:memory:/x\n0::/\n"), Some("/"));
        assert_eq!(cgroup_v2_path("12:memory:/system.slice\n"), None, "cgroup v1 only: no reading");
        assert_eq!(parse_cgroup_memory_limit("max\n"), None);
        assert_eq!(parse_cgroup_memory_limit("6700000256\n"), Some(6_700_000_256));
        assert_eq!(parse_cgroup_memory_limit("junk"), None);
        assert_eq!(parse_vm_rss("Name:\trand-node\nVmRSS:\t 5000000 kB\nThreads: 40\n"), Some(5_000_000 * 1024));
        assert_eq!(parse_vm_rss("Name:\tx\n"), None);
    }

    /// CON-60 (b): junk state proofs — of fresh shapes and of the engine's own — never delay an
    /// honest proof of the engine's shape (its key is built: the stub's honest shape is warm), and
    /// a refusal moves nothing. Proofs of cold shapes take a token each from the cold-build bucket;
    /// with none left they are `StateProofBusy` (retryable, `Ignore` to gossip, no timing in it).
    #[test]
    fn junk_state_proofs_never_delay_a_proof_of_a_warm_shape() {
        use fixtures::{key, make_perps_block, perp_deposit_tx, perp_state_proof_tx};
        let gs = fixtures::perps_genesis(7);
        let mut l = gs.ledger.clone();
        let deposit = perp_deposit_tx(&l, &key(50), 300, 5_000_000);
        let b1 = make_perps_block(&gs.block, &mut l, vec![deposit], &key(1));
        make_perps_block(&b1, &mut l, vec![], &key(1));
        let honest = perp_state_proof_tx(&l, 2, [7; 8], vec![], 0);
        let shaped = |h: [u8; 4], salt: u8| {
            let mut tx = honest.clone();
            let Action::PerpStateProof { proof, .. } = &mut tx.action else { unreachable!() };
            proof[37..41].copy_from_slice(&h);
            // A distinct transaction per salt, in an output word (read only after verifying):
            // every action field is in the segment, which the pre-key rules bind.
            proof[33] = salt;
            tx
        };
        let mut m = Mempool::new(100);
        let ex = &StubExecutor;
        // Spam of fresh shapes: the bucket's burst, then busy.
        for i in 0..COLD_KEY_BUILD_BURST as u8 {
            let junk = shaped([15 + i, 0, 0, 0], i);
            assert!(m.precheck(&junk, &l, ex).is_ok(), "cold #{i} within the burst");
            m.state_proof_queued(&junk, &l, ex);
        }
        let busy = m.precheck(&shaped([40, 0, 0, 0], 9), &l, ex).unwrap_err();
        assert_eq!(busy, MempoolError::StateProofBusy);
        assert!(busy.is_retryable());
        assert!(!busy.to_string().chars().any(|c| c.is_ascii_digit()), "no timing: {busy}");
        let mut refused = crate::admission::RefusedCache::new(8);
        assert_eq!(crate::admission::acceptance_for_pool(&busy, honest.hash(), &mut refused), crate::admission::Acceptance::Ignore);
        // Junk of the engine's own shape costs no token and is not held; nor is the honest proof.
        for salt in 20..40u8 {
            let junk = shaped([0; 4], salt);
            assert!(m.precheck(&junk, &l, ex).is_ok());
            m.state_proof_queued(&junk, &l, ex);
        }
        assert!(m.precheck(&honest, &l, ex).is_ok(), "the honest proof of the warm shape passes, spam or not");
        assert_eq!(m.precheck(&shaped([41, 0, 0, 0], 10), &l, ex).unwrap_err(), MempoolError::StateProofBusy, "the warm spam took no token");
        // Bytes that are not a proof's header are the executor's cheap refusal: not held either.
        let mut junk = honest.clone();
        let Action::PerpStateProof { proof, .. } = &mut junk.action else { unreachable!() };
        *proof = b"junk".to_vec();
        assert!(m.precheck(&junk, &l, ex).is_ok());
        // The bucket refills one token per interval, and the builds it allows are bounded.
        let budget = m.cold_keys_mut();
        let t0 = Instant::now();
        assert!(!budget.available(t0));
        assert!(budget.available(t0 + COLD_KEY_BUILD_INTERVAL + std::time::Duration::from_millis(5)));
        let mut fresh = ColdKeyBudget::default();
        let ten_minutes = 600u64;
        let builds = (0..=ten_minutes * 10).filter(|ds| fresh.take(t0 + std::time::Duration::from_millis(ds * 100))).count();
        let bound = COLD_KEY_BUILD_BURST as u64 + ten_minutes / COLD_KEY_BUILD_INTERVAL.as_secs();
        assert!(builds as u64 <= bound, "{builds} builds in ten minutes, bound {bound}");
        assert!(builds as u64 >= bound - 1);
    }

    /// CON-60 (b) fix 1: a proof the ledger or the executor would refuse before touching a key —
    /// a tier past `max_tier`, a window the ledger refuses — never takes a token, however it is
    /// re-salted; fix 2: foreign junk with a valid header drains only the general bucket, and an
    /// honest proof of a cold shape of the engine's lineage still passes on the lineage reserve.
    #[test]
    fn junk_refused_for_free_takes_no_token_and_foreign_junk_cannot_drain_the_lineage_reserve() {
        use fixtures::{key, make_perps_block, perp_deposit_tx, perp_state_proof_tx};
        let gs = fixtures::perps_genesis(7);
        let mut l = gs.ledger.clone();
        let deposit = perp_deposit_tx(&l, &key(50), 300, 5_000_000);
        let b1 = make_perps_block(&gs.block, &mut l, vec![deposit], &key(1));
        make_perps_block(&b1, &mut l, vec![], &key(1));
        let honest = perp_state_proof_tx(&l, 2, [7; 8], vec![], 0);
        let patched = |tier: u8, h: [u8; 4], salt: u64| {
            let mut tx = honest.clone();
            let Action::PerpStateProof { proof, .. } = &mut tx.action else { unreachable!() };
            proof[4] = tier;
            proof[37..41].copy_from_slice(&h);
            proof[29..37].copy_from_slice(&salt.to_le_bytes()); // output words: unread before the STARK
            tx
        };
        let mut m = Mempool::new(100);
        let ex = &StubExecutor;
        // Fix 1: 100 re-salted proofs over max_tier (16), each a fresh cold shape: no token.
        for salt in 0..100u64 {
            let junk = patched(20, [15 + (salt % 50) as u8, 0, 0, 0], salt);
            assert!(m.precheck(&junk, &l, ex).is_ok(), "refused later, for free");
            m.state_proof_queued(&junk, &l, ex);
        }
        // … nor does a window the ledger refuses (it ends at a height not closed).
        let mut far = patched(16, [30, 0, 0, 0], 1);
        let Action::PerpStateProof { to_height, .. } = &mut far.action else { unreachable!() };
        *to_height = 50;
        for _ in 0..10 {
            m.state_proof_queued(&far, &l, ex);
        }
        let t0 = Instant::now();
        assert!(m.cold_keys_mut().available(t0) && m.lineage_keys_mut().available(t0), "both buckets untouched");
        // Fix 2: foreign junk with a valid header (tier 16, program height 15) drains the general bucket …
        for i in 0..COLD_KEY_BUILD_BURST as u64 {
            let junk = patched(16, [15, i as u8 + 1, 0, 0], 200 + i);
            m.state_proof_queued(&junk, &l, ex);
        }
        assert_eq!(m.precheck(&patched(16, [15, 9, 0, 0], 300), &l, ex).unwrap_err(), MempoolError::StateProofBusy);
        // … while an honest proof of a cold canonical shape (tier 16, the engine's program
        // height, the stub's canonical input height 1) passes on the reserve, which only
        // canonical shapes draw on — a lineage shape at another input height does not.
        let lineage = patched(16, [0, 1, 0, 0], 400);
        assert_eq!(m.precheck(&patched(16, [0, 9, 0, 0], 401), &l, ex).unwrap_err(), MempoolError::StateProofBusy, "non-canonical: the general bucket");
        assert!(m.precheck(&lineage, &l, ex).is_ok(), "the lineage reserve is intact");
        m.state_proof_queued(&lineage, &l, ex);
        let later = Instant::now() + COLD_KEY_BUILD_INTERVAL + std::time::Duration::from_millis(50);
        assert!(m.cold_keys_mut().available(later), "and the general bucket refills on its own");
    }

    /// CON-60 round 3: a proof with a valid header but a wrong engine binding or public digest —
    /// what the verifier refuses before its key — takes no token from either bucket, re-salted
    /// or not.
    #[test]
    fn a_proof_the_verifier_refuses_before_its_key_takes_no_token() {
        use fixtures::{key, make_perps_block, perp_deposit_tx, perp_state_proof_tx};
        let gs = fixtures::perps_genesis(7);
        let mut l = gs.ledger.clone();
        let deposit = perp_deposit_tx(&l, &key(50), 300, 5_000_000);
        let b1 = make_perps_block(&gs.block, &mut l, vec![deposit], &key(1));
        make_perps_block(&b1, &mut l, vec![], &key(1));
        let honest = perp_state_proof_tx(&l, 2, [7; 8], vec![], 0);
        let forged = |byte: usize, salt: u64| {
            let mut tx = honest.clone();
            let Action::PerpStateProof { proof, .. } = &mut tx.action else { unreachable!() };
            proof[37..41].copy_from_slice(&[0, 1, 0, 0]); // the cold canonical shape
            proof[byte] ^= 1;
            proof[29..37].copy_from_slice(&salt.to_le_bytes());
            tx
        };
        let mut m = Mempool::new(100);
        let ex = &StubExecutor;
        // 101..109 is the engine binding (the stub's hc), 69..101 the public digest.
        let builds = randprotocol_core::confidential::stub_perp_key_builds;
        let before = builds();
        for salt in 0..50u64 {
            for byte in [101, 70] {
                let junk = forged(byte, salt);
                assert!(m.precheck(&junk, &l, ex).is_ok());
                m.state_proof_queued(&junk, &l, ex);
                // Round 4: free here means free to verify — the verifier refuses it before its key
                // (the zkVM's own order is pinned by its `a_wrong_digest_state_proof_builds_no_key…`).
                assert!(l.validate(&junk, ex).is_err());
            }
        }
        assert_eq!(builds(), before, "a proof the pool let through without a token built a key");
        let t0 = Instant::now();
        assert!(m.lineage_keys_mut().available(t0) && m.cold_keys_mut().available(t0), "no token taken");
        // The same cold canonical shape unforged passes the pre-key rules: it takes a reserve
        // token, and its verification is the one key build.
        let mut cold = honest.clone();
        let Action::PerpStateProof { proof, .. } = &mut cold.action else { unreachable!() };
        proof[37..41].copy_from_slice(&[0, 1, 0, 0]);
        assert!(m.precheck(&cold, &l, ex).is_ok());
        m.state_proof_queued(&cold, &l, ex);
        let _ = l.validate(&cold, ex);
        assert_eq!(builds(), before + 1);
        assert!(m.cold_keys_mut().available(t0), "the general bucket untouched");
        m.lineage_keys_mut().take(t0);
        assert!(!m.lineage_keys_mut().available(t0), "the reserve paid for it");
    }

    /// CON-60 round 4: the gate's cost is read back only for the same transaction at the same tip.
    /// A cold canonical proof the gate priced on one tip, queued against a tip that refuses its
    /// window (so it would be refused for free), takes no token — the stale `Canonical` is not
    /// reused — and a gate that ran without a following queue leaves nothing a later one reads.
    #[test]
    fn a_state_proofs_cost_is_never_reused_across_tips() {
        use fixtures::{key, make_perps_block, perp_deposit_tx, perp_state_proof_tx};
        let gs = fixtures::perps_genesis(7);
        let mut l = gs.ledger.clone();
        let deposit = perp_deposit_tx(&l, &key(50), 300, 5_000_000);
        let b1 = make_perps_block(&gs.block, &mut l, vec![deposit], &key(1));
        let before = l.clone();
        make_perps_block(&b1, &mut l, vec![], &key(1));
        assert_ne!(before.height(), l.height());
        let mut cold = perp_state_proof_tx(&l, 2, [7; 8], vec![], 0);
        let Action::PerpStateProof { proof, .. } = &mut cold.action else { unreachable!() };
        proof[37..41].copy_from_slice(&[0, 1, 0, 0]); // the cold canonical shape
        let mut m = Mempool::new(100);
        let ex = &StubExecutor;
        let t0 = Instant::now();
        assert!(m.precheck(&cold, &l, ex).is_ok(), "priced Canonical on the tip that closes its window");
        m.state_proof_queued(&cold, &before, ex);
        m.state_proof_queued(&cold, &before, ex);
        assert!(m.lineage_keys_mut().available(t0) && m.lineage_keys_mut().level(t0) >= 2.0, "no token: the other tip refuses it for free");
        // On its own tip the same transaction pays its one token.
        assert!(m.precheck(&cold, &l, ex).is_ok());
        m.state_proof_queued(&cold, &l, ex);
        assert!(m.lineage_keys_mut().level(t0) < 2.0);
    }

    /// An invoke's payout notes are leaves like any other: the pool claims them (through
    /// `Ledger::derived_commitments`), so a second transaction that would create the same note
    /// is a conflict. And the vault is state the pool watches: once another invoke has drained
    /// it, a pooled payer leaves with `VaultShort`.
    #[test]
    fn an_invokes_payout_notes_are_claimed_and_a_drained_vault_prunes_it() {
        use fixtures::{rpl2_invoke_tx, rpl2_payout, rpl2_transition, RPL2_FEE};
        use randprotocol_core::ledger::program_state::{payout_commitment, ProgramStateError, Transition};
        let mut l = rpl2_ledger();
        let proposer = fixtures::key(1).address();
        let fund = rpl2_invoke_tx(&l, 10, RPL2_FEE, (1_000, 0, 0), rpl2_transition());
        l.apply_tx(&fund, &proposer, &StubExecutor).unwrap();
        let pay = |seed, amount, n| {
            rpl2_invoke_tx(&l, seed, RPL2_FEE, (0, 0, 0), Transition { pays: vec![rpl2_payout(0, amount, n)], ..rpl2_transition() })
        };
        let first = pay(20, 600, 1);
        let mut m = Mempool::new(100);
        let cm = payout_commitment(&rpl2_payout(0, 600, 1), first.bundle.as_ref().unwrap().time, &StubExecutor);
        let claims = m.precheck(&first, &l, &StubExecutor).unwrap();
        assert_eq!(claims.commitments.len(), 5, "the bundle's four and the payout");
        assert_eq!(claims.commitments[4], cm);
        m.insert(first.clone(), &l, &StubExecutor).unwrap();
        // The same recipient, amount, blinding and time under another bundle is the same leaf.
        assert_eq!(m.insert(pay(30, 600, 1), &l, &StubExecutor), Err(MempoolError::Conflict(cm)));
        // Another payer of the same vault is held: 600 + 600 is more than it has, so only one
        // of the two can be mined — the trial apply's to decide, like two writers of one cell.
        let second = pay(40, 600, 2);
        m.insert(second.clone(), &l, &StubExecutor).unwrap();
        assert_eq!(m.len(), 2);

        let mut after = l.clone();
        after.apply_tx(&first, &proposer, &StubExecutor).unwrap();
        m.remove(&[first.hash()]);
        let short = TxError::ProgramState(ProgramStateError::VaultShort { asset: 0, have: 400, want: 600 });
        assert_eq!(after.validate(&second, &StubExecutor).unwrap_err(), short);
        assert!(!crate::admission::is_permanent(&short));
        m.prune(&after);
        assert!(m.is_empty(), "the payer the vault can no longer pay left the pool");
        // And a transaction that would re-create a payout note the chain now holds is refused.
        assert_eq!(
            Mempool::new(10).precheck(&pay(50, 600, 1), &after, &StubExecutor).unwrap_err(),
            MempoolError::Invalid(short.clone()),
            "the vault is asked before the leaf"
        );
    }

    /// The pool's floor for an invoke is a call's — the ledger's gas rule over the declared
    /// limit and the call's bytes — plus `cell_fee` for each cell it creates *on this tip*: the
    /// cell term moves when another transaction creates or deletes the cell first, and the pool
    /// re-reads it at selection as it re-prices the gas.
    #[test]
    fn an_invokes_pool_floor_is_a_calls_plus_the_cell_fee_at_this_tip() {
        use fixtures::{rpl2_cell, rpl2_invoke_tx, rpl2_transition, CELL_FEE, RPL2_FEE};
        use randprotocol_core::gas;
        use randprotocol_core::ledger::program_state::Transition;
        let l = rpl2_ledger();
        let proposer = fixtures::key(1).address();
        // A blind write of cell 1 (nothing read, so nothing another writer can make stale).
        let blind = |l: &Ledger, seed, fee, v| {
            rpl2_invoke_tx(l, seed, fee, (0, 0, 0), Transition { writes: vec![rpl2_cell(1, v)], ..rpl2_transition() })
        };
        let probe = blind(&l, 10, RPL2_FEE, 5);
        let Action::Invoke { proof, .. } = &probe.action else { unreachable!() };
        let call = l.gas_call_floor(gas::gas_max(10, 0, 0), gas::call_bytes(proof, None)).expect("the fixture chain has a gas section");
        let m = Mempool::new(100);
        assert_eq!(m.precheck(&probe, &l, &StubExecutor).unwrap().floor, call + CELL_FEE, "it creates cell 1");
        assert_eq!(crate::admission::call_floor(&probe, &l, &StubExecutor, &gas::GasPolicy::DEFAULT), Ok(call + CELL_FEE));
        // One unit under: the ledger's verdict and the pool's, naming the same floor.
        let under = blind(&l, 20, call + CELL_FEE - 1, 5);
        let too_low = TxError::FeeTooLow { min: call + CELL_FEE, fee: call + CELL_FEE - 1 };
        assert_eq!(l.validate(&under, &StubExecutor).unwrap_err(), too_low);
        assert_eq!(m.precheck(&under, &l, &StubExecutor).unwrap_err(), MempoolError::Invalid(too_low));
        // At the floor it is valid, pooled and offered.
        let exact = blind(&l, 30, call + CELL_FEE, 5);
        assert_eq!(l.validate(&exact, &StubExecutor), Ok(()));

        // Cell 1 exists: a blind rewrite creates nothing and pays the call's floor alone.
        let mut created = l.clone();
        created.apply_tx(&blind(&l, 40, RPL2_FEE, 7), &proposer, &StubExecutor).unwrap();
        let rewrite = blind(&created, 50, call, 5);
        let mut m = Mempool::new(100);
        m.insert(rewrite.clone(), &created, &StubExecutor).unwrap();
        assert_eq!(m.candidates(&created, 10), vec![rewrite.clone()]);
        // The cell is deleted (a write of zeros): the pooled rewrite would now create it, its
        // floor has risen by the cell fee, and it is not offered while it cannot pay — but it
        // stays pooled, since the cell may come back.
        let mut deleted = created.clone();
        deleted.apply_tx(&blind(&created, 60, RPL2_FEE, 0), &proposer, &StubExecutor).unwrap();
        // (The ledger's cheap floor answers first — the base and the cell fee, before any proof.)
        assert_eq!(
            deleted.validate(&rewrite, &StubExecutor).unwrap_err(),
            TxError::FeeTooLow { min: gas::BUNDLE_BASE + CELL_FEE, fee: call }
        );
        assert_eq!(m.candidates(&deleted, 10), vec![], "below its floor on this tip");
        m.prune(&deleted);
        assert_eq!(m.len(), 1, "a price is not staleness");
        assert_eq!(m.candidates(&created, 10), vec![rewrite]);
    }

    // ---- Private multisig phase 4: a multisig auth proof waits for the key (spec §3.5) ----------

    /// Issue #217: a hybrid-KEM envelope on a chain with genesis `envelope_bytes`, sized for its
    /// scheme. While a KEM height is scheduled and not reached it is refused as `KemNotAllowed`
    /// — not a size verdict, and not cached, since the height makes the same bytes valid — and
    /// admitted from it.
    #[test]
    fn admission_refuses_a_kem_envelope_before_a_scheduled_kem_height_without_caching_it() {
        use randprotocol_core::pq_policy::PqPolicy;
        let (mut l, tx, s) = hybrid_envelope_tx();
        l.set_pq_policy(PqPolicy::unscheduled().with_kem_activation(Some(l.height() + 5)));
        let refused = MempoolError::Invalid(TxError::KemNotAllowed(s));
        assert_eq!(Mempool::new(10).insert(tx.clone(), &l, &StubExecutor).unwrap_err(), refused);
        assert!(!crate::admission::is_permanent(&TxError::KemNotAllowed(s)));
        let mut cache = crate::admission::RefusedCache::new(8);
        assert_eq!(crate::admission::acceptance_for_pool(&refused, tx.hash(), &mut cache), crate::admission::Acceptance::Ignore);
        assert!(cache.get(&tx.hash()).is_none(), "not cached: the height makes it valid");
        l.set_pq_policy(PqPolicy::unscheduled().with_kem_activation(Some(0)));
        assert!(Mempool::new(10).insert(tx, &l, &StubExecutor).is_ok());
    }

    /// Issue #217, review: with no KEM height for the chain on this build (its
    /// `PQ_KEM_ACTIVATIONS` row unset — `CHAIN_22_PQ_KEM_HEIGHT = None` — or no row) the
    /// same envelope can never be admitted, so it is refused exactly as `main` refuses it — the
    /// size error, a permanent verdict: `Reject` (the peer penalised) and cached.
    #[test]
    fn admission_rejects_and_caches_a_kem_envelope_with_no_kem_height_as_main_did() {
        use randprotocol_core::pq_policy::PqPolicy;
        let (l, tx, _) = hybrid_envelope_tx();
        assert_eq!(l.pq_policy(), PqPolicy::unscheduled());
        assert_eq!(l.pq_policy().kem_activation(), None);
        let w = randprotocol_core::notes::MEMO_ENVELOPE_BYTES;
        let e = TxError::EnvelopeSize { expected: w, got: tx.bundle.as_ref().unwrap().envelopes[0].len() };
        let refused = MempoolError::Invalid(e.clone());
        assert_eq!(Mempool::new(10).insert(tx.clone(), &l, &StubExecutor).unwrap_err(), refused);
        assert!(crate::admission::is_permanent(&e));
        let mut cache = crate::admission::RefusedCache::new(8);
        assert_eq!(crate::admission::acceptance_for_pool(&refused, tx.hash(), &mut cache), crate::admission::Acceptance::Reject);
        assert!(cache.get(&tx.hash()).is_some(), "cached, as on main");
    }

    /// A bundle whose every envelope is a hybrid-KEM one sized for its scheme, on a ledger with
    /// genesis `envelope_bytes` (chain 22's shape).
    fn hybrid_envelope_tx() -> (Ledger, Transaction, randprotocol_core::kem::KemScheme) {
        use randprotocol_core::kem::KemScheme;
        let mut l = ledger();
        let w = randprotocol_core::notes::MEMO_ENVELOPE_BYTES;
        l.set_envelope_bytes(Some(w));
        let s = KemScheme::XWingMlKem1024;
        let kem_ct = s.encode(&vec![9; s.raw_ct_len()]);
        let body = w + s.envelope_overhead() - kem_ct.len() - 120;
        let e = randprotocol_core::notes::Envelope { kem_ct, to_receiver: vec![1; 60], to_sender: vec![2; 60], body: vec![3; body] };
        let mut tx = fixtures::bundle_tx(&l, [nf(1), nf(2)], [cm(1), cm(2)], fixtures::bundle_fee());
        let b = tx.bundle.as_mut().unwrap();
        for slot in b.envelopes.iter_mut() {
            *slot = e.clone();
        }
        (l, StubExecutor::bound(tx), s)
    }

    /// Crypto agility (issue #213): admission refuses a key or signature of a scheme its role
    /// may not use in the next block as the first thing `precheck` decides — before every gate
    /// that decodes a proof and before the verify worker sees the transaction — with the
    /// ledger's own verdict, which `insert` (`Ledger::validate_for_admission`) gives too. Under an
    /// unscheduled policy the scheme is allowed at no height, so the refusal is permanent: a
    /// `Reject`, cached. Under an activated policy the same transaction is not refused for its
    /// scheme.
    #[test]
    fn admission_refuses_a_disallowed_scheme_before_verifying() {
        use randprotocol_core::crypto::{Keypair, SigScheme};
        use randprotocol_core::pq_policy::{Carrier, KeyRole, PqPolicy, PqPolicyError};
        let mut l = ledger();
        let pq = Keypair::from_seed_with(SigScheme::MlDsa65, [0x31; 32]).unwrap();
        let mut tx = fixtures::bundle_tx(&l, [nf(1), nf(2)], [cm(1), cm(2)], fixtures::bundle_fee());
        tx.action = Action::CreateMultisig { salt: [1; 32], signers: vec![pq.public_key().clone()], threshold: 1 };
        let refused = MempoolError::Invalid(TxError::SchemeNotAllowed(PqPolicyError::NotAllowed {
            role: KeyRole::MultisigSigner,
            scheme: SigScheme::MlDsa65,
            carrier: Carrier::Key,
            height: l.height() + 1,
            never: true,
        }));
        assert_eq!(Mempool::new(10).precheck(&tx, &l, &StubExecutor).unwrap_err(), refused);
        assert_eq!(Mempool::new(10).insert(tx.clone(), &l, &StubExecutor).unwrap_err(), refused);
        let mut cache = crate::admission::RefusedCache::new(8);
        assert_eq!(crate::admission::acceptance_for_pool(&refused, tx.hash(), &mut cache), crate::admission::Acceptance::Reject);
        assert!(cache.get(&tx.hash()).is_some(), "a scheme allowed at no height is cached");
        // A faucet mint signed by an ML-DSA-65 key, likewise.
        let mint = fixtures::mint_tx(l.chain_id(), [5; 8], 1, &pq);
        assert!(matches!(
            Mempool::new(10).precheck(&mint, &l, &StubExecutor),
            Err(MempoolError::Invalid(TxError::SchemeNotAllowed(PqPolicyError::NotAllowed { role: KeyRole::Validator, never: true, .. })))
        ));
        // Activated at the next block, the scheme is no longer the refusal (whatever else is).
        l.set_pq_policy(PqPolicy::with_activation(Some(l.height() + 1)));
        let r = Mempool::new(10).precheck(&tx, &l, &StubExecutor);
        assert!(!matches!(r, Err(MempoolError::Invalid(TxError::SchemeNotAllowed(_)))), "{r:?}");
    }

    /// Crypto agility (issue #213), the boundary: admission judges the policy at the height the
    /// transaction would be included at — the tip's next — as block apply will. With the
    /// activation at `tip + 1` a tagged key is admitted at the tip (the scheme is no refusal, in
    /// `precheck` and in `insert`); with it at `tip + 2` it is refused, naming `tip + 1`, and the
    /// refusal is **not** cached (`Ignore`): one block later the same bytes are valid.
    #[test]
    fn admission_judges_the_scheme_policy_at_the_next_blocks_height() {
        use randprotocol_core::crypto::{Keypair, SigScheme};
        use randprotocol_core::pq_policy::{PqPolicy, PqPolicyError};
        let mut l = ledger();
        l.set_height(41);
        let pq = Keypair::from_seed_with(SigScheme::MlDsa65, [0x32; 32]).unwrap();
        let mut tx = fixtures::bundle_tx(&l, [nf(1), nf(2)], [cm(1), cm(2)], fixtures::bundle_fee());
        tx.action = Action::CreateMultisig { salt: [2; 32], signers: vec![pq.public_key().clone()], threshold: 1 };
        let scheme_refusal = |r: &Result<_, MempoolError>| matches!(r, Err(MempoolError::Invalid(TxError::SchemeNotAllowed(_))));

        l.set_pq_policy(PqPolicy::with_activation(Some(42)));
        let p = Mempool::new(10).precheck(&tx, &l, &StubExecutor).map(|_| ());
        assert!(!scheme_refusal(&p), "activation at tip + 1: admitted at the tip ({p:?})");
        let i = Mempool::new(10).insert(tx.clone(), &l, &StubExecutor).map(|_| ());
        assert!(!scheme_refusal(&i), "the full check agrees ({i:?})");
        assert_eq!(
            l.validate(&tx, &StubExecutor).map(|_| ()).unwrap_err(),
            TxError::SchemeNotAllowed(PqPolicyError::NotAllowed {
                role: randprotocol_core::pq_policy::KeyRole::MultisigSigner,
                scheme: SigScheme::MlDsa65,
                carrier: randprotocol_core::pq_policy::Carrier::Key,
                height: 41,
                never: false,
            }),
            "`validate` is the block at the ledger's own height (41, before the activation)"
        );

        l.set_pq_policy(PqPolicy::with_activation(Some(43)));
        let refused = Mempool::new(10).precheck(&tx, &l, &StubExecutor).unwrap_err();
        match &refused {
            MempoolError::Invalid(TxError::SchemeNotAllowed(PqPolicyError::NotAllowed { height, never, .. })) => {
                assert_eq!((*height, *never), (42, false), "judged at tip + 1, allowed later");
            }
            other => panic!("{other:?}"),
        }
        assert!(scheme_refusal(&Mempool::new(10).insert(tx.clone(), &l, &StubExecutor).map(|_| ())));
        let mut cache = crate::admission::RefusedCache::new(8);
        assert_eq!(crate::admission::acceptance_for_pool(&refused, tx.hash(), &mut cache), crate::admission::Acceptance::Ignore);
        assert!(cache.get(&tx.hash()).is_none(), "scheduled but not reached: not cached");
    }

    /// Crypto agility (issue #213) and peer scoring on chain 22: bytes that the builds before the
    /// policy refused with a verdict `admission::is_permanent` caches — a 1 313-byte ML-DSA-44
    /// candidate key in `AdmitValidator` (`Staking::BadCandidateKey`), a 2 421-byte ML-DSA-44
    /// signature in `BeaconCommit` (`Beacon::BadSignature`), a `SetRandPrice` vote
    /// (`Price::BadVote`), a vesting claim (`Vesting::BadSignature`), an aggregate
    /// (`Aggregation::BadSignature`) and equivocation evidence (`Staking::BadEvidenceSignature`)
    /// — are now refused first by the policy, and still earn what they earned there: `Reject`,
    /// cached, the forwarding peer penalised.
    #[test]
    fn scheme_refusals_keep_chain_22s_reject_for_formerly_permanent_cases() {
        use randprotocol_core::crypto::{Keypair, SigScheme};
        use randprotocol_core::ledger::{aggregation::AggregationError, beacon::BeaconError, rand_price::PriceError};
        use randprotocol_core::ledger::{vesting::VestingError, StakingError};
        use randprotocol_core::pq_policy::PqPolicyError;
        let l = ledger();
        let k = Keypair::from_seed_with(SigScheme::MlDsa44, [0x33; 32]).unwrap();
        assert_eq!(k.public_key().as_bytes().len(), 1313);
        let sig = k.sign(b"chain 22");
        assert_eq!(sig.as_bytes().len(), 2421);
        let legacy = Keypair::from_seed([0x34; 32]).unwrap();
        let env = || randprotocol_core::notes::Envelope { kem_ct: vec![1; 8], to_receiver: vec![], to_sender: vec![], body: vec![2; 8] };
        let header = |proposer: &Keypair, signature: randprotocol_core::crypto::Signature| {
            Box::new(randprotocol_core::types::actions::SignedHeader {
                header: randprotocol_core::types::BlockHeader {
                    height: 1,
                    view: 1,
                    parent: Hash::ZERO,
                    proposer: proposer.public_key().clone(),
                    timestamp_ms: 0,
                    tx_root: Hash::ZERO,
                    state_root: Hash::ZERO,
                    justify: randprotocol_core::types::QuorumCertificate { view: 0, block_hash: Hash::ZERO, votes: vec![] },
                },
                signature,
            })
        };
        let tx = |action| Transaction { chain_id: l.chain_id(), bundle: None, action };
        // (the transaction, main's verdict on the same bytes — every one cached there)
        let cases: Vec<(Transaction, TxError)> = vec![
            (
                tx(Action::AdmitValidator { candidate: k.public_key().clone(), signatures: vec![] }),
                StakingError::BadCandidateKey { len: 1313 }.into(),
            ),
            (
                tx(Action::BeaconCommit { validator: k.address(), commitment: [1; 32], nonce: 0, signature: sig.clone() }),
                BeaconError::BadSignature(k.address()).into(),
            ),
            (
                tx(Action::SetRandPrice { price_micros_per_rand: 1, nonce: 1, votes: vec![(legacy.public_key().clone(), sig.clone())] }),
                PriceError::BadVote(legacy.address()).into(),
            ),
            (
                tx(Action::ClaimVested {
                    entry: [0; 32],
                    amount: 1,
                    nonce: 0,
                    to: randprotocol_core::notes::ShieldedAddress { pk: [1; 8], kem_ek: vec![1; 8] },
                    time: 0,
                    r: [0; 8],
                    envelope: env(),
                    signature: sig.clone(),
                }),
                VestingError::BadSignature.into(),
            ),
            (
                tx(Action::Aggregate {
                    covers: vec![],
                    proof: vec![],
                    aggregator: legacy.address(),
                    nonce: 0,
                    time: 0,
                    r: [0; 8],
                    envelope: env(),
                    signature: sig.clone(),
                    payout_total: 0,
                    layout: Default::default(),
                }),
                AggregationError::BadSignature.into(),
            ),
            (
                tx(Action::SlashEquivocation { first: header(&legacy, sig.clone()), second: header(&legacy, sig.clone()) }),
                StakingError::BadEvidenceSignature("first").into(),
            ),
        ];
        for (t, main_verdict) in cases {
            assert!(crate::admission::is_permanent(&main_verdict), "main cached {main_verdict:?}");
            let mut main_cache = crate::admission::RefusedCache::new(8);
            let main = crate::admission::acceptance_for(&Err(main_verdict.clone()), t.hash(), &mut main_cache);
            let refused = Mempool::new(10).precheck(&t, &l, &StubExecutor).map(|_| ()).unwrap_err();
            assert!(
                matches!(&refused, MempoolError::Invalid(TxError::SchemeNotAllowed(PqPolicyError::NotAllowed { never: true, .. }))),
                "{:?}: {refused:?}",
                t.action
            );
            let mut cache = crate::admission::RefusedCache::new(8);
            let now = crate::admission::acceptance_for_pool(&refused, t.hash(), &mut cache);
            assert_eq!((now, main), (crate::admission::Acceptance::Reject, crate::admission::Acceptance::Reject), "{:?}", t.action);
            assert!(cache.get(&t.hash()).is_some(), "cached, as main cached it: {:?}", t.action);
        }
    }

    mod msauth_warming {
        use super::*;
        use randprotocol_core::confidential::{AuthShape, ConfidentialError, ConfidentialExecutor};
        use randprotocol_core::ledger::aggregation::{TreeConfig, TreeDigests};
        use randprotocol_core::notes::BundleDigestInput;
        use randprotocol_core::program::{CallOutcome, ProgramRecord};
        use randprotocol_core::types::{CoveredBundle, DeclaredShape, TX_BINDING_WORDS};
        use randprotocol_core::TxError;

        /// The multisig auth guest the test chain pins (genesis `hc_auth_multisig`).
        const HCM: Word8 = [23; 8];
        /// The auth commitment the bundle and its proof carry.
        const C: Word8 = [0xc0; 8];

        /// The stub — every trait method forwarded, defaulted ones included, so the two never
        /// silently diverge — with its multisig auth key not ready (`ready: false`, the default),
        /// and a count of `auth_header` calls.
        #[derive(Default)]
        struct Cold {
            ready: bool,
            headers: std::sync::atomic::AtomicUsize,
        }

        impl Cold {
            fn warm() -> Self {
                Cold { ready: true, ..Cold::default() }
            }
            fn headers(&self) -> usize {
                self.headers.load(std::sync::atomic::Ordering::SeqCst)
            }
        }

        impl ConfidentialExecutor for Cold {
            fn auth_multisig_key_ready(&self) -> bool {
                self.ready
            }
            fn auth_header(&self, proof: &[u8]) -> Result<(AuthShape, Word8, Option<u64>), ConfidentialError> {
                self.headers.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                StubExecutor.auth_header(proof)
            }
            fn warm_auth_multisig(&self) {
                StubExecutor.warm_auth_multisig()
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
            fn max_callable_program_words(&self, public_segment_words: usize) -> Option<usize> {
                StubExecutor.max_callable_program_words(public_segment_words)
            }
            fn verify_call(&self, program: &ProgramRecord, proof: &[u8]) -> Result<CallOutcome, ConfidentialError> {
                StubExecutor.verify_call(program, proof)
            }
            fn decode_call(&self, program: &ProgramRecord, proof: &[u8]) -> Result<CallOutcome, ConfidentialError> {
                StubExecutor.decode_call(program, proof)
            }
            fn verify_call_hardened(&self, program: &ProgramRecord, proof: &[u8], segment: &[u32]) -> Result<CallOutcome, ConfidentialError> {
                StubExecutor.verify_call_hardened(program, proof, segment)
            }
            fn decode_call_hardened(&self, program: &ProgramRecord, proof: &[u8], segment: &[u32]) -> Result<CallOutcome, ConfidentialError> {
                StubExecutor.decode_call_hardened(program, proof, segment)
            }
            fn verify_invoke(&self, program: &ProgramRecord, proof: &[u8], segment: &[u32]) -> Result<CallOutcome, ConfidentialError> {
                StubExecutor.verify_invoke(program, proof, segment)
            }
            fn decode_invoke(&self, program: &ProgramRecord, proof: &[u8], segment: &[u32]) -> Result<CallOutcome, ConfidentialError> {
                StubExecutor.decode_invoke(program, proof, segment)
            }
            fn verify_perp(&self, engine_hc: &Word8, max_tier: u8, segment: &[u32], proof: &[u8]) -> Result<CallOutcome, ConfidentialError> {
                StubExecutor.verify_perp(engine_hc, max_tier, segment, proof)
            }
            fn decode_perp(&self, engine_hc: &Word8, max_tier: u8, segment: &[u32], proof: &[u8]) -> Result<CallOutcome, ConfidentialError> {
                StubExecutor.decode_perp(engine_hc, max_tier, segment, proof)
            }
            fn warm(&self, program: &ProgramRecord) {
                StubExecutor.warm(program)
            }
            fn warm_hardened(&self, program: &ProgramRecord) {
                StubExecutor.warm_hardened(program)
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
            fn bundle_digest(&self, input: &BundleDigestInput) -> Word8 {
                StubExecutor.bundle_digest(input)
            }
            fn bundle_digest_v3(&self, input: &BundleDigestInput) -> Word8 {
                StubExecutor.bundle_digest_v3(input)
            }
            fn bundle_proof_digest(&self, hc_bundle: &Word8, proof: &[u8]) -> Result<Word8, ConfidentialError> {
                StubExecutor.bundle_proof_digest(hc_bundle, proof)
            }
            fn auth_proof_digest(&self, proof: &[u8]) -> Result<Word8, ConfidentialError> {
                StubExecutor.auth_proof_digest(proof)
            }
            fn verify_auth(&self, hc_auth: &Word8, proof: &[u8], binding: &[u32; TX_BINDING_WORDS]) -> Result<Word8, ConfidentialError> {
                StubExecutor.verify_auth(hc_auth, proof, binding)
            }
            fn bundle_gas_limit(&self, proof: &[u8]) -> Result<Option<u64>, ConfidentialError> {
                StubExecutor.bundle_gas_limit(proof)
            }
            fn auth_gas_limit(&self, proof: &[u8]) -> Result<Option<u64>, ConfidentialError> {
                StubExecutor.auth_gas_limit(proof)
            }
            fn verify_bundle(&self, hc: &Word8, proof: &[u8], binding: &[u32; TX_BINDING_WORDS]) -> Result<(), ConfidentialError> {
                StubExecutor.verify_bundle(hc, proof, binding)
            }
            fn warm_bundle(&self) {
                StubExecutor.warm_bundle()
            }
            fn warm_auth(&self) {
                StubExecutor.warm_auth()
            }
            fn non_canonical_proof(&self, proof: &[u8]) -> Option<String> {
                StubExecutor.non_canonical_proof(proof)
            }
            fn aggregate_program_digest(&self, shape: &DeclaredShape) -> Result<[u64; 4], ConfidentialError> {
                StubExecutor.aggregate_program_digest(shape)
            }
            fn check_aggregate_header(&self, proof: &[u8]) -> Result<(), ConfidentialError> {
                StubExecutor.check_aggregate_header(proof)
            }
            fn verify_aggregate(&self, shape: &DeclaredShape, covered: &[CoveredBundle], proof: &[u8], binding: &[u32; 8]) -> Result<Vec<[u32; 8]>, ConfidentialError> {
                StubExecutor.verify_aggregate(shape, covered, proof, binding)
            }
            fn warm_aggregation(&self, shape: &DeclaredShape, max_covers: u32) {
                StubExecutor.warm_aggregation(shape, max_covers)
            }
            fn aggregate_proof_tier(&self, proof: &[u8]) -> Result<u8, ConfidentialError> {
                StubExecutor.aggregate_proof_tier(proof)
            }
            fn tree_digests(&self, tree: &TreeConfig) -> Result<TreeDigests, ConfidentialError> {
                StubExecutor.tree_digests(tree)
            }
            fn verify_tree(&self, tree: &TreeConfig, covered: &[CoveredBundle], proof: &[u8], binding: &[u32; 8], depth: u32) -> Result<Vec<[u32; 8]>, ConfidentialError> {
                StubExecutor.verify_tree(tree, covered, proof, binding, depth)
            }
            fn warm_tree(&self, tree: &TreeConfig) {
                StubExecutor.warm_tree(tree)
            }
        }

        /// This module's ledger with split authorisation on (genesis `hc_auth`).
        fn v3_ledger_for_pool() -> Ledger {
            let mut l = ledger();
            l.set_hc_auth(Some(fixtures::HCA));
            l
        }

        /// A v3 transfer whose auth proof is a stub multisig proof by [`HCM`], bound.
        fn msig_stub_tx(l: &Ledger) -> Transaction {
            let mut b = fixtures::v3_bundle(l, 40, fixtures::bundle_fee(), (0, 0, 0));
            b.auth_commit = C;
            b.proof = StubExecutor::make_bundle_proof(&l.hc_bundle(), &StubExecutor.bundle_digest_v3(&b.digest_input()), &[0; 8]);
            b.auth_proof = StubExecutor::make_msauth_proof(&HCM, &C, &[0; 8]);
            StubExecutor::bound(Transaction::shielded(l.chain_id(), b, Action::None))
        }

        #[test]
        fn a_multisig_auth_proof_is_deferred_not_refused_until_the_key_is_warm() {
            let mut l = v3_ledger_for_pool();
            l.set_hc_auth_multisig(Some(HCM));
            let tx = msig_stub_tx(&l);
            let pool = Mempool::new(16);
            match pool.precheck(&tx, &l, &Cold::default()) {
                Err(e @ MempoolError::Warming(_)) => assert!(e.is_retryable() && e.to_string().contains("warming"), "{e}"),
                other => panic!("{:?}", other.map(|_| ())),
            }
            assert!(pool.precheck(&tx, &l, &StubExecutor).is_ok(), "warm: admitted to verify");
            assert!(!MempoolError::Invalid(TxError::AuthMismatch).is_retryable());
        }

        /// The deferral is never judged: not forwarded, not cached, no peer penalised.
        #[test]
        fn a_warming_deferral_is_an_ignore_and_never_cached() {
            let mut refused = crate::admission::RefusedCache::new(8);
            let e = MempoolError::Warming(MSAUTH_WARMING);
            assert_eq!(crate::admission::acceptance_for_pool(&e, Hash::digest(b"w"), &mut refused), crate::admission::Acceptance::Ignore);
            assert_eq!(refused.len(), 0);
            assert_eq!(e.to_string(), "the multisig auth key is still warming; retry in a minute");
        }

        /// Controller note: on a chain WITHOUT `hc_auth_multisig` there is no deferral — a
        /// multisig proof there is the ledger's permanent refusal, never a retry loop.
        #[test]
        fn without_hc_auth_multisig_a_multisig_proof_is_never_deferred() {
            let l = v3_ledger_for_pool();
            let tx = msig_stub_tx(&l);
            assert!(Mempool::new(16).precheck(&tx, &l, &Cold::default()).is_ok(), "the pre-screen leaves it to the ledger");
            match l.validate(&tx, &Cold::default()) {
                Err(TxError::InvalidAuthProof(ConfidentialError::InvalidProof(why))) => assert!(why.contains("without hc_auth_multisig"), "{why}"),
                other => panic!("{other:?}"),
            }
            assert!(crate::admission::is_permanent(&l.validate(&tx, &Cold::default()).unwrap_err()));
        }

        /// Readiness first (review IMPORTANT 1): with the key ready, the pre-screen decodes no auth
        /// proof at all — single-key or multisig; only while it is cold does it decode, once.
        #[test]
        fn a_ready_key_costs_the_pre_screen_no_auth_decode() {
            let mut l = v3_ledger_for_pool();
            l.set_hc_auth_multisig(Some(HCM));
            let single = fixtures::v3_tx(&l, 50, fixtures::bundle_fee(), Action::None);
            let msig = msig_stub_tx(&l);
            let warm = Cold::warm();
            for tx in [&single, &msig] {
                assert!(Mempool::new(16).precheck(tx, &l, &warm).is_ok());
            }
            assert_eq!(warm.headers(), 0, "no decode with the key ready");
            let cold = Cold::default();
            assert!(matches!(Mempool::new(16).precheck(&msig, &l, &cold), Err(MempoolError::Warming(_))));
            assert_eq!(cold.headers(), 1, "exactly one decode while cold");
        }

        /// A single-key proof is never deferred, cold key or not.
        #[test]
        fn a_single_key_auth_proof_is_never_deferred() {
            let mut l = v3_ledger_for_pool();
            l.set_hc_auth_multisig(Some(HCM));
            let tx = fixtures::v3_tx(&l, 50, fixtures::bundle_fee(), Action::None);
            assert!(Mempool::new(16).precheck(&tx, &l, &Cold::default()).is_ok());
        }
    }
}
