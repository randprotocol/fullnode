//! Persistent chain storage: one RocksDB with column families.
//!
//! Every commit is a single atomic, fsynced `WriteBatch` covering blocks,
//! certificates, indexes, transaction locations, the notes and nullifiers the
//! block created, its end-of-block anchor, the proposer's validator entry, the
//! commitment-tree frontier, the bridge rows the block's transactions produced,
//! and the head.

use rocksdb::{ColumnFamilyDescriptor, IteratorMode, Options, WriteBatch, WriteOptions, DB};
use randprotocol_core::bridge::{BridgeBurnRecord, BridgeFees, BridgeMeta, BridgeRotationMeta, BridgeState, BridgeMetaV2, BurnFeeSplit};
use randprotocol_core::confidential::ConfidentialExecutor;
use randprotocol_core::consensus::{CommittedBlock, EpochSets, SafetyState};
use randprotocol_core::genesis::GenesisState;
use randprotocol_core::ledger::nullifier_mmr::NullifierMmr;
use randprotocol_core::ledger::tokens::TokenRegistry;
use randprotocol_core::ledger::{Supply, ValidatorEntry};
use randprotocol_core::notes::{word8_from_bytes, word8_to_bytes, CommitmentTree, Envelope, FullTree, Word8, DEPTH};
use randprotocol_core::{
    Action, Address, Block, CallReceipt, Hash, Ledger, ProgramId, ProgramRecord, QuorumCertificate, Transaction,
    ValidatorSet,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const CF_BLOCKS: &str = "blocks";
const CF_QCS: &str = "qcs";
const CF_BLOCK_INDEX: &str = "block_index";
const CF_TXS: &str = "txs";
/// Sealing marks (block aggregation, spec §6.1), three key shapes: `b't' + bundle_hash` ->
/// `bincode((aggregate_tx_hash, sealed_at_height))` per covered bundle; `b'b' + block_hash` ->
/// `bincode(bool)` once every bundle in the block has one; `b'p' + proof_hash` ->
/// `bincode(tx_hash)`, the proof-hash index the sealed form is served by (a marker-form
/// transaction's hash is not its raw hash, so the record cannot be found without it); and
/// `b'a' + aggregate_hash` -> `bincode((subsidy, proving_shares, n))`, the payment facts of a
/// committed aggregate (spec §5.4), written with its block so `rand_getAggregate` can report
/// them without a historical ledger; and `b'h' + sealed_at (8 BE) + bundle_hash` -> empty, the
/// pruning pass's height index (INTERFACE-9): one row per `t` mark whose bundle the pass has not
/// yet pruned, in the order the marks come due, deleted as the pass handles it. All derived
/// state, never consensus.
const CF_SEALS: &str = "seals";
/// Set once `CF_SEALS`'s `h` rows have been built from its `t` rows (INTERFACE-9): a store sealed
/// by an older build carries marks without the index, and `Storage::open` indexes them once.
const META_SEAL_HEIGHTS_BUILT: &str = "seal_heights_built";
/// Sealed bundles one `prune_sealed` pass rewrites at most (INTERFACE-9). A pass runs every 16
/// blocks and at most one aggregate commits a block, so the steady state is 16 × `max_covers`
/// bundles a pass; the cap only bites on a backlog — pruning turned on late, or the first pass
/// over a store whose index was just backfilled — which then drains over a few passes instead
/// of one long one. Each rewrite reads one raw record (~1.3 MB) and its block row (≤ 4 MiB).
pub const PRUNE_SEALED_PASS_MAX: u64 = 64;
const CF_META: &str = "meta";
const CF_PROGRAMS: &str = "programs";
const CF_RECEIPTS: &str = "receipts";
/// Program id (32 bytes) -> `bincode(Vec<u32>)`: the public input a program was deployed with
/// (the call limits, spec §5), for provers to fetch. Only programs deployed with a non-empty one
/// have a row; the record in `programs` carries just its digest, so it stays small.
const CF_PROGRAM_PUBLIC: &str = "program_public";
/// Receipts by program: `program (32) || height (8 BE) || index (4 BE)` -> the transaction hash.
/// Serves `rand_getReceipts`; built from `receipts` on first open (`META_RECEIPTS_INDEX_BUILT`).
const CF_RECEIPTS_BY_PROGRAM: &str = "receipts_by_program";
const META_RECEIPTS_INDEX_BUILT: &str = "receipts_by_program_built";
/// Leaf index (big-endian u64, so the family iterates in tree order) -> `bincode(NoteRow)`.
/// Dense from zero: `notes_count` is the last key plus one, and a wallet pages it to scan.
const CF_NOTES: &str = "notes";
/// Nullifier (32 bytes) -> the height of the block that spent it (big-endian u64).
const CF_NULLIFIERS: &str = "nullifiers";
/// Block height (big-endian u64) -> the commitment-tree root at the end of that block.
const CF_ANCHORS: &str = "anchors";
/// Validator address (32 bytes) -> `bincode(ValidatorEntry)`.
const CF_VALIDATORS: &str = "validators";
/// Epoch (big-endian u64) -> `bincode(ValidatorSet)`: the set that epoch's blocks are proposed,
/// voted and certified by (spec §8). Epoch 0 is written by `init_genesis`; every later epoch is
/// written when its first block commits, in the same batch as that block.
///
/// Without this family a node that restarts past an epoch boundary cannot verify the QCs of the
/// epoch it is in: the register the set was derived from has moved on, and the blocks it would
/// re-derive from are no longer in the speculative tree.
const CF_EPOCH_SETS: &str = "epoch_sets";

/// Consumed attestation digest (32 bytes) -> empty. A key set: the bridge's `spent`.
const CF_BRIDGE_SPENT: &str = "bridge_spent";
/// Burn sequence (big-endian u64) -> `bincode(BridgeBurnRecord)`: the outbound messages
/// guardians read back, oldest first.
const CF_BRIDGE_BURNS: &str = "bridge_burns";
/// RPL-3: block height (big-endian u64) -> `bincode(Vec<u32>)`: the perp input words the ledger
/// closed that block with (`Perps::take_block_words`), whose digest `D_height` the next state
/// proof covers — what `rand_getPerpInputs` serves a prover. Written in the block's own commit
/// batch; the rows at or under the proved height go in the batch that commits the proof. Empty
/// on every chain without a `perps` section.
const CF_PERP_INPUTS: &str = "perp_inputs";
/// Multisig accounts (audit v10, MSA-4): one row per account, keyed by its 32-byte id, the
/// bincode `Account`; the register's totals are the `meta` row [`META_MULTISIG_TOTALS`]. A
/// commit writes the rows whose leaf changed (`stage_multisig`), not the register — 20 000
/// accounts were one 265 MB blob per commit before. Empty on every chain without a `multisig`
/// section. Created at first open on an existing store (`create_missing_column_families`); a
/// store's pre-v10 one-blob register ([`META_MULTISIG`]) is split into rows at that open.
const CF_MULTISIG_ACCOUNTS: &str = "multisig_accounts";
const ALL_CFS: [&str; 19] = [
    CF_BLOCKS,
    CF_QCS,
    CF_BLOCK_INDEX,
    CF_TXS,
    CF_SEALS,
    CF_META,
    CF_PROGRAMS,
    CF_PROGRAM_PUBLIC,
    CF_RECEIPTS,
    CF_RECEIPTS_BY_PROGRAM,
    CF_NOTES,
    CF_NULLIFIERS,
    CF_ANCHORS,
    CF_VALIDATORS,
    CF_EPOCH_SETS,
    CF_BRIDGE_SPENT,
    CF_BRIDGE_BURNS,
    CF_PERP_INPUTS,
    CF_MULTISIG_ACCOUNTS,
];
/// The bridge families, which (unlike notes and anchors) have no per-height key and so are
/// rewritten wholesale wherever the state is installed rather than appended to.
const BRIDGE_CFS: [&str; 2] = [CF_BRIDGE_SPENT, CF_BRIDGE_BURNS];

/// One stored transaction record (`CF_TXS`'s value, block aggregation's R3): the location and
/// the transaction itself, in one of two forms. `Raw` is every record at commit. `Pruned` is
/// the form a sealed bundle takes once the pruning pass (spec §6.2) has dropped its raw proof
/// bytes — the transaction with `bundle.proof` replaced by [`PRUNED_PROOF_MARKER`] plus the
/// proof's hash, the proof's hash again on its own, the `pv::NUM` (35) public values, and the declared
/// shape, which is everything admission (§4 step 6) and the replay ever read of it afterwards.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum TxRecord {
    Raw {
        height: u64,
        index: u32,
        tx: Transaction,
    },
    Pruned {
        height: u64,
        index: u32,
        /// The raw transaction's hash — what the sealed form's side table and every `covers`
        /// list names. Equal to the marker form's own `hash()` (the proof enters by digest),
        /// kept explicit so the record and the side table attest it rather than recompute it.
        tx_hash: Hash,
        tx: Transaction,
        proof_hash: Hash,
        /// The proof's `pv::NUM` (35) public values, in `pv` order — a `Vec` because serde's built-in array
        /// impls stop at 32; always exactly 34 (the pruning pass writes it, the readers assert it).
        public_values: Vec<u64>,
        shape: randprotocol_core::types::DeclaredShape,
    },
}

impl TxRecord {
    /// The block and the index inside it the record belongs to, either form.
    pub fn location(&self) -> (u64, u32) {
        match self {
            TxRecord::Raw { height, index, .. } | TxRecord::Pruned { height, index, .. } => (*height, *index),
        }
    }

    /// The transaction, either form — a `Pruned` one's bundle proof is the marker form.
    pub fn transaction(&self) -> &Transaction {
        match self {
            TxRecord::Raw { tx, .. } | TxRecord::Pruned { tx, .. } => tx,
        }
    }
}

/// What a pruned bundle's `proof` field carries (spec §6.2, the 2026-09-13 form): this marker
/// then the proof's 32-byte hash. Never a decodable proof, so a pruned record can never be
/// mistaken for a raw one — and 46 bytes stands in for ~1.3 MB.
pub const PRUNED_PROOF_MARKER: &[u8] = b"rand-pruned\0";

const META_HEAD_HEIGHT: &str = "head_height";
const META_GENESIS_HASH: &str = "genesis_hash";
const META_CHAIN_ID: &str = "chain_id";
const META_SAFETY: &str = "safety";
/// The safety halt (audit v6, CON-5): written when the replica reports conflicting finality
/// (`Action::SafetyViolation`), before the node stops. While it is there the node refuses to
/// start — under `Restart=always` it otherwise came straight back, passed `verify_chain` and
/// served as if nothing had happened, with nothing written down. JSON ([`SafetyHalt`]); cleared
/// only by `rand-node safety clear-halt`, an operator's explicit act.
const META_SAFETY_HALT: &str = "safety_halt";
/// v0.5.4's locked block (audit v4, CON-4): the block the persisted `locked_qc` certified,
/// written beside the safety state by that build. Never written by this one — `resume_consensus`
/// reads it once, folds it into [`META_PENDING_BLOCKS`], and retires the key.
const META_LOCKED_BLOCK: &str = "locked_block";
/// The certified blocks above the committed head (audit v5, CON-4): one bincode `Vec<Block>`,
/// the last `Action::PersistPending`, replaced whole on every write and deleted when empty.
/// Supersedes `META_LOCKED_BLOCK`: the locked block is always in the certified chain.
const META_PENDING_BLOCKS: &str = "pending_blocks";
/// Set once the `CF_QCS` rows strictly between genesis and the head have been deleted (audit
/// v5, OPS-4): a database written by v0.5.4 holds one per height, and `open` prunes them once.
const META_QCS_PRUNED: &str = "qcs_pruned";
/// `bincode(CommitmentTree)`: the depth-32 frontier, the only form of the note tree consensus
/// state keeps. The leaves themselves live in `notes` and rebuild a `FullTree` for witnesses.
const META_TREE: &str = "tree";
/// `bincode(NullifierMmr)`: the incremental nullifier root's peaks and count (spec 2026-10-05
/// §4.4), written with every commit beside the frontier. Insertion order is not in
/// `nullifiers` (keyed by value), so this row is the only copy; a flag-on chain without it
/// cannot start.
const META_NULLIFIER_MMR: &str = "nullifier_mmr";
/// The genesis `hc_bundle` (32 bytes): the bundle guest commitment every bundle proof on this
/// chain is verified against.
const META_HC_BUNDLE: &str = "hc_bundle";
/// `bincode(Supply)`: the public supply counters as of the head (`ledger::supply`). Derived
/// state, not covered by any state root, which is why it lives in `meta` beside the frontier
/// rather than in a family of its own — and why `verify_chain` recomputes it from a full replay
/// instead of trusting it.
const META_SUPPLY: &str = "supply";
/// `bincode(BTreeMap<Hash, (u64, Address, u64)>)`: the proving-share bucket as of the head
/// (`ledger::unsealed_fees`). `META_SUPPLY`'s twin in every respect — derived state, no root
/// covers it, `verify_chain` replays it — persisted because the payout an aggregate must pay
/// is computed from it: a restarted node that lost it would disagree with its peers about the
/// very next aggregate's state root.
const META_UNSEALED_FEES: &str = "unsealed_fees";
/// `bincode((u64, u64))`: the faucet's `(epoch, minted_in_epoch)` as of the head (audit v4,
/// STAKE-2 rule 2, `Ledger::faucet_epoch_counters`). `META_SUPPLY`'s twin in where it is written
/// — the same three sites — and `META_AGGREGATORS`'s in kind: on a chain with a `staking`
/// section it is hashed into the state root, so a restarted node that lost it would fork at its
/// next mint. Absent on a database written before the key existed and on every chain without
/// the section, where it reads `(0, 0)` — which is what the ledger holds there too.
const META_FAUCET_EPOCH: &str = "faucet_epoch";
/// `bincode(Vec<QueuedStake>)`: the bond queue as of the head (the v4 re-review's admission and
/// delay rules, `Ledger::bond_queue`). `META_FAUCET_EPOCH`'s twin in every respect: written at
/// the same three sites, hashed into the state root under a `staking` section, audited by
/// replay, and absent — read as empty — on a database written before the key existed and on
/// every chain without the section, where the ledger's queue is empty too.
const META_BOND_QUEUE: &str = "bond_queue";
/// `bincode(BTreeSet<Address>)`: the admitted set as of the head (audit v6, STAKE-2,
/// `Ledger::admitted`) — the keys the validator set has voted in that have not registered yet.
/// Consensus state under `staking.admission_by_vote`: hashed into the state root
/// (`rand-state-admitted-1`) and inside `Ledger`'s equality, so a restarted node that lost it
/// would refuse a registration its peers apply. Written at the bond queue's three sites, but
/// only when the set is non-empty and deleted otherwise (the `put_vesting` rule) — it is empty
/// on every chain without the flag, so chain 18's database never gains the key; absent reads
/// as empty. Restored by `load_ledger`, audited by replay.
const META_ADMITTED: &str = "admitted";
/// `bincode(BTreeMap<Address, u64>)`: the jail as of the head (audit v6, STAKE-1,
/// `Ledger::jailed`) — per slashed key, the first epoch it may be in a set again. Consensus
/// state under `staking.slashing` (the `rand-state-slashing-1` wrapper, inside `Ledger`'s
/// equality): a restarted node that lost it would seat a jailed key its peers keep out.
/// `META_ADMITTED`'s twin in every respect: the same three sites, written only while non-empty,
/// absent reads as empty, restored by `load_ledger`, audited by replay.
const META_JAILED: &str = "jailed";
/// `bincode(BTreeMap<Address, u64>)`: what each faucet minter has minted in the epoch
/// `META_FAUCET_EPOCH` names (the hardening fork, monorepo #94, `Ledger::faucet_minted_by`).
/// Consensus state from the fork's height (the `rand-state-faucet-minters-1` wrapper, inside
/// `Ledger`'s equality): a restarted node that lost it would let a minter past its share and
/// compute another root. `META_JAILED`'s twin in every respect: the same three sites, written
/// only while non-empty, absent reads as empty — which is every database before the fork —
/// restored by `load_ledger`, audited by replay.
const META_FAUCET_MINTERS: &str = "faucet_minters";
/// `bincode(BTreeMap<Address, u64>)`: the stake ceilings the validator set has voted (the second
/// hardening fork, v0.8.11, monorepo #94, `Ledger::stake_ceilings`). Consensus state from the fork's
/// height (the `rand-state-stake-ceilings-1` wrapper, inside `Ledger`'s equality):
/// `META_FAUCET_MINTERS`' twin in every respect — the same sites, written only while non-empty,
/// absent reads as empty (every database before the first `AdmitStake`), restored by
/// `load_ledger`, audited by replay.
const META_STAKE_CEILINGS: &str = "stake_ceilings";
/// `bincode(u64)`: Σ of the registration fees burned under `tokens.burn_registration_fee` as of
/// the head (audit v5, TOK-2, `Ledger::registration_fees_burned`). `META_SUPPLY`'s twin in every
/// respect — derived, outside the root and `Ledger`'s equality, written at the same three sites,
/// replayed by `verify_chain` — and kept beside it rather than inside, so chain 14's supply blob
/// keeps its layout. Absent on a database written before the key existed and on every chain
/// without the gate, where it reads 0 — which is what the ledger holds there too. The supply
/// audit subtracts it on the right of its identity: the fee left the pool into no register
/// entry.
const META_REGISTRATION_FEES_BURNED: &str = "registration_fees_burned";
/// `bincode(u64)`: Σ of the bundle bases burned under the genesis `fees.burn_base` (the whole
/// floors under `fees.burn_floor`) as of the head (`Ledger::base_fees_burned`, `docs/fees.md`
/// §1.3). `META_REGISTRATION_FEES_BURNED`'s twin in every respect — derived, outside the root and
/// `Ledger`'s equality, written at the same three sites, replayed by `verify_chain`, on the right
/// of the supply identity — and absent on a database written before the key existed, where it reads
/// 0: what the ledger holds on every chain without the flag.
const META_BASE_FEES_BURNED: &str = "base_fees_burned";
/// `bincode(GasPrices)`: the live gas prices as of the head (Phase 2, spec §7.1,
/// `Ledger::gas_prices`). Consensus state under `gas.dynamic` — in the state root under
/// `rand-state-7` and `Ledger`'s equality — written at the same sites as
/// `META_REGISTRATION_FEES_BURNED` (genesis init, every commit, the repair) but only when the
/// ledger has a `gas` section, restored by
/// `load_ledger` and replayed by `verify_chain`. Absent on a database written before the key
/// existed: `load_ledger` then leaves the ledger's prices unset, which reads as the genesis
/// section's own prices once `reload_ledger` sets the section — so a chain-16/17 datadir opens.
const META_GAS_PRICES: &str = "gas_prices";
/// JSON of the vesting register (genesis vesting, `ledger::vesting::VestingRegister`) as of the
/// head: every entry's claimed, revoked, bonded and nonce state and the released counter.
/// Consensus state — hashed into the state root under `rand-state-6`, inside `Ledger`'s equality
/// — written at the same three sites as the bond queue, replay-audited, and JSON (every field
/// `#[serde(default)]`) so a field appended later reads as its default rather than breaking a
/// positional blob. Absent on every chain without a `vesting` section.
const META_VESTING: &str = "vesting";
/// `bincode(ProgramState)`: every program's cells and vault balances as of the head, with the
/// two RAND audit counters (RPL-2, `ledger::program_state::ProgramState`). Consensus state —
/// hashed into the state root under `rand-state-8`, inside `Ledger`'s equality — written at the
/// same three sites as the vesting register and replay-audited. Bincode rather than JSON, unlike
/// the register: its maps are keyed by tuples, which JSON cannot hold as object keys. Absent on
/// every chain without a `program_state` section.
const META_PROGRAM_STATE: &str = "program_state";
/// `bincode(Perps)`: the perps state as of the head (RPL-3, `ledger::perps::Perps`) — trading
/// accounts, the oracle, the proved engine root and the digests no proof has covered yet, with
/// the two RAND audit counters. `META_PROGRAM_STATE`'s twin in every respect: consensus state
/// (hashed into the state root under `rand-state-9`), written at the same three sites,
/// replay-audited, bincode (the transient per-block fields are `#[serde(skip)]`). Absent on
/// every chain without a `perps` section.
const META_PERPS: &str = "perps";
/// One recorded perps digest per row, in `CF_META` under this prefix and the height big-endian:
/// a commit writes the new heights, not the whole log. A `META_PERPS` row from before v0.8.4 holds
/// them inline; the first commit moves them here in the same batch.
const META_PERP_DIGEST_PREFIX: &[u8] = b"perp-digest/";
/// Issue #168: one closed block's facts per row (`bincode(BlockFacts)`), in `CF_META` under this
/// prefix and the height big-endian — the reference-block ring (`Ledger::block_facts`), the
/// anchors' twin: written at a commit for the heights it covers, rewritten wholesale by
/// `truncate_to`, read back by `restore_reference_block_window`. Rows below the ring's oldest
/// entry are deleted at each commit. No row exists on a chain without genesis
/// `program_state.reference_block_window`, so such a store is byte for byte what it was.
const META_BLOCK_FACTS_PREFIX: &[u8] = b"block-facts/";
/// CON-60: `bincode(Vec<ProofShape>)`, the state-proof shapes this node has seen verify or
/// commit, most recent last — what the startup warm builds and pins. A node cache, never
/// consensus; a build that does not know the key ignores it.
const META_PERP_SHAPES: &str = "perp-proof-shapes";
/// CON-60: how many shapes [`META_PERP_SHAPES`] keeps.
pub const PERP_SHAPES_KEPT: usize = 32;
/// `bincode(MultisigRegister)`: every multisig account (signers, threshold, nonce, vault) as of
/// the head, with the genesis `create_fee` and the four RAND audit counters
/// (`ledger::multisig::MultisigRegister`). Consensus state — hashed into the state root under
/// `rand-state-multisig-1`, inside `Ledger`'s equality — written at the same three sites as
/// program state and replay-audited. Bincode like program state: its accounts are keyed by
/// 32-byte ids. Absent on every chain without a `multisig` section.
/// The pre-audit-v10 multisig register: the whole `MultisigRegister` as one bincode blob. Read
/// once at open and split into [`META_MULTISIG_TOTALS`] plus one [`CF_MULTISIG_ACCOUNTS`] row
/// per account (`migrate_multisig_blob`); never written again.
const META_MULTISIG: &str = "multisig";
/// The multisig register without its accounts (`RegisterTotals`, MSA-4), beside the rows.
const META_MULTISIG_TOTALS: &str = "multisig_totals";
/// `bincode(RandPrice)`: the validator set's voted RAND/USD price as of the head (genesis
/// `fees.usd_subsidy`, `ledger::rand_price::RandPrice`) — the genesis price at height 0 / nonce 0,
/// or the last `SetRandPrice`. Consensus state under the section — hashed into the state root
/// under `rand-state-price-1`, inside `Ledger`'s equality — written at the same three sites as
/// the multisig register, restored by `load_ledger` and replay-audited (named in the self-check
/// like the burned bases). Present only while the ledger holds a price: absent on every chain
/// without the section and on one whose genesis gives no initial price before its first update.
const META_RAND_PRICE: &str = "rand_price";
/// `bincode(BeaconState)`: the randomness beacon as of the head (genesis `beacon`,
/// `ledger::beacon::BeaconState`) — the chain's value and every validator's commitment. Consensus
/// state under the section — hashed into the state root under `rand-state-beacon-1`, inside
/// `Ledger`'s equality — written with genesis, at every commit and by `truncate_to`, read back
/// by [`Storage::restore_beacon`] (which `reload_ledger` and the replay audit both call) and
/// named in the self-check. **Only under the section**: on a chain without it — chain 21 — the
/// row is never written, never deleted and never read.
const META_BEACON: &str = "beacon";
/// `bincode(BTreeMap<Address, AggregatorEntry>)`: the aggregator register as of the head.
/// `META_SUPPLY`'s twin in kind — derived, replay-audited — but unlike the bucket this one is
/// hashed into the state root, so a restarted node that lost it would fork at the next block.
const META_AGGREGATORS: &str = "aggregators";
/// `bincode(BTreeMap<Address, u64>)`: the withdrawn aggregators' nonce floors (the interface
/// review's IFACE-6), `META_AGGREGATORS`'s companion — in the state root once non-empty, so
/// restored by `load_ledger` like the register. A key of its own rather than a wider register
/// blob, so every store written before it (all of them hold an empty register) decodes as it
/// did; absent means empty, and it is written only on a chain with an `aggregation` section.
const META_RETIRED_AGGREGATOR_NONCES: &str = "retired_aggregator_nonces";
/// `bincode(Option<AggregationConfig>)`: the genesis section itself. The register and the
/// bucket are persisted derived state, but the config is genesis truth — `load_ledger` restores
/// it from here so every reader of the store (RPC included, which has no genesis file to hand)
/// sees the same gate the node sees.
const META_AGGREGATION: &str = "aggregation";
/// JSON of the genesis `fees` section (`ledger::fees::FeesConfig`), the default (every rule off)
/// on a chain without one. Genesis truth like `META_AGGREGATION`, written once at genesis and
/// restored by `load_ledger` so every reader of the store sees the gate the node sees
/// (`node::reload_ledger` sets it from the genesis file again, the authority). JSON, as
/// `META_VESTING` is, and not the plan's bincode: the struct's `skip_serializing_if` fields make a
/// bincode blob undecodable, and JSON reads an absent flag as its default. Absent on a database
/// written before the key existed, which reads as the default — so such a database opens
/// unchanged.
const META_FEES: &str = "fees";
/// `bincode(BridgeMeta)`: the whole-state half of the bridge — emitter, source emitters,
/// guardian sets, the asset registry with its indices and `next_index`, and the burn sequence.
/// Its presence is what makes a chain "bridged" on disk; the two collections it leaves out live
/// in [`CF_BRIDGE_SPENT`] and [`CF_BRIDGE_BURNS`].
const META_BRIDGE_STATE: &str = "bridge_state";
/// Bridge rules v2 (audit v4): the v2 half of the bridge blob — `BridgeMetaV2`, the rotation
/// nonce and the rules — written only on a chain whose genesis carries `bridge.rules_v2`, so a
/// chain-14 database never gains a key and its v1 blob keeps its strict decode.
const META_BRIDGE_STATE_V2: &str = "bridge_state_v2";
/// C15-1: `bincode(BTreeMap<u16, u64>)`, the genesis `bridge.min_inbound_sequence` — written only
/// on a chain whose genesis carries one, so chain 15's (and every earlier chain's) database never
/// gains a key. Genesis truth like `META_AGGREGATION`, restored by `load_bridge` so a restarted
/// node refuses what it refused before.
const META_BRIDGE_REPLAY_FLOOR: &str = "bridge_replay_floor";
/// Audit v6, BRG-14: `bincode(BridgeRotationMeta)` — the genesis `bridge.rotation` rules and
/// the pending rotations — written only on a chain whose genesis has the group (never on chain
/// 18, whose key set and blobs stay what they are), deleted otherwise.
const META_BRIDGE_ROTATION: &str = "bridge_rotation";
/// v0.6.8: the genesis `bridge.fees` group (`BridgeFees`, bincode, strictly decoded) — written
/// only on a chain whose genesis carries it, so chains 14 to 19 keep the key set they have.
const META_BRIDGE_FEES: &str = "bridge_fees";
/// `bincode(Option<TokenRegistry>)`: the RPL token registry as of the head, whole — `by_index`,
/// `index_of`, `next_index` and `registration_fee` all together, the same shape `Ledger::tokens`
/// holds and `TokenRegistry::root` hashes into the state root. `META_AGGREGATORS`'s twin, not
/// `META_AGGREGATION`'s: unlike the aggregation *config*, a genesis `tokens` section has no
/// separate immutable half — the whole registry is state, and `load_ledger` restores it from
/// here so a restarted node does not fork at its own first block. Under `tokens.incremental_root`
/// (audit v6 TOK-1) this key is deleted and the registry lives in [`META_TOKENS_HEADER`] and the
/// [`TOKEN_ROW_PREFIX`] rows instead.
const META_TOKENS: &str = "tokens";
/// Audit v4: the registry's v0.5.4 half (`RegistryExt` — TOK-1's cap and bridge rules v2's
/// windows), beside — never inside — `META_TOKENS`'s v1 layout; written only when it is not the
/// default, so chain 14's registry blob and key set are what they were.
const META_TOKENS_V2: &str = "tokens_v2";
/// Audit v6 (TOK-1, issue #86): under `tokens.incremental_root` the registry is stored as its
/// small header here — `registration_fee`, `next_index`, `mint_cap_per_day`, JSON so a field can
/// be appended — and one row per token under [`TOKEN_ROW_PREFIX`], and [`META_TOKENS`] is
/// deleted: a commit rewrites only the rows of the tokens its blocks changed, not the whole
/// registry. The key's presence is what tells [`Storage::tokens`] which layout a store holds; a
/// chain without the field never writes it and keeps the v1 blob exactly as before.
const META_TOKENS_HEADER: &str = "tokens_header";
/// One token's row (`bincode(TokenInfo)` — the bytes its `rand-token-leaf-2` leaf hashes, so a
/// row and its leaf cannot disagree) under `token/` ‖ the index, big-endian, in `CF_META`. A key
/// prefix rather than a column family on purpose: a family added to a store cannot be opened by
/// the build before it (the v0.3 `receipts_by_program` trap), and this build rolls onto chains
/// that will never write a row.
const TOKEN_ROW_PREFIX: &[u8] = b"token/";

/// The history-retention floor (history pruning spec §1): the lowest height, other than genesis,
/// whose block this store still holds. Absent on a store that never pruned — an archive.
const META_PRUNE_FLOOR: &str = "prune_floor";
/// The validators' peer bindings this node has verified (audit v6, NET-1): validator address →
/// the libp2p identity it signed for, as JSON ([`PeerBindingRow`]). A cache, not state: nothing
/// in consensus reads it, a lost or corrupt row costs only the wait for the next announcement,
/// so it is written without an fsync and read back leniently.
const META_PEER_BINDINGS: &str = "peer_bindings";
/// The source addresses this node learned for the validators' peers (audit v12, NET-601): peer id
/// (base58) → [`ReservedSourceRow`]s, as JSON. A cache like [`META_PEER_BINDINGS`], beside it and
/// under its own key so a build that predates it neither reads nor clobbers it.
const META_RESERVED_SOURCES: &str = "reserved_sources";
/// The startup checkpoint (startup-checkpoint spec §3): the head this build last verified the
/// store through, and the build. Local state, outside consensus; `commit` carries it forward,
/// `truncate_to` clears it.
const META_VERIFIED_HEAD: &str = "verified_head";

/// One persisted peer binding (audit v6, NET-1): the peer id in its base58 text form, and the
/// signer's `issued_ms` of the binding it came from, so a restart still ignores anything older.
/// The signature is not kept: the row is this node's own record of a check it made.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PeerBindingRow {
    pub peer: String,
    pub issued_ms: u64,
}

/// One persisted reserved source (audit v12, NET-601): the host in `network::edge::Source`'s text
/// form, how it was learned (`observed` or `advertised`), and the wall-clock time, in unix ms, it
/// was last seen — so the next start carries its age and the 24 h expiry runs on across the stop.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReservedSourceRow {
    pub source: String,
    pub kind: String,
    pub seen_ms: u64,
}

/// Blocks one `prune_history` pass deletes at most, so enabling the flag on a node holding days
/// of history drains it over minutes of passes rather than one long stall. ~30–40 MB of block
/// reads per pass on chain 14; a node holding four days of history drains in a few hours of
/// passes.
pub const PRUNE_PASS_MAX: u64 = 512;

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("rocksdb: {0}")]
    Rocks(#[from] rocksdb::Error),
    #[error("encoding: {0}")]
    Bincode(#[from] bincode::Error),
    #[error("storage not initialized with genesis")]
    NotInitialized,
    #[error("already initialized with a different genesis {existing}")]
    AlreadyInitialized { existing: Hash },
    #[error("corrupt storage: {0}")]
    Corrupt(String),
}

pub type Result<T> = std::result::Result<T, StorageError>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    pub height: u64,
    pub hash: Hash,
}

/// One leaf of the commitment tree as it is served to wallets: the commitment, the envelope
/// sealed against it, and the height of the block that appended it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NoteRow {
    pub cm: Word8,
    pub envelope: Envelope,
    pub height: u64,
}

/// The startup checkpoint row (startup-checkpoint spec §3): `build_sha` verified this store's
/// history through `height` — a replay on an archive, the structural walk on a pruned store —
/// or committed every block above its own verification itself.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VerifiedHead {
    pub height: u64,
    pub block_hash: Hash,
    /// The head header's `state_root`, copied, not recomputed.
    pub state_root: Hash,
    pub build_sha: String,
}

/// A build may write or honour the checkpoint only under a clean commit sha: `-dirty` and
/// `unknown` do not change when the code does (spec §3.1).
pub fn trusted_build(sha: &str) -> Option<&str> {
    (sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))).then_some(sha)
}

/// This binary's checkpoint identity, if it has one.
pub fn this_build_checkpoint() -> Option<&'static str> {
    trusted_build(env!("RAND_GIT_SHA"))
}

pub struct Storage {
    db: DB,
    /// The commitment tree as last built, with the leaf count it was built from (audit v3, RPC-1).
    ///
    /// Every witness used to rebuild the whole tree from every leaf — the most expensive read this
    /// node serves, and unbounded in the chain's size — so a wallet proving a two-input bundle paid
    /// for two full rebuilds, and a hundred callers paid for a hundred. The tree only changes when
    /// a block commits, so it is built once per change and shared: the leaf count is the version,
    /// and `truncate_to` lowering it invalidates the cache exactly as a commit raising it does.
    ///
    /// One tree, a few tens of MB at a million notes. `MAX_CONCURRENT_WITNESS_BUILDS` still caps
    /// how many rebuilds can be in flight, and this mutex means two callers that arrive together
    /// on a stale cache do one rebuild between them rather than one each.
    tree_cache: std::sync::Mutex<Option<(u64, std::sync::Arc<FullTree>)>>,
    /// How many times the tree has actually been rebuilt, for the tests that assert the cache is
    /// doing its job.
    tree_builds: std::sync::atomic::AtomicUsize,
    /// The build the checkpoint is written and honoured under (spec §3.1): this binary's sha
    /// when it is a clean commit, else `None`. `None` in unit tests unless a test sets one.
    checkpoint_build: std::sync::Mutex<Option<String>>,
    /// How many times `load_ledger` ran, for the tests that pin one load per startup.
    ledger_loads: std::sync::atomic::AtomicUsize,
    /// The floor `prune_history` last warned about hitting a torn store at, `u64::MAX` until
    /// the first such warning. A torn floor does not move, and every pass below `keep_from`
    /// re-tries it, so without this the warning would fire once per pass forever instead of
    /// once per floor value (final-review fix #1).
    torn_floor_warned: std::sync::atomic::AtomicU64,
    /// How many seal rows the sealed-proof pruning pass has visited, for the tests that bound
    /// its work per pass (INTERFACE-9).
    seal_rows_examined: std::sync::atomic::AtomicU64,
    /// Audit v6 (TOK-1, issue #86): the `rand-token-leaf-2` leaf of every token row this store
    /// holds, by index — what a commit under `tokens.incremental_root` compares the registry's
    /// leaves against to write only the rows that changed (`stage_tokens`). `None` until first
    /// needed, then loaded once from the rows (one hash per row) and kept current by
    /// `tokens_landed` after each batch lands; a row is never written from this map, only
    /// skipped because of it. Exact, not a dirty set: the ledger a commit hands over is one of
    /// many clones, and a set kept on it would have no clear point.
    token_rows: std::sync::Mutex<Option<BTreeMap<u32, Hash>>>,
    /// How many token rows have been written, for the tests that pin a commit to the tokens
    /// its blocks changed.
    token_rows_written: std::sync::atomic::AtomicUsize,
    /// Audit v10, MSA-4: the `rand-multisig-leaf-1` leaf of every multisig account row this
    /// store holds, by id — `token_rows`' twin. `None` until first needed, then loaded once from
    /// the rows (one leaf hash per row) and kept current by `multisig_landed`; a commit compares
    /// the register's cached leaves against it and writes only the rows that differ. Exact, not
    /// a dirty set, for the reason `token_rows` gives: the ledger a commit hands over is one of
    /// many clones.
    multisig_rows: std::sync::Mutex<Option<BTreeMap<[u8; 32], Hash>>>,
    /// How many multisig account rows have been written, for the tests that pin a commit to the
    /// accounts its blocks changed.
    multisig_rows_written: std::sync::atomic::AtomicUsize,
}

/// The v0.8.0 one-blob multisig register under [`META_MULTISIG`], field for field (bincode is
/// positional): what the MSA-4 migration reads and `rand-node db restore-multisig-blob` writes.
#[derive(serde::Serialize, serde::Deserialize)]
struct LegacyMultisigRegister {
    accounts: BTreeMap<[u8; 32], randprotocol_core::ledger::multisig::Account>,
    create_fee: u64,
    issued: u64,
    rand_in: u64,
    rand_out: u64,
    base_out: u64,
}

/// What [`Storage::restore_multisig_blob`] did.
#[derive(Debug, PartialEq, Eq)]
pub struct RestoredMultisigBlob {
    /// The accounts written back into the one-blob register, `None` when the store held no
    /// row-layout register (a chain without the section, or already restored).
    pub accounts: Option<usize>,
    /// Whether the `multisig_accounts` family was there to drop.
    pub family: bool,
}

/// What [`Storage::stage_multisig`] put in a batch: each row written (with its leaf) or deleted,
/// recorded in the cache once the batch lands ([`Storage::multisig_landed`]).
#[derive(Default)]
struct MultisigRowsStaged {
    rows: Vec<([u8; 32], Option<Hash>)>,
}

/// Audit v6 (TOK-1, issue #86): the registry's header under `tokens.incremental_root` —
/// everything in the root that is not a token leaf. JSON, like `tokens_v2`, so a later field
/// reads as its default from an older store.
#[derive(serde::Serialize, serde::Deserialize)]
struct TokensHeaderDisk {
    registration_fee: u64,
    next_index: u32,
    mint_cap_per_day: u64,
}

/// What `stage_tokens` put into a batch and `tokens_landed` records once the batch is on disk:
/// each written row's new leaf, each deleted row's index.
#[derive(Default)]
struct TokenRowsStaged {
    rows: Vec<(u32, Option<Hash>)>,
}

/// A token row's key: [`TOKEN_ROW_PREFIX`] ‖ the index, big-endian, so the rows iterate in index
/// order and the prefix scan stops at the first key outside it.
fn token_row_key(index: u32) -> Vec<u8> {
    let mut k = Vec::with_capacity(TOKEN_ROW_PREFIX.len() + 4);
    k.extend_from_slice(TOKEN_ROW_PREFIX);
    k.extend_from_slice(&index.to_be_bytes());
    k
}

/// What [`Storage::drop_receipts_index`] found and removed: whether the `receipts_by_program`
/// family was there to drop, and whether its built marker was there to delete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DroppedReceiptsIndex {
    pub family: bool,
    pub marker: bool,
}

/// A stored validator row, in either of its two shapes. Audit v4 (STAKE-2 rule 3) appended
/// `activation_epoch` as the last field of `ValidatorEntry`; every row chain 14's fleet wrote
/// before that lacks it, and bincode is not self-describing, so the current shape fails on such a
/// row with an early end. The fallback reads the previous shape and fills the field with 0 —
/// exactly what a genesis validator or a pre-section bond holds, and what the v2 leaf hashed. The
/// other direction needs no code: a row the current build writes is the old row plus eight
/// trailing bytes, which the old build's `bincode::deserialize` ignores, so re-pinning the
/// previous build still opens the database (the same-chain roll's rollback path). A row that is
/// neither shape is the corruption it always was.
fn decode_validator(bytes: &[u8]) -> Result<ValidatorEntry> {
    #[derive(serde::Deserialize)]
    struct PreActivationEntry {
        public_key: randprotocol_core::crypto::PublicKey,
        stake: u64,
        pending: Vec<(u64, u64)>,
        rewards: u64,
        payout: randprotocol_core::notes::ShieldedAddress,
        nonce: u64,
    }
    match bincode::deserialize::<ValidatorEntry>(bytes) {
        Ok(entry) => Ok(entry),
        Err(current) => match bincode::deserialize::<PreActivationEntry>(bytes) {
            Ok(e) => Ok(ValidatorEntry {
                public_key: e.public_key,
                stake: e.stake,
                pending: e.pending,
                rewards: e.rewards,
                payout: e.payout,
                nonce: e.nonce,
                activation_epoch: 0,
            }),
            Err(_) => Err(current.into()),
        },
    }
}

fn height_key(h: u64) -> [u8; 8] {
    h.to_be_bytes()
}

/// `CF_SEALS`'s height-index key (INTERFACE-9): `h ‖ sealed_at (BE) ‖ bundle`, so the family
/// iterates the index in the order the marks come due.
fn seal_height_key(sealed_at: u64, bundle: &Hash) -> [u8; 41] {
    let mut k = [0u8; 41];
    k[0] = b'h';
    k[1..9].copy_from_slice(&sealed_at.to_be_bytes());
    k[9..].copy_from_slice(bundle.as_bytes());
    k
}

/// What a sealed bundle's record keeps of its raw proof (spec §6.2): the 34 public values and
/// the declared shape, read off the stored zkVM proof. One reader for the `Raw` arm of
/// [`Storage::covered_record`] and for the pruning pass, so the two forms read one way.
fn raw_proof_facts(
    tx_hash: &Hash,
    proof: &[u8],
    profile: randprotocol_core::types::FriProfile,
) -> Result<randprotocol_core::types::CoveredBundle> {
    let proof: randprotocol_zkvm::machine::Proof = postcard::from_bytes(proof)
        .map_err(|_| StorageError::Corrupt(format!("covered bundle {tx_hash}'s proof does not decode")))?;
    // Constraint set 9: `agg_executor::covered_bundle_of` refuses an inner proof declaring a modq
    // table (the recursion verifier is chip-free) — unreachable on an honest chain, whose bundle
    // admission pins `modq_log_height = 0`, so a stored one is corruption. It surfaces as
    // `StorageError::Corrupt` here, which `node::assemble_covered` reports to admission as
    // `CoverStoreCorrupt` (and `verify_chain`/the pruning pass as a storage error).
    crate::agg_executor::covered_bundle_of(&proof, profile).map_err(|e| match e {
        randprotocol_core::confidential::ConfidentialError::MalformedProof => {
            StorageError::Corrupt(format!("covered bundle {tx_hash}'s public values are not pv::NUM words"))
        }
        e => StorageError::Corrupt(format!("covered bundle {tx_hash}: {e}")),
    })
}

/// `CF_RECEIPTS_BY_PROGRAM`'s key: `program || height (BE) || index (BE)`. Big-endian height
/// and index put a program's receipts in call order under the iterator, which is what
/// `receipts_for_program` and the backfill both rely on.
fn receipt_index_key(program: &ProgramId, height: u64, index: u32) -> [u8; 44] {
    let mut k = [0u8; 44];
    k[..32].copy_from_slice(program.as_bytes());
    k[32..40].copy_from_slice(&height.to_be_bytes());
    k[40..].copy_from_slice(&index.to_be_bytes());
    k
}

fn be_u64(bytes: &[u8], what: &str) -> Result<u64> {
    let arr: [u8; 8] = bytes
        .try_into()
        .map_err(|_| StorageError::Corrupt(format!("{what} is not 8 bytes")))?;
    Ok(u64::from_be_bytes(arr))
}

fn word8(bytes: &[u8], what: &str) -> Result<Word8> {
    word8_from_bytes(bytes).ok_or_else(|| StorageError::Corrupt(format!("{what} is not 32 bytes")))
}

fn sync_opts() -> WriteOptions {
    let mut w = WriteOptions::default();
    w.set_sync(true);
    w
}

/// A burn row (`CF_BRIDGE_BURNS`): the record's own bincode — byte for byte the row every build
/// through v0.6.7 wrote — then, on a chain with `bridge.fees` (v0.6.8), the [`BurnFeeSplit`]'s
/// bincode appended after it. An older build reads such a row too: plain `bincode::deserialize`
/// ignores trailing bytes. Chains 14 to 19 never carry a split, so their rows are unchanged.
fn encode_burn(rec: &BridgeBurnRecord) -> Result<Vec<u8>> {
    let mut out = bincode::serialize(rec)?;
    if let Some(split) = &rec.fee {
        out.extend_from_slice(&bincode::serialize(split)?);
    }
    Ok(out)
}

/// The inverse of [`encode_burn`]: the record, then a split from whatever follows it — none for
/// every row a build through v0.6.7 wrote. A tail that is not exactly one split is corruption.
fn decode_burn(bytes: &[u8]) -> Result<BridgeBurnRecord> {
    let mut rec: BridgeBurnRecord = bincode::deserialize(bytes)?;
    let used = bincode::serialized_size(&rec)? as usize;
    let tail = bytes.get(used..).unwrap_or_default();
    if !tail.is_empty() {
        use bincode::Options as _;
        rec.fee = Some(bincode::DefaultOptions::new().with_fixint_encoding().deserialize::<BurnFeeSplit>(tail)?);
    }
    Ok(rec)
}

/// Every note a transaction creates, paired with the envelope that opens it: the bundle's four
/// output slots in slot order — dummies included, every one of them is a leaf — then a mint's
/// single note, a bridge deposit, or the notes an RPL-2 `Invoke` pays out (up to four, pays then
/// mints). Exactly the order the ledger appends them in, so the index a leaf gets on disk is the
/// index the ledger gave it.
///
/// A `BridgeAttest`'s deposit is the one commitment the wire does not carry: the chain computes
/// it from the amount the guardians signed, the `time` the action published and the index the
/// token registry holds for the asset, so this recomputes it the same way, through the ledger's
/// own function. `tokens` is that registry (the RPL token standard — the bridge keeps none of
/// its own) — absent only on a chain without a `tokens` section, which is a chain without a
/// bridge, where a `BridgeAttest` is inadmissible.
///
/// `fees` is the chain's `bridge.fees` (v0.6.8): under it an attest's deposit is the net amount
/// and a fee note follows it, and a burn's fee note follows the bundle's four — each with an
/// **empty envelope**: a fee note is sealed to nobody, and its owner rebuilds it from the
/// transaction's public fields ([`randprotocol_core::ledger::bridge_notes::bridge_fee_notes`]).
fn created_notes(
    tx: &randprotocol_core::Transaction,
    tokens: Option<&TokenRegistry>,
    fees: Option<&BridgeFees>,
    executor: &dyn ConfidentialExecutor,
) -> Result<Vec<(Word8, Envelope)>> {
    let mut out = Vec::new();
    if let Some(b) = &tx.bundle {
        for (cm, e) in b.commitments.iter().zip(&b.envelopes) {
            out.push((*cm, e.clone()));
        }
    }
    match &tx.action {
        Action::Mint { cm, envelope, .. } => out.push((*cm, envelope.clone())),
        Action::BridgeAttest { attestation, .. } => {
            let tokens = tokens.ok_or_else(|| {
                StorageError::Corrupt("committed block has a bridge attestation but no token registry".into())
            })?;
            // A guardian-set rotation is the one attestation that deposits nothing. Everything
            // else was admitted, so it decodes and its token is listed; failing to find the
            // note here is a torn block, and leaving the leaf out would put the notes family one
            // short of the tree the ledger committed to.
            if randprotocol_core::ledger::bridge_notes::attested_transfer(attestation).is_some() {
                let note = randprotocol_core::ledger::bridge_notes::deposit_note(tx, tokens, fees, executor)
                    .ok_or_else(|| {
                        StorageError::Corrupt(
                            "committed attestation deposits an asset the registry does not hold".into(),
                        )
                    })?;
                out.push(note);
                out.extend(fee_note_rows(tx, tokens, fees, executor));
            }
        }
        // v0.6.8: a burn's fee note, after the bundle's four written above.
        Action::BridgeBurn { .. } => {
            if let Some(tokens) = tokens {
                out.extend(fee_note_rows(tx, tokens, fees, executor));
            }
        }
        // RPL (spec §4): a minted note is chain-computed exactly as a bridge deposit is, so it is
        // not on the wire either and has to be recomputed here — from the action's own public
        // fields alone, with no registry lookup: a mint names its asset index and a registration
        // names the index it was held to (`TokenError::IndexMismatch`), so both are facts on a
        // *committed* transaction. A registration without an initial mint creates no note.
        Action::TokenMint { asset, amount, recipient, r, time, envelope, .. } => {
            let cm = randprotocol_core::ledger::tokens::mint_commitment(recipient, *amount, *asset, *time, r, executor);
            out.push((cm, envelope.clone()));
        }
        Action::RegisterToken { initial: Some(m), index, .. } => {
            let cm = randprotocol_core::ledger::tokens::mint_commitment(
                &m.recipient,
                m.amount,
                *index,
                m.time,
                &m.r,
                executor,
            );
            out.push((cm, m.envelope.clone()));
        }
        // RPL-2: the notes an `Invoke` pays out are chain-computed the same way — the ledger
        // appends them through `Ledger::deposit(cm)`, which records no `Deposit` (it has no
        // envelope to record), so they never arrive through `cb.deposits` and are rebuilt here:
        // one per payout, pays then mints, each with the payout's own envelope and the
        // commitment `program_state::apply` computed — stamped with the *bundle's* `time`.
        Action::Invoke { transition, .. } | Action::InvokeAt { transition, .. } => {
            let time = tx
                .bundle
                .as_ref()
                .ok_or_else(|| StorageError::Corrupt("committed invoke carries no bundle".into()))?
                .time;
            for p in transition.payouts() {
                let cm = randprotocol_core::ledger::program_state::payout_commitment(p, time, executor);
                out.push((cm, p.envelope.clone()));
            }
        }
        // Multisig: a pay's notes the same way, one per payout in order, each with its own
        // envelope — stamped with the *action's* `time` (a pay rides no bundle).
        Action::MultisigPay { pays, time, .. } => {
            for p in pays {
                let cm = randprotocol_core::ledger::program_state::payout_commitment(p, *time, executor);
                out.push((cm, p.envelope.clone()));
            }
        }
        _ => {}
    }
    Ok(out)
}

/// The fee notes `tx` made the chain append under `fees`, as note rows: each with the empty
/// envelope (sealed to nobody — see [`created_notes`]).
fn fee_note_rows(
    tx: &randprotocol_core::Transaction,
    tokens: &TokenRegistry,
    fees: Option<&BridgeFees>,
    executor: &dyn ConfidentialExecutor,
) -> Vec<(Word8, Envelope)> {
    randprotocol_core::ledger::bridge_notes::bridge_fee_notes(tx, tokens, fees, executor)
        .into_iter()
        .map(|(cm, _)| (cm, Envelope { kem_ct: Vec::new(), to_receiver: Vec::new(), to_sender: Vec::new(), body: Vec::new() }))
        .collect()
}

/// [`derived_note_count`] on a chain with `bridge.fees` (v0.6.8): plus one for each fee note `tx`
/// made the chain append — an attest's whose fee did not round to zero, a burn's likewise. `fees`
/// `None` is [`derived_note_count`] exactly.
pub fn derived_note_count_with(tx: &randprotocol_core::Transaction, fees: Option<(&BridgeFees, &TokenRegistry)>) -> usize {
    let base = derived_note_count(tx);
    match fees {
        // The size cap first, as `derived_note_count` applies it: an unvalidated oversized
        // attestation derives nothing here either.
        Some((f, tokens)) if !matches!(&tx.action, Action::BridgeAttest { attestation, .. } if attestation.len() > randprotocol_core::gas::MAX_ATTESTATION_BYTES) => {
            base + randprotocol_core::ledger::bridge_notes::bridge_fee_notes(tx, tokens, Some(f), &randprotocol_core::confidential::StubExecutor).len()
        }
        _ => base,
    }
}

/// How many notes of a block's slice belong to `tx` beyond the ones it carries on the wire: the
/// deposit note the ledger derives for a `Withdraw`, and for a `BridgeAttest` the deposit it
/// derives from the attestation — none for a guardian-set rotation, which deposits nothing.
///
/// The function this must agree with is **`created_notes` above, plus `commit`'s `cb.deposits`
/// drain** — those two together are what actually appended the block's leaves, so this is a count
/// of them, not of anything else: `created_notes` emits the `BridgeAttest` deposit, and the
/// `Withdraw` deposit arrives as a `cb.deposits` entry immediately after that transaction's own
/// notes. `Transaction::commitments()` deliberately omits both, which is why
/// `tx.commitments().len() + derived_note_count(tx)` is exactly the slice `tx` owns.
///
/// One deliberate difference from `created_notes`: the attestation size cap is applied here
/// *before* the decode, as `Ledger::derived_commitment` applies it, so a caller holding an
/// unvalidated transaction cannot be made to parse an oversized blob. `created_notes` calls
/// `attested_transfer` with no cap and the two still agree, because `validate` refuses an
/// attestation over `gas::MAX_ATTESTATION_BYTES` (`TxError::AttestationTooLarge`) and a committed
/// block therefore holds none. That is the invariant to keep: relax the cap in `validate` and
/// these two stop agreeing on a committed block.
pub fn derived_note_count(tx: &randprotocol_core::Transaction) -> usize {
    match &tx.action {
        Action::Withdraw { .. } => 1,
        // Genesis vesting: a claim's and a revoke's note arrive through `cb.deposits`, exactly
        // as a `Withdraw`'s — one each. A bond or an unbond from the lock creates none.
        Action::ClaimVested { .. } | Action::RevokeVesting { .. } => 1,
        // The size cap before the decode, exactly as `Ledger::derived_commitment` applies it;
        // `created_notes` needs no cap because it only ever sees a committed block.
        Action::BridgeAttest { attestation, .. } if attestation.len() > randprotocol_core::gas::MAX_ATTESTATION_BYTES => 0,
        Action::BridgeAttest { attestation, .. } => {
            usize::from(randprotocol_core::ledger::bridge_notes::attested_transfer(attestation).is_some())
        }
        // RPL: the minted note `created_notes` recomputes above — one per `TokenMint`, one per
        // registration that carries an initial mint, none for a registration without one. Get
        // this wrong and every wallet leaf index after the transaction slides.
        Action::TokenMint { .. } => 1,
        Action::RegisterToken { initial, .. } => usize::from(initial.is_some()),
        // RPL-2: one note per payout, which `created_notes` rebuilds above — the one action that
        // derives more than one. A count of the transition's own lists, nothing decoded.
        Action::Invoke { transition, .. } | Action::InvokeAt { transition, .. } => transition.pays.len() + transition.mints.len(),
        // RPL-3: one note per payout of a positive amount, which the ledger appends as a
        // `Deposit` right after the (bundle-less) proof — every payout's request is pending on
        // a committed proof, so each such payout is a note. A list over the cap derives nothing
        // (`validate` refuses it), as `payout_commitments` caps it. One edge is not counted: a
        // payout whose note the tree already holds (identical recipient, amount, time and `r`
        // to an earlier payout's) is skipped by the ledger, and attribution then slides by one.
        Action::PerpStateProof { payouts, .. }
            if payouts.len() > randprotocol_core::ledger::perps::MAX_PERP_PAYOUTS =>
        {
            0
        }
        Action::PerpStateProof { payouts, .. } => payouts.iter().filter(|p| p.amount > 0).count(),
        // Multisig: one note per payout, which `created_notes` rebuilds above.
        Action::MultisigPay { pays, .. } => pays.len(),
        _ => 0,
    }
}

/// The most write-ahead log RocksDB keeps before it flushes the column family pinning the
/// oldest file and deletes it. A log file lives while *any* family still holds unflushed rows
/// from it, and the per-block families that get a few bytes a block (`anchors`, `epoch_sets`,
/// `notes` on a quiet chain) never fill a memtable on their own; under RocksDB's default — four
/// times every family's write buffers, gigabytes across seventeen families — they pinned every
/// log since their last flush. On 2026-09-24 that was 13 GB of `.log` beside 27 GB of tables on
/// each chain-14 validator, and seven 48 GB droplets full at once. 256 MB is ~2 300 chain-14
/// blocks: a forced flush of a few kilobytes about once an hour.
/// What a node writes down when it stops on conflicting finality (audit v6, CON-5): the committed
/// head it held, the block a three-chain tried to commit that does not descend from it, and
/// when. Kept as JSON under [`META_SAFETY_HALT`] so a field can be added without a migration.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SafetyHalt {
    /// The hash of this node's committed head when it stopped.
    pub committed: Hash,
    /// The block the conflicting three-chain would have committed.
    pub attempted: Hash,
    /// This node's committed height then.
    pub height: u64,
    /// Wall-clock milliseconds since the epoch, this node's clock.
    pub at_ms: u64,
}

const MAX_TOTAL_WAL_BYTES: u64 = 256 * 1024 * 1024;

/// Table files RocksDB keeps open at once (2026-10-28). The default (-1) holds every file open,
/// and on 2026-10-28 archives e and obs1 crash-looped at open with `Too many open files` once
/// they held ~67 000 of them against the 65 536 soft limit. A bounded table cache opens the
/// rest on demand; this leaves the swarm's and the RPC's sockets ample room under 65 536.
const MAX_OPEN_TABLE_FILES: i32 = 16_384;

/// A table file under this size counts as small to [`Storage::tidy_small_files`]: a WAL-full
/// flush writes the quiet families (`anchors`, `perp_inputs`, `notes`) a few kilobytes at a
/// time, and with height-ordered keys RocksDB's own compactions only move such files down a
/// level, never merge them — 22 000 files of 2 KB each in `anchors` on e after 16 days.
const TIDY_SMALL_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// The most bytes one tidy compaction rewrites: what it can need in free disk at once.
const TIDY_CHUNK_BYTES: u64 = 256 * 1024 * 1024;

/// The fewest files a chunk must hold to be worth a rewrite.
const TIDY_MIN_FILES: usize = 8;

/// The bytes one [`Storage::tidy_small_files`] pass rewrites at most, so an archive with a
/// backlog drains it over passes instead of one hours-long compaction.
pub const TIDY_PASS_BYTES: u64 = 1024 * 1024 * 1024;

/// `RegistryExt` as the `tokens_v2` key stores it: JSON, so a field this build knows but the
/// writer did not reads as its default (audit v5 review note — the struct grew a field in v0.5.4
/// and again in v0.5.5, and a positional blob stops decoding the moment one is appended). A
/// storage-side mirror rather than JSON of the core type itself, because the windows are keyed
/// by a tuple, which JSON maps cannot carry; here they are a list of pairs. The core type's own
/// serde stays what the token root hashes.
#[derive(serde::Serialize, serde::Deserialize, Default)]
#[serde(default)]
struct RegistryExtDisk {
    max_tokens: Option<u32>,
    windows: Option<MintWindowsDisk>,
    burn_registration_fee: bool,
    bound_note_value: bool,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct MintWindowsDisk {
    window_secs: u32,
    global_cap: u64,
    global: randprotocol_core::ledger::tokens::MintWindow,
    backings: Vec<BackingWindowRow>,
}

/// One backing's rolling mint window as it is stored: `(token index, source chain, source token)`
/// and the window — the map's tuple key as a list entry, which JSON can carry.
type BackingWindowRow = ((u32, u16, [u8; 32]), randprotocol_core::ledger::tokens::MintWindow);

impl From<&randprotocol_core::ledger::tokens::RegistryExt> for RegistryExtDisk {
    fn from(e: &randprotocol_core::ledger::tokens::RegistryExt) -> Self {
        RegistryExtDisk {
            max_tokens: e.max_tokens,
            windows: e.windows.as_ref().map(|w| MintWindowsDisk {
                window_secs: w.window_secs,
                global_cap: w.global_cap,
                global: w.global.clone(),
                backings: w.backings.iter().map(|(k, v)| (*k, v.clone())).collect(),
            }),
            burn_registration_fee: e.burn_registration_fee,
            bound_note_value: e.bound_note_value,
        }
    }
}

impl From<RegistryExtDisk> for randprotocol_core::ledger::tokens::RegistryExt {
    fn from(d: RegistryExtDisk) -> Self {
        randprotocol_core::ledger::tokens::RegistryExt {
            max_tokens: d.max_tokens,
            windows: d.windows.map(|w| randprotocol_core::ledger::tokens::MintWindows {
                window_secs: w.window_secs,
                global_cap: w.global_cap,
                global: w.global,
                backings: w.backings.into_iter().collect(),
            }),
            burn_registration_fee: d.burn_registration_fee,
            bound_note_value: d.bound_note_value,
        }
    }
}

/// One key range [`Storage::tidy_small_files`] compacts: the span of a run of table files.
#[derive(Debug, PartialEq, Eq)]
struct TidyChunk {
    start: Vec<u8>,
    end: Vec<u8>,
    bytes: u64,
}

/// Cut one family's files, sorted by start key, into runs of at most [`TIDY_CHUNK_BYTES`] and
/// keep the runs worth a rewrite: [`TIDY_MIN_FILES`] or more files averaging under
/// [`TIDY_SMALL_FILE_BYTES`]. A family of full-size files yields nothing.
fn tidy_chunks(files: &[rocksdb::LiveFile]) -> Vec<TidyChunk> {
    let mut out = Vec::new();
    let mut run: Vec<&rocksdb::LiveFile> = Vec::new();
    let mut run_bytes = 0u64;
    let mut close = |run: &mut Vec<&rocksdb::LiveFile>, run_bytes: &mut u64| {
        if run.len() >= TIDY_MIN_FILES && *run_bytes / (run.len() as u64) < TIDY_SMALL_FILE_BYTES {
            let start = run.iter().filter_map(|f| f.start_key.clone()).min();
            let end = run.iter().filter_map(|f| f.end_key.clone()).max();
            if let (Some(start), Some(end)) = (start, end) {
                out.push(TidyChunk { start, end, bytes: *run_bytes });
            }
        }
        run.clear();
        *run_bytes = 0;
    };
    for f in files {
        let size = f.size as u64;
        if !run.is_empty() && run_bytes + size > TIDY_CHUNK_BYTES {
            close(&mut run, &mut run_bytes);
        }
        run.push(f);
        run_bytes += size;
    }
    close(&mut run, &mut run_bytes);
    out
}

impl Storage {
    /// Open (creating if needed) the database at `<path>/db`.
    pub fn open(path: &Path) -> Result<Storage> {
        Self::open_with_wal_cap(path, MAX_TOTAL_WAL_BYTES)
    }

    /// [`Storage::open`] with the write-ahead log capped at `wal_cap` bytes
    /// ([`MAX_TOTAL_WAL_BYTES`] in production; a test uses a smaller one to see the cap bite).
    fn open_with_wal_cap(path: &Path, wal_cap: u64) -> Result<Storage> {
        let db_path = path.join("db");
        std::fs::create_dir_all(&db_path)
            .map_err(|e| StorageError::Corrupt(format!("create {}: {e}", db_path.display())))?;
        let mut opts = Options::default();
        opts.create_if_missing(true);
        opts.create_missing_column_families(true);
        opts.set_max_total_wal_size(wal_cap);
        opts.set_max_open_files(MAX_OPEN_TABLE_FILES);
        let cfs = ALL_CFS
            .iter()
            .map(|name| ColumnFamilyDescriptor::new(*name, Options::default()));
        let db = DB::open_cf_descriptors(&opts, &db_path, cfs)?;
        let storage = Storage {
            db,
            tree_cache: std::sync::Mutex::new(None),
            tree_builds: std::sync::atomic::AtomicUsize::new(0),
            checkpoint_build: std::sync::Mutex::new(if cfg!(test) { None } else { this_build_checkpoint().map(String::from) }),
            ledger_loads: std::sync::atomic::AtomicUsize::new(0),
            torn_floor_warned: std::sync::atomic::AtomicU64::new(u64::MAX),
            seal_rows_examined: std::sync::atomic::AtomicU64::new(0),
            token_rows: std::sync::Mutex::new(None),
            token_rows_written: std::sync::atomic::AtomicUsize::new(0),
            multisig_rows: std::sync::Mutex::new(None),
            multisig_rows_written: std::sync::atomic::AtomicUsize::new(0),
        };
        storage.migrate_multisig_blob()?;
        storage.backfill_receipts_index()?;
        storage.prune_committed_qcs()?;
        storage.backfill_seal_heights()?;
        Ok(storage)
    }

    /// Build the pruning pass's height index from the seal marks, once (INTERFACE-9): a store
    /// sealed by a build without the index has `t` marks and no `h` rows, and the pass reads
    /// only the index. Every mark gets a row — one whose record is already pruned too, which the
    /// pass then only drops (and, since the block-row rewrite, uses to shrink that block's row).
    /// Marked done under `META_SEAL_HEIGHTS_BUILT` in the same batch; a fresh store pays one
    /// empty iteration.
    fn backfill_seal_heights(&self) -> Result<()> {
        if self.get_meta_raw(META_SEAL_HEIGHTS_BUILT)?.is_some() {
            return Ok(());
        }
        let mut batch = WriteBatch::default();
        for item in self.db.iterator_cf(self.cf(CF_SEALS), IteratorMode::From(b"t", rocksdb::Direction::Forward)) {
            let (k, v) = item?;
            if k.first() != Some(&b't') {
                break;
            }
            let Ok(bundle) = <[u8; 32]>::try_from(&k[1..]).map(Hash) else { continue };
            let Ok((_, sealed_at)) = bincode::deserialize::<(Hash, u64)>(&v) else { continue };
            batch.put_cf(self.cf(CF_SEALS), seal_height_key(sealed_at, &bundle), []);
        }
        batch.put_cf(self.cf(CF_META), META_SEAL_HEIGHTS_BUILT, [1u8]);
        self.db.write_opt(batch, &sync_opts())?;
        Ok(())
    }

    /// Delete the `CF_QCS` rows strictly between genesis and the head, once (audit v5, OPS-4).
    ///
    /// Until v0.5.5 `commit` wrote every committed block's certificate to `CF_QCS` — an
    /// 18-signature Dilithium2 QC, ~44 KB, already inside the next block's `justify`: the same
    /// bytes twice per block, half of chain 14's disk slope. A committed block's certificate
    /// is now read off its child (`qc_by_height`), so a database written by v0.5.4 carries one
    /// redundant row per height (~250 000 rows, ~12 GB on chain 14) that this pass drops in
    /// one batch, marks done under `META_QCS_PRUNED`, and compacts away. The marker, not the
    /// family's shape, is the guard — a rerun costs one meta read — and a node killed
    /// mid-pass simply does it again on its next open (the deletes are idempotent). Genesis'
    /// row and the head's are the two `qc_by_height` still serves from this family.
    fn prune_committed_qcs(&self) -> Result<()> {
        if self.get_meta_raw(META_QCS_PRUNED)?.is_some() {
            return Ok(());
        }
        let head = self.head_height()?;
        let mut batch = WriteBatch::default();
        let mut n = 0u64;
        for item in self.db.iterator_cf(self.cf(CF_QCS), IteratorMode::Start) {
            let (k, _) = item?;
            let height = be_u64(&k, "qc key")?;
            if height == 0 || Some(height) == head {
                continue;
            }
            batch.delete_cf(self.cf(CF_QCS), k);
            n += 1;
        }
        batch.put_cf(self.cf(CF_META), META_QCS_PRUNED.as_bytes(), [1u8]);
        self.db.write_opt(batch, &sync_opts())?;
        if n > 0 {
            self.db.compact_range_cf(self.cf(CF_QCS), None::<&[u8]>, None::<&[u8]>);
            tracing::info!("pruned {n} committed certificates below the head (each lives in its child's justify)");
        }
        Ok(())
    }

    /// Undo v0.3's one on-disk addition so a pre-v0.3 build can open the database again (the
    /// rollback path, `rand-node db drop-receipts-index`): drop the `receipts_by_program` family
    /// and delete its built marker.
    ///
    /// RocksDB refuses to open a database holding a column family the caller does not list,
    /// and the old build lists fifteen, so the family itself has to go — emptying it is not
    /// enough. This opens raw, with whatever families are on disk, and never through
    /// [`Storage::open`], which would re-create the family and backfill it first. The marker
    /// goes before the family: a crash between the two leaves a family with no marker, which
    /// the next `open` simply rebuilds over (the rows are idempotent), and which a rerun of this
    /// drops. Either half already absent is not an error, so a rerun is harmless.
    ///
    /// Takes the data directory, like `open`. Fails while a node holds the database's lock.
    pub fn drop_receipts_index(path: &Path) -> Result<DroppedReceiptsIndex> {
        let db_path = path.join("db");
        if !db_path.join("CURRENT").exists() {
            return Err(StorageError::Corrupt(format!("no database at {}", db_path.display())));
        }
        let names = DB::list_cf(&Options::default(), &db_path)?;
        let mut db = DB::open_cf(&Options::default(), &db_path, &names)?;
        let meta = db
            .cf_handle(CF_META)
            .ok_or_else(|| StorageError::Corrupt("database has no meta family".into()))?;
        let marker = db.get_cf(meta, META_RECEIPTS_INDEX_BUILT.as_bytes())?.is_some();
        if marker {
            db.delete_cf_opt(meta, META_RECEIPTS_INDEX_BUILT.as_bytes(), &sync_opts())?;
        }
        let family = names.iter().any(|n| n == CF_RECEIPTS_BY_PROGRAM);
        if family {
            db.drop_cf(CF_RECEIPTS_BY_PROGRAM)?;
        }
        Ok(DroppedReceiptsIndex { family, marker })
    }

    /// Undo RPL-3's one on-disk addition so a build from before it (v0.7.1 and earlier) can open
    /// the database again (`rand-node db drop-perp-inputs`): drop the `perp_inputs` family, which
    /// [`Storage::open`] creates on every database at first open, perps chain or not.
    ///
    /// [`Storage::drop_receipts_index`]'s twin: it opens raw with whatever families are on disk
    /// and never through `open`, which would re-create the family. Unlike that index, these rows
    /// cannot be rebuilt from anything else on disk, and a perps chain is one no older build can
    /// follow anyway — so a database holding perps state (`META_PERPS`) or any input row is
    /// refused, and nothing is touched. Returns whether the family was there to drop; a rerun
    /// finds none and says so. Fails while a node holds the database's lock.
    pub fn drop_perp_inputs(path: &Path) -> Result<bool> {
        let db_path = path.join("db");
        if !db_path.join("CURRENT").exists() {
            return Err(StorageError::Corrupt(format!("no database at {}", db_path.display())));
        }
        let names = DB::list_cf(&Options::default(), &db_path)?;
        let mut db = DB::open_cf(&Options::default(), &db_path, &names)?;
        let meta = db.cf_handle(CF_META).ok_or_else(|| StorageError::Corrupt("database has no meta family".into()))?;
        if db.get_cf(meta, META_PERPS.as_bytes())?.is_some() {
            return Err(StorageError::Corrupt(
                "this database holds a perps chain (RPL-3), which no build before it can follow; nothing dropped"
                    .into(),
            ));
        }
        if !names.iter().any(|n| n == CF_PERP_INPUTS) {
            return Ok(false);
        }
        let family = db.cf_handle(CF_PERP_INPUTS).expect("listed and opened");
        if db.iterator_cf(family, IteratorMode::Start).next().is_some() {
            return Err(StorageError::Corrupt("the perp_inputs family holds rows; nothing dropped".into()));
        }
        db.drop_cf(CF_PERP_INPUTS)?;
        Ok(true)
    }

    /// Undo MSA-4's on-disk change so v0.8.0 can open the database again (`rand-node db
    /// restore-multisig-blob`): the register's totals row and account rows are written back as
    /// the one bincode blob under `meta/multisig` (the totals row deleted in the same batch), then
    /// the `multisig_accounts` family — which [`Storage::open`] creates on every database — is
    /// dropped. [`Storage::drop_perp_inputs`]' twin: it opens raw with whatever families are on
    /// disk and never through `open`, which would split the blob again.
    ///
    /// A register under genesis `multisig.max_accounts` is refused untouched: that is a chain no
    /// build before the field can follow. Crash-safe and rerunnable: a crash after the batch
    /// leaves the blob beside the family, which the next `open` splits again and a rerun drops;
    /// a rerun on a restored store finds nothing to write. Fails while a node holds the lock.
    pub fn restore_multisig_blob(path: &Path) -> Result<RestoredMultisigBlob> {
        let db_path = path.join("db");
        if !db_path.join("CURRENT").exists() {
            return Err(StorageError::Corrupt(format!("no database at {}", db_path.display())));
        }
        let names = DB::list_cf(&Options::default(), &db_path)?;
        let mut db = DB::open_cf(&Options::default(), &db_path, &names)?;
        let family = names.iter().any(|n| n == CF_MULTISIG_ACCOUNTS);
        let mut accounts = None;
        {
            let meta = db.cf_handle(CF_META).ok_or_else(|| StorageError::Corrupt("database has no meta family".into()))?;
            if let Some(raw) = db.get_cf(meta, META_MULTISIG_TOTALS.as_bytes())? {
                let totals: randprotocol_core::ledger::multisig::RegisterTotals =
                    bincode::deserialize(&raw).map_err(|e| StorageError::Corrupt(format!("multisig register totals: {e}")))?;
                if let Some(cap) = totals.max_accounts {
                    return Err(StorageError::Corrupt(format!(
                        "this database's multisig register is capped (max_accounts {cap}), a chain no build before the field can follow; nothing restored"
                    )));
                }
                let mut rows = BTreeMap::new();
                if let Some(cf) = db.cf_handle(CF_MULTISIG_ACCOUNTS) {
                    for item in db.iterator_cf(cf, IteratorMode::Start) {
                        let (k, v) = item?;
                        let id: [u8; 32] = k.as_ref().try_into().map_err(|_| StorageError::Corrupt(format!("multisig account row key of {} bytes", k.len())))?;
                        let a = bincode::deserialize(&v).map_err(|e| StorageError::Corrupt(format!("multisig account {}: {e}", hex::encode(id))))?;
                        rows.insert(id, a);
                    }
                }
                if rows.len() as u64 != totals.accounts {
                    return Err(StorageError::Corrupt(format!("{} account rows, the totals say {}; nothing restored", rows.len(), totals.accounts)));
                }
                accounts = Some(rows.len());
                let legacy = LegacyMultisigRegister {
                    accounts: rows,
                    create_fee: totals.create_fee,
                    issued: totals.issued,
                    rand_in: totals.rand_in,
                    rand_out: totals.rand_out,
                    base_out: totals.base_out,
                };
                let mut batch = WriteBatch::default();
                batch.put_cf(meta, META_MULTISIG.as_bytes(), bincode::serialize(&legacy)?);
                batch.delete_cf(meta, META_MULTISIG_TOTALS.as_bytes());
                db.write_opt(batch, &sync_opts())?;
            }
        }
        if family {
            db.drop_cf(CF_MULTISIG_ACCOUNTS)?;
        }
        Ok(RestoredMultisigBlob { accounts, family })
    }

    fn cf(&self, name: &str) -> &rocksdb::ColumnFamily {
        self.db.cf_handle(name).expect("column family opened at startup")
    }

    fn get<T: serde::de::DeserializeOwned>(&self, cf: &str, key: &[u8]) -> Result<Option<T>> {
        match self.db.get_cf(self.cf(cf), key)? {
            Some(bytes) => Ok(Some(bincode::deserialize(&bytes)?)),
            None => Ok(None),
        }
    }

    /// Add the incremental nullifier range (spec 2026-10-05 §4.4) to `batch` when `ledger` has
    /// one: the peaks and count are the only record of insertion order, so they travel in the
    /// same atomic write as the block and the frontier. A flag-off ledger writes nothing.
    fn put_nullifier_mmr(&self, batch: &mut WriteBatch, ledger: &Ledger) -> Result<()> {
        if let Some(m) = ledger.nullifier_mmr() {
            batch.put_cf(self.cf(CF_META), META_NULLIFIER_MMR, bincode::serialize(m)?);
        }
        Ok(())
    }

    /// The stored incremental nullifier range, if the chain has one (spec 2026-10-05 §4.4).
    pub fn nullifier_mmr(&self) -> Result<Option<NullifierMmr>> {
        match self.get_meta_raw(META_NULLIFIER_MMR)? {
            Some(v) => Ok(Some(bincode::deserialize(&v)?)),
            None => Ok(None),
        }
    }

    fn get_meta_raw(&self, key: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.db.get_cf(self.cf(CF_META), key.as_bytes())?)
    }

    pub fn is_initialized(&self) -> Result<bool> {
        Ok(self.get_meta_raw(META_GENESIS_HASH)?.is_some())
    }

    /// Write the genesis block and initial state. Idempotent for the same genesis.
    pub fn init_genesis(&self, gs: &GenesisState) -> Result<()> {
        let genesis_hash = gs.hash();
        if let Some(existing) = self.get_meta_raw(META_GENESIS_HASH)? {
            let existing = Hash(existing.as_slice().try_into().map_err(|_| {
                StorageError::Corrupt("genesis_hash meta has wrong length".into())
            })?);
            if existing == genesis_hash {
                return Ok(());
            }
            return Err(StorageError::AlreadyInitialized { existing });
        }
        let mut batch = WriteBatch::default();
        let block = &gs.block;
        batch.put_cf(self.cf(CF_BLOCKS), height_key(0), block.encode());
        batch.put_cf(
            self.cf(CF_QCS),
            height_key(0),
            bincode::serialize(&QuorumCertificate::genesis(genesis_hash))?,
        );
        batch.put_cf(self.cf(CF_BLOCK_INDEX), genesis_hash.as_bytes(), height_key(0));
        // The alloc notes are leaves 0..n of the tree, in file order, all at height 0.
        for (index, (cm, envelope, _amount)) in gs.notes.iter().enumerate() {
            let row = NoteRow { cm: *cm, envelope: envelope.clone(), height: 0 };
            batch.put_cf(self.cf(CF_NOTES), height_key(index as u64), bincode::serialize(&row)?);
        }
        for (addr, entry) in gs.ledger.validators() {
            batch.put_cf(self.cf(CF_VALIDATORS), addr.as_bytes(), bincode::serialize(entry)?);
        }
        // Epoch 0 runs with the genesis set, by definition (spec §8); every later epoch's set is
        // derived and written when its first block commits.
        batch.put_cf(self.cf(CF_EPOCH_SETS), height_key(0), bincode::serialize(&gs.validators)?);
        batch.put_cf(self.cf(CF_META), META_SUPPLY, bincode::serialize(&gs.ledger.supply())?);
        batch.put_cf(self.cf(CF_META), META_FAUCET_EPOCH, bincode::serialize(&gs.ledger.faucet_epoch_counters())?);
        batch.put_cf(self.cf(CF_META), META_BOND_QUEUE, bincode::serialize(gs.ledger.bond_queue())?);
        self.put_admitted(&mut batch, gs.ledger.admitted())?;
        self.put_jailed(&mut batch, gs.ledger.jailed())?;
        self.put_faucet_minted_by(&mut batch, gs.ledger.faucet_minted_by())?;
        self.put_stake_ceilings(&mut batch, gs.ledger.stake_ceilings())?;
        batch.put_cf(self.cf(CF_META), META_REGISTRATION_FEES_BURNED, bincode::serialize(&gs.ledger.registration_fees_burned())?);
        batch.put_cf(self.cf(CF_META), META_BASE_FEES_BURNED, bincode::serialize(&gs.ledger.base_fees_burned())?);
        // Only under a `gas` section: a ledger without one (or one `load_ledger` built before
        // `set_gas`) never stores `(0, 0)`, so the key always holds a section's live prices.
        if gs.ledger.gas().is_some() {
            batch.put_cf(self.cf(CF_META), META_GAS_PRICES, bincode::serialize(&gs.ledger.gas_prices())?);
        }
        self.put_vesting(&mut batch, gs.ledger.vesting())?;
        self.put_program_state(&mut batch, gs.ledger.program_state())?;
        self.put_perps(&mut batch, gs.ledger.perps())?;
        let multisig_staged = self.stage_multisig(&mut batch, gs.ledger.multisig())?;
        self.put_rand_price(&mut batch, gs.ledger.rand_price())?;
        self.put_beacon(&mut batch, gs.ledger.beacon())?;
        batch.put_cf(self.cf(CF_META), META_UNSEALED_FEES, bincode::serialize(gs.ledger.unsealed_fees())?);
        batch.put_cf(self.cf(CF_META), META_AGGREGATORS, bincode::serialize(gs.ledger.aggregators())?);
        batch.put_cf(self.cf(CF_META), META_AGGREGATION, bincode::serialize(&gs.ledger.aggregation().cloned())?);
        batch.put_cf(
            self.cf(CF_META),
            META_FEES,
            serde_json::to_vec(gs.ledger.fees()).map_err(|e| StorageError::Corrupt(format!("fees: {e}")))?,
        );
        let tokens_staged = self.stage_tokens(&mut batch, gs.ledger.tokens())?;
        self.put_tokens_ext(&mut batch, gs.ledger.tokens())?;
        batch.put_cf(self.cf(CF_ANCHORS), height_key(0), word8_to_bytes(&gs.ledger.root()));
        batch.put_cf(self.cf(CF_META), META_TREE, bincode::serialize(gs.ledger.tree())?);
        self.put_nullifier_mmr(&mut batch, &gs.ledger)?;
        batch.put_cf(self.cf(CF_META), META_HC_BUNDLE, word8_to_bytes(&gs.hc_bundle));
        batch.put_cf(self.cf(CF_META), META_HEAD_HEIGHT, height_key(0));
        batch.put_cf(self.cf(CF_META), META_GENESIS_HASH, genesis_hash.as_bytes());
        batch.put_cf(self.cf(CF_META), META_CHAIN_ID, gs.chain_id.to_be_bytes());
        // A genesis `bridge` section is state like any other: persisted here rather than
        // re-derived from the genesis file at every startup, so that what a restarted node
        // reloads is the bridge as the chain left it.
        if let Some(bridge) = gs.ledger.bridge() {
            self.put_bridge(&mut batch, bridge)?;
        }
        self.db.write_opt(batch, &sync_opts())?;
        self.tokens_landed(tokens_staged);
        self.multisig_landed(multisig_staged);
        Ok(())
    }

    // ---- the bridge ------------------------------------------------------

    /// Write a whole bridge state — the `meta` blob and every row of the two families — into
    /// `batch`. Used where the state is installed wholesale (genesis, truncation); `commit`
    /// writes the meta on every commit and adds the digest and burn rows its blocks produced.
    fn put_bridge(&self, batch: &mut WriteBatch, bridge: &BridgeState) -> Result<()> {
        self.put_bridge_meta(batch, bridge)?;
        for digest in &bridge.spent {
            batch.put_cf(self.cf(CF_BRIDGE_SPENT), digest.as_bytes(), []);
        }
        for (sequence, rec) in &bridge.burns {
            batch.put_cf(self.cf(CF_BRIDGE_BURNS), height_key(*sequence), encode_burn(rec)?);
        }
        Ok(())
    }

    /// The bridge's `meta` blob(s) into `batch`: the v1 blob always, the v2 blob exactly when the
    /// bridge has a v2 half (bridge rules v2) — and the v2 key deleted otherwise, so a truncation
    /// or a rewrite can never leave a stale one behind.
    fn put_bridge_meta(&self, batch: &mut WriteBatch, bridge: &BridgeState) -> Result<()> {
        batch.put_cf(self.cf(CF_META), META_BRIDGE_STATE, bincode::serialize(&bridge.meta())?);
        match bridge.meta_v2() {
            Some(v2) => batch.put_cf(self.cf(CF_META), META_BRIDGE_STATE_V2, bincode::serialize(&v2)?),
            None => batch.delete_cf(self.cf(CF_META), META_BRIDGE_STATE_V2),
        }
        match bridge.replay_floor() {
            Some(floor) => batch.put_cf(self.cf(CF_META), META_BRIDGE_REPLAY_FLOOR, bincode::serialize(floor)?),
            None => batch.delete_cf(self.cf(CF_META), META_BRIDGE_REPLAY_FLOOR),
        }
        match bridge.rotation_meta() {
            Some(rotation) => batch.put_cf(self.cf(CF_META), META_BRIDGE_ROTATION, bincode::serialize(&rotation)?),
            None => batch.delete_cf(self.cf(CF_META), META_BRIDGE_ROTATION),
        }
        match &bridge.fees {
            Some(fees) => batch.put_cf(self.cf(CF_META), META_BRIDGE_FEES, bincode::serialize(fees)?),
            None => batch.delete_cf(self.cf(CF_META), META_BRIDGE_FEES),
        }
        Ok(())
    }

    /// The registry's v0.5.4 half into `batch` (audit v4): written exactly when it is not the
    /// default, deleted otherwise — the v1 blob `META_TOKENS` is written by every caller as it
    /// always was.
    fn put_tokens_ext(&self, batch: &mut WriteBatch, tokens: Option<&randprotocol_core::ledger::tokens::TokenRegistry>) -> Result<()> {
        match tokens.map(|t| t.ext()).filter(|e| **e != randprotocol_core::ledger::tokens::RegistryExt::default()) {
            // JSON, not bincode (audit v5 review note): the struct has grown a field per release
            // and a positional blob stops decoding the moment a field is appended; a
            // self-describing one reads an absent field as its default.
            Some(ext) => batch.put_cf(
                self.cf(CF_META),
                META_TOKENS_V2,
                serde_json::to_vec(&RegistryExtDisk::from(ext)).map_err(|e| StorageError::Corrupt(format!("tokens_v2: {e}")))?,
            ),
            None => batch.delete_cf(self.cf(CF_META), META_TOKENS_V2),
        }
        Ok(())
    }

    /// The registry into `batch` (audit v6 TOK-1, issue #86). Without `tokens.incremental_root`
    /// — every chain through 20 — the v1 blob [`META_TOKENS`] whole, exactly as every build
    /// before this one wrote it. Under the field: the header under [`META_TOKENS_HEADER`], the
    /// blob deleted, and one row per token whose `rand-token-leaf-2` leaf differs from the row
    /// this store holds ([`Storage::token_rows`]) — a token no block changed costs no write —
    /// plus a delete for every row at or past `next_index` (a truncation's). The caller lands
    /// the returned record with [`Storage::tokens_landed`] once the batch is on disk, and
    /// [`Storage::put_tokens_ext`] writes the extension beside either layout as before.
    fn stage_tokens(&self, batch: &mut WriteBatch, tokens: Option<&TokenRegistry>) -> Result<TokenRowsStaged> {
        let mut staged = TokenRowsStaged::default();
        let Some((registry, leaves)) = tokens.and_then(|t| t.leaf_hashes().map(|l| (t, l))) else {
            batch.put_cf(self.cf(CF_META), META_TOKENS, bincode::serialize(&tokens.cloned())?);
            batch.delete_cf(self.cf(CF_META), META_TOKENS_HEADER);
            return Ok(staged);
        };
        batch.delete_cf(self.cf(CF_META), META_TOKENS);
        let header = TokensHeaderDisk {
            registration_fee: registry.registration_fee,
            next_index: registry.next_index(),
            mint_cap_per_day: registry.mint_cap_per_day(),
        };
        batch.put_cf(
            self.cf(CF_META),
            META_TOKENS_HEADER,
            serde_json::to_vec(&header).map_err(|e| StorageError::Corrupt(format!("tokens_header: {e}")))?,
        );
        let mut cache = self.token_rows.lock().unwrap_or_else(|e| e.into_inner());
        if cache.is_none() {
            let mut held = BTreeMap::new();
            for (index, info) in self.token_rows_on_disk()? {
                held.insert(index, randprotocol_core::ledger::tokens::leaf_v2(&info));
            }
            *cache = Some(held);
        }
        let held = cache.as_ref().expect("loaded above");
        for (n, leaf) in leaves.iter().enumerate() {
            let index = randprotocol_core::ledger::tokens::FIRST_TOKEN_INDEX + n as u32;
            if held.get(&index) != Some(leaf) {
                let info = registry.get(index).ok_or_else(|| StorageError::Corrupt(format!("the registry's leaf {index} has no token")))?;
                batch.put_cf(self.cf(CF_META), token_row_key(index), bincode::serialize(info)?);
                staged.rows.push((index, Some(*leaf)));
            }
        }
        for index in held.range(registry.next_index()..).map(|(i, _)| *i) {
            batch.delete_cf(self.cf(CF_META), token_row_key(index));
            staged.rows.push((index, None));
        }
        Ok(staged)
    }

    /// Records what [`Storage::stage_tokens`] wrote once its batch is on disk: the cache now
    /// says those rows hold those leaves (or are gone).
    fn tokens_landed(&self, staged: TokenRowsStaged) {
        if staged.rows.is_empty() {
            return;
        }
        let mut cache = self.token_rows.lock().unwrap_or_else(|e| e.into_inner());
        let held = cache.get_or_insert_with(BTreeMap::new);
        let mut written = 0;
        for (index, leaf) in staged.rows {
            match leaf {
                Some(leaf) => {
                    held.insert(index, leaf);
                    written += 1;
                }
                None => {
                    held.remove(&index);
                }
            }
        }
        self.token_rows_written.fetch_add(written, std::sync::atomic::Ordering::Relaxed);
    }

    /// How many token rows this store has written since it was opened (audit v6 TOK-1): the
    /// tests' probe that a commit writes the tokens its blocks changed and no other.
    pub fn token_rows_written(&self) -> usize {
        self.token_rows_written.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Every token row under [`TOKEN_ROW_PREFIX`], in index order, each decoded.
    fn token_rows_on_disk(&self) -> Result<Vec<(u32, randprotocol_core::ledger::tokens::TokenInfo)>> {
        let mut rows = Vec::new();
        for item in self.db.iterator_cf(self.cf(CF_META), IteratorMode::From(TOKEN_ROW_PREFIX, rocksdb::Direction::Forward)) {
            let (k, v) = item?;
            if !k.starts_with(TOKEN_ROW_PREFIX) {
                break;
            }
            let index = <[u8; 4]>::try_from(&k[TOKEN_ROW_PREFIX.len()..])
                .map(u32::from_be_bytes)
                .map_err(|_| StorageError::Corrupt("token row key".into()))?;
            rows.push((index, bincode::deserialize(&v)?));
        }
        Ok(rows)
    }

    /// Delete every bridge row and the `meta` blobs into `batch`.
    fn clear_bridge(&self, batch: &mut WriteBatch) -> Result<()> {
        for name in BRIDGE_CFS {
            for item in self.db.iterator_cf(self.cf(name), IteratorMode::Start) {
                let (k, _) = item?;
                batch.delete_cf(self.cf(name), k);
            }
        }
        batch.delete_cf(self.cf(CF_META), META_BRIDGE_STATE);
        batch.delete_cf(self.cf(CF_META), META_BRIDGE_STATE_V2);
        batch.delete_cf(self.cf(CF_META), META_BRIDGE_REPLAY_FLOOR);
        batch.delete_cf(self.cf(CF_META), META_BRIDGE_ROTATION);
        batch.delete_cf(self.cf(CF_META), META_BRIDGE_FEES);
        Ok(())
    }

    /// The bridge's whole-state half — the emitter, the source emitters, the guardian sets and
    /// the burn sequence — or `None` on a chain without a bridge.
    ///
    /// Decoded **strictly**: the blob lost two fields with the RPL token standard (the asset
    /// registry and its `next_index`, which moved to [`META_TOKENS`]), and plain
    /// `bincode::deserialize` ignores trailing bytes — it would read a pre-RPL blob's `assets`
    /// map length as this struct's `burn_sequence` and answer `Ok` with a bridge that never
    /// existed. Rejecting the trailing bytes turns that into the decode error it is. Chain 14 is
    /// a fresh datadir, so no live node has such a blob; what this rules out is a node pointed at
    /// an old one reading nonsense as state.
    pub fn bridge_meta(&self) -> Result<Option<BridgeMeta>> {
        use bincode::Options as _;
        match self.get_meta_raw(META_BRIDGE_STATE)? {
            // `with_fixint_encoding` is what plain `bincode::serialize` writes (`put_bridge`);
            // `DefaultOptions` rejects trailing bytes, which is the whole point here.
            Some(bytes) => Ok(Some(
                bincode::DefaultOptions::new().with_fixint_encoding().deserialize(&bytes)?,
            )),
            None => Ok(None),
        }
    }

    /// The v2 half of the bridge blob (bridge rules v2): the rotation nonce and the rules, `None`
    /// on a chain whose genesis has no `rules_v2` — chain 14 — where the key is never written.
    /// Decoded strictly like [`Self::bridge_meta`], for the same reason.
    pub fn bridge_meta_v2(&self) -> Result<Option<BridgeMetaV2>> {
        use bincode::Options as _;
        match self.get_meta_raw(META_BRIDGE_STATE_V2)? {
            Some(bytes) => Ok(Some(
                bincode::DefaultOptions::new().with_fixint_encoding().deserialize(&bytes)?,
            )),
            None => Ok(None),
        }
    }

    /// The inbound replay floor (C15-1): empty on a chain whose genesis has none — chain 15 and
    /// every earlier chain — where the key is never written. Decoded strictly like
    /// [`Self::bridge_meta`].
    pub fn bridge_replay_floor(&self) -> Result<BTreeMap<u16, u64>> {
        use bincode::Options as _;
        match self.get_meta_raw(META_BRIDGE_REPLAY_FLOOR)? {
            Some(bytes) => Ok(bincode::DefaultOptions::new().with_fixint_encoding().deserialize(&bytes)?),
            None => Ok(BTreeMap::new()),
        }
    }

    /// The rotation half of the bridge blob (audit v6, BRG-14): the rules and the pending
    /// rotations, `None` on a chain whose genesis has no `bridge.rotation` — chain 18 — where the
    /// key is never written. Decoded strictly like [`Self::bridge_meta`].
    pub fn bridge_rotation_meta(&self) -> Result<Option<BridgeRotationMeta>> {
        use bincode::Options as _;
        match self.get_meta_raw(META_BRIDGE_ROTATION)? {
            Some(bytes) => Ok(Some(bincode::DefaultOptions::new().with_fixint_encoding().deserialize(&bytes)?)),
            None => Ok(None),
        }
    }

    /// The genesis `bridge.fees` group (v0.6.8), `None` on a chain without it — chains 14 to 19 —
    /// where the key is never written. Decoded strictly like [`Self::bridge_meta`].
    pub fn bridge_fees(&self) -> Result<Option<BridgeFees>> {
        use bincode::Options as _;
        match self.get_meta_raw(META_BRIDGE_FEES)? {
            Some(bytes) => Ok(Some(bincode::DefaultOptions::new().with_fixint_encoding().deserialize(&bytes)?)),
            None => Ok(None),
        }
    }

    /// The outbound burn message with this sequence, for guardians to sign — with its fee split
    /// on a chain with `bridge.fees` ([`decode_burn`]).
    pub fn bridge_burn(&self, sequence: u64) -> Result<Option<BridgeBurnRecord>> {
        match self.db.get_cf(self.cf(CF_BRIDGE_BURNS), height_key(sequence))? {
            Some(bytes) => Ok(Some(decode_burn(&bytes)?)),
            None => Ok(None),
        }
    }

    /// Rebuild the bridge from the `meta` blob plus the two families. `None` when the blob is
    /// absent, which is how a chain without a bridge — and, once `init_genesis` has run, only
    /// such a chain — looks on disk.
    fn load_bridge(&self) -> Result<Option<BridgeState>> {
        let Some(meta) = self.bridge_meta()? else { return Ok(None) };
        let mut spent = BTreeSet::new();
        for item in self.db.iterator_cf(self.cf(CF_BRIDGE_SPENT), IteratorMode::Start) {
            let (k, _) = item?;
            let arr: [u8; 32] = k
                .as_ref()
                .try_into()
                .map_err(|_| StorageError::Corrupt("bridge_spent key has wrong length".into()))?;
            spent.insert(Hash(arr));
        }
        let mut burns = BTreeMap::new();
        for item in self.db.iterator_cf(self.cf(CF_BRIDGE_BURNS), IteratorMode::Start) {
            let (_, v) = item?;
            let rec = decode_burn(&v)?;
            burns.insert(rec.sequence, rec);
        }
        let mut bridge = BridgeState::from_parts_with_rotation(
            meta,
            self.bridge_meta_v2()?,
            self.bridge_replay_floor()?,
            spent,
            burns,
            self.bridge_rotation_meta()?,
        );
        // v0.6.8: the fee group, from its own key (and re-applied from the genesis file by
        // `node::reload_ledger`, the file being the authority for a genesis parameter).
        bridge.fees = self.bridge_fees()?;
        Ok(Some(bridge))
    }

    // ---- the shielded pool ----------------------------------------------

    /// The leaf at `index`, or `None` past the end of the tree.
    pub fn note(&self, index: u64) -> Result<Option<NoteRow>> {
        self.get(CF_NOTES, &height_key(index))
    }

    /// Up to `limit` consecutive leaves starting at `from`, in tree order: what a wallet pages
    /// through to trial-decrypt.
    pub fn notes_from(&self, from: u64, limit: usize) -> Result<Vec<(u64, NoteRow)>> {
        let mode = IteratorMode::From(&height_key(from), rocksdb::Direction::Forward);
        let mut out = Vec::new();
        for item in self.db.iterator_cf(self.cf(CF_NOTES), mode) {
            if out.len() >= limit {
                break;
            }
            let (k, v) = item?;
            out.push((be_u64(k.as_ref(), "note key")?, bincode::deserialize(&v)?));
        }
        Ok(out)
    }

    /// The lowest leaf index whose row is at height >= `height`, or `notes_count()` if none is.
    ///
    /// Binary search: the `notes` family is dense from zero and its rows' heights are
    /// non-decreasing in index, because `commit` appends blocks in ascending height and
    /// `truncate_to` only deletes a suffix.
    pub(crate) fn first_note_at_or_after(&self, height: u64) -> Result<u64> {
        let count = self.notes_count()?;
        let (mut lo, mut hi) = (0u64, count);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let row = self
                .note(mid)?
                .ok_or_else(|| StorageError::Corrupt(format!("notes family has a gap at index {mid}")))?;
            if row.height >= height {
                hi = mid
            } else {
                lo = mid + 1
            }
        }
        Ok(lo)
    }

    /// Every leaf appended by blocks in `from_height..=to_height`, in tree order, at most
    /// `max_rows` of them (truncated, never an error). One binary search, then a forward scan.
    pub fn notes_in_heights(&self, from_height: u64, to_height: u64, max_rows: usize) -> Result<Vec<(u64, NoteRow)>> {
        if from_height > to_height || max_rows == 0 {
            return Ok(Vec::new());
        }
        let start = self.first_note_at_or_after(from_height)?;
        let mode = IteratorMode::From(&height_key(start), rocksdb::Direction::Forward);
        let mut out = Vec::new();
        for item in self.db.iterator_cf(self.cf(CF_NOTES), mode) {
            if out.len() >= max_rows {
                break;
            }
            let (k, v) = item?;
            let row: NoteRow = bincode::deserialize(&v)?;
            // Heights are non-decreasing in index, so the first row past the range ends the scan.
            if row.height > to_height {
                break;
            }
            out.push((be_u64(k.as_ref(), "note key")?, row));
        }
        Ok(out)
    }

    /// The number of leaves, i.e. the index the next note gets. The family is dense from zero,
    /// so this is the last key plus one rather than a scan.
    pub fn notes_count(&self) -> Result<u64> {
        match self.db.iterator_cf(self.cf(CF_NOTES), IteratorMode::End).next() {
            Some(item) => Ok(be_u64(item?.0.as_ref(), "note key")? + 1),
            None => Ok(0),
        }
    }

    /// The height of the block that spent `nf`, or `None` if it is unspent.
    pub fn nullifier_height(&self, nf: &Word8) -> Result<Option<u64>> {
        match self.db.get_cf(self.cf(CF_NULLIFIERS), word8_to_bytes(nf))? {
            Some(v) => Ok(Some(be_u64(&v, "nullifier height")?)),
            None => Ok(None),
        }
    }

    pub fn nullifiers_count(&self) -> Result<u64> {
        Ok(self.db.iterator_cf(self.cf(CF_NULLIFIERS), IteratorMode::Start).count() as u64)
    }

    /// Nullifiers spent at or after `from_height`, oldest first, at most `limit` of them.
    ///
    /// The family is keyed by nullifier (membership is what admission asks of it), so a
    /// height-ordered listing is a scan and a sort. That is affordable at testnet sizes and is
    /// the price of not keeping a second index consistent across commit and truncation.
    pub fn nullifiers_from(&self, from_height: u64, limit: usize) -> Result<Vec<(u64, Word8)>> {
        let mut out = Vec::new();
        for item in self.db.iterator_cf(self.cf(CF_NULLIFIERS), IteratorMode::Start) {
            let (k, v) = item?;
            let height = be_u64(&v, "nullifier height")?;
            if height >= from_height {
                out.push((height, word8(k.as_ref(), "nullifier key")?));
            }
        }
        out.sort();
        out.truncate(limit);
        Ok(out)
    }

    /// The commitment-tree root at the end of block `height`, if it is still in the window.
    pub fn anchor(&self, height: u64) -> Result<Option<Word8>> {
        match self.db.get_cf(self.cf(CF_ANCHORS), height_key(height))? {
            Some(v) => Ok(Some(word8(&v, "anchor")?)),
            None => Ok(None),
        }
    }

    /// The newest stored anchor: the root a prover should build against.
    pub fn latest_anchor(&self) -> Result<Option<(u64, Word8)>> {
        match self.db.iterator_cf(self.cf(CF_ANCHORS), IteratorMode::End).next() {
            Some(item) => {
                let (k, v) = item?;
                Ok(Some((be_u64(k.as_ref(), "anchor key")?, word8(&v, "anchor")?)))
            }
            None => Ok(None),
        }
    }

    /// The commitment-tree frontier at the committed head.
    pub fn tree(&self) -> Result<CommitmentTree> {
        let bytes = self.get_meta_raw(META_TREE)?.ok_or(StorageError::NotInitialized)?;
        Ok(bincode::deserialize(&bytes)?)
    }

    /// The bundle guest commitment this chain's genesis pinned.
    pub fn hc_bundle(&self) -> Result<Word8> {
        let bytes = self.get_meta_raw(META_HC_BUNDLE)?.ok_or(StorageError::NotInitialized)?;
        word8(&bytes, "hc_bundle meta")
    }

    pub fn validator(&self, a: &Address) -> Result<Option<ValidatorEntry>> {
        match self.db.get_cf(self.cf(CF_VALIDATORS), a.as_bytes())? {
            Some(bytes) => Ok(Some(decode_validator(&bytes)?)),
            None => Ok(None),
        }
    }

    /// The whole register, in address order.
    ///
    /// **Read on every commit**, not just by the RPC: F1b's write-by-difference (`Storage::commit`)
    /// compares the ledger's entries against these stored rows and writes only the ones that
    /// moved, so this is an O(register) read and bincode decode on the consensus loop per block.
    /// At 18 validators that is noise, and the unbounded-growth argument F1b was written for
    /// applies to the read as well as to the write — if it ever matters, compare raw stored bytes
    /// against `bincode::serialize(entry)` through a raw iterator, or diff against the pre-block
    /// in-memory ledger. (The earlier claim that this is "small by construction —
    /// `MAX_VALIDATORS` rows plus whatever has fallen below the minimum" was wrong twice over:
    /// nothing bounds how many entries fall below the minimum, and `commit` now depends on this
    /// function every block. F1 review Minor 2.)
    ///
    /// The commit diff has **no delete pass** because nothing in `randprotocol-core` ever removes
    /// a register entry (no `validators.remove`/`retain` exists). If a removal is ever added,
    /// `commit` must gain one, or a deleted validator would stay on disk for ever.
    pub fn register(&self) -> Result<BTreeMap<Address, ValidatorEntry>> {
        let mut out = BTreeMap::new();
        for item in self.db.iterator_cf(self.cf(CF_VALIDATORS), IteratorMode::Start) {
            let (k, v) = item?;
            let arr: [u8; 32] = k
                .as_ref()
                .try_into()
                .map_err(|_| StorageError::Corrupt("validator key has wrong length".into()))?;
            out.insert(Address(arr), decode_validator(&v)?);
        }
        Ok(out)
    }

    /// The validator set of `epoch`, as it was recorded when that epoch's first block committed.
    pub fn epoch_set(&self, epoch: u64) -> Result<Option<ValidatorSet>> {
        self.get(CF_EPOCH_SETS, &height_key(epoch))
    }

    /// Every recorded epoch set, for a resuming replica (`HotStuff::resume`).
    pub fn load_epoch_sets(&self) -> Result<EpochSets> {
        let mut sets = EpochSets::default();
        for item in self.db.iterator_cf(self.cf(CF_EPOCH_SETS), IteratorMode::Start) {
            let (k, v) = item?;
            sets.insert(be_u64(k.as_ref(), "epoch set key")?, bincode::deserialize(&v)?);
        }
        Ok(sets)
    }

    /// The supply counters as of the head. A database written before this family existed has
    /// none; zeros are what `verify_chain` then reports a mismatch against, and a repair
    /// rewrites them from the replay.
    pub fn supply(&self) -> Result<Supply> {
        Ok(self.get_meta_raw(META_SUPPLY)?.map(|b| bincode::deserialize(&b)).transpose()?.unwrap_or_default())
    }

    /// The faucet's `(epoch, minted_in_epoch)` as of the head (audit v4, STAKE-2) — `supply()`'s
    /// twin, with the same rule for a database written before the key existed: `(0, 0)`, which
    /// on a chain without a `staking` section is also the only value it ever holds.
    pub fn faucet_epoch_counters(&self) -> Result<(u64, u64)> {
        Ok(self.get_meta_raw(META_FAUCET_EPOCH)?.map(|b| bincode::deserialize(&b)).transpose()?.unwrap_or_default())
    }

    /// The bond queue as of the head — `faucet_epoch_counters()`'s twin, with the same rule for
    /// a database written before the key existed: empty.
    pub fn bond_queue(&self) -> Result<Vec<randprotocol_core::ledger::QueuedStake>> {
        Ok(self.get_meta_raw(META_BOND_QUEUE)?.map(|b| bincode::deserialize(&b)).transpose()?.unwrap_or_default())
    }

    /// The admitted set as of the head (audit v6, STAKE-2) — `bond_queue()`'s twin: empty on a
    /// database without the key, which is every chain without `staking.admission_by_vote`.
    pub fn admitted(&self) -> Result<BTreeSet<Address>> {
        Ok(self.get_meta_raw(META_ADMITTED)?.map(|b| bincode::deserialize(&b)).transpose()?.unwrap_or_default())
    }

    /// Write the admitted set beside the rest of the head's state — present while it holds a
    /// key, deleted otherwise, so a chain that never admits anyone never gains the row.
    fn put_admitted(&self, batch: &mut WriteBatch, admitted: &BTreeSet<Address>) -> Result<()> {
        if admitted.is_empty() {
            batch.delete_cf(self.cf(CF_META), META_ADMITTED);
        } else {
            batch.put_cf(self.cf(CF_META), META_ADMITTED, bincode::serialize(admitted)?);
        }
        Ok(())
    }

    /// The jail as of the head (audit v6, STAKE-1) — `admitted()`'s twin: empty on a database
    /// without the key, which is every chain without `staking.slashing`.
    pub fn jailed(&self) -> Result<BTreeMap<Address, u64>> {
        Ok(self.get_meta_raw(META_JAILED)?.map(|b| bincode::deserialize(&b)).transpose()?.unwrap_or_default())
    }

    fn put_jailed(&self, batch: &mut WriteBatch, jailed: &BTreeMap<Address, u64>) -> Result<()> {
        if jailed.is_empty() {
            batch.delete_cf(self.cf(CF_META), META_JAILED);
        } else {
            batch.put_cf(self.cf(CF_META), META_JAILED, bincode::serialize(jailed)?);
        }
        Ok(())
    }

    /// The per-minter faucet counters as of the head (the hardening fork, monorepo #94) —
    /// `jailed()`'s twin: empty on a database without the key, which is every chain and every
    /// height before the fork.
    pub fn faucet_minted_by(&self) -> Result<BTreeMap<Address, u64>> {
        Ok(self.get_meta_raw(META_FAUCET_MINTERS)?.map(|b| bincode::deserialize(&b)).transpose()?.unwrap_or_default())
    }

    fn put_faucet_minted_by(&self, batch: &mut WriteBatch, minted: &BTreeMap<Address, u64>) -> Result<()> {
        if minted.is_empty() {
            batch.delete_cf(self.cf(CF_META), META_FAUCET_MINTERS);
        } else {
            batch.put_cf(self.cf(CF_META), META_FAUCET_MINTERS, bincode::serialize(minted)?);
        }
        Ok(())
    }

    /// The stake ceilings as of the head (the second hardening fork, monorepo #94) —
    /// `faucet_minted_by()`'s twin: empty on a database without the key.
    pub fn stake_ceilings(&self) -> Result<BTreeMap<Address, u64>> {
        Ok(self.get_meta_raw(META_STAKE_CEILINGS)?.map(|b| bincode::deserialize(&b)).transpose()?.unwrap_or_default())
    }

    fn put_stake_ceilings(&self, batch: &mut WriteBatch, ceilings: &BTreeMap<Address, u64>) -> Result<()> {
        if ceilings.is_empty() {
            batch.delete_cf(self.cf(CF_META), META_STAKE_CEILINGS);
        } else {
            batch.put_cf(self.cf(CF_META), META_STAKE_CEILINGS, bincode::serialize(ceilings)?);
        }
        Ok(())
    }

    /// The vesting register as of the head (genesis vesting), `None` on a chain without the
    /// section.
    pub fn vesting(&self) -> Result<Option<randprotocol_core::ledger::vesting::VestingRegister>> {
        self.get_meta_raw(META_VESTING)?
            .map(|b| serde_json::from_slice(&b).map_err(|e| StorageError::Corrupt(format!("vesting: {e}"))))
            .transpose()
    }

    /// Write the register beside the rest of the head's state — present when the chain has one,
    /// deleted otherwise (the `put_tokens_ext` rule).
    fn put_vesting(
        &self,
        batch: &mut WriteBatch,
        v: Option<&randprotocol_core::ledger::vesting::VestingRegister>,
    ) -> Result<()> {
        match v {
            Some(v) => batch.put_cf(
                self.cf(CF_META),
                META_VESTING,
                serde_json::to_vec(v).map_err(|e| StorageError::Corrupt(format!("vesting: {e}")))?,
            ),
            None => batch.delete_cf(self.cf(CF_META), META_VESTING),
        }
        Ok(())
    }

    /// Program state as of the head (RPL-2), `None` on a chain without the section.
    pub fn program_state(&self) -> Result<Option<randprotocol_core::ledger::program_state::ProgramState>> {
        self.get_meta_raw(META_PROGRAM_STATE)?
            .map(|b| bincode::deserialize(&b).map_err(|e| StorageError::Corrupt(format!("program state: {e}"))))
            .transpose()
    }

    /// The multisig register as of the head, `None` on a chain without the section: the totals
    /// row and every account row, assembled (each leaf hashed once; MSA-4). What `load_ledger`
    /// and `rand-node verify` read; a single account is [`Storage::multisig_account`].
    pub fn multisig(&self) -> Result<Option<randprotocol_core::ledger::multisig::MultisigRegister>> {
        let Some(totals) = self.multisig_totals()? else { return Ok(None) };
        let accounts = self.multisig_rows_on_disk()?;
        randprotocol_core::ledger::multisig::MultisigRegister::assemble(totals, accounts)
            .map(Some)
            .map_err(|e| StorageError::Corrupt(format!("multisig register: {e}")))
    }

    /// The register's totals row, `None` on a chain without the section.
    fn multisig_totals(&self) -> Result<Option<randprotocol_core::ledger::multisig::RegisterTotals>> {
        self.get_meta_raw(META_MULTISIG_TOTALS)?
            .map(|b| bincode::deserialize(&b).map_err(|e| StorageError::Corrupt(format!("multisig register totals: {e}"))))
            .transpose()
    }

    /// Whether this store holds a multisig register (the chain has the section).
    pub fn multisig_enabled(&self) -> Result<bool> {
        Ok(self.get_meta_raw(META_MULTISIG_TOTALS)?.is_some())
    }

    /// One multisig account by id — one row read, not the register (`rand_getMultisig`); `None`
    /// for an unknown id or a chain without the section.
    pub fn multisig_account(&self, id: &[u8; 32]) -> Result<Option<randprotocol_core::ledger::multisig::Account>> {
        self.db
            .get_cf(self.cf(CF_MULTISIG_ACCOUNTS), id)?
            .map(|b| bincode::deserialize(&b).map_err(|e| StorageError::Corrupt(format!("multisig account {}: {e}", hex::encode(id)))))
            .transpose()
    }

    /// Every account row, by id.
    fn multisig_rows_on_disk(&self) -> Result<BTreeMap<[u8; 32], randprotocol_core::ledger::multisig::Account>> {
        let mut rows = BTreeMap::new();
        for item in self.db.iterator_cf(self.cf(CF_MULTISIG_ACCOUNTS), IteratorMode::Start) {
            let (k, v) = item?;
            let id: [u8; 32] = k.as_ref().try_into().map_err(|_| StorageError::Corrupt(format!("multisig account row key of {} bytes", k.len())))?;
            let a = bincode::deserialize(&v).map_err(|e| StorageError::Corrupt(format!("multisig account {}: {e}", hex::encode(id))))?;
            rows.insert(id, a);
        }
        Ok(rows)
    }

    /// Split a pre-audit-v10 one-blob register ([`META_MULTISIG`]) into the totals row and one
    /// row per account, once, at open; the blob is deleted in the same batch. A store without
    /// the blob (fresh, or already migrated) pays one key read.
    fn migrate_multisig_blob(&self) -> Result<()> {
        let Some(blob) = self.get_meta_raw(META_MULTISIG)? else { return Ok(()) };
        let legacy: LegacyMultisigRegister = bincode::deserialize(&blob).map_err(|e| StorageError::Corrupt(format!("pre-v10 multisig register blob: {e}")))?;
        let totals = randprotocol_core::ledger::multisig::RegisterTotals {
            create_fee: legacy.create_fee,
            max_accounts: None,
            issued: legacy.issued,
            rand_in: legacy.rand_in,
            rand_out: legacy.rand_out,
            base_out: legacy.base_out,
            accounts: legacy.accounts.len() as u64,
        };
        let reg = randprotocol_core::ledger::multisig::MultisigRegister::assemble(totals, legacy.accounts)
            .map_err(|e| StorageError::Corrupt(format!("pre-v10 multisig register blob: {e}")))?;
        let mut batch = WriteBatch::default();
        let staged = self.stage_multisig(&mut batch, Some(&reg))?;
        batch.delete_cf(self.cf(CF_META), META_MULTISIG);
        self.db.write_opt(batch, &sync_opts())?;
        self.multisig_landed(staged);
        tracing::info!("multisig register: the one-blob row was split into {} account rows (audit v10, MSA-4)", reg.len());
        Ok(())
    }

    /// Write it beside the rest of the head's state — present when the chain has the section,
    /// deleted otherwise (`put_vesting`'s rule).
    fn put_program_state(
        &self,
        batch: &mut WriteBatch,
        p: Option<&randprotocol_core::ledger::program_state::ProgramState>,
    ) -> Result<()> {
        match p {
            Some(p) => batch.put_cf(self.cf(CF_META), META_PROGRAM_STATE, bincode::serialize(p)?),
            None => batch.delete_cf(self.cf(CF_META), META_PROGRAM_STATE),
        }
        Ok(())
    }

    /// The perps state as of the head (RPL-3), `None` on a chain without the section.
    pub fn perps(&self) -> Result<Option<randprotocol_core::ledger::perps::Perps>> {
        // `decode_persisted` (audit v10, PERP-6): a row this build wrote, or the pre-v10 shape a
        // chain-21 node wrote before the roll, its collateral counters starting at 0.
        let Some(row) = self.get_meta_raw(META_PERPS)? else { return Ok(None) };
        let mut perps = randprotocol_core::ledger::perps::Perps::decode_persisted(&row)
            .map_err(|e| StorageError::Corrupt(format!("perps state: {e}")))?;
        let rows = self.perp_digest_rows()?;
        if !rows.is_empty() {
            // Inline digests are from before the rows existed, so they sort first.
            let inline = perps.digest_log().iter().map(|(h, d)| (h, *d));
            perps.set_digest_log(inline.chain(rows).collect());
        }
        Ok(Some(perps))
    }

    /// The perps state without its digest rows: what a reader that needs neither the root nor the
    /// log asks for, so a public RPC call does not walk a row per block.
    pub fn perps_head(&self) -> Result<Option<randprotocol_core::ledger::perps::Perps>> {
        self.get_meta_raw(META_PERPS)?
            .map(|row| {
                randprotocol_core::ledger::perps::Perps::decode_persisted(&row)
                    .map_err(|e| StorageError::Corrupt(format!("perps state: {e}")))
            })
            .transpose()
    }

    /// `D_h` while `height` is pending: one row read.
    pub fn perp_digest(&self, height: u64) -> Result<Option<randprotocol_core::notes::Word8>> {
        match self.db.get_cf(self.cf(CF_META), Self::perp_digest_key(height))? {
            Some(value) => Ok(Some(bincode::deserialize(&value).map_err(|e| StorageError::Corrupt(format!("perp digest {height}: {e}")))?)),
            // A store from before the rows, until its first commit moves them.
            None => Ok(self.perps_head()?.and_then(|p| p.digest(height))),
        }
    }

    /// The lowest `limit` pending heights, ascending, and whether more follow them.
    pub fn perp_pending_heights(&self, limit: usize) -> Result<(Vec<u64>, bool)> {
        let mut heights: Vec<u64> = self.perps_head()?.map(|p| p.pending_heights()).unwrap_or_default();
        heights.truncate(limit.saturating_add(1));
        let start = IteratorMode::From(META_PERP_DIGEST_PREFIX, rocksdb::Direction::Forward);
        for item in self.db.iterator_cf(self.cf(CF_META), start) {
            if heights.len() > limit {
                break;
            }
            let Some(height) = Self::perp_digest_height(&item?.0) else { break };
            heights.push(height);
        }
        let more = heights.len() > limit;
        heights.truncate(limit);
        Ok((heights, more))
    }

    fn perp_digest_key(height: u64) -> Vec<u8> {
        let mut key = META_PERP_DIGEST_PREFIX.to_vec();
        key.extend_from_slice(&height.to_be_bytes());
        key
    }

    fn perp_digest_height(key: &[u8]) -> Option<u64> {
        let tail = key.strip_prefix(META_PERP_DIGEST_PREFIX)?;
        Some(u64::from_be_bytes(tail.try_into().ok()?))
    }

    /// Every stored digest row, ascending.
    fn perp_digest_rows(&self) -> Result<Vec<(u64, randprotocol_core::notes::Word8)>> {
        let start = IteratorMode::From(META_PERP_DIGEST_PREFIX, rocksdb::Direction::Forward);
        let mut rows = Vec::new();
        for item in self.db.iterator_cf(self.cf(CF_META), start) {
            let (key, value) = item?;
            let Some(height) = Self::perp_digest_height(&key) else { break };
            let digest = bincode::deserialize(&value).map_err(|e| StorageError::Corrupt(format!("perp digest {height}: {e}")))?;
            rows.push((height, digest));
        }
        Ok(rows)
    }

    /// The stored digest rows' lowest and highest heights, read without walking the rows between.
    fn perp_digest_bounds(&self) -> Result<Option<(u64, u64)>> {
        let first = IteratorMode::From(META_PERP_DIGEST_PREFIX, rocksdb::Direction::Forward);
        let Some(item) = self.db.iterator_cf(self.cf(CF_META), first).next() else { return Ok(None) };
        let Some(low) = Self::perp_digest_height(&item?.0) else { return Ok(None) };
        let top = Self::perp_digest_key(u64::MAX);
        let last = IteratorMode::From(&top, rocksdb::Direction::Reverse);
        let Some(item) = self.db.iterator_cf(self.cf(CF_META), last).next() else { return Ok(None) };
        Ok(Self::perp_digest_height(&item?.0).map(|high| (low, high)))
    }

    /// Stage the rows of `heights` for deletion, walking only what is stored there.
    fn stage_delete_perp_digests(&self, batch: &mut WriteBatch, from: u64, to: u64) -> Result<()> {
        let start = Self::perp_digest_key(from);
        for item in self.db.iterator_cf(self.cf(CF_META), IteratorMode::From(&start, rocksdb::Direction::Forward)) {
            let (key, _) = item?;
            match Self::perp_digest_height(&key) {
                Some(height) if height <= to => batch.delete_cf(self.cf(CF_META), key),
                _ => break,
            }
        }
        Ok(())
    }

    /// Write it beside the rest of the head's state — present when the chain has the section,
    /// deleted otherwise (`put_program_state`'s rule). The digests go as rows, and only the ones
    /// the store lacks: this runs at every commit and the log grows by a row per block. Rows a
    /// state proof covered, or above the ledger after a truncation, go in the same batch.
    fn put_perps(&self, batch: &mut WriteBatch, p: Option<&randprotocol_core::ledger::perps::Perps>) -> Result<()> {
        let bounds = self.perp_digest_bounds()?;
        let Some(p) = p else {
            batch.delete_cf(self.cf(CF_META), META_PERPS);
            if let Some((low, high)) = bounds {
                self.stage_delete_perp_digests(batch, low, high)?;
            }
            return Ok(());
        };
        // I-2: v0.8.x's bincode, plus a trailer it ignores (`Perps::encode_persisted`).
        batch.put_cf(self.cf(CF_META), META_PERPS, p.encode_persisted_head());
        let log = p.digest_log();
        let stored_top = bounds.map_or(0, |(_, high)| high);
        let wanted_top = log.last_height().unwrap_or(0);
        // Below the rows too: a ledger restored by a truncation can hold heights a later state
        // proof had removed from the store.
        let below = bounds.and_then(|(low, _)| low.checked_sub(1));
        let missing_below = below.into_iter().flat_map(|top| log.range(0..=top));
        for (height, digest) in log.range(stored_top.saturating_add(1)..=u64::MAX).chain(missing_below) {
            batch.put_cf(self.cf(CF_META), Self::perp_digest_key(height), bincode::serialize(digest)?);
        }
        if let Some((low, high)) = bounds {
            if low <= p.proved_height {
                self.stage_delete_perp_digests(batch, low, p.proved_height)?;
            }
            if high > wanted_top {
                self.stage_delete_perp_digests(batch, wanted_top.saturating_add(1), high)?;
            }
        }
        Ok(())
    }

    /// CON-60: the state-proof shapes this node recorded ([`Self::note_perp_proof_shape`]),
    /// oldest first; empty when none (or the row does not decode: it is only a cache).
    pub fn perp_proof_shapes(&self) -> Result<Vec<randprotocol_core::confidential::ProofShape>> {
        Ok(self.get_meta_raw(META_PERP_SHAPES)?.and_then(|b| bincode::deserialize(&b).ok()).unwrap_or_default())
    }

    /// CON-60: record `shape` (a state proof of it verified here, or a committed block carried
    /// one), keeping the last [`PERP_SHAPES_KEPT`]. Written only when it is new.
    pub fn note_perp_proof_shape(&self, shape: randprotocol_core::confidential::ProofShape) -> Result<()> {
        // One read-modify-write at a time: verdicts for two new shapes record both.
        static RECORD: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _one = RECORD.lock().unwrap_or_else(|e| e.into_inner());
        let mut shapes = self.perp_proof_shapes()?;
        if shapes.contains(&shape) {
            return Ok(());
        }
        shapes.push(shape);
        if shapes.len() > PERP_SHAPES_KEPT {
            shapes.drain(..shapes.len() - PERP_SHAPES_KEPT);
        }
        self.db.put_cf(self.cf(CF_META), META_PERP_SHAPES, bincode::serialize(&shapes)?)?;
        Ok(())
    }

    /// CON-60: the shapes of the state proofs in the last `blocks` committed blocks, newest
    /// first, deduplicated, at most `limit` (the walk stops there) — the startup warm's second
    /// source, for a node that predates [`META_PERP_SHAPES`].
    pub fn recent_perp_proof_shapes(
        &self,
        blocks: u64,
        limit: usize,
        executor: &dyn randprotocol_core::confidential::ConfidentialExecutor,
    ) -> Result<Vec<randprotocol_core::confidential::ProofShape>> {
        let head = self.head()?.height;
        let mut out = Vec::new();
        for h in (head.saturating_sub(blocks)..=head).rev() {
            if out.len() >= limit {
                break;
            }
            let Some(b) = self.block_by_height(h)? else { continue };
            for tx in &b.transactions {
                if let Action::PerpStateProof { proof, .. } = &tx.action {
                    if let Some(shape) = executor.perp_proof_shape(proof) {
                        if !out.contains(&shape) {
                            out.push(shape);
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    /// The perp input words block `height` closed with (RPL-3), `None` for a height this store
    /// holds no row for: one a state proof has covered (pruned), one above the head, or any
    /// height of a chain without the section.
    pub fn perp_inputs(&self, height: u64) -> Result<Option<Vec<u32>>> {
        self.db
            .get_cf(self.cf(CF_PERP_INPUTS), height_key(height))?
            .map(|b| {
                bincode::deserialize(&b).map_err(|e| StorageError::Corrupt(format!("perp inputs at {height}: {e}")))
            })
            .transpose()
    }

    /// Store block `height`'s words on their own, fsynced — the repair's path
    /// (`check_and_repair_chain` putting back what the replay re-derived). A committed block's
    /// words go in its own commit batch instead.
    pub fn put_perp_inputs(&self, height: u64, words: &[u32]) -> Result<()> {
        let mut batch = WriteBatch::default();
        batch.put_cf(self.cf(CF_PERP_INPUTS), height_key(height), bincode::serialize(words)?);
        self.db.write_opt(batch, &sync_opts())?;
        Ok(())
    }

    /// Delete every row at or under `upto`, fsynced: the heights a state proof has covered,
    /// which no prover needs again.
    pub fn prune_perp_inputs(&self, upto: u64) -> Result<()> {
        let mut batch = WriteBatch::default();
        self.stage_prune_perp_inputs(&mut batch, upto)?;
        self.db.write_opt(batch, &sync_opts())?;
        Ok(())
    }

    /// [`Self::prune_perp_inputs`] into `batch`. The family holds only the heights above the
    /// proved one (at most a few windows), so the scan from the start is short.
    fn stage_prune_perp_inputs(&self, batch: &mut WriteBatch, upto: u64) -> Result<()> {
        for item in self.db.iterator_cf(self.cf(CF_PERP_INPUTS), IteratorMode::Start) {
            let (k, _) = item?;
            if be_u64(k.as_ref(), "perp inputs key")? > upto {
                break;
            }
            batch.delete_cf(self.cf(CF_PERP_INPUTS), k);
        }
        Ok(())
    }

    /// The first replayed height whose stored row is missing or differs from `replayed`'s words
    /// (`verify_chain`), as the problem to report.
    fn perp_inputs_problem(&self, replayed: &[(u64, Vec<u32>)]) -> Option<String> {
        for (h, words) in replayed {
            match self.perp_inputs(*h) {
                Ok(Some(stored)) if stored == *words => {}
                Ok(Some(_)) => {
                    return Some(format!("stored perp input words at height {h} do not match the replayed chain's"))
                }
                Ok(None) => {
                    return Some(format!(
                        "stored perp input words at height {h} are missing; the replayed chain has them"
                    ))
                }
                Err(e) => return Some(format!("perp input words at height {h} unreadable: {e}")),
            }
        }
        None
    }

    /// The multisig register beside the rest of the head's state — present when the chain has
    /// the section, deleted otherwise (`put_program_state`'s rule). The totals row is written
    /// whole (it is small); of the account rows, only those whose leaf is not what the store
    /// holds (`multisig_rows`, loaded from the rows on first use), and rows for accounts the
    /// register no longer has (a truncate) are deleted — `stage_tokens`' pattern (MSA-4). The
    /// caller records the result with [`Storage::multisig_landed`] once the batch is on disk.
    fn stage_multisig(&self, batch: &mut WriteBatch, m: Option<&randprotocol_core::ledger::multisig::MultisigRegister>) -> Result<MultisigRowsStaged> {
        let mut staged = MultisigRowsStaged::default();
        let Some(reg) = m else {
            batch.delete_cf(self.cf(CF_META), META_MULTISIG_TOTALS);
            batch.delete_cf(self.cf(CF_META), META_MULTISIG);
            // By handle, not `cf()`: the pre-v0.3 layout tests run `init_genesis` over a handle
            // without this family, and a chain without the section has no rows to drop anyway.
            if let Some(cf) = self.db.cf_handle(CF_MULTISIG_ACCOUNTS) {
                for item in self.db.iterator_cf(cf, IteratorMode::Start) {
                    let (k, _) = item?;
                    batch.delete_cf(cf, &k);
                    if let Ok(id) = <[u8; 32]>::try_from(k.as_ref()) {
                        staged.rows.push((id, None));
                    }
                }
            }
            return Ok(staged);
        };
        batch.put_cf(self.cf(CF_META), META_MULTISIG_TOTALS, bincode::serialize(&reg.totals())?);
        let mut cache = self.multisig_rows.lock().unwrap_or_else(|e| e.into_inner());
        if cache.is_none() {
            let held = self.multisig_rows_on_disk()?.iter().map(|(id, a)| (*id, a.leaf(id))).collect();
            *cache = Some(held);
        }
        let held = cache.as_ref().expect("loaded above");
        for (id, leaf) in reg.leaves() {
            if held.get(id) != Some(leaf) {
                let a = reg.get(id).ok_or_else(|| StorageError::Corrupt(format!("the register's leaf {} has no account", hex::encode(id))))?;
                batch.put_cf(self.cf(CF_MULTISIG_ACCOUNTS), id, bincode::serialize(a)?);
                staged.rows.push((*id, Some(*leaf)));
            }
        }
        for id in held.keys().filter(|id| !reg.leaves().contains_key(*id)) {
            batch.delete_cf(self.cf(CF_MULTISIG_ACCOUNTS), id);
            staged.rows.push((*id, None));
        }
        Ok(staged)
    }

    /// Records what [`Storage::stage_multisig`] wrote once its batch is on disk.
    fn multisig_landed(&self, staged: MultisigRowsStaged) {
        if staged.rows.is_empty() {
            return;
        }
        let mut cache = self.multisig_rows.lock().unwrap_or_else(|e| e.into_inner());
        let held = cache.get_or_insert_with(BTreeMap::new);
        let mut written = 0;
        for (id, leaf) in staged.rows {
            match leaf {
                Some(leaf) => {
                    held.insert(id, leaf);
                    written += 1;
                }
                None => {
                    held.remove(&id);
                }
            }
        }
        self.multisig_rows_written.fetch_add(written, std::sync::atomic::Ordering::Relaxed);
    }

    /// How many multisig account rows this store has written since it was opened (MSA-4): the
    /// tests' probe that a commit writes the accounts its blocks changed and no other.
    pub fn multisig_rows_written(&self) -> usize {
        self.multisig_rows_written.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Tests: install `reg` as the stored register, whatever the store held (the rows that
    /// differ are rewritten, stale ones deleted) — what the old one-blob `put` did.
    #[cfg(test)]
    pub(crate) fn put_multisig_for_testing(&self, m: Option<&randprotocol_core::ledger::multisig::MultisigRegister>) -> Result<()> {
        let mut batch = WriteBatch::default();
        let staged = self.stage_multisig(&mut batch, m)?;
        self.db.write_opt(batch, &sync_opts())?;
        self.multisig_landed(staged);
        Ok(())
    }

    /// The voted RAND/USD price as of the head (`fees.usd_subsidy`, `META_RAND_PRICE`), `None` on
    /// a chain without the section, before its first price, and on a database written before the
    /// key existed.
    pub fn rand_price(&self) -> Result<Option<randprotocol_core::ledger::rand_price::RandPrice>> {
        self.get_meta_raw(META_RAND_PRICE)?
            .map(|b| bincode::deserialize(&b).map_err(|e| StorageError::Corrupt(format!("rand price: {e}"))))
            .transpose()
    }

    /// The price beside the rest of the head's state — present while the ledger holds one,
    /// deleted otherwise (`put_multisig`'s rule).
    fn put_rand_price(&self, batch: &mut WriteBatch, p: Option<&randprotocol_core::ledger::rand_price::RandPrice>) -> Result<()> {
        match p {
            Some(p) => batch.put_cf(self.cf(CF_META), META_RAND_PRICE, bincode::serialize(p)?),
            None => batch.delete_cf(self.cf(CF_META), META_RAND_PRICE),
        }
        Ok(())
    }

    /// The randomness beacon's state as of the head (genesis `beacon`, `META_BEACON`): `None` on
    /// a chain without the section.
    pub fn beacon(&self) -> Result<Option<randprotocol_core::ledger::beacon::BeaconState>> {
        self.get_meta_raw(META_BEACON)?
            .map(|b| bincode::deserialize(&b).map_err(|e| StorageError::Corrupt(format!("beacon: {e}"))))
            .transpose()
    }

    /// The beacon beside the rest of the head's state. Without one the batch is left alone —
    /// not even a delete: a chain without the section never touches the key.
    fn put_beacon(&self, batch: &mut WriteBatch, b: Option<&randprotocol_core::ledger::beacon::BeaconState>) -> Result<()> {
        if let Some(b) = b {
            batch.put_cf(self.cf(CF_META), META_BEACON, bincode::serialize(b)?);
        }
        Ok(())
    }

    /// Give `ledger` (fresh from `load_ledger`, which reads no beacon) the stored beacon state,
    /// under the genesis `beacon` section — [`Storage::restore_reference_block_window`]'s twin,
    /// called beside it. A no-op without the section: no row is read, so chain 21 loads exactly
    /// as before and a row another build left is not taken up. `commit_delay_blocks` is the
    /// genesis file's, whatever the row says. A chain with the section whose database holds no
    /// row is a database that is not this chain's.
    pub fn restore_beacon(&self, ledger: &mut Ledger, gs: &GenesisState) -> Result<()> {
        let Some(genesis) = gs.ledger.beacon() else { return Ok(()) };
        let mut state = self
            .beacon()?
            .ok_or_else(|| StorageError::Corrupt("the genesis has a beacon section and the database holds no beacon state".into()))?;
        state.commit_delay_blocks = genesis.commit_delay_blocks;
        ledger.set_beacon(Some(state));
        Ok(())
    }

    /// Σ of the registration fees burned under `tokens.burn_registration_fee` as of the head
    /// (audit v5, TOK-2) — `supply()`'s twin, with the same rule for a database written before
    /// the key existed: 0, which on a chain without the gate is also the only value it holds.
    pub fn registration_fees_burned(&self) -> Result<u64> {
        Ok(self.get_meta_raw(META_REGISTRATION_FEES_BURNED)?.map(|b| bincode::deserialize(&b)).transpose()?.unwrap_or_default())
    }

    /// Σ of the bundle bases (whole floors under `fees.burn_floor`) burned under `fees.burn_base`
    /// as of the head (`META_BASE_FEES_BURNED`)
    /// — `registration_fees_burned()`'s twin, with the same rule for a database written before the
    /// key existed: 0, which on a chain without the flag is also the only value it holds.
    pub fn base_fees_burned(&self) -> Result<u64> {
        Ok(self.get_meta_raw(META_BASE_FEES_BURNED)?.map(|b| bincode::deserialize(&b)).transpose()?.unwrap_or_default())
    }

    /// The chain's genesis `fees` section (`META_FEES`), the default — every rule off — on a chain
    /// without one and on a database written before the key existed.
    pub fn fees_config(&self) -> Result<randprotocol_core::ledger::FeesConfig> {
        Ok(self
            .get_meta_raw(META_FEES)?
            .map(|b| serde_json::from_slice(&b).map_err(|e| StorageError::Corrupt(format!("fees: {e}"))))
            .transpose()?
            .unwrap_or_default())
    }

    /// The live gas prices as of the head (Phase 2, `META_GAS_PRICES`), or `None` on a database
    /// written before the key existed — "the genesis section's prices", which is what the
    /// ledger reads once its section is set.
    pub fn gas_prices(&self) -> Result<Option<randprotocol_core::gas::GasPrices>> {
        Ok(self.get_meta_raw(META_GAS_PRICES)?.map(|b| bincode::deserialize(&b)).transpose()?)
    }

    /// The proving-share bucket as of the head — `supply()`'s twin, with the same rule for a
    /// database written before the key existed: empty, and `verify_chain`'s replay reports or
    /// repairs the mismatch.
    pub fn unsealed_fees(&self) -> Result<std::collections::BTreeMap<Hash, (u64, randprotocol_core::Address, u64)>> {
        Ok(self.get_meta_raw(META_UNSEALED_FEES)?.map(|b| bincode::deserialize(&b)).transpose()?.unwrap_or_default())
    }

    /// The aggregator register as of the head — the same rule again.
    pub fn aggregators(&self) -> Result<std::collections::BTreeMap<randprotocol_core::Address, randprotocol_core::ledger::aggregation::AggregatorEntry>> {
        Ok(self.get_meta_raw(META_AGGREGATORS)?.map(|b| bincode::deserialize(&b)).transpose()?.unwrap_or_default())
    }

    /// The withdrawn aggregators' nonce floors as of the head (IFACE-6); empty when absent.
    pub fn retired_aggregator_nonces(&self) -> Result<std::collections::BTreeMap<randprotocol_core::Address, u64>> {
        Ok(self
            .get_meta_raw(META_RETIRED_AGGREGATOR_NONCES)?
            .map(|b| bincode::deserialize(&b))
            .transpose()?
            .unwrap_or_default())
    }

    /// Stage the nonce floors beside the register, on an aggregating chain only (every other
    /// chain's map is empty by construction, and its store never grows the key): written when
    /// non-empty, deleted when empty — a truncation can take the last withdraw away.
    fn stage_retired_aggregator_nonces(&self, batch: &mut WriteBatch, ledger: &Ledger) -> Result<()> {
        if ledger.aggregation().is_none() {
            return Ok(());
        }
        let floors = ledger.retired_aggregator_nonces();
        if floors.is_empty() {
            batch.delete_cf(self.cf(CF_META), META_RETIRED_AGGREGATOR_NONCES);
        } else {
            batch.put_cf(self.cf(CF_META), META_RETIRED_AGGREGATOR_NONCES, bincode::serialize(floors)?);
        }
        Ok(())
    }

    /// The chain's genesis aggregation section, `None` without one — and equally for a database
    /// written before the key existed, which is what `Ledger::from_parts` would have left it.
    /// Genesis truth, never changed after `init_genesis`, so a reader that needs only the config
    /// (`rand_getEmission`) reads it here rather than rebuilding the ledger through `load_ledger`.
    pub fn aggregation_config(&self) -> Result<Option<randprotocol_core::ledger::aggregation::AggregationConfig>> {
        Ok(self.get_meta_raw(META_AGGREGATION)?.map(|b| bincode::deserialize(&b)).transpose()?.flatten())
    }

    /// The RPL token registry as of the head, `None` on a chain without a `tokens` section — and
    /// equally for a database written before the key existed, which is what `Ledger::from_parts`
    /// would have left it.
    ///
    /// The v1 blob is what it always was; the v0.5.4 half (`META_TOKENS_V2`, audit v4) is
    /// re-attached when the store has one — a chain-14 store never does. A store written under
    /// `tokens.incremental_root` (audit v6 TOK-1, issue #86) holds the header and one row per
    /// token instead of the blob, and the registry is rebuilt from them with the flag on
    /// (`TokenRegistry::from_rows`; a gap or a duplicate is `Corrupt`).
    pub fn tokens(&self) -> Result<Option<randprotocol_core::ledger::tokens::TokenRegistry>> {
        let mut tokens: Option<randprotocol_core::ledger::tokens::TokenRegistry> = match self.get_meta_raw(META_TOKENS_HEADER)? {
            Some(bytes) => {
                let header: TokensHeaderDisk =
                    serde_json::from_slice(&bytes).map_err(|e| StorageError::Corrupt(format!("tokens_header: {e}")))?;
                let rows = self.token_rows_on_disk()?.into_iter().map(|(_, info)| info).collect();
                Some(
                    TokenRegistry::from_rows(header.registration_fee, header.next_index, header.mint_cap_per_day, rows)
                        .map_err(|e| StorageError::Corrupt(format!("token rows: {e}")))?,
                )
            }
            None => self.get_meta_raw(META_TOKENS)?.map(|b| bincode::deserialize(&b)).transpose()?.flatten(),
        };
        if let Some(t) = tokens.as_mut() {
            if let Some(bytes) = self.get_meta_raw(META_TOKENS_V2)? {
                // JSON since v0.5.5; a positional blob is what v0.5.4 wrote (no chain has one).
                let ext = match serde_json::from_slice::<RegistryExtDisk>(&bytes) {
                    Ok(disk) => disk.into(),
                    Err(_) => bincode::deserialize(&bytes)?,
                };
                t.set_ext(ext);
            }
        }
        Ok(tokens)
    }

    /// Every leaf in tree order. The witness source, and the check `load_ledger` runs the
    /// stored frontier against.
    fn leaves(&self) -> Result<Vec<Word8>> {
        let mut out = Vec::new();
        for item in self.db.iterator_cf(self.cf(CF_NOTES), IteratorMode::Start) {
            let (k, v) = item?;
            let index = be_u64(k.as_ref(), "note key")?;
            if index != out.len() as u64 {
                return Err(StorageError::Corrupt(format!("notes family has a gap at index {}", out.len())));
            }
            let row: NoteRow = bincode::deserialize(&v)?;
            out.push(row.cm);
        }
        Ok(out)
    }

    /// The Merkle witness of leaf `index` against the current root: `(root, siblings)` with the
    /// leaf level first, the layout the bundle guest's `MERKLE_VERIFY` reads. `None` past the
    /// end of the tree. Rebuilds a `FullTree` from `notes`, so it is `O(leaves)`.
    pub fn witness(&self, index: u64, executor: &dyn ConfidentialExecutor) -> Result<Option<(Word8, [Word8; DEPTH])>> {
        let tree = self.cached_tree(executor)?;
        if index >= tree.len() as u64 {
            return Ok(None);
        }
        Ok(tree.path(index).map(|p| (tree.root(), p)))
    }

    /// The commitment tree, built from every leaf only when the leaf count has moved since the
    /// last build (audit v3, RPC-1). See [`Storage::tree_cache`].
    fn cached_tree(&self, executor: &dyn ConfidentialExecutor) -> Result<std::sync::Arc<FullTree>> {
        let len = self.notes_count()?;
        let mut cache = self.tree_cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((built_at, tree)) = cache.as_ref() {
            if *built_at == len {
                return Ok(tree.clone());
            }
        }
        let tree = std::sync::Arc::new(FullTree::new(self.leaves()?, executor));
        self.tree_builds.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        *cache = Some((len, tree.clone()));
        Ok(tree)
    }

    /// How many full tree builds this `Storage` has done. Tests only: it is the instrument for
    /// "the cache is doing its job", which is otherwise invisible from the outside.
    pub fn tree_builds(&self) -> usize {
        self.tree_builds.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn checkpoint_build(&self) -> Option<String> {
        self.checkpoint_build.lock().unwrap().clone()
    }

    #[doc(hidden)]
    pub fn set_checkpoint_build_for_testing(&self, sha: Option<&str>) {
        *self.checkpoint_build.lock().unwrap() = sha.and_then(trusted_build).map(String::from);
    }

    #[doc(hidden)]
    pub fn ledger_loads(&self) -> usize {
        self.ledger_loads.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The checkpoint row, or `None` when there is none or it does not decode (an older layout,
    /// a torn write): either way the next startup walks and rewrites it (spec §5).
    pub fn verified_head(&self) -> Result<Option<VerifiedHead>> {
        let Some(bytes) = self.get_meta_raw(META_VERIFIED_HEAD)? else { return Ok(None) };
        match bincode::deserialize::<VerifiedHead>(&bytes) {
            Ok(v) => Ok(Some(v)),
            Err(e) => {
                tracing::warn!("startup checkpoint row does not decode ({e}); treating it as absent");
                Ok(None)
            }
        }
    }

    /// Record that this build verified the store through its current head (spec §3.2.1).
    /// Nothing is written without a trusted build; returns whether the row was written.
    ///
    /// Startup only, before consensus and sync start: it reads the head and then writes, so a
    /// commit between the two would mark a head this build never verified.
    pub fn mark_verified_head(&self) -> Result<bool> {
        let Some(build_sha) = self.checkpoint_build() else { return Ok(false) };
        let head = self.head_block()?;
        let row = VerifiedHead { height: head.height(), block_hash: head.hash(), state_root: head.header.state_root, build_sha };
        let mut batch = WriteBatch::default();
        batch.put_cf(self.cf(CF_META), META_VERIFIED_HEAD, bincode::serialize(&row)?);
        self.db.write_opt(batch, &sync_opts())?;
        Ok(true)
    }

    /// Delete the checkpoint row, synced (final review #2): any walk that reports a problem
    /// calls this before it returns or bails, so the next start walks again rather than
    /// skipping past damage a failed check found.
    pub fn clear_verified_head(&self) -> Result<()> {
        self.db.delete_cf_opt(self.cf(CF_META), META_VERIFIED_HEAD, &sync_opts())?;
        Ok(())
    }

    /// How many seal rows [`Storage::prune_sealed`] has visited since this store was opened.
    pub fn seal_rows_examined(&self) -> u64 {
        self.seal_rows_examined.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Paths for many leaves from one tree build (`rand_getWitnesses`); `None` for an index past
    /// the tree. The root is the same for every path, so it is returned once.
    pub fn witnesses(&self, indices: &[u64], executor: &dyn ConfidentialExecutor) -> Result<(Word8, Vec<Option<[Word8; DEPTH]>>)> {
        let tree = self.cached_tree(executor)?;
        let len = tree.len() as u64;
        let paths = indices.iter().map(|&i| if i < len { tree.path(i) } else { None }).collect();
        Ok((tree.root(), paths))
    }

    pub fn genesis_hash(&self) -> Result<Hash> {
        let bytes = self.get_meta_raw(META_GENESIS_HASH)?.ok_or(StorageError::NotInitialized)?;
        let arr: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| StorageError::Corrupt("genesis_hash meta has wrong length".into()))?;
        Ok(Hash(arr))
    }

    pub fn chain_id(&self) -> Result<u64> {
        let bytes = self.get_meta_raw(META_CHAIN_ID)?.ok_or(StorageError::NotInitialized)?;
        be_u64(&bytes, "chain_id meta")
    }

    /// The head height alone, without decoding the head block; `None` before `init_genesis`.
    pub fn head_height(&self) -> Result<Option<u64>> {
        match self.get_meta_raw(META_HEAD_HEIGHT)? {
            Some(bytes) => Ok(Some(be_u64(&bytes, "head_height meta")?)),
            None => Ok(None),
        }
    }

    pub fn head(&self) -> Result<Head> {
        let bytes = self.get_meta_raw(META_HEAD_HEIGHT)?.ok_or(StorageError::NotInitialized)?;
        let height = be_u64(&bytes, "head_height meta")?;
        let block = self
            .block_by_height(height)?
            .ok_or_else(|| StorageError::Corrupt(format!("head block {height} missing")))?;
        Ok(Head { height, hash: block.hash() })
    }

    pub fn head_block(&self) -> Result<Block> {
        let head = self.head()?;
        self.block_by_height(head.height)?
            .ok_or_else(|| StorageError::Corrupt(format!("head block {} missing", head.height)))
    }

    pub fn head_qc(&self) -> Result<QuorumCertificate> {
        let head = self.head()?;
        self.qc_by_height(head.height)?
            .ok_or_else(|| StorageError::Corrupt(format!("head qc {} missing", head.height)))
    }

    pub fn block_by_height(&self, h: u64) -> Result<Option<Block>> {
        match self.db.get_cf(self.cf(CF_BLOCKS), height_key(h))? {
            Some(bytes) => Ok(Some(Block::decode(&bytes)?)),
            None => Ok(None),
        }
    }

    /// The certificate of the committed block at `h` (audit v5, OPS-4). Genesis' and the
    /// head's are `CF_QCS` rows — the head is the one committed block with no committed child
    /// — and every other block's is its child's `header.justify`, which is the same QC: the
    /// commit rule hands `Action::Commit` exactly the certificate the next block carries.
    pub fn qc_by_height(&self, h: u64) -> Result<Option<QuorumCertificate>> {
        let head = self.head_height()?;
        if h == 0 || Some(h) == head {
            return self.get(CF_QCS, &height_key(h));
        }
        if head.is_none_or(|head| h > head) {
            return Ok(None);
        }
        Ok(self.block_by_height(h + 1)?.map(|child| child.header.justify))
    }

    pub fn committed_block(&self, h: u64) -> Result<Option<CommittedBlock>> {
        let Some(block) = self.block_by_height(h)? else { return Ok(None) };
        let qc = self
            .qc_by_height(h)?
            .ok_or_else(|| StorageError::Corrupt(format!("qc for block {h} missing")))?;
        // Every call transaction has exactly one receipt; a missing one means
        // the receipts CF is damaged, and serving a short list would make
        // peers reject the batch and drop us as a sync source.
        let mut receipts = Vec::new();
        for tx in &block.transactions {
            match self.receipt(&tx.hash())? {
                Some(r) => receipts.push(r),
                None => {
                    // An RPL-2 `Invoke` leaves a call's receipt too.
                    if matches!(tx.action, Action::Call { .. } | Action::Invoke { .. } | Action::InvokeAt { .. }) {
                        return Err(StorageError::Corrupt(format!(
                            "receipt for call {} in block {h} missing",
                            tx.hash()
                        )));
                    }
                }
            }
        }
        // `deposits` stays empty: this is how a block is served to a peer, and the peer
        // recomputes them by applying the block itself.
        Ok(Some(CommittedBlock { block, pruned: Vec::new(), qc, receipts, deposits: Vec::new(), aggregates: Vec::new(), perp_words: None }))
    }

    pub fn height_by_hash(&self, h: &Hash) -> Result<Option<u64>> {
        match self.db.get_cf(self.cf(CF_BLOCK_INDEX), h.as_bytes())? {
            Some(bytes) => Ok(Some(be_u64(&bytes, "block_index value")?)),
            None => Ok(None),
        }
    }

    pub fn block_by_hash(&self, h: &Hash) -> Result<Option<Block>> {
        match self.height_by_hash(h)? {
            Some(height) => self.block_by_height(height),
            None => Ok(None),
        }
    }

    /// Where a committed transaction sits, `(height, index)`, read without decoding the rest of
    /// its record: a `Raw` one carries the whole ~1.2 MB proof, and this is the lookup
    /// `rand_getTransactionStatus` makes up to 64 times a call and every `transaction`
    /// subscription makes once. Bincode's leading enum tag then `height` and `index` are the
    /// same two fields in the same order in both forms, and bincode 1's `deserialize` stops
    /// once the mirror's fields are read, ignoring the bytes after them.
    pub fn tx_location(&self, h: &Hash) -> Result<Option<(u64, u32)>> {
        /// `TxRecord`'s two variants cut down to their first two fields. The variant order and
        /// the field order must stay `TxRecord`'s (the test pins both forms to the full decode).
        #[derive(serde::Deserialize)]
        enum TxLocation {
            Raw { height: u64, index: u32 },
            Pruned { height: u64, index: u32 },
        }
        Ok(self.get::<TxLocation>(CF_TXS, h.as_bytes())?.map(|l| match l {
            TxLocation::Raw { height, index } | TxLocation::Pruned { height, index } => (height, index),
        }))
    }

    /// The transaction itself, either record form (a pruned one's proof is the marker form).
    pub fn tx_by_hash(&self, h: &Hash) -> Result<Option<Transaction>> {
        Ok(self.tx_record(h)?.map(|r| r.transaction().clone()))
    }

    /// The stored record for a transaction — `Raw` until it is sealed and pruned, `Pruned`
    /// after (spec §6.2's two forms).
    pub fn tx_record(&self, h: &Hash) -> Result<Option<TxRecord>> {
        self.get(CF_TXS, h.as_bytes())
    }

    /// One covered bundle's admission record (spec §3.2's data half): its `pv::NUM` (35) public values and
    /// declared shape — the `Raw` form's read off the stored proof, the `Pruned` form's off the
    /// record, so admission and the replay read one way regardless of pruning (spec §6.2's
    /// promise). No policy attached: finality, the window and sealing are the caller's checks
    /// (`node::assemble_covered` has admission's, `verify_chain` attaches none). `None` when
    /// the hash names no transaction or one with no bundle.
    pub fn covered_record(
        &self,
        cover: &Hash,
        profile: randprotocol_core::types::FriProfile,
    ) -> Result<Option<randprotocol_core::types::CoveredBundle>> {
        use randprotocol_core::types::CoveredBundle;
        let Some(record) = self.tx_record(cover)? else { return Ok(None) };
        match record {
            TxRecord::Raw { tx, .. } => {
                let Some(bundle) = &tx.bundle else { return Ok(None) };
                raw_proof_facts(cover, &bundle.proof, profile).map(Some)
            }
            TxRecord::Pruned { tx, public_values, shape, .. } => {
                if tx.bundle.is_none() {
                    return Ok(None);
                }
                let public_values: [u64; randprotocol_core::types::pv::NUM] = public_values.try_into().map_err(|_| {
                    StorageError::Corrupt(format!("pruned record for {cover} does not carry pv::NUM public values"))
                })?;
                Ok(Some(CoveredBundle { public_values, shape }))
            }
        }
    }

    /// Mark a covered bundle sealed by an aggregate (spec §6.1): the per-bundle mark lands,
    /// and once every bundle in its block has one, the block's flag does. `sealed_at` is the
    /// committing block's height, which the pruning gate measures against the head.
    pub fn mark_sealed(&self, bundle_hash: Hash, aggregate_tx: Hash, sealed_at: u64) -> Result<()> {
        let mut batch = rocksdb::WriteBatch::default();
        let mut key = Vec::with_capacity(33);
        key.push(b't');
        key.extend_from_slice(bundle_hash.as_bytes());
        batch.put_cf(self.cf(CF_SEALS), &key, bincode::serialize(&(aggregate_tx, sealed_at))?);
        batch.put_cf(self.cf(CF_SEALS), seal_height_key(sealed_at, &bundle_hash), []);
        self.db.write_opt(batch, &sync_opts())?;
        self.refresh_block_sealed_flag(&bundle_hash)
    }

    /// The per-block half of sealing: once every bundle-carrying transaction in the bundle's
    /// block has a mark, the block's `sealed` flag lands (spec §6.1). Split from
    /// [`Storage::mark_sealed`] because the commit path writes the bundle marks in its own
    /// batch — atomically with the block — and refreshes the flags right after it lands.
    fn refresh_block_sealed_flag(&self, bundle_hash: &Hash) -> Result<()> {
        let Some((height, _)) = self.tx_location(bundle_hash)? else { return Ok(()) };
        let block = self
            .block_by_height(height)?
            .ok_or_else(|| StorageError::Corrupt(format!("sealed bundle's block {height} missing")))?;
        let mut all_sealed = true;
        for tx in &block.transactions {
            if tx.bundle.is_some() && self.sealed_by(&tx.hash())?.is_none() {
                all_sealed = false;
                break;
            }
        }
        if all_sealed {
            let block_hash = block.hash();
            let mut key = Vec::with_capacity(33);
            key.push(b'b');
            key.extend_from_slice(block_hash.as_bytes());
            let mut batch = rocksdb::WriteBatch::default();
            batch.put_cf(self.cf(CF_SEALS), &key, bincode::serialize(&true)?);
            self.db.write_opt(batch, &sync_opts())?;
        }
        Ok(())
    }

    /// The aggregate that sealed a bundle, if one has (spec §6.1): its hash and the height it
    /// committed at.
    pub fn sealed_by(&self, bundle_hash: &Hash) -> Result<Option<(Hash, u64)>> {
        let mut key = Vec::with_capacity(33);
        key.push(b't');
        key.extend_from_slice(bundle_hash.as_bytes());
        match self.db.get_cf(self.cf(CF_SEALS), &key)? {
            Some(bytes) => Ok(Some(bincode::deserialize(&bytes)?)),
            None => Ok(None),
        }
    }

    /// The raw transaction hash a pruned proof hash maps to, if any — the sealed form's
    /// serving index by proof hash (the marker form hashes to the raw hash too; this index
    /// answers the question from the proof's side).
    pub fn tx_hash_by_proof_hash(&self, proof_hash: &Hash) -> Result<Option<Hash>> {
        let mut key = Vec::with_capacity(33);
        key.push(b'p');
        key.extend_from_slice(proof_hash.as_bytes());
        match self.db.get_cf(self.cf(CF_SEALS), &key)? {
            Some(bytes) => Ok(Some(bincode::deserialize(&bytes)?)),
            None => Ok(None),
        }
    }

    /// The payment facts of a committed aggregate (spec §5.4), written with its block:
    /// `(subsidy, proving_shares, n)` — the minted part, the covered excesses' sum, and the
    /// schedule index it minted at.
    pub fn aggregate_payment(&self, aggregate: &Hash) -> Result<Option<(u64, u64, u64)>> {
        let mut key = Vec::with_capacity(33);
        key.push(b'a');
        key.extend_from_slice(aggregate.as_bytes());
        match self.db.get_cf(self.cf(CF_SEALS), &key)? {
            Some(bytes) => Ok(Some(bincode::deserialize(&bytes)?)),
            None => Ok(None),
        }
    }

    /// Whether every bundle in a block is sealed (spec §6.1's per-block flag).
    pub fn block_sealed(&self, block_hash: &Hash) -> Result<bool> {
        let mut key = Vec::with_capacity(33);
        key.push(b'b');
        key.extend_from_slice(block_hash.as_bytes());
        match self.db.get_cf(self.cf(CF_SEALS), &key)? {
            Some(bytes) => Ok(bincode::deserialize(&bytes)?),
            None => Ok(false),
        }
    }

    /// The pruning pass (spec §6.2 — policy, never consensus): every bundle sealed for at
    /// least `window` blocks whose record is still `Raw` becomes its `Pruned` form, the 34
    /// public values and the declared shape filled from the stored proof. Aggregate
    /// transactions and unsealed bundles are never touched — the first are bundle-less, the
    /// second have no mark. The due marks come from the height index, at most
    /// [`PRUNE_SEALED_PASS_MAX`] a pass (INTERFACE-9), so a pass's work is what came due, not
    /// the store's whole sealed history. Returns how many records it rewrote.
    pub fn prune_sealed(&self, head_height: u64, window: u64, profile: randprotocol_core::types::FriProfile) -> Result<u64> {
        self.prune_sealed_with(head_height, window, PRUNE_SEALED_PASS_MAX, &|tx_hash, proof| raw_proof_facts(tx_hash, proof, profile))
    }

    /// [`Storage::prune_sealed`] with the raw proof's reader passed in: the production reader
    /// decodes a real zkVM proof ([`raw_proof_facts`]); a test passes one for a stub-proved
    /// bundle, whose bytes the real one cannot read, so the pass itself runs without a
    /// recursion fixture. Rewrites at most `max` records.
    pub(crate) fn prune_sealed_with(
        &self,
        head_height: u64,
        window: u64,
        max: u64,
        read: &dyn Fn(&Hash, &[u8]) -> Result<randprotocol_core::types::CoveredBundle>,
    ) -> Result<u64> {
        // The due marks, from the height index (INTERFACE-9): its rows sort by `sealed_at`, so
        // the walk stops at the first mark still inside its window, and a handled row is deleted
        // — a pass visits what came due since the last one, never the whole sealed history.
        let mut due: Vec<(Box<[u8]>, u64, Hash)> = Vec::new();
        for item in self.db.iterator_cf(self.cf(CF_SEALS), IteratorMode::From(b"h", rocksdb::Direction::Forward)) {
            if due.len() as u64 >= max {
                break;
            }
            let (k, _) = item?;
            if k.first() != Some(&b'h') {
                break;
            }
            if k.len() != 41 {
                return Err(StorageError::Corrupt("seal height key has wrong length".into()));
            }
            let sealed_at = u64::from_be_bytes(k[1..9].try_into().expect("8 bytes"));
            if sealed_at.saturating_add(window) > head_height {
                break;
            }
            let bundle_hash = Hash(k[9..].try_into().expect("32 bytes"));
            due.push((k, sealed_at, bundle_hash));
        }
        let mut pruned = 0u64;
        for (k, sealed_at, bundle_hash) in due {
            self.seal_rows_examined.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let mut batch = WriteBatch::default();
            batch.delete_cf(self.cf(CF_SEALS), &k);
            // A row whose mark no longer says what it did (dropped with a truncated aggregate,
            // or re-sealed at another height, which wrote its own row) is only dropped; so is
            // one whose record is gone, not a bundle, or already pruned.
            let current = self.sealed_by(&bundle_hash)?.is_some_and(|(_, at)| at == sealed_at);
            if current {
                match self.tx_record(&bundle_hash)? {
                    // Pruned by a build that left the block row raw: the row shrinks now.
                    Some(record @ TxRecord::Pruned { .. }) => self.stage_pruned(&mut batch, &record)?,
                    Some(TxRecord::Raw { height, index, tx }) => {
                        if let Some(bundle) = &tx.bundle {
                            let randprotocol_core::types::CoveredBundle { public_values, shape } = read(&bundle_hash, &bundle.proof)?;
                            let proof_hash = Hash::digest(&bundle.proof);
                            let mut pruned_tx = tx.clone();
                            let mut marker = PRUNED_PROOF_MARKER.to_vec();
                            marker.extend_from_slice(proof_hash.as_bytes());
                            pruned_tx.bundle.as_mut().expect("checked above").proof = marker;
                            let record = TxRecord::Pruned {
                                height,
                                index,
                                tx_hash: bundle_hash,
                                tx: pruned_tx,
                                proof_hash,
                                public_values: public_values.to_vec(),
                                shape,
                            };
                            self.stage_pruned(&mut batch, &record)?;
                            pruned += 1;
                        }
                    }
                    None => {}
                }
            }
            self.db.write_opt(batch, &sync_opts())?;
        }
        Ok(pruned)
    }

    /// Write one `Pruned` record over its raw one, with the proof-hash index entry beside it and
    /// the block row shrunk to match ([`Storage::stage_pruned`]), in one synced batch — the
    /// pruning pass's write, and the only way a `Pruned` record reaches the store besides a
    /// sealed-form sync's commit. `pub(crate)` so a test can store the pruned form of a stub-proved bundle, whose
    /// proof the pass (which decodes a real one) cannot read.
    #[cfg(test)]
    pub(crate) fn put_pruned(&self, record: &TxRecord) -> Result<()> {
        let mut batch = rocksdb::WriteBatch::default();
        self.stage_pruned(&mut batch, record)?;
        self.db.write_opt(batch, &sync_opts())?;
        Ok(())
    }

    /// [`Storage::put_pruned`]'s rows, staged into the caller's batch (the pruning pass writes
    /// them with the index row it drops): the record, its proof-hash row, and — INTERFACE-9 —
    /// the block row, whose transaction at the record's index becomes the record's marker form.
    ///
    /// The block row is the second stored copy of the transaction, and the one that carried the
    /// ~1.3 MB proof after the record had dropped it. Rewritten, it is byte for byte the row a
    /// block synced in sealed form is stored as (`commit`: "stored as served"), which every
    /// reader already takes: `sealed_form_of` serves the record's form whichever row it finds;
    /// `verify_chain` replays a marker through the record (INTERFACE-3); the deletes resolve it
    /// through the proof-hash row. The block hash cannot move — the marker form hashes to the
    /// raw hash, the proof entering the id by digest — and both halves are checked before the
    /// row is written. A block row already gone (history pruning) leaves only the record.
    fn stage_pruned(&self, batch: &mut WriteBatch, record: &TxRecord) -> Result<()> {
        let TxRecord::Pruned { height, index, tx_hash, tx, proof_hash, .. } = record else {
            return Err(StorageError::Corrupt("put_pruned takes a pruned record".into()));
        };
        batch.put_cf(self.cf(CF_TXS), tx_hash.as_bytes(), bincode::serialize(record)?);
        batch.put_cf(self.cf(CF_SEALS), [b"p".as_slice(), proof_hash.as_bytes()].concat(), bincode::serialize(tx_hash)?);
        if let Some(mut block) = self.block_by_height(*height)? {
            let slot = block.transactions.get_mut(*index as usize).ok_or_else(|| {
                StorageError::Corrupt(format!("pruned record for {tx_hash} names index {index} past block {height}'s end"))
            })?;
            if slot.hash() != *tx_hash || tx.hash() != *tx_hash {
                return Err(StorageError::Corrupt(format!(
                    "pruned record for {tx_hash} does not match block {height}'s transaction {index}"
                )));
            }
            if slot != tx {
                *slot = tx.clone();
                if !block.verify_tx_root() {
                    return Err(StorageError::Corrupt(format!("block {height} does not keep its root in pruned form")));
                }
                batch.put_cf(self.cf(CF_BLOCKS), height_key(*height), block.encode());
            }
        }
        Ok(())
    }

    /// The retention floor: 0 on a store that never pruned.
    pub fn prune_floor(&self) -> Result<u64> {
        match self.get_meta_raw(META_PRUNE_FLOOR)? {
            Some(b) => be_u64(&b, "prune_floor meta"),
            None => Ok(0),
        }
    }

    /// The history-retention pass (history pruning spec §1 — policy, never consensus). Walks up
    /// from the floor and deletes the per-block rows of every block whose timestamp is older
    /// than `cutoff_ms`, stopping at `keep_from`, after `max_blocks`, at the first block at or
    /// past the cutoff, or at a hole (a torn store is not pruned over). Block 0 is never
    /// deleted. The deletes and the new floor land in one synced batch. Returns the number of
    /// blocks deleted; the ledger families are never touched.
    pub fn prune_history(&self, cutoff_ms: u64, keep_from: u64, max_blocks: u64) -> Result<u64> {
        let floor = self.prune_floor()?.max(1);
        let mut h = floor;
        let mut batch = WriteBatch::default();
        let mut deleted = 0u64;
        while h < keep_from && deleted < max_blocks {
            let Some(block) = self.block_by_height(h)? else {
                if h == floor && self.torn_floor_warned.swap(h, std::sync::atomic::Ordering::Relaxed) != h {
                    tracing::warn!("history pruning: block {h} missing at the floor; the store is torn, nothing pruned");
                }
                break;
            };
            if block.header.timestamp_ms >= cutoff_ms {
                break;
            }
            self.stage_block_delete(&mut batch, &block)?;
            deleted += 1;
            h += 1;
        }
        if deleted == 0 {
            return Ok(0);
        }
        batch.put_cf(self.cf(CF_META), META_PRUNE_FLOOR, height_key(h));
        self.db.write_opt(batch, &sync_opts())?;
        Ok(deleted)
    }

    /// Every row a committed block owns, staged for deletion: the block, its QC, its hash
    /// index, its sealed flag, and per transaction the record, the receipt and its program
    /// index row, the aggregate's cover marks and payment facts, and the pruned form's
    /// proof-hash row. Ledger families are not the block's to delete.
    fn stage_block_delete(&self, batch: &mut WriteBatch, block: &Block) -> Result<()> {
        let hk = height_key(block.height());
        let hash = block.hash();
        batch.delete_cf(self.cf(CF_BLOCKS), hk);
        // Since v0.5.5 (OPS-4) only genesis and the head have a `qcs` row; deleting an absent
        // key is free and covers a v0.5.4-era database whose one-time QC prune did not run.
        batch.delete_cf(self.cf(CF_QCS), hk);
        batch.delete_cf(self.cf(CF_BLOCK_INDEX), hash.as_bytes());
        batch.delete_cf(self.cf(CF_SEALS), [b"b".as_slice(), hash.as_bytes()].concat());
        for tx in &block.transactions {
            // A block stored in sealed form (synced so, or pruned here since INTERFACE-9) carries
            // a marker-form bundle whose record is keyed by the raw hash the 'p' row names;
            // everything else is keyed by its own hash.
            let key = match tx.bundle.as_ref().and_then(|b| randprotocol_core::notes::pruned_proof_hash(&b.proof)) {
                Some(ph) => {
                    let pkey = [b"p".as_slice(), ph.as_bytes()].concat();
                    match self.db.get_cf(self.cf(CF_SEALS), &pkey)? {
                        Some(v) => bincode::deserialize::<Hash>(&v)?,
                        None => tx.hash(),
                    }
                }
                None => tx.hash(),
            };
            batch.delete_cf(self.cf(CF_TXS), key.as_bytes());
            if let Some(r) = self.receipt(&key)? {
                batch.delete_cf(self.cf(CF_RECEIPTS), key.as_bytes());
                batch.delete_cf(self.cf(CF_RECEIPTS_BY_PROGRAM), receipt_index_key(&r.program, r.height, r.index));
            }
            // The seal rows this transaction owns: the pruned form's proof-hash index (the
            // marker's hash, else the raw proof's — exactly what `prune_sealed` computes), the
            // `sealed_by` mark keyed by its own hash, and its aggregate-payment facts. An
            // `Aggregate` additionally owns its covers' `sealed_by` marks.
            if let Some(bundle) = &tx.bundle {
                let ph = randprotocol_core::notes::pruned_proof_hash(&bundle.proof)
                    .unwrap_or_else(|| Hash::digest(&bundle.proof));
                batch.delete_cf(self.cf(CF_SEALS), [b"p".as_slice(), ph.as_bytes()].concat());
            }
            // Each mark takes its height-index row with it (INTERFACE-9); the row's key carries
            // the mark's height, so the mark is read before it goes.
            if let Some((_, sealed_at)) = self.sealed_by(&key)? {
                batch.delete_cf(self.cf(CF_SEALS), seal_height_key(sealed_at, &key));
            }
            batch.delete_cf(self.cf(CF_SEALS), [b"t".as_slice(), key.as_bytes()].concat());
            batch.delete_cf(self.cf(CF_SEALS), [b"a".as_slice(), key.as_bytes()].concat());
            if let randprotocol_core::types::Action::Aggregate { covers, .. } = &tx.action {
                for cover in covers {
                    if let Some((_, sealed_at)) = self.sealed_by(cover)? {
                        batch.delete_cf(self.cf(CF_SEALS), seal_height_key(sealed_at, cover));
                    }
                    batch.delete_cf(self.cf(CF_SEALS), [b"t".as_slice(), cover.as_bytes()].concat());
                    // With the mark goes the covered block's `sealed` flag, which the mark
                    // earned it. The retention pass drops a cover's block before its aggregate's
                    // (the cover is always older), so this only bites under truncation, where the
                    // covered block can survive the aggregate that sealed it.
                    if let Some((height, _)) = self.tx_location(cover)? {
                        if let Some(covered_block) = self.block_by_height(height)? {
                            batch.delete_cf(self.cf(CF_SEALS), [b"b".as_slice(), covered_block.hash().as_bytes()].concat());
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Every seal row a height above `height` owns, found from the rows themselves rather than
    /// from the blocks (AGG-TRUNC-1: for a block that no longer decodes there is no transaction
    /// list to walk). Each key shape records or indexes its height:
    ///
    /// - `t` + bundle → `(aggregate, sealed_at)`: dropped when the aggregate that sealed it
    ///   committed above `height` (`sealed_at`), or when the bundle itself sits above it; with a
    ///   mark whose aggregate is dropped goes the covered block's `sealed` flag, which the mark
    ///   earned it (`stage_block_delete`'s rule for a decodable aggregate).
    /// - `a` + aggregate, and `p` + proof → transaction: dropped when that transaction's record
    ///   (`CF_TXS`, written in the block's own batch, so present for an undecodable block too)
    ///   sits above `height`.
    /// - `b` + block hash: dropped when the hash index puts the block above `height`. Read before
    ///   the caller's batch drops those index rows — a batch is not visible until it is written.
    fn stage_seal_rows_above(&self, batch: &mut WriteBatch, height: u64) -> Result<()> {
        // A row whose own value, or whose transaction's record, no longer reads is dropped too:
        // this runs only on a store being repaired, every seal row is derived state, and a missing
        // one errs the safe way — a bundle with no mark is not sealed (never accepted in pruned
        // form on its word), a missing proof-hash row only stops serving the sealed form, a
        // missing payment row only blanks `rand_getAggregate`'s facts.
        let tx_above = |tx: &Hash| match self.tx_location(tx) {
            Ok(at) => at.is_some_and(|(at, _)| at > height),
            Err(_) => true,
        };
        for item in self.db.iterator_cf(self.cf(CF_SEALS), IteratorMode::Start) {
            let (k, v) = item?;
            let Some((&shape, rest)) = k.split_first() else { continue };
            // The height index (INTERFACE-9): `sealed_at ‖ bundle`, dropped with its mark's rule —
            // a mark from an aggregate above `height`, or a bundle above it.
            if shape == b'h' {
                let drop = match (<[u8; 8]>::try_from(&rest[..rest.len().min(8)]), rest.get(8..).map(<[u8; 32]>::try_from)) {
                    (Ok(at), Some(Ok(bundle))) => u64::from_be_bytes(at) > height || tx_above(&Hash(bundle)),
                    _ => true,
                };
                if drop {
                    batch.delete_cf(self.cf(CF_SEALS), &k);
                }
                continue;
            }
            let Ok(id) = <[u8; 32]>::try_from(rest).map(Hash) else { continue };
            let drop = match shape {
                b't' => match bincode::deserialize::<(Hash, u64)>(&v) {
                    Ok(_) if tx_above(&id) => true,
                    Ok((_, sealed_at)) if sealed_at > height => {
                        // The kept, covered block loses the flag the mark earned it.
                        if let Ok(Some((covered_height, _))) = self.tx_location(&id) {
                            if let Ok(Some(covered_block)) = self.block_by_height(covered_height) {
                                batch.delete_cf(self.cf(CF_SEALS), [b"b".as_slice(), covered_block.hash().as_bytes()].concat());
                            }
                        }
                        true
                    }
                    Ok(_) => false,
                    Err(_) => true,
                },
                b'a' => tx_above(&id),
                b'p' => bincode::deserialize::<Hash>(&v).map_or(true, |tx| tx_above(&tx)),
                b'b' => self.height_by_hash(&id).map_or(true, |at| at.is_some_and(|at| at > height)),
                _ => false,
            };
            if drop {
                batch.delete_cf(self.cf(CF_SEALS), &k);
            }
        }
        Ok(())
    }

    /// Give the disk back: RocksDB only frees a deleted range at compaction. Compacts `blocks`
    /// over `[1, floor)` (`qcs` holds only genesis' and the head's rows since v0.5.5, OPS-4).
    /// A no-op on an archive.
    pub fn compact_pruned_history(&self) -> Result<()> {
        let floor = self.prune_floor()?;
        if floor <= 1 {
            return Ok(());
        }
        self.db.compact_range_cf(self.cf(CF_BLOCKS), Some(height_key(1)), Some(height_key(floor)));
        Ok(())
    }

    /// Merge runs of small table files (2026-10-28). Each family's files, in key order, are cut
    /// into chunks of at most [`TIDY_CHUNK_BYTES`]; a chunk of at least [`TIDY_MIN_FILES`] files
    /// averaging under [`TIDY_SMALL_FILE_BYTES`] is compacted down to the bottom level, which
    /// rewrites it as a few full-size files. Stops once `budget` bytes are rewritten (the first
    /// chunk always runs, so a pass makes progress). Returns the bytes rewritten. Policy only:
    /// the rows are unchanged, and a node killed mid-pass just leaves the rest for the next.
    pub fn tidy_small_files(&self, budget: u64) -> Result<u64> {
        let mut by_cf: BTreeMap<String, Vec<rocksdb::LiveFile>> = BTreeMap::new();
        for f in self.db.live_files()? {
            by_cf.entry(f.column_family_name.clone()).or_default().push(f);
        }
        let mut opts = rocksdb::CompactOptions::default();
        opts.set_bottommost_level_compaction(rocksdb::BottommostLevelCompaction::Force);
        let mut rewritten = 0u64;
        for (name, mut files) in by_cf {
            let Some(cf) = self.db.cf_handle(&name) else { continue };
            files.sort_by(|a, b| a.start_key.cmp(&b.start_key));
            for chunk in tidy_chunks(&files) {
                if rewritten > 0 && rewritten + chunk.bytes > budget {
                    return Ok(rewritten);
                }
                self.db.compact_range_cf_opt(cf, Some(&chunk.start), Some(&chunk.end), &opts);
                rewritten += chunk.bytes;
            }
        }
        Ok(rewritten)
    }

    /// Test hook: the seal and receipt rows a block would own after sealing and a call, written
    /// by hand so the retention pass can be seen removing them without an aggregate fixture.
    #[cfg(test)]
    pub(crate) fn put_history_rows_for_test(
        &self,
        block_hash: &Hash,
        tx: &Hash,
        proof_hash: &Hash,
        receipt: &randprotocol_core::program::CallReceipt,
    ) -> Result<()> {
        let mut batch = WriteBatch::default();
        batch.put_cf(self.cf(CF_SEALS), [b"b".as_slice(), block_hash.as_bytes()].concat(), bincode::serialize(&true)?);
        batch.put_cf(self.cf(CF_SEALS), [b"p".as_slice(), proof_hash.as_bytes()].concat(), bincode::serialize(tx)?);
        batch.put_cf(self.cf(CF_SEALS), [b"t".as_slice(), tx.as_bytes()].concat(), bincode::serialize(&(*tx, 1u64))?);
        batch.put_cf(self.cf(CF_SEALS), [b"a".as_slice(), tx.as_bytes()].concat(), bincode::serialize(&(0u64, 0u64, 0u64))?);
        batch.put_cf(self.cf(CF_RECEIPTS), tx.as_bytes(), bincode::serialize(receipt)?);
        batch.put_cf(self.cf(CF_RECEIPTS_BY_PROGRAM), receipt_index_key(&receipt.program, receipt.height, receipt.index), tx.as_bytes());
        self.db.write_opt(batch, &sync_opts())?;
        Ok(())
    }

    pub fn program(&self, id: &ProgramId) -> Result<Option<ProgramRecord>> {
        self.get(CF_PROGRAMS, id.as_bytes())
    }

    /// The public input `id` was deployed with; `None` for a program deployed without one (or
    /// not deployed at all).
    pub fn program_public(&self, id: &ProgramId) -> Result<Option<Vec<u32>>> {
        self.get(CF_PROGRAM_PUBLIC, id.as_bytes())
    }

    pub fn programs_count(&self) -> Result<u64> {
        Ok(self.db.iterator_cf(self.cf(CF_PROGRAMS), IteratorMode::Start).count() as u64)
    }

    pub fn receipt(&self, tx: &Hash) -> Result<Option<CallReceipt>> {
        self.get(CF_RECEIPTS, tx.as_bytes())
    }

    pub fn receipts_index_built(&self) -> Result<bool> {
        Ok(self.get_meta_raw(META_RECEIPTS_INDEX_BUILT)?.is_some())
    }

    /// Builds `receipts_by_program` from `receipts` once. The marker, not the family's
    /// emptiness, is the guard, so a node killed mid-backfill finishes on its next open.
    fn backfill_receipts_index(&self) -> Result<()> {
        if self.receipts_index_built()? {
            return Ok(());
        }
        let mut batch = WriteBatch::default();
        let mut n = 0u64;
        for item in self.db.iterator_cf(self.cf(CF_RECEIPTS), IteratorMode::Start) {
            let (_, v) = item?;
            let r: CallReceipt = bincode::deserialize(&v)?;
            batch.put_cf(self.cf(CF_RECEIPTS_BY_PROGRAM), receipt_index_key(&r.program, r.height, r.index), r.tx.as_bytes());
            n += 1;
            if n.is_multiple_of(1_000) {
                self.db.write(std::mem::take(&mut batch))?;
            }
        }
        batch.put_cf(self.cf(CF_META), META_RECEIPTS_INDEX_BUILT.as_bytes(), [1u8]);
        self.db.write(batch)?;
        if n > 0 {
            tracing::info!("built the receipts-by-program index from {n} receipts");
        }
        Ok(())
    }

    /// Receipts a program's calls produced, height then index, from `from` up to and including
    /// `to`, at least `limit` of them: `limit` is a soft floor at height granularity, so a page
    /// never splits a height — once it is reached, the page keeps taking the rest of the height
    /// already in progress before it stops, which can exceed `limit` by the rest of that
    /// height's calls (bounded by however many calls one block can hold). The second return is
    /// `None` when the page reached `to` or ran out of receipts, and otherwise the first height
    /// this page did not serve at all — always strictly above every height it did, so a caller
    /// resuming from it never sees a receipt twice.
    pub fn receipts_for_program(&self, program: &ProgramId, from: u64, to: u64, limit: usize) -> Result<(Vec<CallReceipt>, Option<u64>)> {
        // A zero limit never consumes a receipt, so it must never hand back a `next` either —
        // otherwise a caller that follows the cursor loops forever on the same height.
        if limit == 0 {
            return Ok((Vec::new(), None));
        }
        let start = receipt_index_key(program, from, 0);
        let mut out = Vec::new();
        let mut next = None;
        let mut last_height = None;
        for item in self.db.iterator_cf(self.cf(CF_RECEIPTS_BY_PROGRAM), IteratorMode::From(&start, rocksdb::Direction::Forward)) {
            let (k, v) = item?;
            if k.len() != 44 || &k[..32] != program.as_bytes() {
                break;
            }
            let height = u64::from_be_bytes(k[32..40].try_into().unwrap());
            if height > to {
                break;
            }
            // The floor is reached: stop, but only at the first row from a height that is not
            // the one already in progress, so this height's remaining rows are still served.
            if out.len() >= limit && last_height != Some(height) {
                next = Some(height);
                break;
            }
            let tx = Hash(v[..].try_into().map_err(|_| StorageError::Corrupt("receipt index value".into()))?);
            if let Some(r) = self.receipt(&tx)? {
                out.push(r);
                last_height = Some(height);
            }
        }
        Ok((out, next))
    }

    /// Issue #118: give `ledger` (fresh from `load_ledger`) the genesis `proof_window_blocks`,
    /// and, when it is set, the deeper anchor rows the wider window keeps. A no-op without the
    /// field, so every chain through 19 loads exactly as before.
    pub fn restore_proof_window(&self, ledger: &mut Ledger, gs: &GenesisState) -> Result<()> {
        if let Some(window) = gs.ledger.proof_window_blocks() {
            ledger.set_proof_window_blocks(Some(window));
            ledger.restore_anchors(self.newest_anchors(window as usize)?);
        }
        Ok(())
    }

    /// Issue #168: give `ledger` (fresh from `load_ledger`) the genesis
    /// `program_state.reference_block_window` and the block facts stored for it —
    /// [`Storage::restore_proof_window`]'s twin, called beside it. A no-op without the field: no
    /// row is read, so chain 21 loads exactly as before.
    pub fn restore_reference_block_window(&self, ledger: &mut Ledger, gs: &GenesisState) -> Result<()> {
        let window = gs.ledger.reference_block_window();
        if window != 0 {
            ledger.set_reference_block_window(window);
            ledger.restore_block_facts(self.newest_block_facts(window as usize)?);
        }
        Ok(())
    }

    fn block_facts_key(height: u64) -> Vec<u8> {
        let mut key = META_BLOCK_FACTS_PREFIX.to_vec();
        key.extend_from_slice(&height.to_be_bytes());
        key
    }

    fn block_facts_height(key: &[u8]) -> Option<u64> {
        Some(u64::from_be_bytes(key.strip_prefix(META_BLOCK_FACTS_PREFIX)?.try_into().ok()?))
    }

    /// The newest `n` stored block facts, oldest first.
    pub fn newest_block_facts(&self, n: usize) -> Result<Vec<randprotocol_core::ledger::program_state::BlockFacts>> {
        let top = Self::block_facts_key(u64::MAX);
        let mut facts = Vec::new();
        for item in self.db.iterator_cf(self.cf(CF_META), IteratorMode::From(&top, rocksdb::Direction::Reverse)) {
            if facts.len() >= n {
                break;
            }
            let (k, v) = item?;
            let Some(height) = Self::block_facts_height(&k) else { break };
            facts.push(bincode::deserialize(&v).map_err(|e| StorageError::Corrupt(format!("block facts {height}: {e}")))?);
        }
        facts.reverse();
        Ok(facts)
    }

    /// Stage the deletion of every block-facts row below `below` (all of them at `u64::MAX`,
    /// plus the top row).
    fn stage_delete_block_facts(&self, batch: &mut WriteBatch, below: u64) -> Result<()> {
        for item in self.db.iterator_cf(self.cf(CF_META), IteratorMode::From(META_BLOCK_FACTS_PREFIX, rocksdb::Direction::Forward)) {
            let (k, _) = item?;
            match Self::block_facts_height(&k) {
                Some(h) if h < below || below == u64::MAX => batch.delete_cf(self.cf(CF_META), k),
                _ => break,
            }
        }
        Ok(())
    }

    /// The newest `n` stored block-end roots, oldest first: the anchor window `load_ledger`
    /// reads ([`randprotocol_core::ledger::ANCHOR_WINDOW`] rows), and what `reload_ledger` re-reads
    /// on a chain whose genesis `proof_window_blocks` is wider (issue #118). The family keeps
    /// every height it was written (only `truncate_to` rewrites it), so the rows are there.
    pub fn newest_anchors(&self, n: usize) -> Result<Vec<(u64, Word8)>> {
        let mut anchors: Vec<(u64, Word8)> = Vec::new();
        for item in self.db.iterator_cf(self.cf(CF_ANCHORS), IteratorMode::End) {
            if anchors.len() >= n {
                break;
            }
            let (k, v) = item?;
            anchors.push((be_u64(k.as_ref(), "anchor key")?, word8(&v, "anchor")?));
        }
        anchors.reverse();
        Ok(anchors)
    }

    /// Rebuild the in-memory ledger from the note, nullifier, anchor, validator and program
    /// families plus the stored frontier.
    ///
    /// The frontier is checked against `executor` here rather than trusted: a tree written by a
    /// different hash function (a database carried over from another build, or a damaged blob)
    /// would otherwise be accepted and every anchor this node published afterwards would be one
    /// no other node recognises. Rebuilding a `FullTree` from the leaves is `O(leaves)` hashing,
    /// paid once at startup.
    ///
    /// The genesis parameters — the faucet and confidential switches, `epoch_blocks` and
    /// `max_program_words` — come from the genesis file, not from storage, so the ledger this
    /// returns carries their defaults. It is not a ledger to run a chain on:
    /// [`crate::node::reload_ledger`] is the one way to get a runnable one, and it sets them.
    pub fn load_ledger(&self, executor: &dyn ConfidentialExecutor) -> Result<Ledger> {
        self.ledger_loads.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let chain_id = self.chain_id()?;
        let hc_bundle = self.hc_bundle()?;
        let tree = self.tree()?;

        let leaves = self.leaves()?;
        if tree.next_index() != leaves.len() as u64 {
            return Err(StorageError::Corrupt(format!(
                "stored tree has {} leaves but the notes family has {}",
                tree.next_index(),
                leaves.len()
            )));
        }
        // With no leaves the two sides of this are `CommitmentTree::empty_root(executor)`.
        let commitments: BTreeSet<Word8> = leaves.iter().copied().collect();
        let rebuilt = FullTree::new(leaves, executor).root();
        if rebuilt != tree.root() {
            return Err(StorageError::Corrupt(
                "stored commitment tree does not hash to the notes it claims to cover".into(),
            ));
        }

        let mut nullifiers = BTreeSet::new();
        for item in self.db.iterator_cf(self.cf(CF_NULLIFIERS), IteratorMode::Start) {
            let (k, _) = item?;
            nullifiers.insert(word8(k.as_ref(), "nullifier key")?);
        }
        // The window is the newest ANCHOR_WINDOW heights; the family may hold older rows if a
        // commit wrote more than a window's worth of blocks at once. A chain whose genesis sets a
        // wider `proof_window_blocks` (issue #118) gets the rest from `reload_ledger`, which knows
        // the genesis — this function does not.
        let anchors = self.newest_anchors(randprotocol_core::ledger::ANCHOR_WINDOW)?;
        let validators = self.register()?;
        let mut programs = BTreeMap::new();
        for item in self.db.iterator_cf(self.cf(CF_PROGRAMS), IteratorMode::Start) {
            let (_, v) = item?;
            let rec: ProgramRecord = bincode::deserialize(&v)?;
            programs.insert(rec.id, rec);
        }
        let mut ledger =
            Ledger::from_parts(chain_id, hc_bundle, tree, commitments, nullifiers, anchors, validators, programs);
        // Issue #55: the deployed public words, which a call under `hardening_v6` is verified over.
        // Each row is checked against its record's digest; a program missing its row is corrupt.
        let mut public = BTreeMap::new();
        for item in self.db.iterator_cf(self.cf(CF_PROGRAM_PUBLIC), IteratorMode::Start) {
            let (k, v) = item?;
            let id = <[u8; 32]>::try_from(&k[..]).map_err(|_| StorageError::Corrupt("program_public key".into()))?;
            public.insert(Hash(id), bincode::deserialize::<Vec<u32>>(&v)?);
        }
        ledger.set_program_public(public, executor).map_err(StorageError::Corrupt)?;
        ledger.set_supply(self.supply()?);
        let (faucet_epoch, faucet_minted) = self.faucet_epoch_counters()?;
        ledger.set_faucet_epoch_counters(faucet_epoch, faucet_minted);
        ledger.set_bond_queue(self.bond_queue()?);
        ledger.set_admitted(self.admitted()?);
        ledger.set_jailed(self.jailed()?);
        ledger.set_faucet_minted_by(self.faucet_minted_by()?);
        ledger.set_stake_ceilings(self.stake_ceilings()?);
        ledger.set_registration_fees_burned(self.registration_fees_burned()?);
        ledger.set_base_fees_burned(self.base_fees_burned()?);
        if let Some(p) = self.gas_prices()? {
            ledger.set_gas_prices(p);
        }
        ledger.set_vesting(self.vesting()?);
        ledger.set_program_state(self.program_state()?);
        ledger.set_perps(self.perps()?);
        ledger.set_multisig(self.multisig()?);
        ledger.set_rand_price(self.rand_price()?);
        ledger.set_unsealed_fees(self.unsealed_fees()?);
        ledger.set_aggregators(self.aggregators()?);
        ledger.set_retired_aggregator_nonces(self.retired_aggregator_nonces()?);
        ledger.set_aggregation(self.aggregation_config()?);
        ledger.set_fees(self.fees_config()?);
        ledger.set_bridge(self.load_bridge()?);
        ledger.set_tokens(self.tokens()?);
        ledger.set_nullifier_mmr(self.nullifier_mmr()?);
        Ok(ledger)
    }

    /// Atomically append committed blocks, the state they produced, and the epoch sets the
    /// replica recorded while committing them.
    ///
    /// `epoch_sets` is `Action::RecordEpochSet` distilled: `(epoch, set)` for every epoch whose
    /// first block is in `blocks`. They go into the same batch as the blocks on purpose — a set
    /// written after the block it belongs to would be lost by a crash in between, and the epoch's
    /// QCs would become unverifiable on the next replay.
    ///
    /// `executor` is here for one reason: a bridge deposit's note commitment is computed by the
    /// chain rather than carried on the wire, so indexing it means hashing it (`created_notes`).
    pub fn commit(
        &self,
        blocks: &[CommittedBlock],
        ledger_after: &Ledger,
        epoch_sets: &[(u64, ValidatorSet)],
        executor: &dyn ConfidentialExecutor,
    ) -> Result<()> {
        if blocks.is_empty() {
            // A record without a block should not happen (the replica emits them together), but
            // dropping one silently would cost an epoch's verifiability.
            if !epoch_sets.is_empty() {
                let mut batch = WriteBatch::default();
                for (epoch, set) in epoch_sets {
                    batch.put_cf(self.cf(CF_EPOCH_SETS), height_key(*epoch), bincode::serialize(set)?);
                }
                self.db.write_opt(batch, &sync_opts())?;
            }
            return Ok(());
        }
        let head = self.head()?;
        // The startup checkpoint is carried, never created (spec §3.2.2): only a row this build
        // wrote for exactly the head this commit extends moves up with it.
        let carry = match (self.checkpoint_build(), self.verified_head()?) {
            (Some(build), Some(m)) if m.build_sha == build && m.height == head.height && m.block_hash == head.hash => Some(build),
            _ => None,
        };
        let first_height = head.height + 1;
        let mut expected_height = first_height;
        let mut expected_parent = head.hash;
        let mut next_index = self.notes_count()?;

        // The validators this commit's blocks name — their proposers, and every validator an
        // action names. Not the set of rows to write (that is the diff below), only the set that
        // *must* be in the register at all: a block naming a validator the register does not hold
        // is a corrupt commit.
        let mut touched: BTreeSet<Address> = BTreeSet::new();
        // The bridge rows these blocks add. Digests are read off the transactions rather than
        // diffed against the previous state, so a commit stays O(block); the burn log is a
        // suffix of the ledger's, taken from the sequence the last commit left behind.
        let mut has_bridge_tx = false;
        let mut spent_digests: BTreeSet<Hash> = BTreeSet::new();
        let first_burn_sequence = self.bridge_meta()?.map(|m| m.burn_sequence).unwrap_or(0);
        let mut batch = WriteBatch::default();
        // The certificate is stored once (audit v5, OPS-4): the new head's goes to `CF_QCS`,
        // and the old head's row goes — its certificate is now the first new block's `justify`.
        // Blocks inside the batch but the last never get a row: their child is in the batch.
        let last = blocks.last().expect("non-empty");
        if head.height > 0 {
            batch.delete_cf(self.cf(CF_QCS), height_key(head.height));
        }
        batch.put_cf(self.cf(CF_QCS), height_key(last.block.height()), bincode::serialize(&last.qc)?);

        for cb in blocks {
            let block = &cb.block;
            let hash = block.hash();
            if block.height() != expected_height {
                return Err(StorageError::Corrupt(format!(
                    "non-contiguous commit: expected height {expected_height}, got {}",
                    block.height()
                )));
            }
            if block.parent() != expected_parent {
                return Err(StorageError::Corrupt(format!(
                    "block {} parent {} does not match head {expected_parent}",
                    block.height(),
                    block.parent()
                )));
            }
            if cb.qc.block_hash != hash {
                return Err(StorageError::Corrupt(format!(
                    "qc for block {} certifies {} not {hash}",
                    block.height(),
                    cb.qc.block_hash
                )));
            }
            let hk = height_key(block.height());
            batch.put_cf(self.cf(CF_BLOCKS), hk, block.encode());
            batch.put_cf(self.cf(CF_BLOCK_INDEX), hash.as_bytes(), hk);
            // The notes the ledger created itself, in append order (see `CommittedBlock`). They
            // are interleaved with the transactions' own: a `Withdraw` carries no bundle, so its
            // deposit is the next leaf after whatever the transaction before it appended, and
            // each one knows the index it was given — which is what this loop checks as it goes.
            let mut deposits = cb.deposits.iter().peekable();
            for (index, tx) in block.transactions.iter().enumerate() {
                // A block that arrived in sealed form (spec §7) carries its pruned bundles in
                // marker form with a side table keyed by proof hash: those txs become their
                // Pruned records — the form the pruning pass would have produced, keyed by the
                // *raw* tx hash the table attests — and everything else a Raw record, keyed by
                // its own hash. The block itself is stored as served (marker forms included).
                let pruned = tx
                    .bundle
                    .as_ref()
                    .and_then(|b| randprotocol_core::notes::pruned_proof_hash(&b.proof))
                    .and_then(|ph| cb.pruned.iter().find(|p| p.proof_hash == ph));
                let (key, record) = match pruned {
                    Some(p) => (
                        p.tx_hash,
                        TxRecord::Pruned {
                            height: block.height(),
                            index: index as u32,
                            tx_hash: p.tx_hash,
                            tx: tx.clone(),
                            proof_hash: p.proof_hash,
                            public_values: p.public_values.clone(),
                            shape: p.shape,
                        },
                    ),
                    None => (tx.hash(), TxRecord::Raw { height: block.height(), index: index as u32, tx: tx.clone() }),
                };
                batch.put_cf(self.cf(CF_TXS), key.as_bytes(), bincode::serialize(&record)?);
                if let Some(p) = pruned {
                    batch.put_cf(
                        self.cf(CF_SEALS),
                        [b"p".as_slice(), p.proof_hash.as_bytes()].concat(),
                        bincode::serialize(&p.tx_hash)?,
                    );
                }
            }
            // The sealing marks land in the same batch (spec §6.1): atomically with the block
            // that carries the aggregate — their per-block flags refresh after it lands.
            for tx in &block.transactions {
                if let randprotocol_core::types::Action::Aggregate { covers, .. } = &tx.action {
                    for cover in covers {
                        batch.put_cf(
                            self.cf(CF_SEALS),
                            [b"t".as_slice(), cover.as_bytes()].concat(),
                            bincode::serialize(&(tx.hash(), block.height()))?,
                        );
                        batch.put_cf(self.cf(CF_SEALS), seal_height_key(block.height(), cover), []);
                    }
                }
            }
            // The aggregates' payment facts (spec §5.4), as the ledger paid them while applying
            // this very block (`cb.aggregates`, `Ledger::paid_aggregates`): the schedule index,
            // the minted subsidy — under `fees.subsidy_net_of_fees` the shortfall only
            // (`docs/fees.md` §1.3) — and the covered shares at the excess the ledger bucketed
            // them at (IFACE-7). Never recomputed here: a recomputation read each cover back from
            // the database, which misses one committed earlier in this same batch, and read `n`
            // off the batch's last ledger. So `subsidy + proving_share` is the payout note.
            // The record has no fallback, so its absence is refused rather than committed (#133):
            // a block carrying an `Aggregate` it was never executed against (an empty
            // `cb.aggregates`) would otherwise land with no `a` row, and `rand_getAggregate` would
            // answer for a sealed block without `subsidy`, `proving_share` or `n` — silently. Each
            // aggregate in the block must have exactly one record and each record must name an
            // aggregate in the block, which together make the counts equal and refuse a stale or
            // duplicated record as well as a missing one. Every production path fills the list —
            // the consensus commit from `ledger_after` (`hotstuff.rs`), the syncer from
            // `take_paid_aggregates` (`node.rs`) — so this fires only on a block assembled without
            // the ledger that applied it. `docs/rpc.md`'s `rand_getAggregate` entry says so too.
            let aggregate_txs: Vec<Hash> = block
                .transactions
                .iter()
                .filter(|tx| matches!(tx.action, Action::Aggregate { .. }))
                .map(|tx| tx.hash())
                .collect();
            if let Some(paid) = cb.aggregates.iter().find(|p| !aggregate_txs.contains(&p.tx)) {
                return Err(StorageError::Corrupt(format!(
                    "block {} has a paid-aggregate record for {}, which is no aggregate in the block",
                    block.height(),
                    paid.tx
                )));
            }
            for tx in &aggregate_txs {
                let records = cb.aggregates.iter().filter(|p| p.tx == *tx).count();
                if records != 1 {
                    return Err(StorageError::Corrupt(format!(
                        "block {} carries aggregate {tx} with {records} paid-aggregate records, not 1; \
                         the block was not committed with the ledger that applied it",
                        block.height()
                    )));
                }
            }
            for paid in &cb.aggregates {
                batch.put_cf(
                    self.cf(CF_SEALS),
                    [b"a".as_slice(), paid.tx.as_bytes()].concat(),
                    bincode::serialize(&(paid.payment.subsidy, paid.payment.proving_shares, paid.n))?,
                );
            }
            for tx in &block.transactions {
                for nf in tx.nullifiers() {
                    batch.put_cf(self.cf(CF_NULLIFIERS), word8_to_bytes(&nf), hk);
                }
                for (cm, envelope) in created_notes(tx, ledger_after.tokens(), ledger_after.bridge().and_then(|b| b.fees.as_ref()), executor)? {
                    let row = NoteRow { cm, envelope, height: block.height() };
                    batch.put_cf(self.cf(CF_NOTES), height_key(next_index), bincode::serialize(&row)?);
                    next_index += 1;
                }
                while deposits.peek().is_some_and(|d| d.index == next_index) {
                    let d = deposits.next().expect("peeked");
                    let row = NoteRow { cm: d.cm, envelope: d.envelope.clone(), height: block.height() };
                    batch.put_cf(self.cf(CF_NOTES), height_key(next_index), bincode::serialize(&row)?);
                    next_index += 1;
                }
                if matches!(tx.action, Action::BridgeAttest { .. } | Action::BridgeBurn { .. }) {
                    has_bridge_tx = true;
                    // An admitted attestation names exactly one digest; none at all means the
                    // bytes no longer decode, which for a committed block is a torn block.
                    if matches!(tx.action, Action::BridgeAttest { .. }) && tx.bridge_digests().is_empty() {
                        return Err(StorageError::Corrupt(format!(
                            "committed attestation in block {} does not decode",
                            block.height()
                        )));
                    }
                    spent_digests.extend(tx.bridge_digests());
                }
            }
            if let Some(d) = deposits.next() {
                return Err(StorageError::Corrupt(format!(
                    "block {} reports a deposit at leaf {} that no transaction of it accounts for",
                    block.height(),
                    d.index
                )));
            }
            for r in &cb.receipts {
                if r.height != block.height() {
                    return Err(StorageError::Corrupt(format!(
                        "receipt for block {} attached to block {}",
                        r.height,
                        block.height()
                    )));
                }
                batch.put_cf(self.cf(CF_RECEIPTS), r.tx.as_bytes(), bincode::serialize(r)?);
                batch.put_cf(self.cf(CF_RECEIPTS_BY_PROGRAM), receipt_index_key(&r.program, r.height, r.index), r.tx.as_bytes());
            }
            // RPL-3: the block's perp input words, in the same batch as the block — a crash
            // cannot leave a perps block stored without the words a prover needs for it. On a
            // perps chain every block closes its inputs, so a block without them (or with another
            // height's) is not the block this ledger describes. A block a state proof of this
            // same commit already covers (at or under `ledger_after`'s proved height) gets no row:
            // the prune below scans the stored family, which does not see this batch's puts.
            match (&cb.perp_words, ledger_after.perps()) {
                (Some((h, words)), Some(p)) if *h == block.height() => {
                    if *h > p.proved_height {
                        batch.put_cf(self.cf(CF_PERP_INPUTS), hk, bincode::serialize(words)?);
                    }
                }
                (None, None) => {}
                // PERP-101: under `sparse_windows` a block without perp inputs (and no heartbeat
                // due) records no digest, so it has no words either.
                (None, Some(p)) if p.config.sparse_windows && p.digest(block.height()).is_none() => {}
                (words, _) => {
                    return Err(StorageError::Corrupt(format!(
                        "block {} carries perp input words for height {:?} on a chain {} the perps section",
                        block.height(),
                        words.as_ref().map(|(h, _)| *h),
                        if ledger_after.perps().is_some() { "with" } else { "without" }
                    )));
                }
            }
            touched.insert(block.proposer());
            for tx in &block.transactions {
                match &tx.action {
                    Action::Bond { validator, .. }
                    | Action::Unbond { validator, .. }
                    | Action::Withdraw { validator, .. }
                    | Action::BondVested { validator, .. } => {
                        touched.insert(*validator);
                    }
                    _ => {}
                }
            }
            expected_height += 1;
            expected_parent = hash;
        }
        let last_height = expected_height - 1;

        // The end-of-block root of every block this commit covers, as the ledger recorded it.
        // A batch longer than the anchor window drops its oldest entries, which is exactly what
        // `load_ledger` would discard anyway.
        for (h, root) in ledger_after.anchors() {
            if (first_height..=last_height).contains(h) {
                batch.put_cf(self.cf(CF_ANCHORS), height_key(*h), word8_to_bytes(root));
            }
        }
        // Issue #168: and its facts, beside the anchor, with the rows that left the ring
        // deleted. The ring is empty without genesis `program_state.reference_block_window`,
        // and then nothing is read or written here.
        if let Some(oldest) = ledger_after.block_facts().front() {
            for f in ledger_after.block_facts() {
                if (first_height..=last_height).contains(&f.height) {
                    batch.put_cf(self.cf(CF_META), Self::block_facts_key(f.height), bincode::serialize(f)?);
                }
            }
            self.stage_delete_block_facts(&mut batch, oldest.height)?;
        }
        if next_index != ledger_after.next_index() {
            return Err(StorageError::Corrupt(format!(
                "commit wrote {next_index} notes across heights {first_height}..={last_height} \
                 but `ledger_after` holds {}; the ledger does not describe exactly these blocks",
                ledger_after.next_index()
            )));
        }
        // The register, written by difference against what is already on disk.
        //
        // The rows a block *names* are not the rows that move: on an aggregating chain the
        // end-of-block sweep (`Ledger::close_block` → `sweep_expired_excesses`) credits an
        // expired excess to the proposer that *included* the bundle — neither this block's
        // proposer nor named by any action — and `rewards` feeds the validators root, so a node
        // that missed it would fork at the state root after a restart. Writing the register whole
        // fixed that and bought a write amplification in its place: the register is **not**
        // bounded — `MAX_VALIDATORS` caps the active set, not the number of addresses that have
        // ever bonded, and nothing ever removes an entry — so every block rewrote a row per
        // address the chain has ever seen.
        //
        // The diff is against the *stored* register, read once here (before this batch is
        // written), so it cannot miss a mover whatever produced it — and a row that disagrees
        // with the ledger for any other reason is repaired in the same pass.
        let stored = self.register()?;
        for addr in &touched {
            // A proposer must be in the register (`apply_block` rejects a block otherwise); an
            // action's target may not be, if the transaction was refused — but a refused
            // transaction is not in a committed block either.
            if !ledger_after.validators().contains_key(addr) {
                return Err(StorageError::Corrupt(format!(
                    "committed block touches validator {addr}, which is not in the register"
                )));
            }
        }
        for (addr, entry) in ledger_after.validators() {
            if stored.get(addr) != Some(entry) {
                batch.put_cf(self.cf(CF_VALIDATORS), addr.as_bytes(), bincode::serialize(entry)?);
            }
        }
        for rec in ledger_after.programs().values() {
            if rec.deployed_at >= first_height {
                batch.put_cf(self.cf(CF_PROGRAMS), rec.id.as_bytes(), bincode::serialize(rec)?);
            }
        }
        // The public words are read off the deploys themselves (the ledger's copy,
        // `Ledger::program_public`, is restored from this column at open). A redeploy of a program already on chain rewrites the same words under the
        // same content-addressed id, which is harmless.
        for tx in blocks.iter().flat_map(|cb| cb.block.transactions.iter()) {
            if let Action::Deploy { base_pc, words, public } = &tx.action {
                let id = randprotocol_core::program::program_id_with_public(*base_pc, words, public);
                if !public.is_empty() && ledger_after.program(&id).is_some() {
                    batch.put_cf(self.cf(CF_PROGRAM_PUBLIC), id.as_bytes(), bincode::serialize(public)?);
                }
            }
        }
        for (epoch, set) in epoch_sets {
            batch.put_cf(self.cf(CF_EPOCH_SETS), height_key(*epoch), bincode::serialize(set)?);
        }
        // The bridge's own rows, in the same batch as the blocks that produced them: a node
        // that reloaded a consumed-digest set older than its head would re-admit an attestation
        // the chain has already paid out.
        //
        // The `meta` blob is written on **every** commit of a bridged chain, whatever the blocks
        // carry — exactly as `META_TOKENS` is below. It used to be written only beside a
        // `BridgeAttest`/`BridgeBurn`, which left the governance actions' changes (`PauseMints`/
        // `UnpauseMints`: `mint_paused`, `pause_nonce`; `RegisterBridgedToken`/`ListBacking`:
        // `list_nonce`) in memory only: `rand_getBridgeState` served stale nonces, and a restarted
        // node reloaded a stale meta, computed a different bridge root and forked at the state
        // root — a paused one came back unpaused. Keying the write on a list of actions is what
        // broke; the blob is small, so it is simply always written.
        if has_bridge_tx && ledger_after.bridge().is_none() {
            return Err(StorageError::Corrupt("committed block has a bridge transaction but the ledger has no bridge".into()));
        }
        if let Some(bridge) = ledger_after.bridge() {
            for digest in &spent_digests {
                batch.put_cf(self.cf(CF_BRIDGE_SPENT), digest.as_bytes(), []);
            }
            for (sequence, rec) in bridge.burns.range(first_burn_sequence..) {
                batch.put_cf(self.cf(CF_BRIDGE_BURNS), height_key(*sequence), encode_burn(rec)?);
            }
            self.put_bridge_meta(&mut batch, bridge)?;
        }
        batch.put_cf(self.cf(CF_META), META_TREE, bincode::serialize(ledger_after.tree())?);
        self.put_nullifier_mmr(&mut batch, ledger_after)?;
        batch.put_cf(self.cf(CF_META), META_SUPPLY, bincode::serialize(&ledger_after.supply())?);
        batch.put_cf(self.cf(CF_META), META_FAUCET_EPOCH, bincode::serialize(&ledger_after.faucet_epoch_counters())?);
        batch.put_cf(self.cf(CF_META), META_BOND_QUEUE, bincode::serialize(ledger_after.bond_queue())?);
        self.put_admitted(&mut batch, ledger_after.admitted())?;
        self.put_jailed(&mut batch, ledger_after.jailed())?;
        self.put_faucet_minted_by(&mut batch, ledger_after.faucet_minted_by())?;
        self.put_stake_ceilings(&mut batch, ledger_after.stake_ceilings())?;
        batch.put_cf(self.cf(CF_META), META_REGISTRATION_FEES_BURNED, bincode::serialize(&ledger_after.registration_fees_burned())?);
        batch.put_cf(self.cf(CF_META), META_BASE_FEES_BURNED, bincode::serialize(&ledger_after.base_fees_burned())?);
        // Only under a `gas` section: a ledger without one (or one `load_ledger` built before
        // `set_gas`) never stores `(0, 0)`, so the key always holds a section's live prices.
        if ledger_after.gas().is_some() {
            batch.put_cf(self.cf(CF_META), META_GAS_PRICES, bincode::serialize(&ledger_after.gas_prices())?);
        }
        self.put_vesting(&mut batch, ledger_after.vesting())?;
        self.put_program_state(&mut batch, ledger_after.program_state())?;
        self.put_perps(&mut batch, ledger_after.perps())?;
        // A state proof among these blocks moved the proved height: the stored rows it covered
        // (from earlier commits) go in the same batch. The scan reads the family as stored, not
        // this batch — a covered block of this very commit was never given a row (above).
        if let Some(p) = ledger_after.perps() {
            if blocks
                .iter()
                .flat_map(|cb| cb.block.transactions.iter())
                .any(|tx| matches!(tx.action, Action::PerpStateProof { .. }))
            {
                self.stage_prune_perp_inputs(&mut batch, p.proved_height)?;
            }
        }
        let multisig_staged = self.stage_multisig(&mut batch, ledger_after.multisig())?;
        self.put_rand_price(&mut batch, ledger_after.rand_price())?;
        self.put_beacon(&mut batch, ledger_after.beacon())?;
        batch.put_cf(self.cf(CF_META), META_UNSEALED_FEES, bincode::serialize(ledger_after.unsealed_fees())?);
        batch.put_cf(self.cf(CF_META), META_AGGREGATORS, bincode::serialize(ledger_after.aggregators())?);
        self.stage_retired_aggregator_nonces(&mut batch, ledger_after)?;
        let tokens_staged = self.stage_tokens(&mut batch, ledger_after.tokens())?;
        self.put_tokens_ext(&mut batch, ledger_after.tokens())?;
        if let Some(build_sha) = carry {
            let last = blocks.last().expect("blocks is non-empty past the early return");
            let row = VerifiedHead { height: last.block.height(), block_hash: last.block.hash(), state_root: last.block.header.state_root, build_sha };
            batch.put_cf(self.cf(CF_META), META_VERIFIED_HEAD, bincode::serialize(&row)?);
        }
        batch.put_cf(self.cf(CF_META), META_HEAD_HEIGHT, height_key(last_height));
        self.db.write_opt(batch, &sync_opts())?;
        self.tokens_landed(tokens_staged);
        self.multisig_landed(multisig_staged);
        // The sealing marks' per-block half (spec §6.1): the bundle marks went in with the
        // batch above; the flags read them, so they refresh after it lands.
        for cb in blocks {
            for tx in &cb.block.transactions {
                if let randprotocol_core::types::Action::Aggregate { covers, .. } = &tx.action {
                    for cover in covers {
                        self.refresh_block_sealed_flag(cover)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Persist consensus safety state with fsync; must complete before a vote is sent.
    pub fn save_safety(&self, s: &SafetyState) -> Result<()> {
        self.db
            .put_cf_opt(self.cf(CF_META), META_SAFETY, bincode::serialize(s)?, &sync_opts())?;
        Ok(())
    }

    /// The persisted safety state. A row written before audit v6's `voted` record existed (every
    /// build through v0.6.7) is four fields, and bincode is positional: it is read as those four
    /// with an empty record, so a rolled node keeps its lock and its last voted view; one written
    /// before STAKE-1's `last_proposed_view` (five fields) is read with it at 0 — which is the
    /// one restart on which a leader could still re-propose in its view, and the roll's own
    /// restart is not mid-proposal. The other direction needs nothing: each field is appended
    /// last and an older build's `bincode::deserialize` stops after the fields it knows, so a
    /// rollback reads the row this build wrote.
    pub fn load_safety(&self) -> Result<Option<SafetyState>> {
        #[derive(serde::Deserialize)]
        struct SafetyStateV1 {
            view: u64,
            high_qc: QuorumCertificate,
            locked_qc: QuorumCertificate,
            last_voted_view: u64,
        }
        #[derive(serde::Deserialize)]
        struct SafetyStateV2 {
            view: u64,
            high_qc: QuorumCertificate,
            locked_qc: QuorumCertificate,
            last_voted_view: u64,
            voted: Vec<(u64, Hash)>,
        }
        let Some(bytes) = self.get_meta_raw(META_SAFETY)? else { return Ok(None) };
        if let Ok(s) = bincode::deserialize::<SafetyState>(&bytes) {
            return Ok(Some(s));
        }
        if let Ok(v2) = bincode::deserialize::<SafetyStateV2>(&bytes) {
            return Ok(Some(SafetyState {
                view: v2.view,
                high_qc: v2.high_qc,
                locked_qc: v2.locked_qc,
                last_voted_view: v2.last_voted_view,
                voted: v2.voted,
                last_proposed_view: 0,
            }));
        }
        let v1: SafetyStateV1 = bincode::deserialize(&bytes)?;
        Ok(Some(SafetyState {
            view: v1.view,
            high_qc: v1.high_qc,
            locked_qc: v1.locked_qc,
            last_voted_view: v1.last_voted_view,
            voted: Vec::new(),
            last_proposed_view: 0,
        }))
    }

    /// Record a safety halt (audit v6, CON-5), fsynced: the node is about to stop on conflicting
    /// finality, and must not be able to come back without an operator reading this.
    pub fn save_safety_halt(&self, halt: &SafetyHalt) -> Result<()> {
        let bytes = serde_json::to_vec(halt).map_err(|e| StorageError::Corrupt(format!("safety halt: {e}")))?;
        self.db.put_cf_opt(self.cf(CF_META), META_SAFETY_HALT, bytes, &sync_opts())?;
        Ok(())
    }

    /// The recorded safety halt, if the node stopped on one and nobody has cleared it.
    pub fn safety_halt(&self) -> Result<Option<SafetyHalt>> {
        match self.get_meta_raw(META_SAFETY_HALT)? {
            Some(bytes) => Ok(Some(serde_json::from_slice(&bytes).map_err(|e| StorageError::Corrupt(format!("safety halt: {e}")))?)),
            None => Ok(None),
        }
    }

    /// Clear the safety halt — the operator's act, behind `rand-node safety clear-halt`. Returns
    /// what was recorded, so the caller can print what it cleared.
    pub fn clear_safety_halt(&self) -> Result<Option<SafetyHalt>> {
        let halt = self.safety_halt()?;
        if halt.is_some() {
            self.db.delete_cf_opt(self.cf(CF_META), META_SAFETY_HALT, &sync_opts())?;
        }
        Ok(halt)
    }

    /// The persisted peer bindings (audit v6, NET-1), keyed by validator address (base58). An
    /// absent row is an empty map; an unreadable one is an error the caller logs and treats as
    /// empty — a cache must never stop a node from starting.
    pub fn peer_bindings(&self) -> Result<BTreeMap<String, PeerBindingRow>> {
        match self.get_meta_raw(META_PEER_BINDINGS)? {
            Some(bytes) => serde_json::from_slice(&bytes).map_err(|e| StorageError::Corrupt(format!("peer bindings: {e}"))),
            None => Ok(BTreeMap::new()),
        }
    }

    /// Replace the persisted peer bindings. Not synced: a crash loses at most the last change,
    /// which the validator's next announcement (every minute) brings back.
    pub fn put_peer_bindings(&self, rows: &BTreeMap<String, PeerBindingRow>) -> Result<()> {
        let bytes = serde_json::to_vec(rows).map_err(|e| StorageError::Corrupt(format!("peer bindings: {e}")))?;
        self.db.put_cf(self.cf(CF_META), META_PEER_BINDINGS, bytes)?;
        Ok(())
    }

    /// The persisted reserved sources (audit v12, NET-601), keyed by peer id (base58). Read like
    /// [`Storage::peer_bindings`]: absent is empty, unreadable is an error the caller treats as
    /// empty.
    pub fn reserved_sources(&self) -> Result<BTreeMap<String, Vec<ReservedSourceRow>>> {
        match self.get_meta_raw(META_RESERVED_SOURCES)? {
            Some(bytes) => serde_json::from_slice(&bytes).map_err(|e| StorageError::Corrupt(format!("reserved sources: {e}"))),
            None => Ok(BTreeMap::new()),
        }
    }

    /// Replace the persisted reserved sources. Not synced, as for the bindings: a crash loses at
    /// most the last few minutes of what was learned.
    pub fn put_reserved_sources(&self, rows: &BTreeMap<String, Vec<ReservedSourceRow>>) -> Result<()> {
        let bytes = serde_json::to_vec(rows).map_err(|e| StorageError::Corrupt(format!("reserved sources: {e}")))?;
        self.db.put_cf(self.cf(CF_META), META_RESERVED_SOURCES, bytes)?;
        Ok(())
    }

    /// The operator's offline lock release (audit v6, CON-4, decision D23): lower the persisted
    /// lock to the committed head's certificate, fsynced. Returns the lock that was given up, or
    /// `None` when there was none above the head. Only ever called on a stopped node's store —
    /// RocksDB's own lock file refuses a second opener, so a running node cannot be edited.
    pub fn release_lock(&self) -> Result<Option<QuorumCertificate>> {
        let Some(mut safety) = self.load_safety()? else { return Ok(None) };
        let was = safety.locked_qc.clone();
        if !safety.release_lock(&self.head_qc()?) {
            return Ok(None);
        }
        self.save_safety(&safety)?;
        Ok(Some(was))
    }

    /// Persist the certified blocks above the head (audit v5, CON-4: `Action::PersistPending`),
    /// replacing the previous set; an empty set deletes the key. Fsynced like the safety state:
    /// the block a persisted high QC or lock names must be there after a crash, or the restart
    /// is back to fetching it from peers that, after a whole-fleet restart, do not hold it.
    pub fn save_pending_blocks(&self, blocks: &[Block]) -> Result<()> {
        if blocks.is_empty() {
            self.db.delete_cf_opt(self.cf(CF_META), META_PENDING_BLOCKS, &sync_opts())?;
        } else {
            self.db.put_cf_opt(self.cf(CF_META), META_PENDING_BLOCKS, bincode::serialize(blocks)?, &sync_opts())?;
        }
        Ok(())
    }

    /// The persisted certified chain, in the order it was written; empty when there is none.
    pub fn pending_blocks(&self) -> Result<Vec<Block>> {
        Ok(self.get::<Vec<Block>>(CF_META, META_PENDING_BLOCKS.as_bytes())?.unwrap_or_default())
    }

    /// The locked block a v0.5.4 node kept beside its lock (audit v4, CON-4). Read once by the
    /// first v0.5.5 startup on such a database, which folds it into the pending set and then
    /// retires the key with [`Storage::clear_locked_block`]; never written by this build.
    pub fn locked_block(&self) -> Result<Option<Block>> {
        Ok(self.get_meta_raw(META_LOCKED_BLOCK)?.map(|bytes| Block::decode(&bytes)).transpose()?)
    }

    /// Retire the v0.5.4 locked-block key (fsynced), once its block is in the pending set.
    pub fn clear_locked_block(&self) -> Result<()> {
        self.db.delete_cf_opt(self.cf(CF_META), META_LOCKED_BLOCK, &sync_opts())?;
        Ok(())
    }

    /// Test hook: a nullifier row no block put there — a damaged or altered ledger snapshot, for
    /// the state-root check at resume (audit v6, OPS-5).
    #[cfg(test)]
    pub(crate) fn plant_nullifier_for_testing(&self, nf: &Word8) -> Result<()> {
        self.db.put_cf_opt(self.cf(CF_NULLIFIERS), word8_to_bytes(nf), 1u64.to_be_bytes(), &sync_opts())?;
        Ok(())
    }

    /// Test hook: remove a metadata row, to exercise the startup checks that refuse a store
    /// missing one.
    #[cfg(test)]
    pub(crate) fn delete_meta_for_testing(&self, key: &str) -> Result<()> {
        self.db.delete_cf_opt(self.cf(CF_META), key, &sync_opts())?;
        Ok(())
    }

    /// Test hook: write a checkpoint row as given, for the startup decisions a stale row drives.
    #[cfg(test)]
    pub(crate) fn put_verified_head_for_testing(&self, row: &VerifiedHead) -> Result<()> {
        self.db.put_cf(self.cf(CF_META), META_VERIFIED_HEAD, bincode::serialize(row)?)?;
        Ok(())
    }

    /// Test hook: plant the locked block the way v0.5.4 wrote it, so the upgrade path — read
    /// once, folded into the pending set, key retired — can be exercised.
    #[cfg(test)]
    pub(crate) fn put_locked_block_v054_for_testing(&self, block: &Block) -> Result<()> {
        self.db.put_cf_opt(self.cf(CF_META), META_LOCKED_BLOCK, block.encode(), &sync_opts())?;
        Ok(())
    }
}

/// How much of the chain to verify at startup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyMode {
    /// Skip verification.
    Off,
    /// Structural checks on every block (hash links, indexes, QC/block match,
    /// tx roots) plus a full ledger replay against every header's state root.
    /// Bundle proofs are re-verified; QC votes are not.
    Quick,
    /// `Quick`, with the startup checkpoint ignored (startup-checkpoint spec §4.1). Inside
    /// `verify_chain` it is `Quick`.
    Replay,
    /// `Quick` plus every QC's votes.
    Full,
}

impl std::str::FromStr for VerifyMode {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            "off" => Ok(VerifyMode::Off),
            "quick" => Ok(VerifyMode::Quick),
            "replay" => Ok(VerifyMode::Replay),
            "full" => Ok(VerifyMode::Full),
            other => Err(format!("unknown verify mode {other} (off|quick|replay|full)")),
        }
    }
}

/// Result of `verify_chain`.
#[derive(Debug)]
pub struct ChainCheck {
    /// Head height according to metadata.
    pub head: u64,
    /// Highest height such that blocks 0..=last_good are all consistent.
    pub last_good: u64,
    /// First problem found, if any.
    pub problem: Option<String>,
    /// Ledger state after replaying blocks 0..=last_good.
    pub ledger: Ledger,
    /// False if even the genesis block is damaged.
    pub genesis_ok: bool,
    /// The store's retention floor (history pruning spec §3): 0 on an archive. Above 0 the
    /// check was structural from this height and `ledger` is the trusted snapshot.
    pub floor: u64,
    /// RPL-3: the perp input words the replay re-derived for every height of `0..=last_good`
    /// no state proof has covered, ascending — what the repair puts back after `truncate_to`
    /// (a proof above the new head may have pruned them). Empty without the section and on a
    /// pruned store, which replays nothing.
    pub perp_inputs: Vec<(u64, Vec<u32>)>,
    /// The stored ledger this check loaded (with the genesis setters it applies), when it
    /// loaded and nothing was wrong. `node::startup_check` hands it to
    /// `resume_consensus_from`, so a startup loads the ledger once (spec §4.5).
    pub stored: Option<Ledger>,
}

impl ChainCheck {
    pub fn is_ok(&self) -> bool {
        self.problem.is_none()
    }
}

impl Storage {
    /// Walk the committed chain from genesis and check it against itself and
    /// the genesis state. Stops at the first inconsistency and reports the
    /// last good height so the caller can `truncate_to` it and resync the rest
    /// from peers.
    pub fn verify_chain(&self, gs: &GenesisState, mode: VerifyMode, executor: &dyn ConfidentialExecutor) -> Result<ChainCheck> {
        // The chain's FRI profile as the ledger's mirror enum (genesis-validated at load),
        // for the declared shapes the covered-carrying replay reads off raw proofs.
        let profile = match gs.fri_profile.as_str() {
            "test" => randprotocol_core::types::FriProfile::Test,
            "production" => randprotocol_core::types::FriProfile::Production,
            other => panic!("genesis fri_profile {other} was validated at load"),
        };
        let head = match self.get_meta_raw(META_HEAD_HEIGHT)? {
            Some(b) if b.len() == 8 => u64::from_be_bytes(b.as_slice().try_into().unwrap()),
            _ => 0,
        };
        let mut ledger = gs.ledger.clone();
        let mut check = ChainCheck {
            head,
            last_good: 0,
            problem: None,
            ledger: ledger.clone(),
            genesis_ok: true,
            floor: 0,
            perp_inputs: Vec::new(),
            stored: None,
        };
        let floor = self.prune_floor()?;
        check.floor = floor;

        // Genesis block must be byte-for-byte what the genesis file derives.
        match self.block_by_height(0) {
            Ok(Some(b)) if b.hash() == gs.hash() => {}
            Ok(Some(b)) => {
                check.genesis_ok = false;
                check.problem = Some(format!("genesis block hash {} != expected {}", b.hash(), gs.hash()));
                return Ok(check);
            }
            Ok(None) => {
                check.genesis_ok = false;
                check.problem = Some("genesis block missing".into());
                return Ok(check);
            }
            Err(e) => {
                check.genesis_ok = false;
                check.problem = Some(format!("genesis block unreadable: {e}"));
                return Ok(check);
            }
        }
        if mode == VerifyMode::Off {
            check.last_good = head;
            check.ledger = self.load_ledger(executor)?;
            return Ok(check);
        }

        if floor > 0 {
            return self.verify_pruned(gs, mode, executor, check, floor, head);
        }

        let mut prev_hash = gs.hash();
        // The set each epoch runs with, re-derived from the replay rather than read from the
        // database: the database's copy is exactly what this check is auditing. Epoch 0 is the
        // genesis set by definition.
        let epoch_blocks = gs.epoch_blocks.max(1);
        // Epoch 0 is the genesis set by definition, but `resume` reads its set from the stored
        // row like any other epoch (`epoch_set(0)`) — so a corrupt row there would be invisible
        // to everything below, which only ever consults `sets`, never the database's copy.
        let epoch0_problem = match self.epoch_set(0) {
            Ok(Some(stored)) if stored == gs.validators => None,
            Ok(Some(_)) => Some("the stored validator set for epoch 0 is not the genesis set".to_string()),
            Ok(None) => Some("no stored validator set for epoch 0".to_string()),
            Err(e) => Some(format!("epoch 0 set unreadable: {e}")),
        };
        if let Some(problem) = epoch0_problem {
            check.problem = Some(problem);
            check.last_good = 0;
            check.ledger = ledger.clone();
            return Ok(check);
        }
        let mut sets: BTreeMap<u64, ValidatorSet> = BTreeMap::new();
        sets.insert(0, gs.validators.clone());
        // A block's certificate is its child's `justify` (audit v5, OPS-4), so the child is read
        // one height early and carried into the next iteration: one decode per block, not two.
        let mut carried: Option<Block> = None;
        // RPL-3: the words each replayed block closed with, kept while no proof covers them.
        let mut perp_inputs: BTreeMap<u64, Vec<u32>> = BTreeMap::new();
        for h in 1..=head {
            let problem = (|| -> std::result::Result<(), String> {
                // A block at the first height of an epoch fixes that epoch's set, from the
                // register as of its parent — the same rule consensus used
                // (`HotStuff::shared_set_for_height`), including carrying a previous set forward
                // when the register derives nothing.
                let epoch = h / epoch_blocks;
                if h % epoch_blocks == 0 {
                    let mut derived = ledger.derive_next_set(epoch);
                    if derived.is_empty() {
                        derived = sets
                            .get(&(epoch - 1))
                            .cloned()
                            .ok_or_else(|| format!("epoch {} has no set to carry into epoch {epoch}", epoch - 1))?;
                    }
                    match self.epoch_set(epoch) {
                        Ok(Some(stored)) if stored == derived => {}
                        Ok(Some(_)) => {
                            return Err(format!(
                                "the stored validator set for epoch {epoch} is not the one block {h} derives"
                            ))
                        }
                        Ok(None) => return Err(format!("no stored validator set for epoch {epoch}")),
                        Err(e) => return Err(format!("epoch {epoch} set unreadable: {e}")),
                    }
                    sets.insert(epoch, derived);
                }
                let set = sets
                    .get(&epoch)
                    .ok_or_else(|| format!("no validator set for epoch {epoch} at block {h}"))?;
                let block = match carried.take() {
                    Some(b) => b,
                    None => self
                        .block_by_height(h)
                        .map_err(|e| format!("block {h} unreadable: {e}"))?
                        .ok_or_else(|| format!("block {h} missing"))?,
                };
                if block.height() != h {
                    return Err(format!("block at height {h} claims height {}", block.height()));
                }
                if block.parent() != prev_hash {
                    return Err(format!("block {h} parent {} != previous hash {}", block.parent(), prev_hash));
                }
                let hash = block.hash();
                match self.height_by_hash(&hash) {
                    Ok(Some(idx)) if idx == h => {}
                    Ok(other) => return Err(format!("block {h} index points to {other:?}")),
                    Err(e) => return Err(format!("block {h} index unreadable: {e}")),
                }
                // The head's certificate is its own row; every other block's is the `justify`
                // its committed child carries, which the check below then also proves is the
                // child's parent link (`qc.block_hash == hash`).
                let qc = if h == head {
                    self.get::<QuorumCertificate>(CF_QCS, &height_key(h))
                        .map_err(|e| format!("qc {h} unreadable: {e}"))?
                        .ok_or_else(|| format!("qc {h} missing"))?
                } else {
                    // A child that is unreadable, missing or not a block of height `h + 1` takes
                    // `h`'s certificate with it, so the problem is reported at `h`: block `h`
                    // cannot become the head — a head needs a certificate row — and the repair
                    // truncates to `h - 1`.
                    let child = self
                        .block_by_height(h + 1)
                        .map_err(|e| format!("block {h}'s certificate is lost: block {} unreadable: {e}", h + 1))?
                        .ok_or_else(|| format!("block {h}'s certificate is lost: block {} missing", h + 1))?;
                    if child.height() != h + 1 {
                        return Err(format!("block at height {} claims height {}", h + 1, child.height()));
                    }
                    let qc = child.header.justify.clone();
                    carried = Some(child);
                    qc
                };
                if qc.block_hash != hash || qc.view != block.view() {
                    return Err(format!("qc {h} does not certify block {h}"));
                }
                if block.proposer() != set.leader(block.view()) {
                    return Err(format!("block {h} proposer is not the leader of view {}", block.view()));
                }
                // A QC certifies the block it is stored with, so it is verified against the set
                // of *that block's* epoch — not the current one, and not genesis's.
                if mode == VerifyMode::Full && !qc.verify(&gs.signing_domain(), set) {
                    return Err(format!("qc {h} has invalid or insufficient votes for epoch {epoch}"));
                }
                for (i, tx) in block.transactions.iter().enumerate() {
                    match self.tx_location(&tx.hash()) {
                        Ok(Some((bh, bi))) if bh == h && bi == i as u32 => {}
                        Ok(other) => return Err(format!("tx {} in block {h} indexed as {other:?}", tx.hash())),
                        Err(e) => return Err(format!("tx index unreadable at block {h}: {e}")),
                    }
                }
                // Re-execute. `apply_block` is the consensus rule itself — proposer signature,
                // tx root, every transaction including its bundle proof, the end-of-block
                // anchor and the header's state root — so the replay cannot drift from it. A
                // block carrying an `Aggregate` replays through the covered-carrying path, its
                // records read from the store with no admission policy attached: the covered
                // bundles may be sealed or pruned *now*, which says nothing about the block
                // then — and the pruned record carries exactly the `pv::NUM` (35) public values and the
                // shape the apply reads (spec §6.2's proof, as code).
                let mut sidecar = BTreeMap::new();
                for (index, tx) in block.transactions.iter().enumerate() {
                    if let randprotocol_core::types::Action::Aggregate { covers, .. } = &tx.action {
                        let mut records = Vec::with_capacity(covers.len());
                        for cover in covers {
                            let record = self
                                .covered_record(cover, profile)
                                .map_err(|e| format!("cover {cover} unreadable at block {h}: {e}"))?
                                .ok_or_else(|| format!("cover {cover} of block {h} names no stored bundle"))?;
                            records.push(record);
                        }
                        sidecar.insert(index, records);
                    }
                }
                // A block that arrived in sealed form (spec §7) is stored as served: its pruned
                // bundles carry the marker, and their `Pruned` records are the side table sync
                // applied it with. The replay rebuilds that table from those records and applies
                // through the same sync path, so the pruned branch binds each bundle's public
                // fields to the record's `OUT` words exactly as it did then (the interface
                // review's INTERFACE-3: an empty table here refused every marker as a malformed
                // proof, and the repair truncated the store below the first sealed-synced block
                // at every restart). A block this node pruned itself is stored the same way since
                // INTERFACE-9 (the pass shrinks the block row with the record), and replays here
                // the same way; a block whose raw proofs survive carries no marker and needs no
                // entry.
                let mut pruned = Vec::new();
                for tx in &block.transactions {
                    let Some(proof_hash) =
                        tx.bundle.as_ref().and_then(|b| randprotocol_core::notes::pruned_proof_hash(&b.proof))
                    else {
                        continue;
                    };
                    match self.tx_record(&tx.hash()) {
                        Ok(Some(TxRecord::Pruned { tx_hash, proof_hash: ph, public_values, shape, .. }))
                            if ph == proof_hash =>
                        {
                            pruned.push(randprotocol_core::consensus::PrunedBundle {
                                tx_hash,
                                proof_hash,
                                public_values,
                                shape,
                            });
                        }
                        // No record, or one that does not vouch for this marker: the apply below
                        // refuses the marker by name at its index.
                        Ok(_) => {}
                        Err(e) => return Err(format!("tx {} record unreadable at block {h}: {e}", tx.hash())),
                    }
                }
                let mut next = ledger.clone();
                let receipts = next
                    .apply_block_for_sync(&block, &sidecar, &pruned, executor)
                    .map_err(|e| format!("block {h} does not apply: {e}"))?;
                for r in &receipts {
                    match self.receipt(&r.tx) {
                        Ok(Some(stored)) if stored == *r => {}
                        Ok(_) => return Err(format!("receipt for tx {} in block {h} missing or wrong", r.tx)),
                        Err(e) => return Err(format!("receipt unreadable at block {h}: {e}")),
                    }
                }
                ledger = next;
                if let Some((closed, words)) = ledger.take_perp_block_words() {
                    perp_inputs.insert(closed, words);
                }
                if let Some(p) = ledger.perps() {
                    let proved = p.proved_height;
                    perp_inputs.retain(|h, _| *h > proved);
                }
                prev_hash = hash;
                Ok(())
            })();
            if let Err(p) = problem {
                check.problem = Some(p);
                check.last_good = h - 1;
                check.ledger = ledger;
                check.perp_inputs = perp_inputs.into_iter().collect();
                return Ok(check);
            }
        }
        check.last_good = head;
        let perp_inputs: Vec<(u64, Vec<u32>)> = perp_inputs.into_iter().collect();
        let inputs_problem = self.perp_inputs_problem(&perp_inputs);
        // The snapshot families must match the replayed chain. `Ledger`'s equality covers the
        // tree, the commitment and nullifier sets, the anchors, the validators and the programs
        // — everything these families hold.
        // The stored ledger carries no genesis parameters; the gas section is the one the
        // comparison needs, so an unset (pre-key) price reads as the section's, like a restart.
        // The proof window (issue #118) likewise: the anchors are inside the equality, and a
        // wider genesis window keeps rows `load_ledger` alone does not read.
        // And the incremental token root (audit v6 TOK-1): a genesis parameter the stored
        // registry's layout implies; the file is the authority, as at a restart.
        let loaded = self.load_ledger(executor).and_then(|mut stored| {
            stored.set_gas(gs.ledger.gas().cloned());
            self.restore_proof_window(&mut stored, gs)?;
            // The reference-block ring (issue #168) the same way: inside the equality, and read
            // only under the genesis window.
            self.restore_reference_block_window(&mut stored, gs)?;
            // And the randomness beacon: inside the equality and the root, read only under the
            // genesis section.
            self.restore_beacon(&mut stored, gs)?;
            stored.set_tokens_incremental_root(gs.ledger.tokens().is_some_and(|t| t.incremental_root()));
            // The nullifier range needs no line here: its row loaded it, and the replayed ledger
            // started from `gs.ledger`, which carries the flag, so `stored == ledger` compares ranges.
            Ok(stored)
        });
        // The full equality walks every commitment and nullifier (O(state), final review F2), so
        // it is evaluated once here and the arms below read `same`.
        let same = matches!(&loaded, Ok(stored) if *stored == ledger);
        let stored_copy = if same { loaded.as_ref().ok().cloned() } else { None };
        match loaded {
            // The live gas prices (Phase 2): inside the equality, hashed under `gas.dynamic`,
            // named first so the repair knows the key.
            Ok(stored) if stored.gas_prices() != ledger.gas_prices() => {
                check.problem = Some(format!(
                    "stored gas prices {:?} do not match the replayed chain's {:?}",
                    stored.gas_prices(),
                    ledger.gas_prices()
                ))
            }
            // The faucet's epoch counters (audit v4, STAKE-2) are inside `Ledger`'s equality —
            // hashed into the root on a chain with a `staking` section — so a stale pair would
            // otherwise surface as the generic snapshot mismatch below. Named first, so the
            // repair knows which key to rewrite from the replay.
            Ok(stored) if stored.faucet_epoch_counters() != ledger.faucet_epoch_counters() => {
                check.problem = Some(format!(
                    "stored faucet epoch counters {:?} do not match the replayed chain's {:?}",
                    stored.faucet_epoch_counters(),
                    ledger.faucet_epoch_counters()
                ))
            }
            // The bond queue likewise: inside the equality, hashed under the section, and named
            // so the repair knows the key.
            Ok(stored) if stored.bond_queue() != ledger.bond_queue() => {
                check.problem = Some(format!(
                    "stored bond queue {:?} does not match the replayed chain's {:?}",
                    stored.bond_queue(),
                    ledger.bond_queue()
                ))
            }
            // The admitted set likewise (audit v6, STAKE-2): inside the equality, hashed under
            // `staking.admission_by_vote`, named so the repair knows the key.
            Ok(stored) if stored.admitted() != ledger.admitted() => {
                check.problem = Some(format!(
                    "stored admitted set {:?} does not match the replayed chain's {:?}",
                    stored.admitted(),
                    ledger.admitted()
                ))
            }
            // The per-minter faucet counters likewise (the hardening fork, monorepo #94): inside
            // the equality, hashed while non-empty, named so the repair knows the key.
            Ok(stored) if stored.faucet_minted_by() != ledger.faucet_minted_by() => {
                check.problem = Some(format!(
                    "stored per-minter faucet counters {:?} do not match the replayed chain's {:?}",
                    stored.faucet_minted_by(),
                    ledger.faucet_minted_by()
                ))
            }
            // The stake ceilings likewise (the second hardening fork, monorepo #94).
            Ok(stored) if stored.stake_ceilings() != ledger.stake_ceilings() => {
                check.problem = Some(format!(
                    "stored stake ceilings {:?} do not match the replayed chain's {:?}",
                    stored.stake_ceilings(),
                    ledger.stake_ceilings()
                ))
            }
            // The jail likewise (audit v6, STAKE-1): inside the equality, hashed under
            // `staking.slashing`, named so the repair knows the key.
            Ok(stored) if stored.jailed() != ledger.jailed() => {
                check.problem = Some(format!(
                    "stored jail {:?} does not match the replayed chain's {:?}",
                    stored.jailed(),
                    ledger.jailed()
                ))
            }
            // The vesting register likewise (genesis vesting): inside the equality, hashed under
            // its section, named so the repair knows the key.
            Ok(stored) if stored.vesting() != ledger.vesting() => {
                check.problem = Some("stored vesting register does not match the replayed chain's".into())
            }
            // Program state likewise (RPL-2): inside the equality, hashed under its section
            // (`rand-state-8`), named so the repair knows the key. Its `cell_fee` and the two
            // RAND counters are compared with it: the replay starts from the genesis file's fee
            // and rebuilds the counters, so a blob wrong in either is rewritten too.
            Ok(stored) if stored.program_state() != ledger.program_state() => {
                check.problem = Some("stored program state does not match the replayed chain's".into())
            }
            // Perps (RPL-3) likewise: inside the equality, hashed under its section
            // (`rand-state-9`), named so the repair knows the key. The genesis section rides in
            // the blob and is compared with it, as `cell_fee` is.
            Ok(stored) if stored.perps() != ledger.perps() => {
                check.problem = Some("stored perps state does not match the replayed chain's".into())
            }
            // The multisig register likewise: inside the equality, hashed under its section
            // (`rand-state-multisig-1`) with its `create_fee` and four RAND counters, named so the
            // repair knows the key.
            Ok(stored) if stored.multisig() != ledger.multisig() => {
                check.problem = Some("stored multisig register does not match the replayed chain's".into())
            }
            // The voted RAND price (`fees.usd_subsidy`) likewise: inside the equality, hashed
            // under its section (`rand-state-price-1`), named so the repair knows the key — the
            // way the burned bases are named below.
            Ok(stored) if stored.rand_price() != ledger.rand_price() => {
                check.problem = Some(format!(
                    "stored rand price {:?} does not match the replayed chain's {:?}",
                    stored.rand_price(),
                    ledger.rand_price()
                ))
            }
            // The randomness beacon (genesis `beacon`) likewise: inside the equality, hashed
            // under its section (`rand-state-beacon-1`), named so the repair knows the key.
            Ok(stored) if stored.beacon() != ledger.beacon() => {
                check.problem = Some("stored beacon state does not match the replayed chain's".into())
            }
            // The supply counters are outside `Ledger`'s equality (nothing hashes them), so they
            // are audited here explicitly: this is the replay the RPC's numbers are worth.
            Ok(stored) if same && stored.supply() != ledger.supply() => {
                check.problem = Some(format!(
                    "stored supply {:?} does not match the replayed chain's {:?}",
                    stored.supply(),
                    ledger.supply()
                ))
            }
            // The burned registration fees (audit v5, TOK-2) are a supply counter kept beside
            // the blob, outside the equality like it, and audited the same way: the supply
            // identity `rand_getSupply` reports is computed with them on its right.
            Ok(stored) if same && stored.registration_fees_burned() != ledger.registration_fees_burned() => {
                check.problem = Some(format!(
                    "stored registration fees burned {} do not match the replayed chain's {}",
                    stored.registration_fees_burned(),
                    ledger.registration_fees_burned()
                ))
            }
            // The burned bases (`fees.burn_base`) likewise: a supply counter beside the blob,
            // outside the equality, on the right of the identity `rand_getSupply` reports.
            Ok(stored) if stored == ledger && stored.base_fees_burned() != ledger.base_fees_burned() => {
                check.problem = Some(format!(
                    "stored base fees burned {} do not match the replayed chain's {}",
                    stored.base_fees_burned(),
                    ledger.base_fees_burned()
                ))
            }
            // The bucket is outside `Ledger`'s equality for the same reason, so it is audited
            // beside the counters: the next aggregate's payout is computed from it.
            Ok(stored) if same && stored.unsealed_fees() != ledger.unsealed_fees() => {
                check.problem = Some(format!(
                    "stored unsealed fees {:?} do not match the replayed chain's {:?}",
                    stored.unsealed_fees(),
                    ledger.unsealed_fees()
                ))
            }
            // RPL-3: every height no proof covers has its input row, as the replay closed it —
            // not state, but what a prover cannot do without. The repair puts them back.
            Ok(_) if same && inputs_problem.is_some() => check.problem = inputs_problem,
            Ok(_) if same => {}
            Ok(_) => check.problem = Some("state snapshot does not match replayed chain".into()),
            Err(e) => check.problem = Some(format!("state snapshot unreadable: {e}")),
        }
        check.ledger = ledger;
        check.perp_inputs = perp_inputs;
        check.stored = if check.problem.is_none() { stored_copy } else { None };
        Ok(check)
    }

    /// Structural verification from the floor (history pruning spec §3): every retained block
    /// exists with its index, QC and leader, and the QC verifies in `Full`; the epoch sets are
    /// the stored rows (there is no replay to derive them from) and the ledger is the snapshot.
    fn verify_pruned(
        &self,
        gs: &GenesisState,
        mode: VerifyMode,
        executor: &dyn ConfidentialExecutor,
        mut check: ChainCheck,
        floor: u64,
        head: u64,
    ) -> Result<ChainCheck> {
        let epoch_blocks = gs.epoch_blocks.max(1);
        let mut prev_hash: Option<Hash> = None;
        for h in floor..=head {
            let problem = (|| -> std::result::Result<(), String> {
                let epoch = h / epoch_blocks;
                let set = match self.epoch_set(epoch) {
                    Ok(Some(s)) => s,
                    Ok(None) => return Err(format!("no stored validator set for epoch {epoch}")),
                    Err(e) => return Err(format!("epoch {epoch} set unreadable: {e}")),
                };
                let block = self
                    .block_by_height(h)
                    .map_err(|e| format!("block {h} unreadable: {e}"))?
                    .ok_or_else(|| format!("block {h} missing"))?;
                if block.height() != h {
                    return Err(format!("block at height {h} claims height {}", block.height()));
                }
                if let Some(prev) = prev_hash {
                    if block.parent() != prev {
                        return Err(format!("block {h} parent {} != previous hash {}", block.parent(), prev));
                    }
                }
                let hash = block.hash();
                match self.height_by_hash(&hash) {
                    Ok(Some(idx)) if idx == h => {}
                    Ok(other) => return Err(format!("block {h} index points to {other:?}")),
                    Err(e) => return Err(format!("block {h} index unreadable: {e}")),
                }
                // Same convention as the replay path: the head's certificate is its own row;
                // every other block's is its child's `justify`, and a missing child takes the
                // parent's certificate with it.
                let qc = if h == head {
                    self.qc_by_height(h)
                        .map_err(|e| format!("qc {h} unreadable: {e}"))?
                        .ok_or_else(|| format!("qc {h} missing"))?
                } else {
                    let child = self
                        .block_by_height(h + 1)
                        .map_err(|e| format!("block {h}'s certificate is lost: block {} unreadable: {e}", h + 1))?
                        .ok_or_else(|| format!("block {h}'s certificate is lost: block {} missing", h + 1))?;
                    if child.height() != h + 1 {
                        return Err(format!("block {h}'s certificate is lost: block {} claims height {}", h + 1, child.height()));
                    }
                    child.header.justify
                };
                if qc.block_hash != hash || qc.view != block.view() {
                    return Err(format!("qc {h} does not certify block {h}"));
                }
                if block.proposer() != set.leader(block.view()) {
                    return Err(format!("block {h} proposer is not the leader of view {}", block.view()));
                }
                if mode == VerifyMode::Full && !qc.verify(&gs.signing_domain(), &set) {
                    return Err(format!("qc {h} has invalid or insufficient votes for epoch {epoch}"));
                }
                prev_hash = Some(hash);
                Ok(())
            })();
            if let Err(p) = problem {
                check.problem = Some(p);
                check.last_good = h.saturating_sub(1);
                check.ledger = self.load_ledger(executor)?;
                return Ok(check);
            }
        }
        check.last_good = head;
        let stored = self.load_ledger(executor)?;
        check.ledger = stored.clone();
        check.stored = Some(stored);
        Ok(check)
    }

    /// Drop everything above `height`, rewrite the state snapshot from `ledger` (the replayed
    /// state at `height`), and reset the head. With `height == 0` the genesis block and
    /// certificate are rewritten too, which is the only repair for a damaged genesis — hence
    /// `gs`. Safety state is preserved. One fsynced batch.
    pub fn truncate_to(&self, gs: &GenesisState, height: u64, ledger: &Ledger) -> Result<()> {
        let head = match self.get_meta_raw(META_HEAD_HEIGHT)? {
            Some(b) if b.len() == 8 => u64::from_be_bytes(b.as_slice().try_into().unwrap()),
            _ => 0,
        };
        let mut batch = WriteBatch::default();
        let mut undecodable = false;
        // The new head's certificate is the `justify` of the child about to be deleted (audit
        // v5, OPS-4); it becomes the head's `CF_QCS` row, or the next `head_qc()` is `Corrupt`.
        if height > 0 && height < head {
            if let Some(child) = self.block_by_height(height + 1)? {
                batch.put_cf(self.cf(CF_QCS), height_key(height), bincode::serialize(&child.header.justify)?);
            }
        }
        for h in (height + 1)..=head.max(height + 1) {
            let hk = height_key(h);
            // Every row the block owns, through the one function the retention pass uses — the
            // seal rows included (the interface review's INTERFACE-2): before, a truncated
            // aggregate's cover marks survived it, and `check_sealed_coverage` trusts exactly
            // those marks, so a pruned bundle whose cover this chain no longer carries would
            // have been accepted as sealed.
            match self.block_by_height(h) {
                Ok(Some(block)) => self.stage_block_delete(&mut batch, &block)?,
                _ => undecodable = true,
            }
            batch.delete_cf(self.cf(CF_BLOCKS), hk);
            batch.delete_cf(self.cf(CF_QCS), hk);
        }
        // AGG-TRUNC-1 (the v0.6 rescan, INTERFACE-2's residual): a block that does not decode
        // cannot name the rows it owns — and a block row that no longer decodes is exactly when
        // `check_and_repair_chain` truncates. Its aggregate's cover marks would then outlive it
        // (and the covered block's `sealed` flag with them), which `check_sealed_coverage` trusts,
        // so the seal family is swept by the heights its rows record instead. Only then: it is a
        // scan of the whole family plus a point read per row, and a decodable block's rows are
        // already staged above.
        if undecodable {
            self.stage_seal_rows_above(&mut batch, height)?;
        }
        // Also drop any index entries that point above `height` (blocks we could not decode).
        for item in self.db.iterator_cf(self.cf(CF_BLOCK_INDEX), IteratorMode::Start) {
            let (k, v) = item?;
            if v.len() == 8 && u64::from_be_bytes(v.as_ref().try_into().unwrap()) > height {
                batch.delete_cf(self.cf(CF_BLOCK_INDEX), k);
            }
        }
        // Notes are append-only and indexed by leaf position, so rewinding the tree is exactly
        // dropping the leaves the replayed ledger no longer has.
        for item in self.db.iterator_cf(self.cf(CF_NOTES), IteratorMode::End) {
            let (k, _) = item?;
            if be_u64(k.as_ref(), "note key")? < ledger.next_index() {
                break;
            }
            batch.delete_cf(self.cf(CF_NOTES), k);
        }
        for item in self.db.iterator_cf(self.cf(CF_NULLIFIERS), IteratorMode::Start) {
            let (k, v) = item?;
            if be_u64(&v, "nullifier height")? > height {
                batch.delete_cf(self.cf(CF_NULLIFIERS), k);
            }
        }
        // The anchor window is rewritten wholesale from the replayed ledger: truncating can
        // shrink it below `ANCHOR_WINDOW`, and a stale row above `height` would let a prover
        // anchor to a root this chain no longer passes through.
        for item in self.db.iterator_cf(self.cf(CF_ANCHORS), IteratorMode::Start) {
            let (k, _) = item?;
            batch.delete_cf(self.cf(CF_ANCHORS), k);
        }
        for (h, root) in ledger.anchors() {
            batch.put_cf(self.cf(CF_ANCHORS), height_key(*h), word8_to_bytes(root));
        }
        // Issue #168: the reference-block ring likewise, wholesale — a row above `height` would
        // hand a proof the facts of a block this chain no longer passes through. Only on a
        // chain with the window: without it there are no rows and nothing is walked.
        if ledger.reference_block_window() != 0 {
            self.stage_delete_block_facts(&mut batch, u64::MAX)?;
            for f in ledger.block_facts() {
                batch.put_cf(self.cf(CF_META), Self::block_facts_key(f.height), bincode::serialize(f)?);
            }
        }
        for item in self.db.iterator_cf(self.cf(CF_VALIDATORS), IteratorMode::Start) {
            let (k, _) = item?;
            batch.delete_cf(self.cf(CF_VALIDATORS), k);
        }
        for (addr, entry) in ledger.validators() {
            batch.put_cf(self.cf(CF_VALIDATORS), addr.as_bytes(), bincode::serialize(entry)?);
        }
        for item in self.db.iterator_cf(self.cf(CF_PROGRAMS), IteratorMode::Start) {
            let (k, _) = item?;
            batch.delete_cf(self.cf(CF_PROGRAMS), k);
        }
        for rec in ledger.programs().values() {
            batch.put_cf(self.cf(CF_PROGRAMS), rec.id.as_bytes(), bincode::serialize(rec)?);
        }
        // The replayed ledger holds no public words to rewrite, only which programs survive: a
        // row whose program is gone goes with it, and the rest are content-addressed, so still
        // right.
        for item in self.db.iterator_cf(self.cf(CF_PROGRAM_PUBLIC), IteratorMode::Start) {
            let (k, _) = item?;
            let keep = <[u8; 32]>::try_from(&k[..]).is_ok_and(|id| ledger.program(&Hash(id)).is_some());
            if !keep {
                batch.delete_cf(self.cf(CF_PROGRAM_PUBLIC), k);
            }
        }
        // The bridge families have no per-height key — a consumed digest does not say which
        // block consumed it — so they are rebuilt wholesale from the replayed ledger rather
        // than pruned.
        self.clear_bridge(&mut batch)?;
        if let Some(bridge) = ledger.bridge() {
            self.put_bridge(&mut batch, bridge)?;
        }
        for item in self.db.iterator_cf(self.cf(CF_RECEIPTS), IteratorMode::Start) {
            let (k, v) = item?;
            let keep = bincode::deserialize::<CallReceipt>(&v).map(|r| r.height <= height).unwrap_or(false);
            if !keep {
                batch.delete_cf(self.cf(CF_RECEIPTS), k);
                if let Ok(r) = bincode::deserialize::<CallReceipt>(&v) {
                    batch.delete_cf(self.cf(CF_RECEIPTS_BY_PROGRAM), receipt_index_key(&r.program, r.height, r.index));
                }
            }
        }
        // Epoch sets above the epoch the new head is in describe blocks this chain no longer
        // has. The epoch the head is *in* stays: its first block is still on the chain (or is
        // the head itself), and its set is what verifies the QCs of the blocks that remain.
        let head_epoch = height / gs.epoch_blocks.max(1);
        for item in self.db.iterator_cf(self.cf(CF_EPOCH_SETS), IteratorMode::End) {
            let (k, _) = item?;
            if be_u64(k.as_ref(), "epoch set key")? <= head_epoch {
                break;
            }
            batch.delete_cf(self.cf(CF_EPOCH_SETS), k);
        }
        if height == 0 {
            // A rewritten genesis is a rewritten epoch 0.
            batch.put_cf(self.cf(CF_EPOCH_SETS), height_key(0), bincode::serialize(&gs.validators)?);
        }
        batch.put_cf(self.cf(CF_META), META_TREE, bincode::serialize(ledger.tree())?);
        self.put_nullifier_mmr(&mut batch, ledger)?;
        batch.put_cf(self.cf(CF_META), META_SUPPLY, bincode::serialize(&ledger.supply())?);
        batch.put_cf(self.cf(CF_META), META_FAUCET_EPOCH, bincode::serialize(&ledger.faucet_epoch_counters())?);
        batch.put_cf(self.cf(CF_META), META_BOND_QUEUE, bincode::serialize(ledger.bond_queue())?);
        self.put_admitted(&mut batch, ledger.admitted())?;
        self.put_jailed(&mut batch, ledger.jailed())?;
        self.put_faucet_minted_by(&mut batch, ledger.faucet_minted_by())?;
        self.put_stake_ceilings(&mut batch, ledger.stake_ceilings())?;
        batch.put_cf(self.cf(CF_META), META_REGISTRATION_FEES_BURNED, bincode::serialize(&ledger.registration_fees_burned())?);
        batch.put_cf(self.cf(CF_META), META_BASE_FEES_BURNED, bincode::serialize(&ledger.base_fees_burned())?);
        // Only under a `gas` section: a ledger without one (or one `load_ledger` built before
        // `set_gas`) never stores `(0, 0)`, so the key always holds a section's live prices.
        if ledger.gas().is_some() {
            batch.put_cf(self.cf(CF_META), META_GAS_PRICES, bincode::serialize(&ledger.gas_prices())?);
        }
        self.put_vesting(&mut batch, ledger.vesting())?;
        self.put_program_state(&mut batch, ledger.program_state())?;
        // RPL-3: the section as replayed, and no input row above the new head. The rows at or
        // under it stay; any a proof above `height` had pruned are the repair's to put back
        // (`ChainCheck::perp_inputs`).
        self.put_perps(&mut batch, ledger.perps())?;
        for item in self.db.iterator_cf(
            self.cf(CF_PERP_INPUTS),
            IteratorMode::From(&height_key(height.saturating_add(1)), rocksdb::Direction::Forward),
        ) {
            let (k, _) = item?;
            batch.delete_cf(self.cf(CF_PERP_INPUTS), k);
        }
        let multisig_staged = self.stage_multisig(&mut batch, ledger.multisig())?;
        self.put_rand_price(&mut batch, ledger.rand_price())?;
        self.put_beacon(&mut batch, ledger.beacon())?;
        batch.put_cf(self.cf(CF_META), META_UNSEALED_FEES, bincode::serialize(ledger.unsealed_fees())?);
        batch.put_cf(self.cf(CF_META), META_AGGREGATORS, bincode::serialize(ledger.aggregators())?);
        self.stage_retired_aggregator_nonces(&mut batch, ledger)?;
        let tokens_staged = self.stage_tokens(&mut batch, ledger.tokens())?;
        self.put_tokens_ext(&mut batch, ledger.tokens())?;
        if height == 0 {
            let hk = height_key(0);
            batch.put_cf(self.cf(CF_BLOCKS), hk, gs.block.encode());
            batch.put_cf(self.cf(CF_QCS), hk, bincode::serialize(&QuorumCertificate::genesis(gs.hash()))?);
            batch.put_cf(self.cf(CF_BLOCK_INDEX), gs.hash().as_bytes(), hk);
            batch.put_cf(self.cf(CF_META), META_GENESIS_HASH, gs.hash().as_bytes());
            batch.put_cf(self.cf(CF_META), META_CHAIN_ID, gs.chain_id.to_be_bytes());
            batch.put_cf(self.cf(CF_META), META_HC_BUNDLE, word8_to_bytes(&gs.hc_bundle));
        }
        // The checkpoint described the old head (spec §3.3); the repair re-verifies and rewrites it.
        batch.delete_cf(self.cf(CF_META), META_VERIFIED_HEAD);
        batch.put_cf(self.cf(CF_META), META_HEAD_HEIGHT, height_key(height));
        self.db.write_opt(batch, &sync_opts())?;
        self.tokens_landed(tokens_staged);
        self.multisig_landed(multisig_staged);
        Ok(())
    }

    /// Test hook: overwrite the raw bytes stored for a block height to simulate
    /// on-disk corruption. Never called by the node itself.
    pub fn overwrite_block_bytes_for_testing(&self, height: u64, bytes: &[u8]) -> Result<()> {
        self.db.put_cf(self.cf(CF_BLOCKS), height_key(height), bytes)?;
        Ok(())
    }

    /// Test hook: overwrite a validator entry to simulate snapshot corruption.
    pub fn overwrite_validator_for_testing(&self, addr: &Address, entry: &ValidatorEntry) -> Result<()> {
        self.db.put_cf(self.cf(CF_VALIDATORS), addr.as_bytes(), bincode::serialize(entry)?)?;
        Ok(())
    }

    /// Test hook: overwrite the certificate stored for a block height, so a chain can be given a
    /// QC that was signed by the wrong epoch's validators. Only genesis' row and the head's are
    /// ever read (audit v5, OPS-4: the others are served from the child's `justify`), so a
    /// test that plants one elsewhere is planting what a v0.5.4 database left behind.
    pub fn overwrite_qc_for_testing(&self, height: u64, qc: &QuorumCertificate) -> Result<()> {
        self.db.put_cf(self.cf(CF_QCS), height_key(height), bincode::serialize(qc)?)?;
        Ok(())
    }
}

/// Fixtures shared by the storage tests and the RPC tests, which need a database holding a real
/// shielded chain to answer against. Everything here is built with `StubExecutor`, whose bundle
/// "proof" is the digest it publishes: these tests are about storage, not about the zkVM.
#[cfg(test)]
pub(crate) mod fixtures {
    use super::*;
    use randprotocol_core::confidential::StubExecutor;
    use randprotocol_core::bridge::{guardian_address, BridgeConfig};
    use randprotocol_core::genesis::{EnvelopeHex, Genesis, GenesisNote, GenesisToken, GenesisValidator, TokensConfig};
    use randprotocol_core::notes::{word8_to_hex, Bundle, ShieldedAddress};
    use randprotocol_core::{gas, BlockHeader, Keypair, Transaction};

    /// The bundle guest commitment the fixture chains pin. Arbitrary: `StubExecutor` checks a
    /// proof carries it, nothing more.
    pub(crate) const HC: Word8 = [11; 8];

    pub(crate) fn key(n: u8) -> Keypair {
        Keypair::from_seed([n; 32]).unwrap()
    }

    pub(crate) fn env(tag: u8) -> Envelope {
        Envelope { kem_ct: vec![tag; 8], to_receiver: vec![tag; 4], to_sender: vec![], body: vec![tag; 16] }
    }

    /// Widen a two-word note set to a bundle's four slots, deriving the two extra words from the
    /// given ones (their last word flipped by a slot tag): a fixture written for two distinct
    /// words gets four distinct words. The extra slots stand for an honest bundle's dummies.
    pub(crate) fn pad4(w: [Word8; 2]) -> [Word8; 4] {
        let tag = |x: Word8, k: u32| {
            let mut y = x;
            y[7] ^= 0xd0d0_0000 | k;
            y
        };
        [w[0], w[1], tag(w[0], 2), tag(w[1], 3)]
    }

    pub(crate) fn alloc_note(seed: u8, amount: u64) -> GenesisNote {
        GenesisNote {
            cm: word8_to_hex(&[seed as u32; 8]),
            envelope: EnvelopeHex::from_envelope(&env(seed)),
            amount,
            // No opening: these fixtures' genesis carries no `tokens` section, which is the
            // chain shape core I-2 requires one on, and the commitment here is a bare tag word
            // rather than a real note.
            opening: None,
        }
    }

    pub(crate) fn genesis_with(chain_id: u64, alloc: Vec<GenesisNote>) -> GenesisState {
        genesis_with_epochs(chain_id, alloc, randprotocol_core::genesis::EPOCH_BLOCKS_DEFAULT)
    }

    pub(crate) fn genesis_with_epochs(chain_id: u64, alloc: Vec<GenesisNote>, epoch_blocks: u64) -> GenesisState {
        genesis_of(chain_id, &[&key(1)], alloc, epoch_blocks)
    }

    /// A validator's payout address. It only has to parse and be a fixed width; nothing in these
    /// tests opens the note a withdraw would seal to it.
    pub(crate) fn payout(i: u8) -> randprotocol_core::notes::ShieldedAddress {
        randprotocol_core::notes::ShieldedAddress { pk: [i as u32; 8], kem_ek: vec![i; randprotocol_core::notes::KEM_EK_BYTES] }
    }

    /// A genesis staking each of `validators` at the minimum — below it an entry is in the
    /// register but in no epoch's set, which genesis refuses.
    pub(crate) fn genesis_of(
        chain_id: u64,
        validators: &[&Keypair],
        alloc: Vec<GenesisNote>,
        epoch_blocks: u64,
    ) -> GenesisState {
        genesis_file_of(chain_id, validators, alloc, epoch_blocks).build(&StubExecutor).unwrap()
    }

    /// The genesis file [`genesis_of`] builds, for a test that needs to set a field first.
    pub(crate) fn genesis_file_of(
        chain_id: u64,
        validators: &[&Keypair],
        alloc: Vec<GenesisNote>,
        epoch_blocks: u64,
    ) -> Genesis {
        Genesis {
            chain_id,
            timestamp_ms: 0,
            validators: validators
                .iter()
                .enumerate()
                .map(|(i, k)| GenesisValidator {
                    public_key: k.public_key().clone(),
                    stake: randprotocol_core::ledger::staking::MIN_STAKE as u128,
                    payout: payout(i as u8 + 1).to_string(),
                })
                .collect(),
            alloc,
            faucet: true,
            confidential: true,
            fri_profile: "test".into(),
            hc_bundle: word8_to_hex(&HC),
            bridge: None,
            tokens: None,
            aggregation: None,
            consensus_domain: None,
            staking: None,
            epoch_blocks,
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

    /// A chain with no alloc notes: the empty tree.
    pub(crate) fn genesis(chain_id: u64) -> GenesisState {
        genesis_with(chain_id, Vec::new())
    }

    /// Six guardian secrets and the `bridge` section naming their addresses, with chain 2
    /// registered as a source emitter.
    pub(crate) fn bridge_config() -> (BridgeConfig, Vec<[u8; 32]>) {
        let secrets: Vec<[u8; 32]> = (1u8..=6).map(|i| [i; 32]).collect();
        let config = BridgeConfig {
            emitter: [1; 32],
            guardians: secrets.iter().map(guardian_address).collect(),
            emitters: std::collections::BTreeMap::from([(2u16, [2u8; 32])]),
            pq_guardians: pq_keys().iter().map(|k| k.public_key().clone()).collect(),
            pause_key: Some(randprotocol_core::crypto::Keypair::from_seed([0x7f; 32]).unwrap().public_key().clone()),
            rules_v2: None,
            guardian_set_index: None,
            burn_sequence: None,
            min_inbound_sequence: None,
            rotation: None,
            fees: None,
        };
        (config, secrets)
    }

    /// The six PQ guardians' Dilithium2 keys (bridge hardening B3), index-aligned with
    /// [`bridge_config`]'s guardians.
    pub(crate) fn pq_keys() -> Vec<Keypair> {
        (0..6u8).map(|i| Keypair::from_seed([0x70 + i; 32]).unwrap()).collect()
    }

    /// The lowest-five PQ co-signature quorum over `attestation`'s `mu` on `chain_id` — what a
    /// relayer submits beside every attestation.
    pub(crate) fn pq_quorum(chain_id: u64, attestation: &[u8]) -> Vec<randprotocol_core::bridge::PqSignature> {
        use randprotocol_core::bridge::{digest, pq_cosign, Attestation};
        let mu = Attestation::body_bytes(attestation).map(digest).unwrap_or([0; 32]);
        pq_keys().iter().take(5).enumerate().map(|(i, k)| pq_cosign(k, i as u8, chain_id, &mu)).collect()
    }

    /// [`genesis`] with a `bridge` section, and the guardian secrets that can attest to it.
    /// Its state root has the fifth component, which is what makes it useful for the reload test.
    pub(crate) fn bridged_genesis(chain_id: u64) -> (GenesisState, Vec<[u8; 32]>) {
        bridged_genesis_with(chain_id, None, None)
    }

    /// [`bridged_genesis`] with bridge rules v2 on (audit v4): the section on the bridge, a cap
    /// window of a day and a global cap of 1 000 000 units.
    pub(crate) fn bridged_genesis_v2(chain_id: u64) -> (GenesisState, Vec<[u8; 32]>) {
        bridged_genesis_with(
            chain_id,
            Some(randprotocol_core::bridge::BridgeRulesV2 { global_mint_cap_per_window: 1_000_000, cap_window_secs: 86_400 }),
            None,
        )
    }

    pub(crate) fn bridged_genesis_with(
        chain_id: u64,
        rules_v2: Option<randprotocol_core::bridge::BridgeRulesV2>,
        min_inbound_sequence: Option<BTreeMap<u16, u64>>,
    ) -> (GenesisState, Vec<[u8; 32]>) {
        bridged_genesis_with_rotation(chain_id, rules_v2, min_inbound_sequence, None)
    }

    /// [`bridged_genesis_with`] plus the audit v6 BRG-14 `bridge.rotation` group.
    pub(crate) fn bridged_genesis_with_rotation(
        chain_id: u64,
        rules_v2: Option<randprotocol_core::bridge::BridgeRulesV2>,
        min_inbound_sequence: Option<BTreeMap<u16, u64>>,
        rotation: Option<randprotocol_core::bridge::RotationRules>,
    ) -> (GenesisState, Vec<[u8; 32]>) {
        bridged_genesis_with_fees(chain_id, rules_v2, min_inbound_sequence, rotation, None)
    }

    /// [`bridged_genesis_with_rotation`] plus the v0.6.8 `bridge.fees` group.
    pub(crate) fn bridged_genesis_with_fees(
        chain_id: u64,
        rules_v2: Option<randprotocol_core::bridge::BridgeRulesV2>,
        min_inbound_sequence: Option<BTreeMap<u16, u64>>,
        rotation: Option<randprotocol_core::bridge::RotationRules>,
        fees: Option<randprotocol_core::bridge::BridgeFees>,
    ) -> (GenesisState, Vec<[u8; 32]>) {
        let (gs, secrets) = bridged_genesis_config(chain_id, rules_v2, min_inbound_sequence, rotation, fees);
        (gs.build(&StubExecutor).unwrap(), secrets)
    }

    /// The unbuilt [`bridged_genesis_with_fees`] file, for a test that sets a field it has no
    /// parameter for (audit v6 TOK-1's `tokens.incremental_root`) before building.
    pub(crate) fn bridged_genesis_config(
        chain_id: u64,
        rules_v2: Option<randprotocol_core::bridge::BridgeRulesV2>,
        min_inbound_sequence: Option<BTreeMap<u16, u64>>,
        rotation: Option<randprotocol_core::bridge::RotationRules>,
        fees: Option<randprotocol_core::bridge::BridgeFees>,
    ) -> (Genesis, Vec<[u8; 32]>) {
        let (mut config, secrets) = bridge_config();
        config.rules_v2 = rules_v2;
        config.min_inbound_sequence = min_inbound_sequence;
        config.rotation = rotation;
        config.fees = fees;
        let k = key(1);
        let gs = Genesis {
            chain_id,
            timestamp_ms: 0,
            validators: vec![GenesisValidator {
                public_key: k.public_key().clone(),
                // Phase S2: at least the staking minimum, and a payout address — both required,
                // and both part of the genesis binding.
                stake: randprotocol_core::ledger::staking::MIN_STAKE as u128,
                payout: payout(1).to_string(),
            }],
            alloc: Vec::new(),
            faucet: true,
            confidential: true,
            fri_profile: "test".into(),
            hc_bundle: word8_to_hex(&HC),
            bridge: Some(config),
            // A bridge section needs a tokens section (the RPL gate rides the same fork), and a
            // bridged token is *listed* there before any attestation of it is admissible. The
            // fixture lists [`TOKEN`] and nothing else, so it takes index 1 — the number every
            // bridge fixture below deposits and burns under, which used to come from first
            // sighting and now comes from this line.
            tokens: Some(TokensConfig {
                registration_fee: 1_000_000_000,
                tokens: vec![GenesisToken {
                    name: "Tether USD".into(),
                    symbol: "zUSDT".into(),
                    salt: [0x5a; 32],
                    // Eight decimals — the attestation wire's own — so this coin's release unit is 1 and no
                    // fixture burn here is ever refused for it; the release-unit rule itself is
                    // `randprotocol-core`'s to test.
                    backings: vec![randprotocol_core::genesis::GenesisBacking { chain: 2, token: TOKEN, decimals: 8, locked: None }],
                }],
                mint_cap_per_day: 100_000 * 100_000_000, max_tokens: None, burn_registration_fee: None, bound_note_value: None, incremental_root: None,
            }),
            aggregation: None,
            consensus_domain: None,
            staking: None,
            epoch_blocks: randprotocol_core::genesis::EPOCH_BLOCKS_DEFAULT,
            max_program_words: None,
            max_proof_bytes: None,
            max_block_bytes: None,
            max_call_envelope_bytes: None,
            max_program_public_words: None,
            envelope_bytes: None,
            vesting: None,
            gas: None,
            // Audit v6, STAKE-2: a faucet beside a bridge needs the marker on a new chain id.
            testnet: Some(true),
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
        };
        (gs, secrets)
    }

    /// The canonical test token, native to chain 2. The first asset any attestation below
    /// names, so the registry gives it note index 1.
    pub(crate) const TOKEN: [u8; 32] = [0xaa; 32];

    /// A well-formed EVM burn destination: twelve zero bytes then twenty address bytes.
    pub(crate) const EVM_TO: [u8; 32] = {
        let mut t = [0u8; 32];
        let mut i = 12;
        while i < 32 {
            t[i] = 0x22;
            i += 1;
        }
        t
    };

    /// The shielded address every fixture deposit is addressed to.
    pub(crate) fn recipient() -> ShieldedAddress {
        ShieldedAddress { pk: [4; 8], kem_ek: vec![6; randprotocol_core::notes::KEM_EK_BYTES] }
    }

    /// The treasury the v0.6.8 fee fixtures pay: a full-length address with a valid ML-KEM key.
    pub(crate) fn fee_treasury() -> randprotocol_core::notes::ShieldedAddress {
        randprotocol_core::notes::ShieldedAddress { pk: [9; 8], kem_ek: vec![0; randprotocol_core::notes::KEM_EK_BYTES] }
    }

    /// An attestation of `amount` units of [`TOKEN`] to `to`, emitted by chain 2's registered
    /// emitter and signed by five of the six guardians in [`bridge_config`]. `sequence`
    /// distinguishes otherwise identical bodies, and so their digests.
    pub(crate) fn attestation(secrets: &[[u8; 32]], to: &ShieldedAddress, amount: u128, sequence: u64) -> Vec<u8> {
        use randprotocol_core::bridge::{digest, sign_digest, Attestation, Body, Payload, Transfer, CHAIN_RAND};
        let body = Body {
            timestamp: 1,
            nonce: 0,
            emitter_chain: 2,
            emitter_address: [2; 32],
            sequence,
            consistency_level: 0,
            payload: Payload::Transfer(Transfer {
                amount: Transfer::u256_from_u128(amount),
                token_address: TOKEN,
                token_chain: 2,
                to: to.recipient_hash(),
                to_chain: CHAIN_RAND,
                fee: Transfer::u256_from_u128(0),
            })
            .encode(),
        };
        let d = digest(&body.encode());
        let signatures = (0..5u8).map(|i| sign_digest(&secrets[i as usize], i, &d)).collect();
        Attestation { guardian_set_index: 0, signatures, body }.encode()
    }

    /// The transaction a relayer submits for `attestation`, naming the asset index the registry
    /// would deposit under — what an honest wallet fills in. Its fee bundle's four words are
    /// `seed..seed + 3`, so two fixtures with different seeds never collide.
    pub(crate) fn attest_tx(ledger: &Ledger, attestation: Vec<u8>, seed: u32) -> Transaction {
        let asset = deposit_index(ledger, &attestation);
        let pq_signatures = pq_quorum(ledger.chain_id(), &attestation);
        // The one blinding admission takes (F1): the attestation digest's.
        let r = randprotocol_core::ledger::bridge_notes::deposit_r(&attestation).unwrap_or([7; 8]);
        randprotocol_core::confidential::StubExecutor::bound(Transaction::shielded(
            ledger.chain_id(),
            bundle(ledger, [[seed; 8], [seed + 1; 8]], [[seed + 2; 8], [seed + 3; 8]], gas::BUNDLE_BASE),
            Action::BridgeAttest {
                attestation,
                recipient: recipient(),
                r,
                time: ledger.height() as u32,
                asset,
                envelope: env(seed as u8),
                pq_signatures,
            },
        ))
    }

    /// The `asset` word an honest submitter fills in: the index `ledger`'s token registry says
    /// this attestation deposits under, or 0 for a rotation (which deposits nothing) and for a
    /// token this chain has not listed (which is refused outright).
    pub(crate) fn deposit_index(ledger: &Ledger, attestation: &[u8]) -> u32 {
        randprotocol_core::ledger::bridge_notes::attested_transfer(attestation)
            .and_then(|(chain, token, _)| ledger.tokens().and_then(|t| t.bridged(chain, &token)).map(|info| info.index))
            .unwrap_or(0)
    }

    /// A burn of `amount` of asset index `asset` to chain 2 on one hidden-asset bundle
    /// (`burn_asset == asset`, `burn_a == amount`), paying the bridge fee. Its first two
    /// nullifiers and commitments are `seed..seed + 3`.
    pub(crate) fn burn_tx(ledger: &Ledger, asset: u32, amount: u64, relayer_fee: u64, seed: u32) -> Transaction {
        let mut b = bundle(ledger, [[seed; 8], [seed + 1; 8]], [[seed + 2; 8], [seed + 3; 8]], gas::BRIDGE_BURN_FEE);
        b.burn_asset = asset;
        b.burn_a = amount;
        let d = StubExecutor.bundle_digest(&b.digest_input());
        b.proof = StubExecutor::make_bundle_proof(&HC, &d, &[0; 8]);
        randprotocol_core::confidential::StubExecutor::bound(Transaction::shielded(
            ledger.chain_id(),
            b,
            Action::BridgeBurn { asset, amount, relayer_fee, to_chain: 2, token: TOKEN, to: EVM_TO },
        ))
    }

    /// The genesis pause key of [`bridge_config`].
    pub(crate) fn pause_key() -> Keypair {
        key(0x7f)
    }

    /// The five lowest PQ guardians' co-signatures over a governance `message`.
    pub(crate) fn pq_quorum_message(message: &[u8]) -> Vec<randprotocol_core::bridge::PqSignature> {
        pq_keys()
            .iter()
            .take(5)
            .enumerate()
            .map(|(i, k)| randprotocol_core::bridge::PqSignature { index: i as u8, signature: k.sign(message).as_bytes().to_vec() })
            .collect()
    }

    /// B1: a bundle-less `PauseMints` at `nonce`, signed by [`pause_key`].
    pub(crate) fn pause_tx(ledger: &Ledger, nonce: u64) -> Transaction {
        let signature = pause_key().sign(&randprotocol_core::bridge::gov::pause_message(ledger.chain_id(), nonce));
        Transaction { chain_id: ledger.chain_id(), bundle: None, action: Action::PauseMints { nonce, signature } }
    }

    /// B1: a bundle-less `UnpauseMints` at `nonce`, co-signed by a PQ quorum.
    pub(crate) fn unpause_tx(ledger: &Ledger, nonce: u64) -> Transaction {
        let m = randprotocol_core::bridge::gov::unpause_message(ledger.chain_id(), nonce);
        Transaction {
            chain_id: ledger.chain_id(),
            bundle: None,
            action: Action::UnpauseMints { nonce, pq_signatures: pq_quorum_message(&m) },
        }
    }

    /// Bridge rules v2: a bundle-less `RotatePauseKey` to `new` at `nonce`, co-signed by a PQ
    /// quorum of the fixture's guardians.
    pub(crate) fn rotate_pause_tx(ledger: &Ledger, new: &Keypair, nonce: u64) -> Transaction {
        let m = randprotocol_core::bridge::gov::rotate_pause_message(ledger.chain_id(), nonce, new.public_key());
        Transaction {
            chain_id: ledger.chain_id(),
            bundle: None,
            action: Action::RotatePauseKey { new_pause_key: new.public_key().clone(), nonce, pq_signatures: pq_quorum_message(&m) },
        }
    }

    /// The coin [`register_bridged_tx`] registers its token on: chain 2, not [`TOKEN`].
    pub(crate) const COIN_A: [u8; 32] = [0xbb; 32];
    /// The coin [`list_backing_tx`] lists as a second backing.
    pub(crate) const COIN_B: [u8; 32] = [0xcc; 32];

    /// B4: a `RegisterBridgedToken` of "Shielded USD" backed by chain 2's [`COIN_A`] (6
    /// decimals) at `nonce`, PQ-quorum-signed, paying the base plus the registration fee on a
    /// bundle keyed at `seed..seed + 3`.
    pub(crate) fn register_bridged_tx(ledger: &Ledger, nonce: u64, seed: u32) -> Transaction {
        let (name, symbol, salt) = ("Shielded USD", "zUSD", [0x27; 32]);
        let m = randprotocol_core::bridge::gov::register_message(ledger.chain_id(), nonce, name, symbol, &salt, 2, &COIN_A, 6)
            .unwrap();
        let fee = gas::BUNDLE_BASE + ledger.tokens().expect("a tokens section").registration_fee;
        StubExecutor::bound(Transaction::shielded(
            ledger.chain_id(),
            bundle(ledger, [[seed; 8], [seed + 1; 8]], [[seed + 2; 8], [seed + 3; 8]], fee),
            Action::RegisterBridgedToken {
                name: name.into(),
                symbol: symbol.into(),
                salt,
                chain: 2,
                token: COIN_A,
                decimals: 6,
                nonce,
                pq_signatures: pq_quorum_message(&m),
            },
        ))
    }

    /// B4: a `ListBacking` of chain 2's [`COIN_B`] (6 decimals) under `token_index` at `nonce`,
    /// PQ-quorum-signed, on a base-fee bundle keyed at `seed..seed + 3`.
    pub(crate) fn list_backing_tx(ledger: &Ledger, token_index: u32, nonce: u64, seed: u32) -> Transaction {
        let m = randprotocol_core::bridge::gov::list_message(ledger.chain_id(), nonce, token_index, 2, &COIN_B, 6);
        StubExecutor::bound(Transaction::shielded(
            ledger.chain_id(),
            bundle(ledger, [[seed; 8], [seed + 1; 8]], [[seed + 2; 8], [seed + 3; 8]], gas::BUNDLE_BASE),
            Action::ListBacking { token_index, chain: 2, token: COIN_B, decimals: 6, nonce, pq_signatures: pq_quorum_message(&m) },
        ))
    }

    /// The key a native test token is registered under as its `Key` mint authority.
    pub(crate) fn issuer() -> Keypair {
        key(21)
    }

    /// A `RegisterToken` of a native "Test Coin" under [`issuer`]'s key, with an initial mint of
    /// `initial` to [`recipient`] (none when 0), at the registry's own next index, paying the
    /// base plus [`bridged_genesis`]'s registration fee. Its bundle is keyed at `seed..seed + 3`.
    pub(crate) fn register_token_tx(ledger: &Ledger, initial: u64, seed: u32) -> Transaction {
        use randprotocol_core::ledger::tokens::MintAuthority;
        use randprotocol_core::types::actions::InitialMint;
        let registry = ledger.tokens().expect("a chain with the tokens gate");
        let initial = (initial > 0).then(|| InitialMint {
            amount: initial,
            recipient: recipient(),
            r: [seed + 7; 8],
            time: ledger.height() as u32,
            envelope: env(seed as u8 ^ 0x40),
        });
        StubExecutor::bound(Transaction::shielded(
            ledger.chain_id(),
            bundle(
                ledger,
                [[seed; 8], [seed + 1; 8]],
                [[seed + 2; 8], [seed + 3; 8]],
                gas::BUNDLE_BASE + registry.registration_fee,
            ),
            Action::RegisterToken {
                name: "Test Coin".into(),
                symbol: "TST".into(),
                decimals: 6,
                authority: MintAuthority::Key(issuer().public_key().clone()),
                initial,
                salt: [seed as u8; 32],
                index: registry.next_index(),
            },
        ))
    }

    /// A `TokenMint` of `amount` of `asset` to [`recipient`] at the token's `nonce`, signed by
    /// [`issuer`]; its fee bundle keyed at `seed..seed + 3`, the minted note's blinding `r`.
    pub(crate) fn token_mint_tx(ledger: &Ledger, asset: u32, amount: u64, nonce: u64, seed: u32) -> Transaction {
        use randprotocol_core::types::actions::token_mint_message;
        let time = ledger.height() as u32;
        let r = [seed + 9; 8];
        let envelope = env(seed as u8 ^ 0x40);
        let cm = randprotocol_core::ledger::tokens::mint_commitment(&recipient(), amount, asset, time, &r, &StubExecutor);
        let id = ledger.tokens().and_then(|t| t.get(asset)).map(|i| i.id).expect("a registered token");
        let signature = issuer().sign(token_mint_message(ledger.chain_id(), &id, nonce, amount, &cm, &envelope).as_bytes());
        StubExecutor::bound(Transaction::shielded(
            ledger.chain_id(),
            bundle(ledger, [[seed; 8], [seed + 1; 8]], [[seed + 2; 8], [seed + 3; 8]], gas::BUNDLE_BASE),
            Action::TokenMint { asset, amount, recipient: recipient(), r, time, envelope, nonce, signature },
        ))
    }

    /// A holder's `TokenBurn` of `amount` of `asset` on one hidden-asset bundle (`burn_asset ==
    /// asset`, `burn_a == amount`, `burn_r == 0`), paying one bundle base. Keyed like [`burn_tx`].
    pub(crate) fn token_burn_tx(ledger: &Ledger, asset: u32, amount: u64, seed: u32) -> Transaction {
        let mut b = bundle(ledger, [[seed; 8], [seed + 1; 8]], [[seed + 2; 8], [seed + 3; 8]], gas::BUNDLE_BASE);
        b.burn_asset = asset;
        b.burn_a = amount;
        let d = StubExecutor.bundle_digest(&b.digest_input());
        b.proof = StubExecutor::make_bundle_proof(&HC, &d, &[0; 8]);
        StubExecutor::bound(Transaction::shielded(ledger.chain_id(), b, Action::TokenBurn { asset, amount }))
    }

    /// Give `tx`'s bundle four *different* envelopes — `env(tag)`, `env(tag + 1)`, … — and
    /// re-bind it. [`bundle`]'s envelopes repeat across the two halves of the slots, which is fine
    /// for a count and useless for a test of which envelope rides beside which commitment.
    pub(crate) fn with_distinct_envelopes(mut tx: Transaction, tag: u8) -> Transaction {
        let b = tx.bundle.as_mut().expect("a bundle-carrying transaction");
        for (k, e) in b.envelopes.iter_mut().enumerate() {
            *e = env(tag.wrapping_add(k as u8));
        }
        StubExecutor::bound(tx)
    }

    /// A token transfer as the chain sees it on the hidden-asset bundle: a plain `Action::None`
    /// bundle spending `nfs` and creating `cms` (its first two slots; the other two derived), the
    /// token nowhere on the wire.
    pub(crate) fn transfer_tx_with(ledger: &Ledger, nfs: [Word8; 2], cms: [Word8; 2]) -> Transaction {
        bundle_tx(ledger, nfs, cms, gas::BUNDLE_BASE)
    }

    /// [`transfer_tx_with`] keyed at `seed..seed + 3`, like [`burn_tx`].
    pub(crate) fn transfer_tx(ledger: &Ledger, seed: u32) -> Transaction {
        transfer_tx_with(ledger, [[seed; 8], [seed + 1; 8]], [[seed + 2; 8], [seed + 3; 8]])
    }

    /// A bridged chain funded for a withdraw (one bundle fee, one validator staked) — the shared
    /// setup under the S2×S3 seam tests, their `BridgeBurn` variant, and the RPC test that renders
    /// both derived-note mechanisms through a compact block.
    pub(crate) fn bridged_chain_funded_for_a_withdraw(
        chain_id: u64,
    ) -> (tempfile::TempDir, Storage, GenesisState, Vec<[u8; 32]>, CommittedBlock, Ledger, Keypair) {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let (gs, secrets) = bridged_genesis(chain_id);
        s.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();
        let v = key(1);
        // Two fees, not one: `Withdraw` pays the bundle base to the block's proposer out of the
        // amount withdrawn, so an amount equal to just one fee is entirely eaten by that base
        // and rejected as `BelowBundleBase`.
        let fees = vec![
            bundle_tx(&ledger, [[1; 8], [2; 8]], [[3; 8], [4; 8]], bundle_fee()),
            bundle_tx(&ledger, [[5; 8], [6; 8]], [[7; 8], [8; 8]], bundle_fee()),
        ];
        let b1 = make_block_voted(&gs.block, &mut ledger, fees, &v, &[&v]);
        (dir, s, gs, secrets, b1, ledger, v)
    }

    /// An unopened database plus a genesis holding two deposit notes.
    pub(crate) fn genesis_with_two_notes() -> (tempfile::TempDir, Storage, GenesisState) {
        let gs = genesis_with(7, vec![alloc_note(20, 1_000), alloc_note(21, 2_000)]);
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        (dir, s, gs)
    }

    /// [`genesis_with_two_notes`]'s genesis alone, for a test that opens its own database more
    /// than once and so cannot reuse that fixture's tempdir.
    pub(crate) fn genesis_with_two_notes_state() -> GenesisState {
        genesis_with(1, vec![alloc_note(20, 1_000), alloc_note(21, 2_000)])
    }

    /// A bundle whose stub proof publishes exactly the digest the ledger recomputes, anchored to
    /// the newest root `ledger` has recorded and timed at its current height.
    /// A chain of `validators` whose genesis sets `staking.admission_by_vote` (audit v6,
    /// STAKE-2), with ten-block epochs: a registration there needs the set's vote.
    pub(crate) fn admission_genesis(validators: &[&Keypair]) -> GenesisState {
        let mut g = genesis_file_of(7, validators, vec![], 10);
        g.staking = Some(randprotocol_core::genesis::StakingConfig { admission_by_vote: Some(true), ..Default::default() });
        g.build(&StubExecutor).unwrap()
    }

    /// A bundle-less `AdmitValidator` of `candidate` on `ledger`'s chain, voted by `voters` in
    /// canonical (ascending address) order.
    pub(crate) fn admit_tx(ledger: &Ledger, candidate: &Keypair, voters: &[&Keypair]) -> Transaction {
        let message = randprotocol_core::types::actions::admit_validator_message(&ledger.signing_domain().genesis, &candidate.address());
        let mut signatures: Vec<(randprotocol_core::PublicKey, randprotocol_core::Signature)> =
            voters.iter().map(|k| (k.public_key().clone(), k.sign(message.as_bytes()))).collect();
        signatures.sort_by_key(|(key, _)| key.address());
        Transaction {
            chain_id: ledger.chain_id(),
            bundle: None,
            action: Action::AdmitValidator { candidate: candidate.public_key().clone(), signatures },
        }
    }

    /// The dollar-indexed subsidy's section for the node's tests: $0.004791 a sealed block, a
    /// 0.3 RAND cap, prices usable for 100 blocks, the genesis price $0.15.
    pub(crate) fn usd_section() -> randprotocol_core::ledger::fees::UsdSubsidy {
        randprotocol_core::ledger::fees::UsdSubsidy {
            usd_micros_per_sealed_block: 4_791,
            max_subsidy_per_block: 300_000_000,
            price_max_age_blocks: 100,
            initial_price_micros: 150_000,
        }
    }

    /// A chain of `validators` under `fees.usd_subsidy`, its genesis price seeded at height 0 /
    /// nonce 0 as `Genesis::build` seeds it. The section is installed on the built state (the way
    /// these fixtures install `aggregation`), so no admitted shape is needed: the price, its vote
    /// and its storage do not read the aggregation section — only the schedule does.
    pub(crate) fn usd_genesis(validators: &[&Keypair]) -> GenesisState {
        let mut gs = genesis_of(7, validators, vec![], 10);
        gs.ledger.set_fees(randprotocol_core::ledger::fees::FeesConfig { usd_subsidy: Some(usd_section()), ..Default::default() });
        gs.ledger.set_rand_price(Some(randprotocol_core::ledger::rand_price::RandPrice { price_micros_per_rand: 150_000, set_at_height: 0, nonce: 0 }));
        gs
    }

    /// A bundle-less `SetRandPrice` on `ledger`'s chain, voted by `voters` in canonical
    /// (ascending address) order over this chain's price message.
    pub(crate) fn set_price_tx(ledger: &Ledger, price: u64, nonce: u64, voters: &[&Keypair]) -> Transaction {
        let message = randprotocol_core::types::actions::set_rand_price_message(&ledger.signing_domain().genesis, price, nonce);
        let mut votes: Vec<(randprotocol_core::PublicKey, randprotocol_core::Signature)> =
            voters.iter().map(|k| (k.public_key().clone(), k.sign(message.as_bytes()))).collect();
        votes.sort_by_key(|(key, _)| key.address());
        Transaction { chain_id: ledger.chain_id(), bundle: None, action: Action::SetRandPrice { price_micros_per_rand: price, nonce, votes } }
    }

    /// A chain of `validators` whose genesis sets `staking.slashing` (audit v6, STAKE-1): 10% a
    /// slash, a four-epoch jail, ten-block epochs, signing domain v1.
    pub(crate) fn slashing_genesis(validators: &[&Keypair]) -> GenesisState {
        let mut g = genesis_file_of(7, validators, vec![], 10);
        g.consensus_domain = Some(1);
        g.staking = Some(randprotocol_core::genesis::StakingConfig {
            slashing: Some(randprotocol_core::genesis::SlashingConfig { equivocation_bps: 1_000, jail_epochs: 4 }),
            ..Default::default()
        });
        g.build(&StubExecutor).unwrap()
    }

    /// A `SlashEquivocation` of `offender` for `view` at `height`: two headers it signs under
    /// `ledger`'s signing domain, differing in their timestamp.
    pub(crate) fn slash_tx(ledger: &Ledger, offender: &Keypair, view: u64, height: u64) -> Transaction {
        use randprotocol_core::types::actions::SignedHeader;
        let header = |ts: u64| {
            let header = BlockHeader {
                height,
                view,
                parent: Hash::ZERO,
                proposer: offender.public_key().clone(),
                timestamp_ms: ts,
                tx_root: Hash::ZERO,
                state_root: Hash::ZERO,
                justify: randprotocol_core::QuorumCertificate::genesis(Hash::ZERO),
            };
            let signature = offender.sign(ledger.signing_domain().block_message(&header).as_bytes());
            SignedHeader { header, signature }
        };
        let (first, second) = SignedHeader::ordered(header(1), header(2));
        Transaction { chain_id: ledger.chain_id(), bundle: None, action: Action::SlashEquivocation { first, second } }
    }

    pub(crate) fn bundle_tx(ledger: &Ledger, nfs: [Word8; 2], cms: [Word8; 2], fee: u64) -> Transaction {
        randprotocol_core::confidential::StubExecutor::bound(Transaction::shielded(ledger.chain_id(), bundle(ledger, nfs, cms, fee), Action::None))
    }

    /// A bundle anchored to the ledger's newest recorded root, whose stub proof publishes
    /// exactly the digest the ledger recomputes from its plaintext fields.
    pub(crate) fn bundle(ledger: &Ledger, nfs: [Word8; 2], cms: [Word8; 2], fee: u64) -> Bundle {
        let mut b = Bundle {
            anchor: ledger.anchors().back().expect("a ledger always has an anchor").1,
            nullifiers: crate::storage::fixtures::pad4(nfs),
            commitments: crate::storage::fixtures::pad4(cms),
            fee,
            burn_a: 0,
            burn_r: 0,
            burn_asset: 0,
            time: ledger.height() as u32,
            envelopes: [env(cms[0][0] as u8), env(cms[1][0] as u8), env(cms[0][0] as u8), env(cms[1][0] as u8)],
            proof: Vec::new(),
            auth_commit: [0; 8],
            auth_proof: Vec::new(),
        };
        let d = StubExecutor.bundle_digest(&b.digest_input());
        b.proof = StubExecutor::make_bundle_proof(&HC, &d, &[0; 8]);
        b
    }

    // ---- RPL-2: a chain with the `program_state` section, and the transactions it admits ----

    /// The auth guest commitment the RPL-2 fixture chain pins (genesis `hc_auth`). Arbitrary,
    /// like [`HC`]: the stub checks a proof carries it, nothing more.
    pub(crate) const HCA: Word8 = [21; 8];
    /// The RPL-2 fixture chain's `cell_fee`.
    pub(crate) const CELL_FEE: u64 = 10_000_000;
    /// A fee that covers anything the RPL-2 fixtures do: the base, a registration, a stub call
    /// at the section's gas prices and a few cells.
    pub(crate) const RPL2_FEE: u64 = 2_000_000_000;

    /// A genesis file with the `program_state` section and everything it stands on — `tokens`,
    /// a fixed-price `gas` section, `hardening_v6` and `hc_auth` — built through
    /// `Genesis::validate` like a real one, so every transaction on it rides a v3 bundle
    /// ([`v3_bundle`]). No alloc: a chain with `tokens` opens every genesis note, and the stub
    /// spends notes that never existed anyway.
    pub(crate) fn rpl2_genesis_file(chain_id: u64) -> Genesis {
        // One opened RAND note (a `tokens` chain opens every genesis note), worth enough that
        // the fees and burns the stub bundles pay come out of a pool that holds them — the
        // supply audit's identity then holds on this chain as it does on a real one.
        let (pk, r, amount) = ([70u32; 8], [71u32; 8], 1_000 * randprotocol_core::UNITS_PER_RAND);
        let mut note = alloc_note(70, amount);
        note.cm = word8_to_hex(&randprotocol_core::ledger::mint_commitment(&StubExecutor, &pk, amount, 0, &r));
        note.opening = Some(randprotocol_core::genesis::GenesisOpening { pk: word8_to_hex(&pk), time: 0, r: word8_to_hex(&r), asset: 0 });
        let mut g = genesis_file_of(chain_id, &[&key(1)], vec![note], randprotocol_core::genesis::EPOCH_BLOCKS_DEFAULT);
        g.tokens = Some(TokensConfig {
            registration_fee: 1_000_000_000,
            tokens: vec![],
            mint_cap_per_day: 100_000 * 100_000_000,
            max_tokens: None,
            burn_registration_fee: None,
            bound_note_value: None, incremental_root: None,
        });
        g.max_block_bytes = Some(20 << 20);
        g.gas = Some(gas::GasConfig {
            gas_price: 100,
            byte_price: 800,
            bundle_gas_limit: gas::bundle_gas_limit_pin(),
            metering: gas::GasMetering::Circuit,
            dynamic: None,
        });
        g.hardening_v6 = Some(true);
        g.hc_auth = Some(word8_to_hex(&HCA));
        g.program_state = Some(randprotocol_core::ledger::program_state::ProgramStateConfig { cell_fee: CELL_FEE, refuse_panics: false, reference_block_window: 0 });
        g
    }

    pub(crate) fn rpl2_genesis(chain_id: u64) -> GenesisState {
        rpl2_genesis_file(chain_id).build(&StubExecutor).unwrap()
    }

    /// [`bundle`] as a split-authorisation chain admits it (genesis `hc_auth`): an `auth_commit`,
    /// the v3 digest over it, and a stub auth proof by [`HCA`]. Keyed at `seed..seed + 3`;
    /// `burns` is `(burn_r, burn_asset, burn_a)`.
    pub(crate) fn v3_bundle(ledger: &Ledger, seed: u32, fee: u64, burns: (u64, u32, u64)) -> Bundle {
        let mut b = bundle(ledger, [[seed; 8], [seed + 1; 8]], [[seed + 2; 8], [seed + 3; 8]], fee);
        (b.burn_r, b.burn_asset, b.burn_a) = burns;
        b.auth_commit = [seed ^ 0x00a0_0000; 8];
        b.proof = StubExecutor::make_bundle_proof(&HC, &StubExecutor.bundle_digest_v3(&b.digest_input()), &[0; 8]);
        b.auth_proof = StubExecutor::make_auth_proof(&HCA, &b.auth_commit, &[0; 8]);
        b
    }

    /// `action` on a [`v3_bundle`] paying `fee`, bound.
    pub(crate) fn v3_tx(ledger: &Ledger, seed: u32, fee: u64, action: Action) -> Transaction {
        StubExecutor::bound(Transaction::shielded(ledger.chain_id(), v3_bundle(ledger, seed, fee, (0, 0, 0)), action))
    }

    /// The RPL-2 fixtures' program: four words, no public input. The stub never runs it.
    pub(crate) fn rpl2_program() -> (ProgramId, Action) {
        let words = vec![0x13u32; 4];
        (randprotocol_core::program::program_id(0, &words), Action::Deploy { base_pc: 0, words, public: vec![] })
    }

    /// A registration of a token at the registry's next index: under `authority`, with `initial`
    /// units minted to [`recipient`] when it is not zero (a `Program` token takes none).
    pub(crate) fn rpl2_register_tx(
        ledger: &Ledger,
        authority: randprotocol_core::ledger::tokens::MintAuthority,
        initial: u64,
        seed: u32,
    ) -> Transaction {
        use randprotocol_core::types::actions::InitialMint;
        let registry = ledger.tokens().expect("a chain with the tokens gate");
        let initial = (initial > 0).then(|| InitialMint {
            amount: initial,
            recipient: recipient(),
            r: [seed + 7; 8],
            time: ledger.height() as u32,
            envelope: env(seed as u8 ^ 0x40),
        });
        v3_tx(
            ledger,
            seed,
            gas::BUNDLE_BASE + registry.registration_fee,
            Action::RegisterToken {
                name: "Test Coin".into(),
                symbol: "TST".into(),
                decimals: 6,
                authority,
                initial,
                salt: [seed as u8; 32],
                index: registry.next_index(),
            },
        )
    }

    /// Cell `k`, holding `[v, 0, …]` — eight zeros (absent) when `v` is 0.
    pub(crate) fn rpl2_cell(k: u32, v: u32) -> randprotocol_core::ledger::program_state::Cell {
        randprotocol_core::ledger::program_state::Cell { key: [k, 0, 0, 0, 0, 0, 0, 0], value: [v, 0, 0, 0, 0, 0, 0, 0] }
    }

    /// A payout of `amount` of `asset` to the address whose words are all `n`, blinding `n + 100`.
    pub(crate) fn rpl2_payout(asset: u32, amount: u64, n: u32) -> randprotocol_core::ledger::program_state::Payout {
        randprotocol_core::ledger::program_state::Payout {
            asset,
            amount,
            recipient: ShieldedAddress { pk: [n; 8], kem_ek: vec![6; randprotocol_core::notes::KEM_EK_BYTES] },
            r: [n + 100; 8],
            envelope: env(n as u8 ^ 0x80),
        }
    }

    /// A transition that does nothing, for `..rpl2_transition()`.
    pub(crate) fn rpl2_transition() -> randprotocol_core::ledger::program_state::Transition {
        randprotocol_core::ledger::program_state::Transition {
            reads: vec![],
            writes: vec![],
            inflow: randprotocol_core::ledger::program_state::Inflow::None,
            pays: vec![],
            mints: vec![],
        }
    }

    /// An `Invoke` of [`rpl2_program`] declaring `transition`, as a wallet makes it: the stub
    /// call proof over the segment the ledger will build (`Ledger::invoke_segment`), outputs
    /// `[9, 8, …, 2]` at tier 10, then the bundle bound. `burns` is the bundle's
    /// `(burn_r, burn_asset, burn_a)`.
    pub(crate) fn rpl2_invoke_tx(
        ledger: &Ledger,
        seed: u32,
        fee: u64,
        burns: (u64, u32, u64),
        transition: randprotocol_core::ledger::program_state::Transition,
    ) -> Transaction {
        let (program, _) = rpl2_program();
        let mut tx = Transaction::shielded(
            ledger.chain_id(),
            v3_bundle(ledger, seed, fee, burns),
            Action::Invoke { program, proof: Vec::new(), input_envelope: None, transition },
        );
        let record = ledger.program(&program).expect("the fixture program is deployed");
        let segment = ledger.invoke_segment(record, &tx).expect("a segment").expect("an invoke with a bundle");
        let call = StubExecutor::make_proof_with_public(&program, 10, [9, 8, 7, 6, 5, 4, 3, 2], &segment);
        let Action::Invoke { proof, .. } = &mut tx.action else { unreachable!() };
        *proof = call;
        StubExecutor::bound(tx)
    }

    /// The RPL-2 fixture chain's first block, built on `ledger` (its genesis ledger): the
    /// program deployed, token 1 a plain `Key` token ([`issuer`]'s, 1 000 000 units minted to
    /// [`recipient`]) and token 2 the program's own.
    pub(crate) fn rpl2_setup_txs(ledger: &Ledger) -> Vec<Transaction> {
        use randprotocol_core::ledger::tokens::MintAuthority;
        let (program, deploy) = rpl2_program();
        let deploy = v3_tx(ledger, 900, gas::fee_floor(&deploy), deploy);
        let plain = rpl2_register_tx(ledger, MintAuthority::Key(issuer().public_key().clone()), 1_000_000, 910);
        // The second registration is held to the index after the first's.
        let mut own = rpl2_register_tx(ledger, MintAuthority::Program(program), 0, 920);
        if let Action::RegisterToken { index, .. } = &mut own.action {
            *index += 1;
        }
        vec![deploy, plain, StubExecutor::bound(own)]
    }

    /// An opened store holding the RPL-2 fixture chain one block in ([`rpl2_setup_txs`]), with
    /// the ledger after that block and the block itself.
    pub(crate) fn rpl2_chain(chain_id: u64) -> (tempfile::TempDir, Storage, GenesisState, Ledger, CommittedBlock) {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let gs = rpl2_genesis(chain_id);
        s.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();
        let b1 = make_block(&gs.block, &mut ledger, rpl2_setup_txs(&gs.ledger), &key(1));
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        (dir, s, gs, ledger, b1)
    }

    // ---- Issue #168: a chain with `program_state.reference_block_window` ----

    /// The window the reference-block fixture chain runs.
    pub(crate) const REF_WINDOW: u64 = 256;
    /// Block `h` of the fixture chain is stamped `REF_T0_MS + h · 4 000`.
    pub(crate) const REF_T0_MS: u64 = 1_700_000_000_000;

    /// [`rpl2_genesis_file`] with `program_state.reference_block_window` = [`REF_WINDOW`] and
    /// the `perps` section beside it, which bounds block time (the window needs that).
    pub(crate) fn ref_block_genesis_file(chain_id: u64) -> Genesis {
        let mut g = rpl2_genesis_file(chain_id);
        g.perps = Some(perps_config());
        g.timestamp_ms = REF_T0_MS;
        g.program_state.as_mut().unwrap().reference_block_window = REF_WINDOW;
        // A bundle window wider than the reference window, so a transaction that outlives its
        // reference block is refused for that and not for its anchor.
        g.proof_window_blocks = Some(1024);
        g
    }

    /// The next block of the fixture chain, built as a proposer builds one — the transactions,
    /// the block-end steps (`close_block`, which records the block's facts), the header — and
    /// committed to `s`. Receipts are the replica's own.
    pub(crate) fn ref_block_next(s: &Storage, parent: &CommittedBlock, ledger: &mut Ledger, txs: Vec<Transaction>) -> CommittedBlock {
        let height = parent.block.height() + 1;
        let at_ms = REF_T0_MS + height * 4_000;
        let mut probe = ledger.clone();
        ledger.set_height(height);
        ledger.set_timestamp_ms(at_ms);
        ledger.apply_transactions(&txs, &key(1).address(), &StubExecutor).unwrap();
        ledger.close_block(height, &key(1).address(), 0, 0, &StubExecutor);
        let mut b = make_block_unchecked_at(parent, ledger, txs, &key(1), at_ms);
        b.receipts = probe.apply_block(&b.block, &StubExecutor).expect("a replica applies the proposer's block");
        s.commit(std::slice::from_ref(&b), ledger, &[], &StubExecutor).unwrap();
        b
    }

    /// The genesis block as the parent [`ref_block_next`] builds block 1 on.
    pub(crate) fn ref_block_genesis_parent(gs: &GenesisState) -> CommittedBlock {
        CommittedBlock {
            block: gs.block.clone(),
            pruned: Vec::new(),
            qc: QuorumCertificate::genesis(gs.block.hash()),
            receipts: Vec::new(),
            deposits: Vec::new(),
            aggregates: Vec::new(),
            perp_words: None,
        }
    }

    /// An opened store holding the reference-block fixture chain one block in
    /// ([`rpl2_setup_txs`]), with the ledger after that block and the block itself.
    pub(crate) fn ref_block_chain(chain_id: u64) -> (tempfile::TempDir, Storage, GenesisState, Ledger, CommittedBlock) {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let gs = ref_block_genesis_file(chain_id).build(&StubExecutor).unwrap();
        s.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();
        let b1 = ref_block_next(&s, &ref_block_genesis_parent(&gs), &mut ledger, rpl2_setup_txs(&gs.ledger));
        (dir, s, gs, ledger, b1)
    }

    // ---- The randomness beacon: the reference-block fixture chain with a `beacon` section ----

    pub(crate) const BEACON_DELAY: u64 = 2;

    /// The fixture validator's beacon seed chain on chain `chain_id`: 16 links from `[0x80; 32]`.
    pub(crate) fn beacon_seeds(chain_id: u64) -> randprotocol_core::ledger::beacon::SeedChain {
        randprotocol_core::ledger::beacon::SeedChain::new(chain_id, key(1).address(), [0x80; 32], 16)
    }

    /// [`ref_block_genesis_file`] with a `beacon` section: its one validator's commitment.
    pub(crate) fn beacon_genesis_file(chain_id: u64) -> Genesis {
        let mut g = ref_block_genesis_file(chain_id);
        g.beacon = Some(randprotocol_core::ledger::beacon::BeaconConfig {
            commit_delay_blocks: BEACON_DELAY,
            commitments: vec![randprotocol_core::ledger::beacon::BeaconCommitment {
                validator: key(1).address().to_base58(),
                commitment: hex::encode(beacon_seeds(chain_id).commitment()),
            }],
        });
        g
    }

    /// The beacon fixture chain's next block: the validator's reveal (from `seeds`, for the
    /// commitment in force at that height) and then `txs`, built and committed by
    /// [`ref_block_next`].
    pub(crate) fn beacon_next(
        s: &Storage,
        parent: &CommittedBlock,
        ledger: &mut Ledger,
        seeds: &randprotocol_core::ledger::beacon::SeedChain,
        txs: Vec<Transaction>,
    ) -> CommittedBlock {
        let height = parent.block.height() + 1;
        let due = ledger.beacon().expect("a beacon chain").due_commitment(&key(1).address(), height).expect("a commitment in force");
        let (reveal, _) = seeds.reveal_for(&due).expect("the fixture's seed opens it");
        let mut all = vec![Transaction { chain_id: ledger.chain_id(), bundle: None, action: Action::BeaconReveal { reveal } }];
        all.extend(txs);
        ref_block_next(s, parent, ledger, all)
    }

    /// An opened store holding the beacon fixture chain one (empty) block in, with the ledger
    /// after that block, the validator's seed chain and the block.
    pub(crate) fn beacon_chain(
        chain_id: u64,
    ) -> (tempfile::TempDir, Storage, GenesisState, Ledger, randprotocol_core::ledger::beacon::SeedChain, CommittedBlock) {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let gs = beacon_genesis_file(chain_id).build(&StubExecutor).unwrap();
        s.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();
        let seeds = beacon_seeds(chain_id);
        let b1 = beacon_next(&s, &ref_block_genesis_parent(&gs), &mut ledger, &seeds, vec![]);
        (dir, s, gs, ledger, seeds, b1)
    }

    /// [`rpl2_invoke_tx`] as an `InvokeAt` naming `ref_height`, proved over the segment
    /// `ledger` builds for it — `ledger` must hold that block's facts.
    pub(crate) fn rpl2_invoke_at_tx(
        ledger: &Ledger,
        seed: u32,
        ref_height: u64,
        transition: randprotocol_core::ledger::program_state::Transition,
    ) -> Transaction {
        let (program, _) = rpl2_program();
        let mut tx = Transaction::shielded(
            ledger.chain_id(),
            v3_bundle(ledger, seed, RPL2_FEE, (0, 0, 0)),
            Action::InvokeAt { program, proof: Vec::new(), input_envelope: None, transition, ref_height },
        );
        let record = ledger.program(&program).expect("the fixture program is deployed");
        let segment = ledger.invoke_segment(record, &tx).expect("the reference block is held").expect("a bundle");
        let call = StubExecutor::make_proof_with_public(&program, 10, [9, 8, 7, 6, 5, 4, 3, 2], &segment);
        let Action::InvokeAt { proof, .. } = &mut tx.action else { unreachable!() };
        *proof = call;
        StubExecutor::bound(tx)
    }

    // ---- RPL-3: a chain with the `perps` section, and the transactions it admits ----

    /// The RPL-3 fixture chain's genesis section: one market, the stub's engine commitment
    /// [`PERPS_ENGINE`], an arbitrary genesis root.
    pub(crate) const PERPS_ENGINE: Word8 = [31; 8];
    pub(crate) fn perps_config() -> randprotocol_core::ledger::perps::PerpsConfig {
        randprotocol_core::ledger::perps::PerpsConfig {
            collateral_asset: 0,
            max_tier: 16,
            max_window_blocks: 8,
            // The devnet's sizing (docs/perps.md): 8 inputs a block, a floor of 1 000 units.
            max_block_inputs: 8,
            min_deposit: 1_000,
            engine_hc: PERPS_ENGINE,
            genesis_root: [32; 8],
            bound_payouts: false,
            initial_collateral: 0,
            sparse_windows: false,
            max_window_heights: 0,
            engine_program_log_height: 0,
            max_pending_digests: 0,
            state_proof_keys: Vec::new(),
            engine_v2: None,
            markets: vec![randprotocol_core::ledger::perps::MarketSpec {
                id: 0,
                symbol: "BTC-PERP".into(),
                lot: 1_000_000,
                tick: 1_000,
                max_leverage: 10,
                maintenance_bps: 500,
                taker_fee_bps: 5,
                maker_fee_bps: 2,
            }],
        }
    }

    /// [`rpl2_genesis_file`] with the `perps` section in place of `program_state`: everything
    /// the section stands on (`tokens`, `gas`, `hardening_v6`, `hc_auth`) is already there.
    pub(crate) fn perps_genesis_file(chain_id: u64) -> Genesis {
        let mut g = rpl2_genesis_file(chain_id);
        g.program_state = None;
        g.perps = Some(perps_config());
        g
    }

    pub(crate) fn perps_genesis(chain_id: u64) -> GenesisState {
        perps_genesis_file(chain_id).build(&StubExecutor).unwrap()
    }

    /// [`make_block`] with the block-end steps `apply_block` runs (`Ledger::close_block`), which
    /// a perps chain needs: the close records the block's digest and leaves its input words on
    /// the ledger, where [`make_block_unchecked`] picks them up as the block's `perp_words`.
    pub(crate) fn make_perps_block(
        parent: &impl FixtureParent,
        ledger: &mut Ledger,
        txs: Vec<Transaction>,
        k: &Keypair,
    ) -> CommittedBlock {
        let height = parent.parent_block().height() + 1;
        ledger.set_height(height);
        ledger.set_timestamp_ms(height);
        ledger.apply_transactions(&txs, &k.address(), &StubExecutor).unwrap();
        ledger.close_block(height, &k.address(), 0, 0, &StubExecutor);
        make_block_unchecked(parent, ledger, txs, k)
    }

    /// A `PerpDeposit` of `amount` RAND units for `k`'s account, burned through a v3 bundle.
    pub(crate) fn perp_deposit_tx(ledger: &Ledger, k: &Keypair, seed: u32, amount: u64) -> Transaction {
        let action = Action::PerpDeposit { trading_key: k.public_key().clone() };
        StubExecutor::bound(Transaction::shielded(
            ledger.chain_id(),
            v3_bundle(ledger, seed, RPL2_FEE, (amount, 0, 0)),
            action,
        ))
    }

    /// A signed perp action, bundle-less: `k` signs [`Transaction::perp_sign_message`] under the
    /// chain-id binding domain, the fixture genesis's (it sets no `binding_domain`).
    pub(crate) fn perp_signed(chain_id: u64, k: &Keypair, mut action: Action) -> Transaction {
        let domain = randprotocol_core::BindingDomain::ChainId;
        let msg = Transaction::perp_sign_message(&domain, chain_id, &action).expect("a signed perp action");
        let sig = k.sign(msg.as_bytes());
        match &mut action {
            Action::PerpOrder { signature, .. }
            | Action::PerpCancel { signature, .. }
            | Action::PerpWithdraw { signature, .. }
            | Action::PerpOracle { signature, .. } => *signature = sig,
            other => panic!("not a signed perp action: {other:?}"),
        }
        Transaction { chain_id, bundle: None, action }
    }

    /// Engine v2 fork: a `PerpDepositRefundable` of `amount` RAND units for `k`'s account, its
    /// refund to [`recipient`] with blinding `[r; 8]` at the ledger's height.
    pub(crate) fn perp_refundable_tx(ledger: &Ledger, k: &Keypair, seed: u32, amount: u64, r: u32) -> Transaction {
        let action = Action::PerpDepositRefundable {
            trading_key: k.public_key().clone(),
            recipient: recipient(),
            r: [r; 8],
            time: ledger.height() as u32,
            envelope: env(0x56),
        };
        StubExecutor::bound(Transaction::shielded(ledger.chain_id(), v3_bundle(ledger, seed, RPL2_FEE, (amount, 0, 0)), action))
    }

    /// A withdrawal request of `amount` from `k`'s account to [`recipient`], at `time`.
    pub(crate) fn perp_withdraw_tx(chain_id: u64, k: &Keypair, nonce: u64, amount: u64, time: u32) -> Transaction {
        let account = randprotocol_core::ledger::perps::account_id(k.public_key());
        let action = Action::PerpWithdraw {
            account,
            nonce,
            amount,
            recipient: recipient(),
            r: [5; 8],
            time,
            envelope: env(0x55),
            signature: randprotocol_core::Signature::empty(),
        };
        perp_signed(chain_id, k, action)
    }

    /// Validator `k`'s oracle price for market 0.
    pub(crate) fn perp_oracle_tx(chain_id: u64, k: &Keypair, price: u64, nonce: u64) -> Transaction {
        let prices = vec![randprotocol_core::ledger::perps::PerpPrice { market: 0, price }];
        let action = Action::PerpOracle {
            validator: k.public_key().clone(),
            prices,
            nonce,
            signature: randprotocol_core::Signature::empty(),
        };
        perp_signed(chain_id, k, action)
    }

    /// A state proof of `proved_height ..= to` on `ledger` the stub accepts: tier 16, the
    /// engine's honest outputs, `payouts` and `fees` as given.
    pub(crate) fn perp_state_proof_tx(
        ledger: &Ledger,
        to: u64,
        new_root: Word8,
        payouts: Vec<randprotocol_core::ledger::perps::PerpPayout>,
        fees: u64,
    ) -> Transaction {
        use randprotocol_core::ledger::perps::{payouts_digest, state_proof_segment, PERP_VERSION};
        let p = ledger.perps().expect("a perps chain");
        let from = p.proved_height;
        let digests: Vec<Word8> = (from + 1..=to).map(|h| p.digest(h).expect("a closed height")).collect();
        let seg = state_proof_segment(
            from,
            to,
            &p.proved_root,
            &new_root,
            &payouts_digest(&StubExecutor, &payouts),
            fees,
            &digests,
        );
        let outs = [PERP_VERSION, (to - from) as u32, 0, 0, 0, payouts.len() as u32, 0, 0];
        let proof = StubExecutor::make_perp_proof(&p.config.engine_hc, 16, outs, &seg);
        Transaction {
            chain_id: ledger.chain_id(),
            bundle: None,
            action: Action::PerpStateProof { from_height: from, to_height: to, new_root, payouts, fees, proof },
        }
    }

    // ---- Multisig: a chain with the `multisig` section, and the bundle-less actions it admits ----

    /// The multisig fixture account's signers, by key seed, in list order. It is 2-of-3.
    pub(crate) const MULTISIG_SIGNERS: [u8; 3] = [61, 62, 63];
    /// The multisig fixture chain's `create_fee`.
    pub(crate) const MULTISIG_CREATE_FEE: u64 = 5 * gas::BUNDLE_BASE;
    /// What the fixture account opens with: 10 RAND.
    pub(crate) const MULTISIG_BALANCE: u64 = 10 * randprotocol_core::UNITS_PER_RAND;

    /// The fixture account as a genesis file lists it: [`MULTISIG_SIGNERS`], threshold 2.
    pub(crate) fn multisig_account_config(balance: u64) -> randprotocol_core::ledger::multisig::MultisigAccountConfig {
        randprotocol_core::ledger::multisig::MultisigAccountConfig {
            salt: [60; 32],
            signers: MULTISIG_SIGNERS.iter().map(|s| key(*s).public_key().clone()).collect(),
            threshold: 2,
            balance,
        }
    }

    /// A one-validator genesis file with a `multisig` section holding the fixture account at
    /// [`MULTISIG_BALANCE`]. Nothing else is needed: a pay and a rotate carry no bundle.
    pub(crate) fn multisig_genesis_file(chain_id: u64) -> Genesis {
        let mut g = genesis_file_of(chain_id, &[&key(1)], vec![], randprotocol_core::genesis::EPOCH_BLOCKS_DEFAULT);
        g.multisig = Some(randprotocol_core::ledger::multisig::MultisigConfig {
            create_fee: MULTISIG_CREATE_FEE,
            accounts: vec![multisig_account_config(MULTISIG_BALANCE)],
            max_accounts: None,
        });
        g
    }

    pub(crate) fn multisig_genesis(chain_id: u64) -> GenesisState {
        multisig_genesis_file(chain_id).build(&StubExecutor).unwrap()
    }

    /// The fixture account's id on `chain_id`.
    pub(crate) fn multisig_id(chain_id: u64) -> [u8; 32] {
        multisig_account_config(0).id(chain_id)
    }

    /// The signatures of the fixture signers at `indices` over `msg`.
    fn multisig_signatures(msg: &Hash, indices: &[u8]) -> Vec<randprotocol_core::types::actions::SignerSignature> {
        indices
            .iter()
            .map(|i| randprotocol_core::types::actions::SignerSignature {
                index: *i,
                signature: key(MULTISIG_SIGNERS[*i as usize]).sign(msg.as_bytes()),
            })
            .collect()
    }

    /// A `MultisigPay` of `pays` out of `account` at `nonce`, stamped at `ledger`'s height and
    /// signed by the fixture signers at `indices`.
    pub(crate) fn multisig_pay_tx(
        ledger: &Ledger,
        account: [u8; 32],
        nonce: u64,
        pays: Vec<randprotocol_core::ledger::program_state::Payout>,
        indices: &[u8],
    ) -> Transaction {
        let time = ledger.height() as u32;
        let msg = randprotocol_core::types::actions::multisig_pay_message(&ledger.signing_domain().genesis, ledger.chain_id(), &account, nonce, time, &pays);
        let signatures = multisig_signatures(&msg, indices);
        Transaction { chain_id: ledger.chain_id(), bundle: None, action: Action::MultisigPay { account, nonce, time, pays, signatures } }
    }

    /// A `MultisigRotate` of `account` at `nonce` to the keys seeded `signers` and `threshold`,
    /// signed by the fixture signers at `indices`.
    pub(crate) fn multisig_rotate_tx(ledger: &Ledger, account: [u8; 32], nonce: u64, signers: &[u8], threshold: u8, indices: &[u8]) -> Transaction {
        let signers: Vec<_> = signers.iter().map(|s| key(*s).public_key().clone()).collect();
        let msg = randprotocol_core::types::actions::multisig_rotate_message(&ledger.signing_domain().genesis, ledger.chain_id(), &account, nonce, &signers, threshold);
        let signatures = multisig_signatures(&msg, indices);
        Transaction { chain_id: ledger.chain_id(), bundle: None, action: Action::MultisigRotate { account, nonce, signers, threshold, signatures } }
    }
    /// A bundle-less `Withdraw` signed by `v` (ruling B of S2 task 3): it pays a note worth
    /// `amount - BUNDLE_BASE` to the register's payout address at `time`, and the base to the
    /// proposer of whichever block applies it.
    pub(crate) fn withdraw_tx(
        chain_id: u64,
        v: &Keypair,
        amount: u64,
        nonce: u64,
        time: u32,
        r: Word8,
    ) -> Transaction {
        let envelope = env(r[0] as u8);
        let signature = v.sign(
            randprotocol_core::withdraw_message(chain_id, &v.address(), amount, nonce, time, &r, &envelope).as_bytes(),
        );
        Transaction {
            chain_id,
            bundle: None,
            action: Action::Withdraw { validator: v.address(), amount, nonce, time, r, envelope, signature },
        }
    }

    /// A faucet mint of `amount` to a note nobody can open, owner and blinding both `tag`, its
    /// commitment the stub's; the envelope is a placeholder, which the chain never inspects.
    pub(crate) fn mint_tx(chain_id: u64, tag: Word8, amount: u64, minter: &Keypair) -> Transaction {
        Transaction::mint(chain_id, tag, 0, tag, env(tag[0] as u8), amount, minter, &StubExecutor)
    }

    pub(crate) fn bundle_fee() -> u64 {
        gas::BUNDLE_BASE
    }

    /// The 34 public values and the declared shape a stub-proved bundle's pruned record carries:
    /// `OUT` its stub digest, `HC` the fixtures' guest, `PUB` its transaction binding, tier 14 —
    /// exactly what the ledger's pruned branch binds (INTERFACE-3's and INTERFACE-6's
    /// construction), so a store pruned with it replays and serves like a real one.
    pub(crate) fn stub_pruned_facts(tx: &Transaction) -> randprotocol_core::types::CoveredBundle {
        use randprotocol_core::confidential::ConfidentialExecutor as _;
        use randprotocol_core::types::pv;
        let bundle = tx.bundle.as_ref().expect("a bundle-carrying transaction");
        let digest = StubExecutor.bundle_digest(&bundle.digest_input());
        let hpub = StubExecutor.public_digest(&tx.binding(&randprotocol_core::BindingDomain::ChainId));
        let mut public_values = [0u64; pv::NUM];
        public_values[pv::TIER] = 14;
        for k in 0..8 {
            public_values[pv::OUT0 + k] = digest[k] as u64;
            public_values[pv::HC0 + k] = HC[k] as u64;
            public_values[pv::PUB0 + k] = hpub[k] as u64;
        }
        randprotocol_core::types::CoveredBundle {
            public_values,
            shape: randprotocol_core::types::DeclaredShape {
                profile: randprotocol_core::types::FriProfile::Test,
                tier: 14,
                program_log_height: 13,
                input_log_height: 12,
                keccak_log_height: 0,
                sha256_log_height: 0,
                public_log_height: 4,
                mem_log_height: 18,
            },
        }
    }

    /// The fixed-price `gas` section the burn-floor fixtures run under (chain 18's prices without
    /// the controller): 100 per gas, 800 per KiB, the tier-14 bundle pin, circuit metering.
    pub(crate) fn fixed_gas() -> gas::GasConfig {
        gas::GasConfig {
            gas_price: 100,
            byte_price: 800,
            bundle_gas_limit: gas::bundle_gas_limit_pin(),
            metering: gas::GasMetering::Circuit,
            dynamic: None,
        }
    }

    /// The fee-feedback rules with every flag on (`docs/fees.md` §1.3, issue #135), or `burn_base`
    /// and `burn_floor` alone when `net` is false.
    pub(crate) fn burn_floor_rules(net: bool) -> randprotocol_core::ledger::FeesConfig {
        randprotocol_core::ledger::FeesConfig { burn_base: Some(true), subsidy_net_of_fees: net.then_some(true), burn_floor: Some(true), proposer_share_bps: None, prove_base: None, usd_subsidy: None }
    }

    /// A four-word program's `Deploy` on a stub bundle keyed at `seed..seed + 3`, paying its floor
    /// (`gas::fee_floor`: base plus the per-word term) plus `tip`; returns the program's id too.
    pub(crate) fn deploy_program_tx(ledger: &Ledger, seed: u32, word: u32, tip: u64) -> (ProgramId, Transaction) {
        let words = vec![word; 4];
        let id = randprotocol_core::program::program_id(0, &words);
        let action = Action::Deploy { base_pc: 0, words, public: vec![] };
        let fee = gas::fee_floor(&action) + tip;
        let b = bundle(ledger, [[seed; 8], [seed + 1; 8]], [[seed + 2; 8], [seed + 3; 8]], fee);
        (id, StubExecutor::bound(Transaction::shielded(ledger.chain_id(), b, action)))
    }

    /// A tier-`tier` `Call` of `program` on a stub bundle keyed at `seed..seed + 3`, its stub proof
    /// declaring `gas_limit` (`pv::GAS`), paying `fee`.
    pub(crate) fn gas_call_tx(ledger: &Ledger, seed: u32, program: &ProgramId, tier: u8, gas_limit: u64, fee: u64) -> Transaction {
        let proof = StubExecutor::make_proof_with_gas(program, tier, [7; 8], gas_limit);
        let b = bundle(ledger, [[seed; 8], [seed + 1; 8]], [[seed + 2; 8], [seed + 3; 8]], fee);
        StubExecutor::bound(Transaction::shielded(ledger.chain_id(), b, Action::Call { program: *program, proof, input_envelope: None }))
    }

    /// The bytes a `Call`'s floor prices (`gas::call_bytes` over its proof, no input envelope).
    pub(crate) fn call_tx_bytes(tx: &Transaction) -> usize {
        match &tx.action {
            Action::Call { proof, input_envelope, .. } => gas::call_bytes(proof, input_envelope.as_ref()),
            other => panic!("not a call: {other:?}"),
        }
    }

    /// A pruning-pass proof reader ([`Storage::prune_sealed_with`]) for stub-proved bundles: the
    /// [`stub_pruned_facts`] of whichever of `txs` the pass asks for, by raw hash.
    pub(crate) fn stub_proof_reader(
        txs: &[Transaction],
    ) -> impl Fn(&Hash, &[u8]) -> Result<randprotocol_core::types::CoveredBundle> {
        let facts: BTreeMap<Hash, randprotocol_core::types::CoveredBundle> =
            txs.iter().map(|tx| (tx.hash(), stub_pruned_facts(tx))).collect();
        move |tx_hash: &Hash, _proof: &[u8]| {
            facts.get(tx_hash).cloned().ok_or_else(|| StorageError::Corrupt(format!("no stub facts for {tx_hash}")))
        }
    }

    /// Apply `txs` to `ledger` as block `parent.height() + 1` and build the committed block that
    /// results, exactly as `Ledger::apply_block` would accept it.
    /// What a fixture block is built on: a bare `Block` (genesis, or a block whose certificate
    /// the test does not care about) or a `CommittedBlock`, whose certificate becomes the
    /// child's `justify` — the way a chain that consensus committed reads, and the way storage
    /// serves a committed block's certificate (audit v5, OPS-4: from its child's `justify`).
    pub(crate) trait FixtureParent {
        fn parent_block(&self) -> &Block;
        fn parent_qc(&self) -> QuorumCertificate;
    }

    impl FixtureParent for Block {
        fn parent_block(&self) -> &Block {
            self
        }
        fn parent_qc(&self) -> QuorumCertificate {
            QuorumCertificate { view: self.view(), block_hash: self.hash(), votes: vec![] }
        }
    }

    impl FixtureParent for CommittedBlock {
        fn parent_block(&self) -> &Block {
            &self.block
        }
        fn parent_qc(&self) -> QuorumCertificate {
            self.qc.clone()
        }
    }

    pub(crate) fn make_block(parent: &impl FixtureParent, ledger: &mut Ledger, txs: Vec<Transaction>, k: &Keypair) -> CommittedBlock {
        let height = parent.parent_block().height() + 1;
        ledger.set_height(height);
        ledger.set_timestamp_ms(height);
        ledger.apply_transactions(&txs, &k.address(), &StubExecutor).unwrap();
        ledger.record_anchor(height);
        signed_block(parent, ledger, txs, k, height)
    }

    /// Which of `keys` leads `view` in `set`. A block proposed by anyone else is rejected as
    /// "not the leader", so a fixture chain with more than one validator cannot simply always
    /// propose with the same key.
    pub(crate) fn leader_among<'a>(set: &ValidatorSet, view: u64, keys: &[&'a Keypair]) -> &'a Keypair {
        let want = set.leader(view);
        keys.iter().copied().find(|k| k.address() == want).expect("the leader is one of these keys")
    }

    /// `make_block`, but with a quorum certificate really signed by `voters` — what a chain
    /// verified in `VerifyMode::Full` needs, and what makes a QC's validity depend on which
    /// epoch's set it is checked against.
    pub(crate) fn make_block_voted(
        parent: &impl FixtureParent,
        ledger: &mut Ledger,
        txs: Vec<Transaction>,
        k: &Keypair,
        voters: &[&Keypair],
    ) -> CommittedBlock {
        let mut cb = make_block(parent, ledger, txs, k);
        cb.qc.votes = voters.iter().map(|v| randprotocol_core::Vote::sign(&randprotocol_core::consensus::SigningDomain::v0(Hash::ZERO), cb.qc.view, cb.qc.block_hash, v)).collect();
        cb
    }

    /// `make_block` without executing the transactions: the only way to build a block carrying a
    /// transaction the ledger would have rejected, which is what a torn block on disk looks like.
    pub(crate) fn make_block_unchecked(parent: &impl FixtureParent, ledger: &Ledger, txs: Vec<Transaction>, k: &Keypair) -> CommittedBlock {
        make_block_unchecked_at(parent, ledger, txs, k, parent.parent_block().height() + 1)
    }

    /// `make_block`, stamped `timestamp_ms` rather than its height — for a test that needs the
    /// block time to cross a day (B1's mint-cap day).
    pub(crate) fn make_block_at(parent: &impl FixtureParent, ledger: &mut Ledger, txs: Vec<Transaction>, k: &Keypair, timestamp_ms: u64) -> CommittedBlock {
        let height = parent.parent_block().height() + 1;
        ledger.set_height(height);
        ledger.set_timestamp_ms(timestamp_ms);
        ledger.apply_transactions(&txs, &k.address(), &StubExecutor).unwrap();
        ledger.record_anchor(height);
        signed_block(parent, ledger, txs, k, timestamp_ms)
    }

    /// `make_block_unchecked`, stamped `timestamp_ms`. The ledger's own aggregate records, plus a
    /// zero placeholder for every aggregate it did not pay: a block stored *unchecked* (the
    /// seal-row tests write an aggregate the ledger never applied) must still carry one record
    /// per aggregate, or `commit` refuses it (#133). Only the unchecked builders add them — an
    /// executed block (`make_block`, `make_block_at`) carries the ledger's list as-is, so a
    /// ledger that stopped recording a payment is refused in a fixture exactly as in production.
    pub(crate) fn make_block_unchecked_at(parent: &impl FixtureParent, ledger: &Ledger, txs: Vec<Transaction>, k: &Keypair, timestamp_ms: u64) -> CommittedBlock {
        let mut cb = signed_block(parent, ledger, txs, k, timestamp_ms);
        for tx in cb.block.transactions.iter().filter(|tx| matches!(tx.action, Action::Aggregate { .. })) {
            let tx = tx.hash();
            if !cb.aggregates.iter().any(|p| p.tx == tx) {
                let payment = randprotocol_core::ledger::aggregation::Payment { subsidy: 0, proving_shares: 0, total: 0, note: [0; 8] };
                cb.aggregates.push(randprotocol_core::ledger::aggregation::PaidAggregate { tx, n: 0, payment });
            }
        }
        cb
    }

    /// The block over `txs`, signed by `k`, carrying exactly what `ledger` recorded for it — its
    /// deposits and its paid aggregates — with nothing added.
    fn signed_block(parent: &impl FixtureParent, ledger: &Ledger, txs: Vec<Transaction>, k: &Keypair, timestamp_ms: u64) -> CommittedBlock {
        let justify = parent.parent_qc();
        let parent = parent.parent_block();
        let height = parent.height() + 1;
        let header = BlockHeader {
            height,
            view: parent.view() + 1,
            parent: parent.hash(),
            proposer: k.public_key().clone(),
            timestamp_ms,
            tx_root: Block::tx_root(&txs),
            state_root: ledger.state_root(),
            justify,
        };
        let block = Block::sign(&randprotocol_core::consensus::SigningDomain::v0(Hash::ZERO), header, txs, k);
        let qc = QuorumCertificate { view: block.view(), block_hash: block.hash(), votes: vec![] };
        CommittedBlock {
            block,
            pruned: Vec::new(),
            qc,
            receipts: Vec::new(),
            deposits: ledger.deposits().to_vec(),
            aggregates: ledger.paid_aggregates().to_vec(),
            perp_words: ledger.perp_block_words(),
        }
    }

    /// `n` blocks, each carrying one bundle that spends a fresh pair of nullifiers.
    pub(crate) fn chain_fixture(n: u64) -> (tempfile::TempDir, Storage, GenesisState, Vec<CommittedBlock>) {
        chain_fixture_with(n, |_| {})
    }

    /// [`chain_fixture`] on a genesis state `tweak` adjusts first (a genesis parameter, say).
    pub(crate) fn chain_fixture_with(n: u64, tweak: impl FnOnce(&mut GenesisState)) -> (tempfile::TempDir, Storage, GenesisState, Vec<CommittedBlock>) {
        chain_fixture_hooked(n, tweak, |_, _| {})
    }

    /// [`chain_fixture_with`], calling `on_block(&store, h)` just before block `h` is committed.
    pub(crate) fn chain_fixture_hooked(
        n: u64,
        tweak: impl FnOnce(&mut GenesisState),
        mut on_block: impl FnMut(&Storage, u64),
    ) -> (tempfile::TempDir, Storage, GenesisState, Vec<CommittedBlock>) {
        use randprotocol_core::Vote;
        let (dir, st, mut gs) = genesis_with_two_notes();
        tweak(&mut gs);
        st.init_genesis(&gs).unwrap();
        let k = key(1);
        let mut ledger = gs.ledger.clone();
        let mut out: Vec<CommittedBlock> = Vec::new();
        for h in 1..=n {
            let seed = (h * 4) as u32;
            ledger.set_height(h);
            let txs = vec![bundle_tx(
                &ledger,
                [[seed; 8], [seed + 1; 8]],
                [[seed + 2; 8], [seed + 3; 8]],
                bundle_fee(),
            )];
            // Each block is built on the committed one before it, so its `justify` is that
            // block's certificate — what storage serves the parent's certificate from.
            let cb = match out.last() {
                None => make_block(&gs.block, &mut ledger, txs, &k),
                Some(parent) => make_block(parent, &mut ledger, txs, &k),
            };
            let block = cb.block.clone();
            let qc = QuorumCertificate { view: block.view(), block_hash: block.hash(), votes: vec![Vote::sign(&randprotocol_core::consensus::SigningDomain::v0(Hash::ZERO), block.view(), block.hash(), &k)] };
            let cb = CommittedBlock { qc, ..cb };
            on_block(&st, h);
            st.commit(std::slice::from_ref(&cb), &ledger, &[], &StubExecutor).unwrap();
            out.push(cb);
        }
        (dir, st, gs, out)
    }

    /// A chain of `n` bundle blocks whose timestamps are `h * 1000` ms, so a cutoff in
    /// milliseconds names a height directly. Each block's QC carries a real vote from the
    /// genesis validator (as `chain_fixture` does), so a chain built here also replays under
    /// `VerifyMode::Full`, whose QC-vote check `make_block_at`'s own empty-vote `justify` would
    /// otherwise always fail.
    pub(crate) fn timed_chain(n: u64) -> (tempfile::TempDir, Storage, GenesisState, Vec<CommittedBlock>) {
        use randprotocol_core::Vote;
        let (dir, st, gs) = genesis_with_two_notes();
        st.init_genesis(&gs).unwrap();
        let k = key(1);
        let mut ledger = gs.ledger.clone();
        let mut out: Vec<CommittedBlock> = Vec::new();
        for h in 1..=n {
            let seed = (h * 4) as u32;
            let txs = vec![bundle_tx(&ledger, [[seed; 8], [seed + 1; 8]], [[seed + 2; 8], [seed + 3; 8]], bundle_fee())];
            let cb = match out.last() {
                None => make_block_at(&gs.block, &mut ledger, txs, &k, h * 1000),
                Some(parent) => make_block_at(parent, &mut ledger, txs, &k, h * 1000),
            };
            let block = cb.block.clone();
            let qc = QuorumCertificate {
                view: block.view(),
                block_hash: block.hash(),
                votes: vec![Vote::sign(&randprotocol_core::consensus::SigningDomain::v0(Hash::ZERO), block.view(), block.hash(), &k)],
            };
            let cb = CommittedBlock { qc, ..cb };
            st.commit(std::slice::from_ref(&cb), &ledger, &[], &StubExecutor).unwrap();
            out.push(cb);
        }
        (dir, st, gs, out)
    }

    /// Test hooks for `node.rs`'s tests, which need to tear a specific row out of a live store
    /// without a public API for it.
    impl Storage {
        pub(crate) fn db_for_test(&self) -> &DB {
            &self.db
        }

        pub(crate) fn cf_for_test(&self, name: &str) -> &rocksdb::ColumnFamily {
            self.cf(name)
        }

        /// Re-insert a `CF_TXS` location row by hand — the shape of a row `prune_history` could
        /// not resolve (e.g. its block was pruned around it), for RPC's pruned-height tests.
        #[cfg(test)]
        pub(crate) fn put_tx_location_for_test(&self, tx: &Hash, height: u64, index: u32) -> Result<()> {
            let record = TxRecord::Raw { height, index, tx: self.block_by_height(self.head()?.height)?.unwrap().transactions[0].clone() };
            self.db.put_cf_opt(self.cf(CF_TXS), tx.as_bytes(), bincode::serialize(&record)?, &sync_opts())?;
            Ok(())
        }
    }

    pub(crate) fn height_key_for_test(h: u64) -> [u8; 8] {
        height_key(h)
    }
}
// Re-exported so `node.rs`'s test can spell it `crate::storage::height_key_for_test`, the way it
// already spells `crate::storage::PRUNE_PASS_MAX` (a storage-module item), without a second
// `fixtures::` path segment for the one hook that isn't a `Storage` method.
#[cfg(test)]
pub(crate) use fixtures::height_key_for_test;

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;

    /// Constraint set 9 / circuits Task 9b: the covered-record reader every aggregate and tree
    /// verify is fed from (`covered_record`, and the pruning pass that writes the marker form)
    /// refuses an inner proof declaring a modq table, by the aggregate paths' own words, and still
    /// reads a chip-free one as it always did.
    #[test]
    fn a_stored_bundle_declaring_a_modq_table_is_no_covered_record() {
        let hash = Hash::digest(b"modq-bundle");
        match raw_proof_facts(&hash, crate::agg_executor::modq_fixture_proof_bytes(), randprotocol_core::types::FriProfile::Test) {
            Err(StorageError::Corrupt(m)) => assert!(m.contains(crate::agg_executor::INNER_MODQ_REFUSAL), "{m}"),
            other => panic!("{other:?}"),
        }
        let honest = crate::agg_executor::fixture_proof(0);
        let record = raw_proof_facts(&hash, &honest.to_bytes(), randprotocol_core::types::FriProfile::Test).unwrap();
        assert_eq!(record.shape.tier, honest.tier.0 as u8);
        assert_eq!(record.public_values.to_vec(), honest.public_values);
    }
    use randprotocol_core::confidential::StubExecutor;
    use randprotocol_core::ledger::ANCHOR_WINDOW;
    use randprotocol_core::Transaction;

    /// RocksDB keeps a write-ahead log file alive while any column family still holds unflushed
    /// rows from it. `anchors` and the other per-block families get a few bytes a block and never
    /// fill a memtable on their own, so under the default cap (four times every family's write
    /// buffers — gigabytes across seventeen families) they pinned every log since their last
    /// flush: 13 GB of `.log` beside 27 GB of tables on a chain-14 validator, and a 48 GB droplet
    /// full (2026-09-24). A cap makes RocksDB flush the pinning family and delete the logs.
    /// `tokens_v2` is self-describing (audit v5 review note): `RegistryExt` grew a field in v0.5.4
    /// and again in v0.5.5, and a positional blob written by the older build would stop decoding
    /// the day a chain that actually set `max_tokens` or `rules_v2` took a same-chain update. A
    /// JSON blob lacking a field the reader knows decodes with that field's default, and a blob
    /// written positionally by v0.5.4 is still read.
    #[test]
    fn a_tokens_v2_blob_missing_a_newer_field_still_decodes() {
        use randprotocol_core::ledger::tokens::{RegistryExt, TokenRegistry};
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let mut reg = TokenRegistry::new(1_000_000_000);
        reg.set_ext(RegistryExt { max_tokens: Some(7), ..RegistryExt::default() });
        let mut batch = WriteBatch::default();
        batch.put_cf(s.cf(CF_META), META_TOKENS, bincode::serialize(&Some(reg.clone())).unwrap());
        // What an older build would have written: the fields it knew, and no more.
        batch.put_cf(s.cf(CF_META), META_TOKENS_V2, br#"{"max_tokens":7,"windows":null}"#);
        s.db.write(batch).unwrap();
        let back = s.tokens().unwrap().unwrap();
        assert_eq!(back.ext().max_tokens, Some(7));
        assert!(!back.ext().burn_registration_fee, "an absent field is its default");
        assert!(!back.ext().bound_note_value, "and so is the note-value bound (deep scan 2026-09-24)");
        // A flag that is set rides the store: a restarted node that lost it would admit a mint its
        // peers refuse and fork at the token root.
        reg.set_ext(RegistryExt { bound_note_value: true, ..RegistryExt::default() });
        let mut batch = WriteBatch::default();
        batch.put_cf(s.cf(CF_META), META_TOKENS_V2, serde_json::to_vec(&RegistryExtDisk::from(reg.ext())).unwrap());
        s.db.write(batch).unwrap();
        assert!(s.tokens().unwrap().unwrap().bounds_note_value(), "the note-value bound rides the store");
        // And a v0.5.4 positional blob is still understood.
        let old = RegistryExt { max_tokens: Some(9), ..RegistryExt::default() };
        let mut batch = WriteBatch::default();
        batch.put_cf(s.cf(CF_META), META_TOKENS_V2, bincode::serialize(&old).unwrap());
        s.db.write(batch).unwrap();
        assert_eq!(s.tokens().unwrap().unwrap().ext().max_tokens, Some(9));
        // What this build writes is JSON.
        let mut batch = WriteBatch::default();
        s.put_tokens_ext(&mut batch, Some(&reg)).unwrap();
        s.db.write(batch).unwrap();
        let raw = s.get_meta_raw(META_TOKENS_V2).unwrap().unwrap();
        assert!(raw.starts_with(b"{"), "self-describing on disk: {}", String::from_utf8_lossy(&raw));
    }

    #[test]
    fn the_write_ahead_log_is_capped_not_pinned_by_a_quiet_family() {
        let dir = tempfile::tempdir().unwrap();
        let cap: u64 = 8 * 1024 * 1024;
        let s = Storage::open_with_wal_cap(dir.path(), cap).unwrap();
        // 256 MB of block bytes with a few bytes of anchor per block — what a quiet chain
        // writes. `blocks` flushes every write buffer (64 MB, the default); under the default cap
        // `anchors` never does, so every log since the first stays: ~256 MB. Under the cap the
        // logs are the live one, at most a write buffer long, plus the cap's worth.
        let big = vec![7u8; 64 * 1024];
        for i in 0u64..4096 {
            let mut batch = rocksdb::WriteBatch::default();
            batch.put_cf(s.cf(CF_BLOCKS), i.to_be_bytes(), &big);
            batch.put_cf(s.cf(CF_ANCHORS), i.to_be_bytes(), [1u8; 8]);
            s.db.write(batch).unwrap();
        }
        // What is being waited for, and why a read-once (v0.5.4) and then a poll with a fixed
        // 20 s (v0.5.5) were both racy (audit v6, PROC-8):
        //
        // RocksDB enforces `max_total_wal_size` in the WRITE path and nowhere else. A write that
        // finds the logs over the cap marks the oldest log "being flushed", switches the
        // memtables that pin it and schedules their flush on a background thread; until that
        // flush lands, no further write re-checks the cap, and the writes above do not wait for
        // it. So when the loop ends, the pile is whatever was written while the last flush was in
        // flight — measured on a laptop, 13–61 MB alone and up to 68 MB under load, against the
        // 72 MB this test allows — and once the writes stop NOTHING brings it down to the cap:
        // the old poll only watched the in-flight flush finish (it settled at 0–31 MB, wherever
        // that flush happened to leave it). On a runner whose flush is slower relative to its
        // writes the pile starts above the bound, and whether it got under it within 20 s was
        // the runner's luck, not the cap's doing.
        //
        // So wait on the condition the cap actually guarantees, the way the node meets it: a
        // quiet chain keeps committing small blocks. Each pass below writes one more anchor — a
        // few bytes to the quiet family, nothing to `blocks` — which makes RocksDB re-check the
        // cap; under the cap the next flush releases the old logs and the pile falls under the
        // bound and stays there. Without the cap those same writes change nothing: `anchors`
        // pins every log since the first and the ~256 MB never moves (checked by opening with
        // RocksDB's default instead: red, at the full 256 MB). The deadline is long because a
        // loaded runner can take tens of seconds to flush; a healthy run leaves in well under one.
        let wal_bytes = || -> u64 {
            std::fs::read_dir(dir.path().join("db"))
                .unwrap()
                .flatten()
                .filter(|e| e.path().extension().is_some_and(|x| x == "log"))
                .map(|e| e.metadata().map(|m| m.len()).unwrap_or(0))
                .sum()
        };
        let write_buffer: u64 = 64 * 1024 * 1024;
        let bound = cap + write_buffer;
        let patience = std::time::Duration::from_secs(180);
        let started = std::time::Instant::now();
        let at_end_of_writes = wal_bytes();
        let mut wal = at_end_of_writes;
        let mut peak = wal;
        let mut next: u64 = 4096;
        while wal > bound && started.elapsed() < patience {
            let mut batch = rocksdb::WriteBatch::default();
            batch.put_cf(s.cf(CF_ANCHORS), next.to_be_bytes(), [1u8; 8]);
            s.db.write(batch).unwrap();
            next += 1;
            std::thread::sleep(std::time::Duration::from_millis(100));
            wal = wal_bytes();
            peak = peak.max(wal);
        }
        assert!(
            wal <= bound,
            "the write-ahead log is still {wal} bytes ({} MB) after {:.1} s and {} more quiet blocks, against a \
             {cap}-byte cap (bound {bound} = cap + one write buffer); it was {at_end_of_writes} bytes when the \
             writes ended and peaked at {peak}. Under the cap every further write re-checks it, so a pile \
             that never falls means the cap is not applied (or a quiet family pins the logs again).",
            wal >> 20,
            started.elapsed().as_secs_f64(),
            next - 4096,
        );
    }

    /// Write `n` height-keyed rows into `cf`, flushing after each, so every row lands in its
    /// own table file — the shape a WAL-full flush leaves a quiet family in on an archive.
    fn one_file_per_row(st: &Storage, cf: &str, n: u64) {
        for h in 0..n {
            st.db.put_cf(st.cf(cf), height_key(h), [7u8; 64]).unwrap();
            st.db.flush_cf(st.cf(cf)).unwrap();
        }
    }

    fn files_in(st: &Storage, cf: &str) -> usize {
        st.db.live_files().unwrap().iter().filter(|f| f.column_family_name == cf).count()
    }

    #[test]
    fn the_store_caps_its_open_table_files() {
        // 2026-10-28: e and obs1 crash-looped at open with `Too many open files` once their
        // archives held more table files than the 65 536 soft limit. A capped table cache keeps
        // the descriptors under the limit however many files the store holds.
        let dir = tempfile::tempdir().unwrap();
        let _st = Storage::open(dir.path()).unwrap();
        let options = std::fs::read_dir(dir.path().join("db"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.file_name().unwrap().to_string_lossy().starts_with("OPTIONS-"))
            .expect("RocksDB writes an OPTIONS file");
        let text = std::fs::read_to_string(options).unwrap();
        assert!(text.contains(&format!("max_open_files={MAX_OPEN_TABLE_FILES}")), "{text}");
    }

    #[test]
    fn tidy_merges_a_family_of_tiny_files_and_keeps_every_row() {
        let dir = tempfile::tempdir().unwrap();
        let st = Storage::open(dir.path()).unwrap();
        one_file_per_row(&st, CF_ANCHORS, 200);
        // Height-ordered keys never overlap, so RocksDB's own compactions only move these
        // files down a level — the count stays where the flushes left it.
        assert!(files_in(&st, CF_ANCHORS) > 100, "{} files", files_in(&st, CF_ANCHORS));
        let rewritten = st.tidy_small_files(TIDY_PASS_BYTES).unwrap();
        assert!(rewritten > 0);
        assert!(files_in(&st, CF_ANCHORS) <= 2, "{} files after tidy", files_in(&st, CF_ANCHORS));
        for h in 0..200 {
            assert_eq!(st.db.get_cf(st.cf(CF_ANCHORS), height_key(h)).unwrap().as_deref(), Some(&[7u8; 64][..]));
        }
    }

    #[test]
    fn tidy_leaves_a_family_of_few_files_alone() {
        let dir = tempfile::tempdir().unwrap();
        let st = Storage::open(dir.path()).unwrap();
        one_file_per_row(&st, CF_ANCHORS, 3);
        let before = files_in(&st, CF_ANCHORS);
        assert_eq!(st.tidy_small_files(TIDY_PASS_BYTES).unwrap(), 0);
        assert_eq!(files_in(&st, CF_ANCHORS), before);
    }

    #[test]
    fn tidy_stops_at_its_byte_budget() {
        let dir = tempfile::tempdir().unwrap();
        let st = Storage::open(dir.path()).unwrap();
        one_file_per_row(&st, CF_ANCHORS, 200);
        one_file_per_row(&st, CF_PERP_INPUTS, 200);
        // A budget of one byte still lets the first chunk through (a pass always makes
        // progress) and then stops: one family is merged, the other waits for the next pass.
        st.tidy_small_files(1).unwrap();
        let merged = [CF_ANCHORS, CF_PERP_INPUTS].iter().filter(|cf| files_in(&st, cf) <= 2).count();
        assert_eq!(merged, 1);
    }

    #[test]
    fn a_store_that_never_pruned_reads_floor_zero() {
        let (_dir, st, _gs, _blocks) = timed_chain(3);
        assert_eq!(st.prune_floor().unwrap(), 0);
    }

    #[test]
    fn prune_history_deletes_exactly_the_per_block_rows_and_keeps_the_ledger() {
        let (_dir, st, _gs, blocks) = timed_chain(10);
        let before = st.load_ledger(&StubExecutor).unwrap();
        let notes_before = st.notes_count().unwrap();
        // Cutoff 6 000 ms: blocks 1..=5 are older; keep_from 9 lets them all go; cap generous.
        assert_eq!(st.prune_history(6_000, 9, PRUNE_PASS_MAX).unwrap(), 5);
        assert_eq!(st.prune_floor().unwrap(), 6);
        for h in 1..=5 {
            assert!(st.block_by_height(h).unwrap().is_none(), "block {h} should be gone");
            // QCs are stored once (v0.5.5, OPS-4): a height's certificate is its child's
            // `justify`, so 1..=4 have none and 5's still reads off the retained block 6.
            if h < 5 {
                assert!(st.qc_by_height(h).unwrap().is_none(), "qc {h} should be gone");
            }
            let b = &blocks[(h - 1) as usize].block;
            assert!(st.height_by_hash(&b.hash()).unwrap().is_none(), "index {h} should be gone");
            assert!(st.tx_location(&b.transactions[0].hash()).unwrap().is_none(), "tx of {h} should be gone");
        }
        for h in 5..=10 {
            assert!(st.qc_by_height(h).unwrap().is_some(), "qc {h} must still resolve (child's justify, or the head row)");
        }
        for h in 6..=10 {
            assert!(st.block_by_height(h).unwrap().is_some(), "block {h} must stay");
        }
        // Genesis never goes.
        assert!(st.block_by_height(0).unwrap().is_some());
        assert!(st.qc_by_height(0).unwrap().is_some());
        // The ledger families are untouched: same snapshot, same leaves, nullifiers still known.
        assert_eq!(st.load_ledger(&StubExecutor).unwrap(), before);
        assert_eq!(st.notes_count().unwrap(), notes_before);
        assert_eq!(st.head().unwrap().height, 10);
        assert!(st.witness(0, &StubExecutor).unwrap().is_some());
    }

    #[test]
    fn prune_history_honours_keep_from_the_cap_and_is_idempotent() {
        let (_dir, st, _gs, _blocks) = timed_chain(10);
        // Everything is older than the cutoff, but keep_from 4 protects 4..=10.
        assert_eq!(st.prune_history(u64::MAX, 4, PRUNE_PASS_MAX).unwrap(), 3);
        assert_eq!(st.prune_floor().unwrap(), 4);
        // The cap: two more would be allowed by keep_from 8, only one is taken.
        assert_eq!(st.prune_history(u64::MAX, 8, 1).unwrap(), 1);
        assert_eq!(st.prune_floor().unwrap(), 5);
        // Nothing older than the cutoff: no change, floor stays, no error.
        assert_eq!(st.prune_history(5_000, 8, PRUNE_PASS_MAX).unwrap(), 0);
        assert_eq!(st.prune_floor().unwrap(), 5);
        // keep_from at or below the floor: nothing to do.
        assert_eq!(st.prune_history(u64::MAX, 5, PRUNE_PASS_MAX).unwrap(), 0);
    }

    #[test]
    fn prune_history_stops_at_a_gap_and_leaves_the_floor_below_it() {
        let (_dir, st, _gs, _blocks) = timed_chain(6);
        // Tear block 3 out by hand: a torn store, not a pruned one.
        st.db.delete_cf(st.cf(CF_BLOCKS), height_key(3)).unwrap();
        assert_eq!(st.prune_history(u64::MAX, 6, PRUNE_PASS_MAX).unwrap(), 2);
        assert_eq!(st.prune_floor().unwrap(), 3, "the floor must not jump the hole");
        assert!(st.block_by_height(4).unwrap().is_some(), "nothing past the hole is touched");
    }

    #[test]
    fn prune_history_removes_the_seal_and_receipt_rows_a_block_owns() {
        let (_dir, st, _gs, blocks) = timed_chain(3);
        let b1 = &blocks[0].block;
        let tx = b1.transactions[0].hash();
        // The hash `stage_block_delete` derives for a real (unmarked) bundle is the digest of
        // its own stored proof — exactly what `prune_sealed` would have keyed the row on had it
        // already run; a disconnected constant here would leave this specific row behind.
        let proof_hash = Hash::digest(&b1.transactions[0].bundle.as_ref().unwrap().proof);
        let receipt = randprotocol_core::program::CallReceipt {
            tx, program: Hash([0x33; 32]), tier: 1, outputs: [0; 8], height: 1, index: 0, h_in: [0; 8], h_pub: None, input_envelope: None,
        };
        st.put_history_rows_for_test(&b1.hash(), &tx, &proof_hash, &receipt).unwrap();
        assert!(st.block_sealed(&b1.hash()).unwrap());
        assert!(st.receipt(&tx).unwrap().is_some());
        assert!(st.sealed_by(&tx).unwrap().is_some());
        assert_eq!(st.prune_history(2_500, 3, PRUNE_PASS_MAX).unwrap(), 2);
        assert!(!st.block_sealed(&b1.hash()).unwrap(), "the 'b' row goes with the block");
        assert!(st.receipt(&tx).unwrap().is_none(), "the receipt goes with the tx");
        assert!(st.sealed_by(&tx).unwrap().is_none(), "the 't' row goes with the aggregate");
        assert!(st.aggregate_payment(&tx).unwrap().is_none(), "the 'a' row goes with the aggregate");
        assert!(st.db.get_cf(st.cf(CF_SEALS), [b"p".as_slice(), proof_hash.as_bytes()].concat()).unwrap().is_none());
        assert!(st.receipts_for_program(&receipt.program, 0, 10, 10).unwrap().0.is_empty());
    }

    #[test]
    fn compacting_pruned_history_is_a_no_op_on_an_archive_and_succeeds_after_a_pass() {
        let (_dir, st, _gs, _blocks) = timed_chain(4);
        st.compact_pruned_history().unwrap();
        assert_eq!(st.prune_history(u64::MAX, 3, PRUNE_PASS_MAX).unwrap(), 2);
        st.compact_pruned_history().unwrap();
        assert!(st.block_by_height(3).unwrap().is_some());
    }

    #[test]
    fn a_pruned_store_verifies_structurally_and_reports_its_floor() {
        let (_dir, st, gs, _blocks) = timed_chain(12);
        assert_eq!(st.prune_history(u64::MAX, 10, PRUNE_PASS_MAX).unwrap(), 9);
        for mode in [VerifyMode::Quick, VerifyMode::Full] {
            let loads = st.ledger_loads();
            let check = st.verify_chain(&gs, mode, &StubExecutor).unwrap();
            assert_eq!(st.ledger_loads(), loads + 1, "{mode:?}: one load");
            assert_eq!(check.problem, None, "{mode:?}");
            assert_eq!(check.floor, 10);
            assert_eq!(check.last_good, 12);
            assert_eq!(check.stored.as_ref().map(|l| l.state_root()), Some(check.ledger.state_root()), "{mode:?}");
            assert_eq!(check.ledger, st.load_ledger(&StubExecutor).unwrap());
        }
        // Off still needs genesis and the snapshot, nothing else.
        let check = st.verify_chain(&gs, VerifyMode::Off, &StubExecutor).unwrap();
        assert_eq!(check.problem, None);
        assert!(check.stored.is_none());
    }

    #[test]
    fn a_gap_above_the_floor_is_reported_at_its_height() {
        let (_dir, st, gs, _blocks) = timed_chain(12);
        st.prune_history(u64::MAX, 10, PRUNE_PASS_MAX).unwrap();
        st.db.delete_cf(st.cf(CF_BLOCKS), height_key(11)).unwrap();
        let check = st.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        // The replay path's convention: a missing child takes its parent's certificate with
        // it, so the loss is reported at 10 (the structural loop reads 10's QC off 11 first).
        assert_eq!(check.problem.as_deref(), Some("block 10's certificate is lost: block 11 missing"));
        assert_eq!(check.last_good, 9);
        assert_eq!(check.floor, 10);
    }

    #[test]
    fn a_pruned_store_missing_its_floor_block_is_reported_below_the_floor() {
        let (_dir, st, gs, _blocks) = timed_chain(12);
        st.prune_history(u64::MAX, 10, PRUNE_PASS_MAX).unwrap();
        st.db.delete_cf(st.cf(CF_BLOCKS), height_key(10)).unwrap();
        let check = st.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert_eq!(check.problem.as_deref(), Some("block 10 missing"));
        assert!(check.last_good < check.floor);
    }

    #[test]
    fn an_archive_still_replays_from_genesis() {
        let (_dir, st, gs, _blocks) = timed_chain(4);
        let check = st.verify_chain(&gs, VerifyMode::Full, &StubExecutor).unwrap();
        assert_eq!(check.problem, None);
        assert_eq!(check.floor, 0);
    }

    /// Fold a witness back to the root, the way the bundle guest's `MERKLE_VERIFY` does.
    fn fold(leaf: Word8, index: u64, path: &[Word8; DEPTH]) -> Word8 {
        let mut node = leaf;
        let mut pos = index;
        for sib in path {
            node = if pos & 1 == 0 { StubExecutor.node_hash(&node, sib) } else { StubExecutor.node_hash(sib, &node) };
            pos >>= 1;
        }
        node
    }

    #[test]
    fn genesis_notes_land_in_the_notes_family_and_the_tree_reloads() {
        let (dir, s, gs) = genesis_with_two_notes();
        s.init_genesis(&gs).unwrap();
        assert_eq!(s.notes_count().unwrap(), 2);
        let row = s.note(1).unwrap().unwrap();
        assert_eq!(row.cm, gs.notes[1].0);
        assert_eq!(row.envelope, gs.notes[1].1);
        assert_eq!(row.height, 0);
        assert_eq!(s.note(2).unwrap(), None);
        assert_eq!(&s.tree().unwrap(), gs.ledger.tree());
        assert_eq!(s.anchor(0).unwrap(), Some(gs.ledger.root()));
        assert_eq!(s.latest_anchor().unwrap(), Some((0, gs.ledger.root())));
        assert_eq!(s.hc_bundle().unwrap(), gs.hc_bundle);
        let l = s.load_ledger(&StubExecutor).unwrap();
        assert_eq!(l, gs.ledger);
        // Paging is in tree order and stops at the end.
        let page = s.notes_from(0, 10).unwrap();
        assert_eq!(page.len(), 2);
        assert_eq!(page[0].0, 0);
        assert_eq!(page[1].1.cm, gs.notes[1].0);
        assert_eq!(s.notes_from(1, 10).unwrap().len(), 1);
        assert_eq!(s.notes_from(0, 1).unwrap().len(), 1);
        assert!(s.notes_from(2, 10).unwrap().is_empty());
        drop(dir);
    }

    /// A restart must come back on the chain's own epoch length. `epoch_blocks` lives in the
    /// genesis file, not in the database, and `Unbond` writes `epoch() + UNBONDING_EPOCHS` into
    /// a register the state root hashes — so a node that reloaded with the default would
    /// compute a state root nobody else does and never rejoin.
    #[test]
    fn a_reloaded_ledger_comes_back_on_the_chains_own_epoch_length() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let gs = genesis_with_epochs(7, vec![alloc_note(20, 1_000)], 4);
        s.init_genesis(&gs).unwrap();
        assert_eq!(gs.ledger.epoch_blocks(), 4);
        // What the database alone knows: the state, and nothing the genesis file decides.
        assert_eq!(s.load_ledger(&StubExecutor).unwrap().epoch_blocks(), randprotocol_core::genesis::EPOCH_BLOCKS_DEFAULT);
        // What a restarting node runs on, through the one function `node::start` uses.
        let reloaded = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.epoch_blocks(), 4, "the chain's epoch length, not the default");
        assert_eq!(reloaded.epoch(), gs.ledger.epoch());
        assert!(reloaded.faucet_enabled() && reloaded.confidential_enabled(), "and the other two switches");
        assert_eq!(reloaded, gs.ledger);
    }

    /// S3: the bridge column families, end to end. A bridged chain's state root has a fifth
    /// component, so a node that reloaded without the bridge would compute a different root
    /// than the blocks it produced before the restart — and one that reloaded only the
    /// *genesis* bridge would forget every asset registered, digest consumed and message
    /// emitted since.
    ///
    /// The chain here applies an attestation and a burn, so the registry, the consumed-digest
    /// set and the outbound log are all non-genesis by the time it is reloaded.
    #[test]
    fn a_bridged_genesis_reloads_to_the_same_state_root() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let (gs, secrets) = bridged_genesis(9);
        s.init_genesis(&gs).unwrap();
        assert!(gs.ledger.bridge().is_some());
        // The genesis bridge is on disk before any block: the `bridge` section is persisted,
        // not merely derived from the genesis file at every startup.
        assert_eq!(s.bridge_meta().unwrap().as_ref(), Some(&gs.ledger.bridge().unwrap().meta()));

        let mut ledger = gs.ledger.clone();
        let att = attest_tx(&ledger, attestation(&secrets, &recipient(), 1_000, 0), 20);
        let b1 = make_block(&gs.block, &mut ledger, vec![att.clone()], &key(1));
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let burn = burn_tx(&ledger, 1, 400, 100, 30);
        let b2 = make_block(&b1, &mut ledger, vec![burn], &key(1));
        s.commit(std::slice::from_ref(&b2), &ledger, &[], &StubExecutor).unwrap();

        let live = ledger.bridge().unwrap();
        assert_eq!(
            ledger.tokens().unwrap().bridged(2, &TOKEN).map(|t| (t.index, t.total_supply)),
            Some((1, 600)),
            "the listed token's index, and the deposit less the burn"
        );
        assert_eq!(live.spent.len(), 1);
        assert_eq!(live.burns.len(), 1);

        // The two lines `node.rs` still runs after `load_ledger` are the genesis switches; the
        // bridge now comes from storage.
        let mut reloaded = s.load_ledger(&StubExecutor).unwrap();
        reloaded.set_faucet(gs.faucet);
        reloaded.set_confidential(gs.confidential);
        assert_eq!(reloaded.state_root(), ledger.state_root());
        assert_eq!(reloaded, ledger);
        let back = reloaded.bridge().expect("the bridge reloaded");
        assert_eq!(back.spent, live.spent, "the consumed digests survive the restart");
        assert_eq!(back.burns, live.burns, "and so does the outbound log");
        assert_eq!(
            reloaded.tokens().unwrap(),
            ledger.tokens().unwrap(),
            "and the token registry — indices and supplies — comes back whole"
        );

        // The deposit note is leaf 4 — after the bundle's four — and is served like any
        // other, so a wallet scanning the tree finds its bridged deposit.
        let deposit =
            randprotocol_core::ledger::bridge_notes::deposit_note(&att, reloaded.tokens().unwrap(), None, &StubExecutor)
                .unwrap();
        let row = s.note(4).unwrap().expect("the deposit note is indexed");
        assert_eq!((row.cm, row.envelope), deposit);
        assert_eq!(row.height, 1);

        // Guardians read the outbound message by sequence.
        let rec = s.bridge_burn(0).unwrap().expect("the burn record");
        assert_eq!(rec.digest, randprotocol_core::bridge::digest(&rec.body));
        assert_eq!(rec.height, 2);
        assert_eq!(s.bridge_burn(1).unwrap(), None);

        // Truncating back to genesis puts the bridge back to the genesis state exactly: no
        // registered asset, no consumed digest, no burn.
        let replayed = gs.ledger.clone();
        s.truncate_to(&gs, 0, &replayed).unwrap();
        assert_eq!(s.load_ledger(&StubExecutor).unwrap().bridge(), gs.ledger.bridge());
        assert_eq!(s.bridge_burn(0).unwrap(), None);
    }

    /// `--verify-chain` replays every block and compares the result to the stored snapshot,
    /// which on a bridged chain includes the bridge (`Ledger`'s equality covers it). A replay
    /// that did not reproduce the registry, the consumed digests or the burn log would truncate
    /// a chain that is perfectly good.
    #[test]
    fn verify_chain_replays_a_bridged_chain() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let (gs, secrets) = bridged_genesis(11);
        s.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();
        let att = attest_tx(&ledger, attestation(&secrets, &recipient(), 1_000, 0), 20);
        let b1 = make_block(&gs.block, &mut ledger, vec![att], &key(1));
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let burn = burn_tx(&ledger, 1, 400, 100, 30);
        let b2 = make_block(&b1, &mut ledger, vec![burn], &key(1));
        s.commit(std::slice::from_ref(&b2), &ledger, &[], &StubExecutor).unwrap();

        // Quick, not Full: `make_block` leaves the certificates unsigned, which is a vote
        // check, not a state check.
        let check = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert_eq!(check.problem, None);
        assert_eq!(check.last_good, 2);
        assert_eq!(check.ledger.bridge(), ledger.bridge(), "the replay rebuilt the bridge");
    }

    /// What a restart must give back after `ledger` was committed: `load_ledger` and
    /// `node::reload_ledger` both equal to it, at its state root, with the served bridge meta
    /// byte-for-byte the live one and the supply counters (outside `Ledger`'s equality) intact.
    fn assert_restart_round_trips(s: &Storage, gs: &GenesisState, ledger: &Ledger, what: &str) {
        // The state root first: it is what a restarted node forks on.
        let loaded = s.load_ledger(&StubExecutor).unwrap();
        assert_eq!(loaded.state_root(), ledger.state_root(), "{what}: load_ledger's state root");
        assert_eq!(&loaded, ledger, "{what}: load_ledger");
        assert_eq!(loaded.supply(), ledger.supply(), "{what}: the supply counters");
        assert_eq!(loaded.unsealed_fees(), ledger.unsealed_fees(), "{what}: the fee bucket");
        let live_meta = ledger.bridge().expect("a bridged chain").meta();
        assert_eq!(
            s.get_meta_raw(META_BRIDGE_STATE).unwrap(),
            Some(bincode::serialize(&live_meta).unwrap()),
            "{what}: the stored bridge meta is the live one, byte for byte"
        );
        assert_eq!(s.bridge_meta().unwrap(), Some(live_meta), "{what}: and decodes to it");
        let reloaded = crate::node::reload_ledger(s, gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.state_root(), ledger.state_root(), "{what}: reload_ledger's state root");
        assert_eq!(&reloaded, ledger, "{what}: reload_ledger");
    }

    /// The bridge's governance actions change only the bridge meta (`mint_paused`, `pause_nonce`,
    /// `list_nonce`) — and the registry, for the two listing actions. A commit that persisted the
    /// meta only beside an attestation or a burn left these changes in memory: a restarted node
    /// reloaded a stale meta, computed a different bridge root and forked off at the state root,
    /// and a paused one came back unpaused.
    ///
    /// The chain the four tests below share: block 1 a `PauseMints`, block 2 an `UnpauseMints`,
    /// block 3 a `RegisterBridgedToken`, block 4 a `ListBacking` — each block carrying exactly
    /// that one action, committed one at a time. Returns the store after `blocks` of them.
    fn governance_chain(blocks: u64) -> (tempfile::TempDir, Storage, GenesisState, Ledger) {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let (gs, _) = bridged_genesis(9);
        s.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();
        let mut parent = gs.block.clone();
        for h in 1..=blocks {
            let tx = match h {
                1 => pause_tx(&ledger, 0),
                2 => unpause_tx(&ledger, 1),
                3 => register_bridged_tx(&ledger, 0, 40),
                4 => {
                    let index = ledger.tokens().unwrap().bridged(2, &COIN_A).expect("registered").index;
                    list_backing_tx(&ledger, index, 1, 50)
                }
                _ => unreachable!(),
            };
            let b = make_block(&parent, &mut ledger, vec![tx], &key(1));
            s.commit(std::slice::from_ref(&b), &ledger, &[], &StubExecutor).unwrap();
            parent = b.block;
        }
        (dir, s, gs, ledger)
    }

    #[test]
    fn a_committed_pause_survives_a_restart() {
        let (_d, s, gs, ledger) = governance_chain(1);
        let b = ledger.bridge().unwrap();
        assert_eq!((b.mint_paused, b.pause_nonce), (true, 1));
        assert_restart_round_trips(&s, &gs, &ledger, "PauseMints");
        assert!(s.bridge_meta().unwrap().unwrap().mint_paused, "a paused node restarts paused");
    }

    #[test]
    fn a_committed_unpause_survives_a_restart() {
        let (_d, s, gs, ledger) = governance_chain(2);
        let b = ledger.bridge().unwrap();
        assert_eq!((b.mint_paused, b.pause_nonce), (false, 2));
        assert_restart_round_trips(&s, &gs, &ledger, "UnpauseMints");
    }

    /// Audit v4, the gating guard on disk: a chain-14-shaped chain (no `rules_v2`) writes neither
    /// v2 key at genesis nor at any commit, its v1 blobs are what they were, and a database with
    /// only the v1 blobs — one an older build wrote — reloads to a bridge at rotation nonce 0 with
    /// no rules and a registry with no windows.
    #[test]
    fn a_chain_without_rules_v2_writes_no_v2_key_and_an_old_layout_store_still_reloads() {
        let (_d, s, gs, ledger) = governance_chain(4);
        assert_eq!(s.get_meta_raw(META_BRIDGE_STATE_V2).unwrap(), None, "no v2 bridge key");
        assert_eq!(s.get_meta_raw(META_TOKENS_V2).unwrap(), None, "no v2 tokens key");
        assert_eq!(s.bridge_meta_v2().unwrap(), None);
        assert_restart_round_trips(&s, &gs, &ledger, "four governance blocks, no rules_v2");
        // The stored registry is the v1 layout byte for byte: `TokenRegistry`'s own serde.
        let live = ledger.tokens().unwrap();
        assert_eq!(s.get_meta_raw(META_TOKENS).unwrap(), Some(bincode::serialize(&Some(live.clone())).unwrap()));
        assert_eq!(s.tokens().unwrap().as_ref(), Some(live));
        // An old-layout store: exactly the two v1 blobs, nothing else about v2 — what a v0.5.3
        // build left on every chain-14 disk. It reloads to the v1 bridge and registry.
        let loaded = s.load_ledger(&StubExecutor).unwrap();
        let b = loaded.bridge().unwrap();
        assert_eq!((b.rotation_nonce, b.rules_v2.clone()), (0, None));
        assert_eq!(loaded.tokens().unwrap().windows(), None);
        assert_eq!(loaded.tokens().unwrap().ext(), &randprotocol_core::ledger::tokens::RegistryExt::default());
        assert_eq!(loaded.state_root(), ledger.state_root());
    }

    /// Bridge rules v2 on disk: the rotation nonce and the rules ride `META_BRIDGE_STATE_V2`
    /// (strictly decoded), the windows `META_TOKENS_V2`, both beside — never inside — the v1
    /// blobs; a committed pause-key rotation and a committed deposit (a window slot) both survive
    /// a restart at the same state root.
    #[test]
    fn a_rules_v2_chain_persists_its_rotation_nonce_and_windows() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let (gs, secrets) = bridged_genesis_v2(9);
        s.init_genesis(&gs).unwrap();
        let rules = gs.ledger.bridge().unwrap().rules_v2.clone().unwrap();
        assert_eq!(s.bridge_meta_v2().unwrap(), Some(BridgeMetaV2 { rotation_nonce: 0, rules: rules.clone() }));
        assert_eq!(s.tokens().unwrap().unwrap().windows().unwrap().window_secs, 86_400);
        let mut ledger = gs.ledger.clone();
        let new_pause = key(0x99);
        let rotate = rotate_pause_tx(&ledger, &new_pause, 0);
        let b1 = make_block(&gs.block, &mut ledger, vec![rotate], &key(1));
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let att = attest_tx(&ledger, attestation(&secrets, &recipient(), 1_000, 1), 20);
        let b2 = make_block(&b1, &mut ledger, vec![att], &key(1));
        s.commit(std::slice::from_ref(&b2), &ledger, &[], &StubExecutor).unwrap();
        let b = ledger.bridge().unwrap();
        assert_eq!((b.rotation_nonce, b.pause_key.as_ref()), (1, Some(new_pause.public_key())));
        assert_restart_round_trips(&s, &gs, &ledger, "a pause-key rotation and a deposit under rules_v2");
        assert_eq!(s.bridge_meta_v2().unwrap(), Some(BridgeMetaV2 { rotation_nonce: 1, rules }));
        let now = ledger.now_secs();
        let windows = s.tokens().unwrap().unwrap();
        assert_eq!(windows.windows().unwrap().backing_minted(1, 2, &TOKEN, now), 1_000);
        assert_eq!(windows.windows().unwrap().global_minted(now), 1_000);
        // The v1 blob is still the v1 layout: `TokenRegistry`'s serde, windows excluded.
        assert_eq!(s.get_meta_raw(META_TOKENS).unwrap(), Some(bincode::serialize(&Some(ledger.tokens().unwrap().clone())).unwrap()));
        assert_eq!(s.get_meta_raw(META_BRIDGE_STATE).unwrap(), Some(bincode::serialize(&ledger.bridge().unwrap().meta()).unwrap()));
        // The replay audit rebuilds the same bridge and registry.
        let check = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert_eq!(check.problem, None);
        assert_eq!(check.ledger.bridge(), ledger.bridge());
        assert_eq!(check.ledger.tokens(), ledger.tokens());
    }

    /// Audit v6 (TOK-1, issue #86), the registry on disk under `tokens.incremental_root`: the
    /// header and one row per token in place of the whole-registry blob; a commit writes the rows
    /// of the tokens its blocks changed and no other (a registration its one new row, a deposit
    /// the one row it moved, a block without token changes none); `load_ledger`,
    /// `node::reload_ledger` and the replay audit rebuild the same registry, flag and tree
    /// included, at the same state root; a reopened store — an empty cache — compares against
    /// its rows and writes nothing for an unchanged registry; a truncation rewrites the rows
    /// from the replayed state and drops the ones past it.
    #[test]
    fn an_incremental_registry_is_stored_as_rows_and_a_commit_rewrites_only_the_tokens_it_changed() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let (mut genesis, secrets) = bridged_genesis_config(9, None, None, None, None);
        genesis.tokens.as_mut().unwrap().incremental_root = Some(true);
        let gs = genesis.build(&StubExecutor).unwrap();
        assert!(gs.ledger.tokens().unwrap().incremental_root());
        s.init_genesis(&gs).unwrap();
        assert_eq!(s.get_meta_raw(META_TOKENS).unwrap(), None, "no whole-registry blob");
        assert!(s.get_meta_raw(META_TOKENS_HEADER).unwrap().is_some(), "the header");
        assert_eq!(s.token_rows_on_disk().unwrap().len(), 1, "one row per listed token");
        assert_eq!(s.token_rows_written(), 1);
        assert_eq!(s.tokens().unwrap().as_ref(), gs.ledger.tokens(), "rebuilt from the rows, flag and tree included");

        let mut ledger = gs.ledger.clone();
        let register = register_bridged_tx(&ledger, 0, 40);
        let b1 = make_block(&gs.block, &mut ledger, vec![register], &key(1));
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(s.token_rows_written(), 2, "a registration writes its one new row");
        assert_eq!(s.token_rows_on_disk().unwrap().len(), 2);
        let att = attest_tx(&ledger, attestation(&secrets, &recipient(), 1_000, 1), 20);
        let b2 = make_block(&b1, &mut ledger, vec![att], &key(1));
        s.commit(std::slice::from_ref(&b2), &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(s.token_rows_written(), 3, "a deposit rewrites the one row it moved");
        let b3 = make_block(&b2, &mut ledger, vec![], &key(1));
        s.commit(std::slice::from_ref(&b3), &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(s.token_rows_written(), 3, "a block without token changes writes no row");
        assert_eq!(s.get_meta_raw(META_TOKENS).unwrap(), None, "and still no blob");
        assert_restart_round_trips(&s, &gs, &ledger, "an incremental registry from its rows");
        assert!(s.load_ledger(&StubExecutor).unwrap().tokens().unwrap().incremental_root());

        drop(s);
        let s = Storage::open(dir.path()).unwrap();
        assert_eq!(s.tokens().unwrap().as_ref(), ledger.tokens());
        let b4 = make_block(&b3, &mut ledger, vec![], &key(1));
        s.commit(std::slice::from_ref(&b4), &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(s.token_rows_written(), 0, "a reopened store compares against its rows, not a dirty set");
        let check = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert_eq!(check.problem, None, "the replay audit agrees with the rows");
        assert_eq!(check.ledger.tokens(), ledger.tokens());

        s.truncate_to(&gs, 0, &gs.ledger).unwrap();
        assert_eq!(s.token_rows_on_disk().unwrap().len(), 1, "the second token's row is gone");
        assert_eq!(s.tokens().unwrap().as_ref(), gs.ledger.tokens());
        assert_eq!(s.load_ledger(&StubExecutor).unwrap().state_root(), gs.ledger.state_root());
    }

    /// A chain with one block holding one bundle, over a genesis with the incremental nullifier
    /// root `flag` (spec 2026-10-05 §4.1): the tempdir, the genesis, the store and the proposer.
    fn chain_with_one_spend(flag: Option<bool>) -> (tempfile::TempDir, GenesisState, Storage, randprotocol_core::Keypair) {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let mut file = genesis_file_of(7, &[&key(1)], vec![], 1_000);
        file.incremental_nullifier_root = flag;
        let gs = file.build(&StubExecutor).unwrap();
        s.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();
        let tx = bundle_tx(&ledger, [[21; 8], [22; 8]], [[23; 8], [24; 8]], bundle_fee());
        let b1 = make_block(&gs.block, &mut ledger, vec![tx], &key(1));
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        (dir, gs, s, key(1))
    }

    /// Spec 2026-10-05 §4.4: the range rides the commit batch beside the frontier, a reload
    /// restores it, and the reloaded ledger is the head state. A bundle inserts all four of its
    /// nullifier slots.
    #[test]
    fn reload_ledger_restores_the_nullifier_range_from_the_store() {
        let (dir, gs, s, _key) = chain_with_one_spend(Some(true));
        let reloaded = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.nullifier_mmr().unwrap().count(), 4);
        let head = s.block_by_height(1).unwrap().unwrap();
        crate::node::snapshot_is_the_head_state(&head, &reloaded).unwrap();
        drop(dir);
    }

    /// Review focus 4: a flag-on store without the row refuses to start, naming the row.
    #[test]
    fn a_flag_on_store_without_the_range_row_is_refused() {
        let (dir, gs, s, _key) = chain_with_one_spend(Some(true));
        s.delete_meta_for_testing(META_NULLIFIER_MMR).unwrap();
        let err = crate::node::reload_ledger(&s, &gs, &StubExecutor).err().unwrap().to_string();
        assert!(err.contains("nullifier_mmr") && err.contains("re-sync"), "{err}");
        drop(dir);
    }

    /// A flag-off genesis ignores a stray row (a store copied from a flag-on chain is refused
    /// earlier by the genesis-hash check; this is belt and braces).
    #[test]
    fn a_flag_off_genesis_loads_without_a_range() {
        let (dir, gs, s, _key) = chain_with_one_spend(None);
        let stray = randprotocol_core::ledger::nullifier_mmr::NullifierMmr::new();
        s.db.put_cf(s.cf(CF_META), META_NULLIFIER_MMR, bincode::serialize(&stray).unwrap()).unwrap();
        let reloaded = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
        assert!(reloaded.nullifier_mmr().is_none());
        drop(dir);
    }

    /// Audit v6 (TOK-1, issue #86): the flag is a genesis parameter, and `node::reload_ledger`
    /// re-applies it from the file — a store holding the whole-registry blob (the layout every
    /// build through v0.6.9 wrote) comes back as the incremental registry when the genesis says
    /// so, at the genesis' state root; `load_ledger` alone, which has no genesis, gives the
    /// blob's shape back.
    #[test]
    fn reload_ledger_restores_the_incremental_token_root_from_the_genesis() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let (mut genesis, _) = bridged_genesis_config(9, None, None, None, None);
        let off = genesis.build(&StubExecutor).unwrap();
        s.init_genesis(&off).unwrap();
        assert!(s.get_meta_raw(META_TOKENS).unwrap().is_some(), "the blob layout");
        genesis.tokens.as_mut().unwrap().incremental_root = Some(true);
        let on = genesis.build(&StubExecutor).unwrap();
        assert_ne!(on.ledger.state_root(), off.ledger.state_root());
        let loaded = s.load_ledger(&StubExecutor).unwrap();
        assert!(!loaded.tokens().unwrap().incremental_root(), "load_ledger alone: the blob's shape");
        let reloaded = crate::node::reload_ledger(&s, &on, &StubExecutor).unwrap();
        assert!(reloaded.tokens().unwrap().incremental_root(), "reload_ledger: the genesis' flag");
        assert_eq!(reloaded.state_root(), on.ledger.state_root());
        assert_eq!(reloaded.tokens(), on.ledger.tokens());
        let back = crate::node::reload_ledger(&s, &off, &StubExecutor).unwrap();
        assert_eq!(back.state_root(), off.ledger.state_root(), "and off again from a file without it");
    }

    /// v0.6.8, `bridge.fees` on disk. A chain without the group writes no `META_BRIDGE_FEES` key
    /// and its burn rows are the record's bincode byte for byte (what every build through v0.6.7
    /// wrote, and still decodes); a chain with it stores the group, indexes the fee notes beside
    /// the deposit and the burn (empty envelopes — sealed to nobody), appends each burn's split to
    /// its row, and `load_ledger`, `reload_ledger` and the replay audit all rebuild the same
    /// bridge, registry and root — `reload_ledger` even from a store that lost the key.
    #[test]
    fn a_fee_chain_persists_its_fees_and_fee_notes_and_a_chain_without_writes_old_rows() {
        use randprotocol_core::bridge::{BridgeFees, BurnFeeSplit};
        // Without the group: no key, legacy burn rows, one deposit leaf.
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let (gs, secrets) = bridged_genesis(9);
        s.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();
        let att = attest_tx(&ledger, attestation(&secrets, &recipient(), 1_000_000, 1), 20);
        let b1 = make_block(&gs.block, &mut ledger, vec![att], &key(1));
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let burn = burn_tx(&ledger, 1, 500_000, 0, 40);
        let b2 = make_block(&b1, &mut ledger, vec![burn], &key(1));
        s.commit(std::slice::from_ref(&b2), &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(s.get_meta_raw(META_BRIDGE_FEES).unwrap(), None, "no fees key without the group");
        let rec = ledger.bridge().unwrap().burns[&0].clone();
        assert_eq!(rec.fee, None);
        assert_eq!(
            s.db.get_cf(s.cf(CF_BRIDGE_BURNS), height_key(0)).unwrap().unwrap(),
            bincode::serialize(&rec).unwrap(),
            "the burn row is the v0.6.7 row byte for byte"
        );
        assert_eq!(s.notes_count().unwrap(), 4 + 1 + 4, "the bundle, the deposit; the burn's bundle — no fee notes");
        assert_restart_round_trips(&s, &gs, &ledger, "a deposit and a burn, no fees");

        // With the group: mint 10 bps, burn 10 bps, an 8-decimal coin (release unit 1).
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let fees = BridgeFees { mint_bps: 10, burn_bps: 10, recipient: fixtures::fee_treasury() };
        let (gs, secrets) = bridged_genesis_with_fees(9, None, None, None, Some(fees.clone()));
        s.init_genesis(&gs).unwrap();
        assert_eq!(s.bridge_fees().unwrap(), Some(fees.clone()), "the group is stored at genesis");
        let mut ledger = gs.ledger.clone();
        let att = attest_tx(&ledger, attestation(&secrets, &recipient(), 1_000_000, 1), 20);
        let b1 = make_block(&gs.block, &mut ledger, vec![att.clone()], &key(1));
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let rows = s.notes_from(0, 100).unwrap();
        assert_eq!(rows.len(), 6, "the bundle's four, the deposit, the fee note");
        let Action::BridgeAttest { attestation: bytes, r, time, .. } = &att.action else { unreachable!() };
        let net = randprotocol_core::ledger::bridge_notes::deposit_commitment(&recipient(), 999_000, 1, *time, r, &StubExecutor);
        assert_eq!(rows[4].1.cm, net, "the depositor's note is the net");
        let mu = randprotocol_core::bridge::digest(randprotocol_core::bridge::Attestation::body_bytes(bytes).unwrap());
        let fee_cm = randprotocol_core::ledger::bridge_notes::deposit_commitment(
            &fixtures::fee_treasury(), 1_000, 1, *time, &randprotocol_core::ledger::bridge_notes::derive_mint_fee_r(&mu), &StubExecutor,
        );
        assert_eq!(rows[5].1.cm, fee_cm, "then the treasury's fee note");
        assert!(rows[5].1.envelope.kem_ct.is_empty() && rows[5].1.envelope.body.is_empty(), "sealed to nobody");
        assert_eq!(derived_note_count_with(&att, Some((&fees, ledger.tokens().unwrap()))), 2);
        assert_eq!(derived_note_count(&att), 1, "the fee-blind count is the old one");

        let burn = burn_tx(&ledger, 1, 500_000, 0, 40);
        let b2 = make_block(&b1, &mut ledger, vec![burn.clone()], &key(1));
        s.commit(std::slice::from_ref(&b2), &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(s.notes_count().unwrap(), 6 + 4 + 1, "the burn's bundle, then its fee note");
        assert_eq!(derived_note_count_with(&burn, Some((&fees, ledger.tokens().unwrap()))), 1);
        let rec = s.bridge_burn(0).unwrap().unwrap();
        assert_eq!(rec.fee, Some(BurnFeeSplit { amount: 500_000, fee: 500 }), "the split survives the row");
        assert_eq!(rec, ledger.bridge().unwrap().burns[&0]);
        let t = ledger.tokens().unwrap();
        assert_eq!(t.backing(1, 2, &TOKEN).unwrap().locked, 1_000_000 - 499_500);
        assert!(t.backing_invariant_holds());
        assert_restart_round_trips(&s, &gs, &ledger, "a deposit and a burn under bridge.fees");
        let check = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert_eq!(check.problem, None);
        assert_eq!(check.ledger.bridge(), ledger.bridge());
        assert_eq!(check.ledger.tokens(), ledger.tokens());
        // A store that lost the key: `load_ledger` comes back without the group (a different
        // root), `reload_ledger` restores it from the genesis file.
        let mut batch = WriteBatch::default();
        batch.delete_cf(s.cf(CF_META), META_BRIDGE_FEES);
        s.db.write(batch).unwrap();
        let loaded = s.load_ledger(&StubExecutor).unwrap();
        assert_eq!(loaded.bridge().unwrap().fees, None);
        assert_ne!(loaded.state_root(), ledger.state_root(), "the fees are in the bridge root");
        let reloaded = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.bridge().unwrap().fees, Some(fees));
        assert_eq!(reloaded.state_root(), ledger.state_root(), "restart restores the field");
    }

    /// Audit v6, BRG-14 on disk. A chain without `bridge.rotation` (chain 18) writes no
    /// `META_BRIDGE_ROTATION` key and its v2 row keeps today's exact layout; a chain with the group
    /// stores the rules and, under the delay, the pending rotation beside them: a PQ rotation
    /// accepted at block 1 is pending through a restart, the old set's co-signatures still verify
    /// at block 2, the rotation takes effect at the end of block 3 (whose time reaches
    /// `effective_at`), and after it the old set's co-signatures fail while the new set's pass —
    /// at every step `load_ledger`, `reload_ledger` and the replay audit rebuild the same bridge
    /// and root.
    #[test]
    fn a_rotation_chain_persists_its_pending_rotation_and_chain_18s_rows_are_unchanged() {
        use randprotocol_core::bridge::{pq_cosign, Attestation, BridgeError, PendingPqRotation, RotationRules};
        use randprotocol_core::crypto::Keypair;
        use fixtures::make_block_unchecked_at;
        // Chain 18's shape: rules_v2, no rotation group — no rotation key, the v2 row byte for byte.
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let (gs, _) = bridged_genesis_v2(9);
        s.init_genesis(&gs).unwrap();
        assert_eq!(s.get_meta_raw(META_BRIDGE_ROTATION).unwrap(), None, "no rotation key without the group");
        let rules = gs.ledger.bridge().unwrap().rules_v2.clone().unwrap();
        assert_eq!(
            s.get_meta_raw(META_BRIDGE_STATE_V2).unwrap(),
            Some(bincode::serialize(&BridgeMetaV2 { rotation_nonce: 0, rules }).unwrap()),
            "the v2 row is today's layout"
        );
        let loaded = s.load_ledger(&StubExecutor).unwrap();
        assert_eq!(loaded.bridge().unwrap().rotation_rules, None);
        assert_eq!(loaded.state_root(), gs.ledger.state_root());

        // A chain with the group: a day's delay, no possession rule.
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let rotation = RotationRules { delay_secs: Some(100), needs_possession: None };
        let (gs, secrets) = bridged_genesis_with_rotation(
            9,
            Some(randprotocol_core::bridge::BridgeRulesV2 { global_mint_cap_per_window: 1_000_000, cap_window_secs: 86_400 }),
            None,
            Some(rotation.clone()),
        );
        s.init_genesis(&gs).unwrap();
        assert_eq!(
            s.bridge_rotation_meta().unwrap(),
            Some(randprotocol_core::bridge::BridgeRotationMeta { rules: rotation.clone(), pending_pq: None, pending_pause: None })
        );
        let mut ledger = gs.ledger.clone();
        let old = pq_keys();
        let new: Vec<Keypair> = (0..6u8).map(|i| Keypair::from_seed([0xa0 + i; 32]).unwrap()).collect();
        let new_pks: Vec<_> = new.iter().map(|k| k.public_key().clone()).collect();
        // A block as the proposer and every replica build one: the transactions, then the
        // block-end steps (`close_block`, where a due rotation takes effect), then the header.
        let block_at = |parent: &CommittedBlock, ledger: &mut Ledger, txs: Vec<Transaction>, at_ms: u64| {
            let height = parent.block.height() + 1;
            ledger.set_height(height);
            ledger.set_timestamp_ms(at_ms);
            ledger.apply_transactions(&txs, &key(1).address(), &StubExecutor).unwrap();
            ledger.close_block(height, &key(1).address(), 0, 0, &StubExecutor);
            make_block_unchecked_at(parent, ledger, txs, &key(1), at_ms)
        };
        let genesis_block = CommittedBlock {
            block: gs.block.clone(),
            pruned: Vec::new(),
            qc: QuorumCertificate::genesis(gs.block.hash()),
            receipts: Vec::new(),
            deposits: Vec::new(),
            aggregates: Vec::new(),
            perp_words: None,
        };
        // Block 1 at 50 s (a bridged chain steps at most 60 s a block): the rotation lands,
        // pending until 150 s.
        let m = randprotocol_core::bridge::gov::rotate_pq_message(ledger.chain_id(), 0, &new_pks);
        let rotate = Transaction {
            chain_id: ledger.chain_id(),
            bundle: None,
            action: Action::RotatePqGuardians { new_pq_guardians: new_pks.clone(), nonce: 0, pq_signatures: pq_quorum_message(&m) },
        };
        let b1 = block_at(&genesis_block, &mut ledger, vec![rotate], 50_000);
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let b = ledger.bridge().unwrap();
        assert_eq!(b.pending_pq, Some(PendingPqRotation { keys: new_pks.clone(), effective_at_secs: 150 }));
        assert_eq!(b.pq_guardians, old.iter().map(|k| k.public_key().clone()).collect::<Vec<_>>(), "the old set still signs");
        assert_eq!(b.rotation_nonce, 1);
        assert_restart_round_trips(&s, &gs, &ledger, "a pending PQ rotation");
        assert_eq!(s.bridge_rotation_meta().unwrap().unwrap().pending_pq.as_ref().map(|p| p.effective_at_secs), Some(150));
        // Block 2 at 100 s: a deposit co-signed by the old set applies during the delay.
        let att = attestation(&secrets, &recipient(), 1_000, 1);
        let cosigned_by = |keys: &[Keypair], att: &[u8]| -> Vec<randprotocol_core::bridge::PqSignature> {
            let mu = Attestation::body_bytes(att).map(randprotocol_core::bridge::digest).unwrap();
            keys.iter().take(5).enumerate().map(|(i, k)| pq_cosign(k, i as u8, 9, &mu)).collect()
        };
        let with_quorum = |ledger: &Ledger, att: Vec<u8>, seed: u32, sigs: Vec<randprotocol_core::bridge::PqSignature>| {
            let mut tx = attest_tx(ledger, att, seed);
            let Action::BridgeAttest { pq_signatures, .. } = &mut tx.action else { unreachable!() };
            *pq_signatures = sigs;
            StubExecutor::bound(tx)
        };
        let deposit_old = with_quorum(&ledger, att.clone(), 20, cosigned_by(&old, &att));
        assert_eq!(ledger.validate(&deposit_old, &StubExecutor), Ok(()));
        let b2 = block_at(&b1, &mut ledger, vec![deposit_old], 100_000);
        s.commit(std::slice::from_ref(&b2), &ledger, &[], &StubExecutor).unwrap();
        assert_restart_round_trips(&s, &gs, &ledger, "a deposit under the old set during the delay");
        // Block 3 at 150 s, empty: the rotation takes effect at its end.
        let root_before = ledger.state_root();
        let b3 = block_at(&b2, &mut ledger, vec![], 150_000);
        s.commit(std::slice::from_ref(&b3), &ledger, &[], &StubExecutor).unwrap();
        let b = ledger.bridge().unwrap();
        assert_eq!((b.pending_pq.clone(), b.pq_guardians.clone(), b.rotation_nonce), (None, new_pks.clone(), 2));
        assert_ne!(ledger.state_root(), root_before);
        assert_restart_round_trips(&s, &gs, &ledger, "the rotation in effect");
        assert_eq!(s.bridge_rotation_meta().unwrap().unwrap().pending_pq, None);
        // After it the old set's co-signatures fail and the new set's verify.
        ledger.set_height(4);
        ledger.set_timestamp_ms(160_000);
        let att2 = attestation(&secrets, &recipient(), 1_000, 2);
        let stale = with_quorum(&ledger, att2.clone(), 30, cosigned_by(&old, &att2));
        assert_eq!(ledger.validate(&stale, &StubExecutor), Err(randprotocol_core::TxError::Bridge(BridgeError::PqBadSignature { index: 0 })));
        let fresh = with_quorum(&ledger, att2.clone(), 30, cosigned_by(&new, &att2));
        assert_eq!(ledger.validate(&fresh, &StubExecutor), Ok(()));
        // The replay audit rebuilds the same bridge — the activation at block 3 included.
        let check = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert_eq!(check.problem, None);
        assert_eq!(check.ledger.bridge().unwrap().pq_guardians, new_pks);
        assert_eq!(check.ledger.bridge().unwrap().rotation_nonce, 2);
    }

    /// C15-1 on disk: a genesis replay floor rides `META_BRIDGE_REPLAY_FLOOR` (strictly decoded)
    /// beside — never inside — the v1 blob, survives a commit and a restart at the same state
    /// root, and the reloaded ledger still refuses a lock below it; a chain without one writes no
    /// key and reloads to no floor.
    #[test]
    fn a_replay_floor_survives_a_restart_and_a_chain_without_one_writes_no_key() {
        let (_d, s, gs, ledger) = governance_chain(1);
        assert_restart_round_trips(&s, &gs, &ledger, "no floor");
        assert_eq!(s.get_meta_raw(META_BRIDGE_REPLAY_FLOOR).unwrap(), None, "no floor key");
        assert!(s.bridge_replay_floor().unwrap().is_empty());

        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let floor = BTreeMap::from([(2u16, 5u64)]);
        let (gs, secrets) = bridged_genesis_with(9, None, Some(floor.clone()));
        s.init_genesis(&gs).unwrap();
        assert_eq!(s.get_meta_raw(META_BRIDGE_REPLAY_FLOOR).unwrap(), Some(bincode::serialize(&floor).unwrap()));
        let mut ledger = gs.ledger.clone();
        let at_floor = attest_tx(&ledger, attestation(&secrets, &recipient(), 1_000, 5), 20);
        let b1 = make_block(&gs.block, &mut ledger, vec![at_floor], &key(1));
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        assert_restart_round_trips(&s, &gs, &ledger, "a deposit at the floor");
        assert_eq!(s.bridge_replay_floor().unwrap(), floor);
        let loaded = s.load_ledger(&StubExecutor).unwrap();
        assert_eq!(loaded.bridge().unwrap().min_inbound_sequence, floor);
        let below = attest_tx(&loaded, attestation(&secrets, &recipient(), 1_000, 4), 30);
        assert_eq!(
            loaded.validate(&below, &StubExecutor),
            Err(randprotocol_core::ledger::TxError::Bridge(randprotocol_core::bridge::BridgeError::BelowReplayFloor {
                chain: 2,
                sequence: 4,
                floor: 5
            }))
        );
        let check = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert_eq!(check.problem, None);
        assert_eq!(check.ledger.bridge(), ledger.bridge());
    }

    #[test]
    fn a_committed_bridged_registration_survives_a_restart() {
        let (_d, s, gs, ledger) = governance_chain(3);
        assert_eq!(ledger.bridge().unwrap().list_nonce, 1);
        assert!(ledger.tokens().unwrap().bridged(2, &COIN_A).is_some());
        assert_restart_round_trips(&s, &gs, &ledger, "RegisterBridgedToken");
    }

    #[test]
    fn a_committed_listing_survives_a_restart() {
        let (_d, s, gs, ledger) = governance_chain(4);
        assert_eq!(ledger.bridge().unwrap().list_nonce, 2);
        let index = ledger.tokens().unwrap().bridged(2, &COIN_A).unwrap().index;
        assert_eq!(ledger.tokens().unwrap().bridged(2, &COIN_B).map(|t| t.index), Some(index));
        assert_restart_round_trips(&s, &gs, &ledger, "ListBacking");
        // And the replay agrees with what was stored: a startup `--verify-chain` finds nothing
        // to repair.
        let check = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert_eq!(check.problem, None);
        assert_eq!(check.last_good, 4);
    }

    /// Persistence does not depend on what a block carries: a block with no bridge action at all
    /// — an empty one, then a plain transfer — still leaves the stored meta byte-identical to
    /// the ledger's, including a pause an earlier block set.
    #[test]
    fn a_block_without_a_bridge_action_round_trips_the_bridge_meta() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let (gs, _) = bridged_genesis(9);
        s.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();
        let b1 = make_block(&gs.block, &mut ledger, vec![], &key(1));
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        assert_restart_round_trips(&s, &gs, &ledger, "an empty block on the genesis bridge");

        let pause = pause_tx(&ledger, 0);
        let b2 = make_block(&b1, &mut ledger, vec![pause], &key(1));
        s.commit(std::slice::from_ref(&b2), &ledger, &[], &StubExecutor).unwrap();
        let b3 = make_block(&b2, &mut ledger, vec![], &key(1));
        s.commit(std::slice::from_ref(&b3), &ledger, &[], &StubExecutor).unwrap();
        assert_restart_round_trips(&s, &gs, &ledger, "an empty block after a pause");
        let transfer = transfer_tx(&ledger, 60);
        let b4 = make_block(&b3, &mut ledger, vec![transfer], &key(1));
        s.commit(std::slice::from_ref(&b4), &ledger, &[], &StubExecutor).unwrap();
        assert_restart_round_trips(&s, &gs, &ledger, "a plain transfer after a pause");
        assert!(s.bridge_meta().unwrap().unwrap().mint_paused, "still paused on disk");
    }

    /// Every block touches the register at its proposer and at the validators its actions name —
    /// but on an aggregating chain the end-of-block sweep also credits an expired excess to the
    /// proposer that *included* the bundle, which need be neither. Its `rewards` feed the
    /// validators root, so the register must be persisted whole, not only the touched rows.
    #[test]
    fn a_swept_excess_credited_to_an_earlier_proposer_survives_a_restart() {
        use randprotocol_core::ledger::aggregation::{AdmittedShape, AggregationConfig};
        use randprotocol_core::types::{DeclaredShape, FriProfile};
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let shape = DeclaredShape {
            profile: FriProfile::Test,
            tier: 12,
            program_log_height: 12,
            input_log_height: 10,
            keccak_log_height: 0,
            sha256_log_height: 0,
            public_log_height: 2,
            mem_log_height: 16,
        };
        let cfg = AggregationConfig {
            bond: 100 * randprotocol_core::UNITS_PER_RAND,
            max_covers: 3,
            subsidy_base: 100 * randprotocol_core::UNITS_PER_RAND,
            halving_blocks: 210_000,
            window: 1,
            admitted_shapes: vec![AdmittedShape { shape, hc: Hash([3; 32]), aggregate_program_digest: StubExecutor.aggregate_program_digest(&shape).unwrap() }],
        };
        let mut gs = genesis_of(7, &[&key(1), &key(2)], vec![], 1_000);
        gs.ledger.set_aggregation(Some(cfg));
        s.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();

        // Block 1, by key 1: a bundle paying 60 over the floor, bucketed against key 1 until
        // height 2.
        let fee = randprotocol_core::gas::BUNDLE_BASE + 60;
        let tx = bundle_tx(&ledger, [[21; 8], [22; 8]], [[23; 8], [24; 8]], fee);
        ledger.set_height(1);
        ledger.set_timestamp_ms(1);
        ledger.apply_transactions(std::slice::from_ref(&tx), &key(1).address(), &StubExecutor).unwrap();
        ledger.close_block(1, &key(1).address(), 0, 0, &StubExecutor);
        let b1 = make_block_unchecked(&gs.block, &ledger, vec![tx], &key(1));
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let before = ledger.validators()[&key(1).address()].rewards;

        // Block 2, empty, by key 2: the sweep credits the 60 to key 1, whom nothing in the
        // block names.
        ledger.set_height(2);
        ledger.set_timestamp_ms(2);
        ledger.apply_transactions(&[], &key(2).address(), &StubExecutor).unwrap();
        ledger.close_block(2, &key(2).address(), 0, 0, &StubExecutor);
        assert_eq!(ledger.validators()[&key(1).address()].rewards, before + 60, "the sweep credited key 1");
        let b2 = make_block_unchecked(&b1, &ledger, vec![], &key(2));
        s.commit(std::slice::from_ref(&b2), &ledger, &[], &StubExecutor).unwrap();

        assert_eq!(s.validator(&key(1).address()).unwrap().as_ref(), ledger.validators().get(&key(1).address()));
        let loaded = s.load_ledger(&StubExecutor).unwrap();
        assert_eq!(loaded.state_root(), ledger.state_root());
        assert_eq!(loaded, ledger);
        assert_eq!(loaded.supply(), ledger.supply());
        assert_eq!(loaded.unsealed_fees(), ledger.unsealed_fees());
        let reloaded = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.state_root(), ledger.state_root());
        assert_eq!(reloaded, ledger);
    }

    /// The register is written by *difference*, not wholesale: a block rewrites the rows whose
    /// entry actually moved (its proposer, once it collects a fee, and whatever its actions
    /// touched) and leaves every other row alone. The register is not bounded — `MAX_VALIDATORS`
    /// caps the active set, not the number of addresses that have ever bonded — so writing it
    /// whole on every block was a write amplification that grew with the chain's history.
    ///
    /// Measured on the column family's own memtable counter, which counts every key written into
    /// it, overwrites included.
    #[test]
    fn a_commit_rewrites_only_the_register_rows_that_moved() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let gs = genesis_of(7, &[&key(1), &key(2), &key(3)], vec![], 1_000);
        s.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();
        let written = || {
            s.db.property_int_value_cf(s.cf(CF_VALIDATORS), "rocksdb.num-entries-active-mem-table")
                .unwrap()
                .expect("the counter is available")
        };

        // A block with a fee: its proposer's `rewards` move, and nobody else's row does.
        let before = written();
        let tx = bundle_tx(&ledger, [[21; 8], [22; 8]], [[23; 8], [24; 8]], randprotocol_core::gas::BUNDLE_BASE);
        let b1 = make_block(&gs.block, &mut ledger, vec![tx], &key(1));
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        // `checked_sub`: `rocksdb.num-entries-active-mem-table` is reset by a memtable flush, so
        // an unsigned subtraction on it can underflow (a debug-build panic). Unlikely in a
        // three-row test, but it is a property the engine may reset under us (F1 review Minor 4).
        let moved = |after: u64, before: u64| {
            after.checked_sub(before).expect("the memtable counter went backwards: it was flushed mid-test")
        };
        assert_eq!(moved(written(), before), 1, "one row moved, one row written");
        assert_eq!(s.register().unwrap(), *ledger.validators(), "and the register is the ledger's");

        // An empty block by another validator: its proposer collects nothing, so no row moves at
        // all and the commit writes none.
        let before = written();
        let b2 = make_block(&b1, &mut ledger, vec![], &key(2));
        s.commit(std::slice::from_ref(&b2), &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(moved(written(), before), 0, "nothing moved, nothing written");
        assert_eq!(s.register().unwrap(), *ledger.validators());

        // And the diff is against what is *stored*, not against what this batch names: a row that
        // disagrees with the ledger is rewritten even though no block touches it.
        let stale = ValidatorEntry { rewards: 99, ..ledger.validators()[&key(3).address()].clone() };
        let mut batch = WriteBatch::default();
        batch.put_cf(s.cf(CF_VALIDATORS), key(3).address().as_bytes(), bincode::serialize(&stale).unwrap());
        s.db.write_opt(batch, &sync_opts()).unwrap();
        let b3 = make_block(&b2, &mut ledger, vec![], &key(3));
        s.commit(std::slice::from_ref(&b3), &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(s.register().unwrap(), *ledger.validators(), "the stale row is back in step");
    }

    /// Every bundle creates **four** notes — its four output slots, dummies included — and the
    /// note index has to agree with the ledger leaf for leaf: a count short would slide every
    /// wallet's leaf index after it, and every merkle path with them. A plain transfer (a token
    /// transfer is one, since the hidden-asset bundle) and a bridge burn alike: all four are on the
    /// wire, `created_notes == tx.commitments()`, and the ledger derives none of them.
    #[test]
    fn every_bundle_indexes_four_notes_in_the_ledgers_order() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let (gs, secrets) = bridged_genesis(12);
        s.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();
        let att = attest_tx(&ledger, attestation(&secrets, &recipient(), 1_000, 0), 20);
        let b1 = make_block(&gs.block, &mut ledger, vec![att], &key(1));
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();

        let mut parent = b1;
        for (height, t) in [(2u64, transfer_tx(&ledger, 30)), (3, burn_tx(&ledger, 1, 400, 100, 40))] {
            let before = ledger.next_index();
            let b = make_block(&parent.block, &mut ledger, vec![t.clone()], &key(1));
            s.commit(std::slice::from_ref(&b), &ledger, &[], &StubExecutor).unwrap();
            assert_eq!(ledger.next_index(), before + 4, "one bundle, four leaves: {:?}", t.action);
            assert_eq!(t.commitments().len(), 4, "and the wire carries all four");
            assert_eq!(derived_note_count(&t), 0, "so the ledger derives none of them");
            let notes = created_notes(&t, ledger.tokens(), None, &StubExecutor).unwrap();
            assert_eq!(
                notes.iter().map(|(cm, _)| *cm).collect::<Vec<_>>(),
                t.commitments(),
                "the four slots in slot order — the order the ledger appends"
            );
            let rows = s.notes_in_heights(height, height, 100).unwrap();
            assert_eq!(
                rows.iter().map(|(i, _)| *i).collect::<Vec<_>>(),
                (before..before + 4).collect::<Vec<_>>(),
                "and the four rows on disk carry the indices the ledger gave them"
            );
            parent = b;
        }
        // The transfer moved nothing public; the burn took its 400 out of the deposit's 1 000.
        assert_eq!(ledger.tokens().unwrap().get(1).unwrap().total_supply, 600);
        assert_eq!(s.notes_count().unwrap(), ledger.next_index());
    }

    /// The note index against the ledger for every bundle-carrying kind the hidden-asset bundle
    /// touches, on disk: a plain transfer (`None`), a `BridgeAttest`, a native `RegisterToken`
    /// with its initial mint, a `TokenMint`, a `TokenBurn` and a `BridgeBurn`. For each,
    /// `created_notes` is exactly `tx.commitments()` — the four slots, in slot order, each beside
    /// *its own* envelope — followed by the chain-computed note of a mint or a deposit (one per
    /// mint/deposit, none otherwise), and the RocksDB rows carry exactly those commitments and
    /// envelopes at exactly the leaf indices the ledger appended them at. A single transposed or
    /// missing slot here would slide every later wallet leaf index, and a swapped envelope would
    /// make a note unfindable by its owner.
    #[test]
    fn every_kind_indexes_its_four_slots_then_its_derived_note_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let (gs, secrets) = bridged_genesis(12);
        s.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();
        let mut parent = gs.block.clone();

        // One block per transaction, built against the ledger the previous ones left: the
        // registration takes index 2 (the bridged fixture token holds 1), the mint and the token
        // burn name it, and the bridge burn spends the attested deposit of index 1.
        type Build = Box<dyn Fn(&Ledger) -> Transaction>;
        let steps: Vec<(&str, Build, usize)> = vec![
            ("none", Box::new(|l: &Ledger| transfer_tx(l, 100)), 0),
            (
                "bridge_attest",
                Box::new(move |l: &Ledger| attest_tx(l, attestation(&secrets, &recipient(), 1_000, 0), 110)),
                1,
            ),
            ("register_token", Box::new(|l: &Ledger| register_token_tx(l, 5_000, 120)), 1),
            ("token_mint", Box::new(|l: &Ledger| token_mint_tx(l, 2, 700, 0, 130)), 1),
            ("token_burn", Box::new(|l: &Ledger| token_burn_tx(l, 2, 300, 140)), 0),
            ("bridge_burn", Box::new(|l: &Ledger| burn_tx(l, 1, 400, 100, 150)), 0),
        ];
        for (i, (kind, build, derived)) in steps.into_iter().enumerate() {
            let height = i as u64 + 1;
            let t = with_distinct_envelopes(build(&ledger), 0x10 * (i as u8 + 1));
            let before = ledger.next_index();
            let b = make_block(&parent, &mut ledger, vec![t.clone()], &key(1));
            s.commit(std::slice::from_ref(&b), &ledger, &[], &StubExecutor).unwrap();

            let bundle = t.bundle.as_ref().unwrap();
            assert_eq!(t.commitments(), bundle.commitments.to_vec(), "{kind}: the wire carries the four slots");
            assert_eq!(derived_note_count(&t), derived, "{kind}");
            assert_eq!(ledger.next_index(), before + 4 + derived as u64, "{kind}: four slots, then {derived} derived");

            let notes = created_notes(&t, ledger.tokens(), None, &StubExecutor).unwrap();
            assert_eq!(notes.len(), 4 + derived, "{kind}");
            let expected_slots: Vec<(Word8, Envelope)> =
                bundle.commitments.iter().copied().zip(bundle.envelopes.iter().cloned()).collect();
            assert_eq!(notes[..4], expected_slots[..], "{kind}: slot order, each beside its own envelope");

            let rows = s.notes_in_heights(height, height, 100).unwrap();
            assert_eq!(
                rows.iter().map(|(i, _)| *i).collect::<Vec<_>>(),
                (before..before + 4 + derived as u64).collect::<Vec<_>>(),
                "{kind}: the indices the ledger appended at"
            );
            for ((_, row), (cm, e)) in rows.iter().zip(&notes) {
                assert_eq!((&row.cm, &row.envelope, row.height), (cm, e, height), "{kind}");
            }
            parent = b.block;
        }
        let registry = ledger.tokens().unwrap();
        // The deposit's 1 000 less the bridge burn's 400; the native token's 5 000 + 700 − 300.
        assert_eq!(registry.get(1).unwrap().total_supply, 600);
        assert_eq!(registry.get(2).unwrap().total_supply, 5_400);
        assert_eq!(s.notes_count().unwrap(), ledger.next_index());
        // And the notes family, read back leaf by leaf, rebuilds the ledger's own root — the
        // tree every wallet witness is proved against.
        let leaves: Vec<Word8> = s.notes_from(0, usize::MAX).unwrap().into_iter().map(|(_, r)| r.cm).collect();
        assert_eq!(randprotocol_core::notes::FullTree::new(leaves, &StubExecutor).root(), ledger.root());
    }

    /// A chain whose genesis has no `bridge` section stores no bridge state at all, and
    /// reloads without one — which is what keeps its state root the four components phase S1
    /// hashed.
    #[test]
    fn a_chain_without_a_bridge_stores_none() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let gs = genesis(4);
        s.init_genesis(&gs).unwrap();
        assert_eq!(s.bridge_meta().unwrap(), None);
        assert!(s.load_ledger(&StubExecutor).unwrap().bridge().is_none());
    }

    /// The `BridgeMeta` blob lost two fields with the RPL token standard — the asset registry and
    /// its `next_index`, which live in the token registry now. A pre-RPL blob must therefore fail
    /// to decode rather than be *mis*-decoded: the fields left line up until `current_set`, and
    /// the next eight bytes of an old blob are the `assets` map's length, which plain bincode
    /// (which ignores trailing bytes) would hand back as `burn_sequence`. Chain 14 is a fresh
    /// datadir, so nothing live holds one; what must never happen is a node reading one as state.
    #[test]
    fn a_pre_rpl_bridge_blob_is_refused_rather_than_misread() {
        use randprotocol_core::bridge::GuardianSet;
        /// The blob as it was written before the registry moved out.
        #[derive(serde::Serialize)]
        struct OldBridgeMeta {
            emitter: [u8; 32],
            emitters: std::collections::BTreeMap<u16, [u8; 32]>,
            guardian_sets: std::collections::BTreeMap<u32, GuardianSet>,
            current_set: u32,
            /// `AssetId -> (chain, token, index)`, keyed by the 32-byte asset id.
            assets: std::collections::BTreeMap<[u8; 32], (u16, [u8; 32], u32)>,
            next_index: u32,
            burn_sequence: u64,
        }
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let (gs, _) = bridged_genesis(21);
        s.init_genesis(&gs).unwrap();
        assert!(s.bridge_meta().unwrap().is_some(), "a blob this build wrote decodes");

        let old = OldBridgeMeta {
            emitter: [1; 32],
            emitters: std::collections::BTreeMap::from([(2u16, [2u8; 32])]),
            guardian_sets: std::collections::BTreeMap::new(),
            current_set: 0,
            assets: std::collections::BTreeMap::from([([0xaa; 32], (2u16, [0xaa; 32], 1u32))]),
            next_index: 2,
            burn_sequence: 7,
        };
        let bytes = bincode::serialize(&old).unwrap();
        // Plain bincode is exactly the trap: it stops at the last field it wants and drops the
        // rest. Before B3 it read the one-entry `assets` map's length as the burn sequence and
        // stopped there; B3 appended `pq_guardians`, so it now also reads the map's first entry as
        // that list's length and runs out of bytes. Either way plain bincode is not the guard.
        if let Ok(loose) = bincode::deserialize::<BridgeMeta>(&bytes) {
            assert_eq!(loose.burn_sequence, 1, "a map length read as a sequence — the silent mis-decode");
        }
        // The strict decode `bridge_meta` uses refuses it instead.
        s.db.put_cf(s.cf(CF_META), META_BRIDGE_STATE, &bytes).unwrap();
        assert!(s.bridge_meta().is_err(), "a pre-RPL blob is a decode error, never a bridge");

        // And a blob written before B3 — this layout without `pq_guardians` — is refused too,
        // rather than read as a bridge with no PQ guardians (which would refuse every attest).
        #[derive(serde::Serialize)]
        struct PreB3BridgeMeta {
            emitter: [u8; 32],
            emitters: std::collections::BTreeMap<u16, [u8; 32]>,
            guardian_sets: std::collections::BTreeMap<u32, GuardianSet>,
            current_set: u32,
            burn_sequence: u64,
        }
        let pre_b3 = PreB3BridgeMeta {
            emitter: [1; 32],
            emitters: std::collections::BTreeMap::from([(2u16, [2u8; 32])]),
            guardian_sets: std::collections::BTreeMap::new(),
            current_set: 0,
            burn_sequence: 7,
        };
        s.db.put_cf(s.cf(CF_META), META_BRIDGE_STATE, bincode::serialize(&pre_b3).unwrap()).unwrap();
        assert!(s.bridge_meta().is_err(), "a pre-B3 blob is a decode error, never a bridge");
    }

    /// A chain that starts with no notes still round trips: the stored frontier is the empty
    /// tree and `load_ledger` checks it against `CommitmentTree::empty_root`.
    #[test]
    fn an_empty_chain_reloads_to_the_empty_tree() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let gs = genesis(3);
        s.init_genesis(&gs).unwrap();
        assert_eq!(s.notes_count().unwrap(), 0);
        assert_eq!(s.tree().unwrap().root(), CommitmentTree::empty_root(&StubExecutor));
        assert_eq!(s.load_ledger(&StubExecutor).unwrap(), gs.ledger);
        assert!(s.witness(0, &StubExecutor).unwrap().is_none());
    }

    #[test]
    fn init_and_reopen_preserves_meta() {
        let dir = tempfile::tempdir().unwrap();
        let gs = genesis_with(7, vec![alloc_note(20, 1_000)]);
        {
            let s = Storage::open(dir.path()).unwrap();
            assert!(!s.is_initialized().unwrap());
            assert!(matches!(s.head(), Err(StorageError::NotInitialized)));
            s.init_genesis(&gs).unwrap();
            assert!(s.is_initialized().unwrap());
        }
        let s = Storage::open(dir.path()).unwrap();
        assert_eq!(s.genesis_hash().unwrap(), gs.hash());
        assert_eq!(s.chain_id().unwrap(), 7);
        assert_eq!(s.head().unwrap(), Head { height: 0, hash: gs.hash() });
        assert_eq!(s.head_block().unwrap().hash(), gs.hash());
        assert_eq!(s.head_qc().unwrap(), QuorumCertificate::genesis(gs.hash()));
        assert_eq!(s.height_by_hash(&gs.hash()).unwrap(), Some(0));
        assert_eq!(
            s.validator(&key(1).address()).unwrap().unwrap().stake,
            randprotocol_core::ledger::staking::MIN_STAKE
        );
        assert_eq!(s.load_ledger(&StubExecutor).unwrap(), gs.ledger);
        assert_eq!(s.load_safety().unwrap(), None);
    }

    #[test]
    fn double_init_same_ok_different_errors() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let gs = genesis(1);
        s.init_genesis(&gs).unwrap();
        s.init_genesis(&gs).unwrap();
        let other = genesis(2);
        match s.init_genesis(&other) {
            Err(StorageError::AlreadyInitialized { existing }) => assert_eq!(existing, gs.hash()),
            r => panic!("expected AlreadyInitialized, got {r:?}"),
        }
        assert_eq!(s.chain_id().unwrap(), 1);
    }

    /// One committed block carrying one bundle: two notes appended, two nullifiers recorded,
    /// the block's end root anchored, the proposer paid, and the whole thing reloads.
    #[test]
    fn commit_writes_notes_nullifiers_anchors_and_rewards_and_reloads_equal() {
        let (_d, s, gs) = genesis_with_two_notes();
        s.init_genesis(&gs).unwrap();
        let proposer = key(1);
        let mut ledger = gs.ledger.clone();
        ledger.set_height(1);
        let tx = bundle_tx(&ledger, [[1; 8], [2; 8]], [[3; 8], [4; 8]], bundle_fee());
        let b1 = make_block(&gs.block, &mut ledger, vec![tx.clone()], &proposer);
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();

        assert_eq!(s.head().unwrap(), Head { height: 1, hash: b1.block.hash() });
        assert_eq!(s.notes_count().unwrap(), 6, "two genesis notes and the bundle's four slots");
        assert_eq!(s.note(2).unwrap().unwrap().cm, [3; 8]);
        assert_eq!(s.note(3).unwrap().unwrap(), NoteRow { cm: [4; 8], envelope: env(4), height: 1 });
        assert_eq!(s.nullifier_height(&[1; 8]).unwrap(), Some(1));
        assert_eq!(s.nullifier_height(&[2; 8]).unwrap(), Some(1));
        assert_eq!(s.nullifier_height(&[9; 8]).unwrap(), None);
        assert_eq!(s.nullifiers_count().unwrap(), 4, "the bundle's four, dummies included");
        let mut got = s.nullifiers_from(0, 10).unwrap();
        got.sort();
        let mut want: Vec<(u64, Word8)> = pad4([[1; 8], [2; 8]]).into_iter().map(|nf| (1, nf)).collect();
        want.sort();
        assert_eq!(got, want);
        assert_eq!(s.anchor(1).unwrap(), Some(ledger.root()));
        assert_eq!(s.validator(&proposer.address()).unwrap().unwrap().rewards, bundle_fee());
        assert_eq!(s.tx_location(&tx.hash()).unwrap(), Some((1, 0)));
        assert_eq!(s.committed_block(1).unwrap().unwrap(), b1);

        let reloaded = s.load_ledger(&StubExecutor).unwrap();
        assert_eq!(reloaded, ledger);
        assert_eq!(reloaded.state_root(), ledger.state_root());
        assert!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().is_ok());
    }

    /// A v0.4 chain's raised program cap holds through replay and restart. The block below
    /// carries a deploy only a raised cap admits, so `verify_chain` passing proves the replay
    /// starts from the genesis ledger (which carries the cap) rather than from `load_ledger`
    /// (which comes back at 4 096 words), and `reload_ledger` admitting a second one proves a
    /// restarted node runs the genesis cap too — either one missed forks the node off at the
    /// first large program.
    #[test]
    fn a_raised_program_cap_holds_through_replay_and_restart() {
        let mut file = genesis_file_of(
            7,
            &[&key(1)],
            vec![alloc_note(20, 1_000), alloc_note(21, 2_000)],
            randprotocol_core::genesis::EPOCH_BLOCKS_DEFAULT,
        );
        file.max_program_words = Some(65_535);
        let gs = file.build(&StubExecutor).unwrap();
        assert_eq!(gs.ledger.max_program_words(), 65_535);
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        s.init_genesis(&gs).unwrap();

        let deploy_tx = |ledger: &Ledger, seed: u32, word: u32| {
            let action = Action::Deploy { base_pc: 0, words: vec![word; 5_000], public: vec![] };
            let fee = randprotocol_core::gas::fee_floor(&action);
            let b = bundle(ledger, [[seed; 8], [seed + 1; 8]], [[seed + 2; 8], [seed + 3; 8]], fee);
            randprotocol_core::confidential::StubExecutor::bound(Transaction::shielded(ledger.chain_id(), b, action))
        };
        let proposer = key(1);
        let mut ledger = gs.ledger.clone();
        ledger.set_height(1);
        let tx = deploy_tx(&ledger, 1, 0x13);
        let b1 = make_block(&gs.block, &mut ledger, vec![tx], &proposer);
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(ledger.programs().len(), 1, "the 5 000-word program landed");

        // The stored snapshot alone is at the default: this is what replay must not start from.
        assert_eq!(s.load_ledger(&StubExecutor).unwrap().max_program_words(), randprotocol_core::gas::MAX_PROGRAM_WORDS);
        let check = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert!(check.is_ok(), "replay refused the chain's own block: {:?}", check.problem);
        assert_eq!(check.last_good, 1);

        let mut reloaded = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.max_program_words(), 65_535);
        reloaded.set_height(2);
        // A different program (`addi x0, x0, 1`), so it is a new deploy rather than a no-op.
        let again = deploy_tx(&reloaded, 10, 0x0010_0013);
        assert_eq!(reloaded.validate(&again, &StubExecutor), Ok(()));
    }

    /// The four call-limits parameters hold through replay and restart the way the program cap
    /// does. This pins the plumbing (the rules that read them have their own ledger tests): a chain
    /// with chain 13's values replays its own committed block from the genesis ledger, the
    /// stored snapshot alone is at today's caps, and `reload_ledger` restores all four.
    #[test]
    fn the_call_limits_hold_through_replay_and_restart() {
        use randprotocol_core::gas;
        let mut file = genesis_file_of(
            7,
            &[&key(1)],
            vec![alloc_note(20, 1_000), alloc_note(21, 2_000)],
            randprotocol_core::genesis::EPOCH_BLOCKS_DEFAULT,
        );
        file.max_proof_bytes = Some(8 << 20);
        file.max_block_bytes = Some(20 << 20);
        file.max_call_envelope_bytes = Some(65_536);
        file.max_program_public_words = Some(32_768);
        let gs = file.build(&StubExecutor).unwrap();
        let limits = |l: &Ledger| (l.max_proof_bytes(), l.max_block_bytes(), l.max_call_envelope_bytes(), l.max_program_public_words());
        let chain13 = (8 << 20, 20 << 20, 65_536, 32_768);
        assert_eq!(limits(&gs.ledger), chain13);
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        s.init_genesis(&gs).unwrap();

        let proposer = key(1);
        let mut ledger = gs.ledger.clone();
        ledger.set_height(1);
        let action = Action::Deploy { base_pc: 0, words: vec![0x13; 16], public: vec![] };
        let fee = gas::fee_floor(&action);
        let b = bundle(&ledger, [[1; 8], [2; 8]], [[3; 8], [4; 8]], fee);
        let tx = randprotocol_core::confidential::StubExecutor::bound(Transaction::shielded(ledger.chain_id(), b, action));
        let b1 = make_block(&gs.block, &mut ledger, vec![tx], &proposer);
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(limits(&ledger), chain13, "applying a block keeps them");

        // The stored snapshot alone is at today's caps: this is what replay must not start from.
        assert_eq!(
            limits(&s.load_ledger(&StubExecutor).unwrap()),
            (
                gas::MAX_PROOF_BYTES,
                gas::MAX_BLOCK_BYTES,
                randprotocol_core::types::actions::MAX_CALL_ENVELOPE_BYTES,
                gas::MAX_PROGRAM_PUBLIC_WORDS
            )
        );
        let check = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert!(check.is_ok(), "replay refused the chain's own block: {:?}", check.problem);
        assert_eq!(check.last_good, 1);

        let reloaded = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
        assert_eq!(limits(&reloaded), chain13);
        assert_eq!(reloaded, ledger);
    }

    /// A faucet mint creates its note through the action rather than a bundle slot, and the row
    /// that lands carries the mint's own envelope.
    #[test]
    fn a_committed_mint_appends_its_note() {
        let (_d, s, gs) = genesis_with_two_notes();
        s.init_genesis(&gs).unwrap();
        let minter = key(1);
        let mut ledger = gs.ledger.clone();
        let tx = mint_tx(gs.chain_id, [77; 8], 5_000, &minter);
        let b1 = make_block(&gs.block, &mut ledger, vec![tx.clone()], &minter);
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(s.notes_count().unwrap(), 3);
        assert_eq!(s.note(2).unwrap().unwrap(), NoteRow { cm: tx.commitments()[0], envelope: env(77), height: 1 });
        // A mint spends nothing and pays no fee.
        assert_eq!(s.nullifiers_count().unwrap(), 0);
        assert_eq!(s.validator(&minter.address()).unwrap().unwrap().rewards, 0);
        assert_eq!(s.load_ledger(&StubExecutor).unwrap(), ledger);
    }

    /// Phase S2 storage: a v2 register entry survives a round trip with every field it gained,
    /// and so does the set of every epoch the chain has seen start.
    #[test]
    fn v2_validator_entries_and_epoch_sets_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let gs = genesis_of(7, &[&key(1), &key(2)], vec![], 4);
        s.init_genesis(&gs).unwrap();

        // Genesis rows carry the v2 shape: an empty unbonding queue, the payout address the
        // genesis file named, and a zero nonce.
        let row = s.validator(&key(1).address()).unwrap().unwrap();
        assert_eq!(row.stake, randprotocol_core::ledger::staking::MIN_STAKE);
        assert_eq!(row.pending, Vec::new());
        assert_eq!(row.rewards, 0);
        assert_eq!(row.nonce, 0);
        assert_eq!(row.payout, payout(1));
        assert_eq!(s.register().unwrap().len(), 2);

        // Every field of a written entry comes back, including a multi-entry queue.
        let mut changed = row.clone();
        changed.stake = 41;
        changed.pending = vec![(3, 100), (4, 250)];
        changed.rewards = 7;
        changed.nonce = 9;
        s.overwrite_validator_for_testing(&key(1).address(), &changed).unwrap();
        assert_eq!(s.validator(&key(1).address()).unwrap().unwrap(), changed);

        // Epoch 0 is the genesis set, written by `init_genesis`; nothing else is known yet.
        assert_eq!(s.epoch_set(0).unwrap().as_ref(), Some(&gs.validators));
        assert_eq!(s.epoch_set(1).unwrap(), None);
        let sets = s.load_epoch_sets().unwrap();
        assert_eq!(sets.get(0), Some(&gs.validators));
        assert_eq!(sets.known().count(), 1);
    }

    /// A chain whose block 2 carries a bundle *and* a `Withdraw`: the one shape in which the
    /// ledger creates a note no transaction carries, so storage has to interleave it with the
    /// notes the transactions do carry. Block 1's two bundles are what give the single validator
    /// the rewards it withdraws. Nothing is committed here — each test commits it itself.
    fn chain_with_a_withdraw() -> (tempfile::TempDir, Storage, GenesisState, [CommittedBlock; 2], Ledger) {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let gs = genesis_with(7, vec![alloc_note(20, 5 * randprotocol_core::UNITS_PER_RAND)]);
        s.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();
        let v = key(1);

        let fees = vec![
            bundle_tx(&ledger, [[1; 8], [2; 8]], [[3; 8], [4; 8]], bundle_fee()),
            bundle_tx(&ledger, [[5; 8], [6; 8]], [[7; 8], [8; 8]], bundle_fee()),
        ];
        let b1 = make_block_voted(&gs.block, &mut ledger, fees, &v, &[&v]);
        assert_eq!(ledger.released(&v.address()), 2 * bundle_fee(), "two fees, both this proposer's");

        // The withdraw's `time` is a height the chain has reached, not the one that applies it —
        // the node seals its envelope before that height exists (ruling A).
        let amount = 2 * bundle_fee();
        let time = ledger.height() as u32;
        let txs = vec![
            bundle_tx(&ledger, [[9; 8], [10; 8]], [[11; 8], [12; 8]], bundle_fee()),
            withdraw_tx(gs.chain_id, &v, amount, 0, time, [13; 8]),
        ];
        let b2 = make_block_voted(&b1, &mut ledger, txs, &v, &[&v]);
        assert_eq!(b2.deposits.len(), 1, "the withdraw's note is the block's one ledger-made deposit");
        (dir, s, gs, [b1, b2], ledger)
    }

    /// The deposit a committed `Withdraw` made lands on disk at the leaf the ledger gave it —
    /// after the notes of the bundle ahead of it in the block — and a ledger reloaded from those
    /// rows has the same tree. That leaf order is a consensus fact: every node's tree has to
    /// append the same notes in the same order, and this is the one note that is not on the wire.
    #[test]
    fn a_committed_withdraw_writes_its_deposit_at_the_leaf_the_ledger_named() {
        let (_d, s, gs, blocks, ledger) = chain_with_a_withdraw();
        let deposit = blocks[1].deposits[0].clone();
        // The bundle ahead of the deposit carries four note slots and the withdraw carries none,
        // so the ledger gave the deposit the last leaf of the block.
        let on_the_wire: usize = blocks[1].block.transactions.iter().map(|t| t.commitments().len()).sum();
        assert_eq!(on_the_wire, 4, "one bundle's four slots, and nothing from the withdraw");
        s.commit(&blocks, &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(deposit.index, ledger.next_index() - 1);
        let row = s.note(deposit.index).unwrap().expect("the deposit is a note row like any other");
        assert_eq!(row.cm, deposit.cm);
        assert_eq!(row.envelope, deposit.envelope, "the envelope the action carried, beside its note");
        assert_eq!(row.height, blocks[1].block.height());
        assert_eq!(s.notes_count().unwrap(), ledger.next_index(), "no leaf written twice or skipped");

        let reloaded = s.load_ledger(&StubExecutor).unwrap();
        assert_eq!(reloaded, ledger);
        assert!(reloaded.has_commitment(&deposit.cm));
        assert_eq!(s.supply().unwrap(), ledger.supply(), "the withdraw's counters are committed too");
        assert_eq!(s.verify_chain(&gs, VerifyMode::Full, &StubExecutor).unwrap().problem, None);
    }

    /// And a block that reports a deposit at a leaf none of its transactions accounts for is
    /// refused outright. Without that guard the note would be written at whatever index the block
    /// claimed, and every later leaf would be off by one against the tree the ledger built.
    #[test]
    fn a_block_reporting_a_deposit_at_the_wrong_leaf_is_refused() {
        let (_d, s, _gs, blocks, ledger) = chain_with_a_withdraw();
        let [b1, mut b2] = blocks;
        b2.deposits[0].index += 1;
        let err = s.commit(&[b1, b2], &ledger, &[], &StubExecutor).unwrap_err();
        assert!(
            matches!(&err, StorageError::Corrupt(m) if m.contains("no transaction of it accounts for")),
            "{err:?}"
        );
    }

    /// The S2×S3 seam: a block carrying both a `Withdraw` (S2 — its deposit arrives through
    /// `cb.deposits`) and a `BridgeAttest` (S3 — its note arrives through `created_notes`), in
    /// both orders. `commit`'s per-transaction loop appends `created_notes` first and then drains
    /// `cb.deposits` entries that match the running `next_index`, so whichever mechanism's tx
    /// comes first in the block must still land its note at the leaf the ledger actually gave it
    /// — this was true by reading the code, but nothing committed a block that exercised both at
    /// once.
    #[test]
    fn a_withdraw_and_a_bridge_attest_interleave_in_either_order() {
        for attest_first in [false, true] {
            let (_d, s, gs, secrets, b1, mut ledger, v) = bridged_chain_funded_for_a_withdraw(40);
            let base = ledger.next_index();
            let amount = 2 * bundle_fee();
            let time = ledger.height() as u32;
            let withdraw = withdraw_tx(gs.chain_id, &v, amount, 0, time, [13; 8]);
            let att = attest_tx(&ledger, attestation(&secrets, &recipient(), 1_000, 0), 20);
            let txs = if attest_first { vec![att.clone(), withdraw] } else { vec![withdraw, att.clone()] };
            let b2 = make_block_voted(&b1, &mut ledger, txs, &v, &[&v]);
            assert_eq!(
                b2.deposits.len(),
                1,
                "attest_first={attest_first}: only the withdraw's note is ledger-made; the \
                 attest's goes through created_notes, not cb.deposits"
            );
            let withdraw_leaf = b2.deposits[0].index;
            // Six new leaves either way: the withdraw's deposit, the attest's bundle's four
            // output slots, and the attest's own deposit note — just in a different order.
            assert_eq!(ledger.next_index(), base + 6, "attest_first={attest_first}");

            s.commit(&[b1, b2], &ledger, &[], &StubExecutor).unwrap();

            assert_eq!(s.notes_count().unwrap(), ledger.next_index(), "attest_first={attest_first}");
            let reloaded = s.load_ledger(&StubExecutor).unwrap();
            assert_eq!(
                reloaded, ledger,
                "attest_first={attest_first}: tree root, next_index and bridge state all round-trip"
            );

            let withdraw_row =
                s.note(withdraw_leaf).unwrap().expect("the withdraw's deposit is indexed at the leaf it named");
            assert_eq!(withdraw_row.height, 2, "attest_first={attest_first}");

            let _bridge = ledger.bridge().expect("bridged genesis");
            let expected_deposit =
                randprotocol_core::ledger::bridge_notes::deposit_note(&att, ledger.tokens().unwrap(), None, &StubExecutor)
                .expect("the attestation registered an asset and deposits into it");
            let deposit_leaf = (base..base + 6)
                .find(|&i| s.note(i).unwrap().expect("leaf in range").cm == expected_deposit.0)
                .unwrap_or_else(|| panic!("attest_first={attest_first}: the attest's deposit note is not on disk"));
            assert_ne!(
                deposit_leaf, withdraw_leaf,
                "attest_first={attest_first}: the two mechanisms must not collide on the same leaf"
            );
            let deposit_row = s.note(deposit_leaf).unwrap().unwrap();
            assert_eq!(deposit_row.envelope, expected_deposit.1, "attest_first={attest_first}");
            assert_eq!(deposit_row.height, 2, "attest_first={attest_first}");

            assert_eq!(
                s.verify_chain(&gs, VerifyMode::Full, &StubExecutor).unwrap().problem,
                None,
                "attest_first={attest_first}"
            );
        }
    }

    /// The same seam with a third mechanism folded in: a `BridgeBurn` of the asset the attest in
    /// the same block just registered. Cheap to add because `apply_transactions` applies the
    /// block's transactions sequentially into the same scratch ledger, so a burn textually after
    /// its funding attest sees the registry already updated — no second block needed.
    #[test]
    fn a_withdraw_a_bridge_attest_and_a_bridge_burn_share_a_block() {
        let (_d, s, gs, secrets, b1, mut ledger, v) = bridged_chain_funded_for_a_withdraw(41);
        let base = ledger.next_index();
        let amount = 2 * bundle_fee();
        let time = ledger.height() as u32;
        let withdraw = withdraw_tx(gs.chain_id, &v, amount, 0, time, [13; 8]);
        let att = attest_tx(&ledger, attestation(&secrets, &recipient(), 1_000, 0), 20);
        // `burn_tx` only needs `ledger` for its anchor/height/chain_id, so the asset index (1,
        // this chain's first registered asset) can be hardcoded ahead of applying `att`.
        let burn = burn_tx(&ledger, 1, 400, 100, 30);
        let b2 = make_block_voted(&b1, &mut ledger, vec![att, withdraw, burn], &v, &[&v]);
        assert_eq!(b2.deposits.len(), 1, "still only the withdraw's note is ledger-made");

        s.commit(&[b1, b2], &ledger, &[], &StubExecutor).unwrap();

        assert_eq!(s.notes_count().unwrap(), ledger.next_index());
        let reloaded = s.load_ledger(&StubExecutor).unwrap();
        assert_eq!(reloaded, ledger, "tree root, next_index and bridge state all round-trip");
        assert!(ledger.next_index() > base, "the block did add leaves");
        let bridge = ledger.bridge().expect("bridged genesis");
        assert_eq!(bridge.burns.len(), 1, "the burn landed in the outbound log");
        assert_eq!(s.verify_chain(&gs, VerifyMode::Full, &StubExecutor).unwrap().problem, None);
    }

    /// A chain that crosses an epoch boundary, with the epoch's set derived from the register as
    /// of the last block of the epoch before (spec §8). Block 1 unbonds validator 2 out of the
    /// set, so epoch 1 runs with validator 1 alone.
    fn chain_across_a_boundary() -> (tempfile::TempDir, Storage, GenesisState, ValidatorSet, Ledger) {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        // Two blocks per epoch, so block 2 is the first block of epoch 1.
        let gs = genesis_of(7, &[&key(1), &key(2)], vec![alloc_note(20, 5 * randprotocol_core::UNITS_PER_RAND)], 2);
        s.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();
        ledger.set_height(1);

        let leaving = key(2);
        let amount = randprotocol_core::ledger::staking::MIN_STAKE;
        let signature =
            leaving.sign(randprotocol_core::unbond_message(gs.chain_id, &leaving.address(), amount, 0).as_bytes());
        let action = Action::Unbond { validator: leaving.address(), amount, nonce: 0, signature };
        // Bundle-less and free, like every validator-signed action: the block carries it alone.
        let unbond = Transaction { chain_id: gs.chain_id, bundle: None, action };

        // Block 1 is in epoch 0: led and certified by that epoch's set, both validators.
        let both = [&key(1), &key(2)];
        let b1 = make_block_voted(&gs.block, &mut ledger, vec![unbond], leader_among(&gs.validators, 1, &both), &both);
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();

        // Block 2 opens epoch 1, whose set the register now derives as validator 1 alone.
        let epoch1 = ledger.derive_next_set(1);
        assert_eq!(epoch1.len(), 1, "validator 2 unbonded out of the set");
        assert_eq!(epoch1.leader(2), key(1).address());
        ledger.set_height(2);
        let tx = bundle_tx(&ledger, [[5; 8], [6; 8]], [[7; 8], [8; 8]], bundle_fee());
        let b2 = make_block_voted(&b1, &mut ledger, vec![tx], &key(1), &[&key(1)]);
        s.commit(std::slice::from_ref(&b2), &ledger, &[(1, epoch1.clone())], &StubExecutor).unwrap();
        (dir, s, gs, epoch1, ledger)
    }

    #[test]
    fn an_epoch_set_is_written_with_the_block_that_starts_the_epoch() {
        let (_d, s, gs, epoch1, ledger) = chain_across_a_boundary();
        assert_eq!(s.epoch_set(0).unwrap().as_ref(), Some(&gs.validators));
        assert_eq!(s.epoch_set(1).unwrap().as_ref(), Some(&epoch1));
        assert_eq!(s.load_epoch_sets().unwrap().known().count(), 2);
        // The unbonded stake is in the register's queue, and the whole chain verifies against
        // the per-epoch sets it recorded.
        let e = s.validator(&key(2).address()).unwrap().unwrap();
        assert_eq!(e.stake, 0);
        assert_eq!(e.pending, vec![(2, randprotocol_core::ledger::staking::MIN_STAKE)]);
        assert_eq!(e.nonce, 1);
        assert_eq!(s.verify_chain(&gs, VerifyMode::Full, &StubExecutor).unwrap().problem, None);
        assert_eq!(s.load_ledger(&StubExecutor).unwrap(), ledger);
        assert_eq!(s.supply().unwrap(), ledger.supply(), "the counters are committed with the state");

        // Rewinding to the last block of epoch 0 drops epoch 1's set: those blocks are gone.
        let replayed = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        let mut at_one = gs.ledger.clone();
        at_one.apply_block(&s.block_by_height(1).unwrap().unwrap(), &StubExecutor).unwrap();
        assert!(replayed.is_ok());
        s.truncate_to(&gs, 1, &at_one).unwrap();
        assert_eq!(s.epoch_set(0).unwrap().as_ref(), Some(&gs.validators), "epoch 0 outlives any truncation");
        assert_eq!(s.epoch_set(1).unwrap(), None);
        assert_eq!(s.verify_chain(&gs, VerifyMode::Full, &StubExecutor).unwrap().problem, None);
    }

    /// The point of storing a set per epoch: a certificate is only valid against the set of the
    /// epoch its own block belonged to. This QC would pass under epoch 0's set and must not pass
    /// under epoch 1's.
    #[test]
    fn verify_chain_rejects_a_qc_signed_by_the_wrong_epochs_set() {
        let (_d, s, gs, epoch1, _) = chain_across_a_boundary();
        let b2 = s.block_by_height(2).unwrap().unwrap();
        let wrong = QuorumCertificate {
            view: b2.view(),
            block_hash: b2.hash(),
            votes: [&key(1), &key(2)].iter().map(|k| randprotocol_core::Vote::sign(&randprotocol_core::consensus::SigningDomain::v0(Hash::ZERO), b2.view(), b2.hash(), k)).collect(),
        };
        // Under the set that ran epoch 0 it is a perfectly good certificate.
        assert!(wrong.verify(&gs.signing_domain(), &gs.validators));
        assert!(!wrong.verify(&gs.signing_domain(), &epoch1), "validator 2 is not in epoch 1's set");
        s.overwrite_qc_for_testing(2, &wrong).unwrap();

        let c = s.verify_chain(&gs, VerifyMode::Full, &StubExecutor).unwrap();
        assert_eq!(c.last_good, 1, "the chain is good up to the block before");
        assert!(c.problem.as_deref().unwrap_or_default().contains("epoch 1"), "{:?}", c.problem);
    }

    /// The other half of the audit: the set a boundary block ran with has to be *there*, and it
    /// has to be the one the replayed register derives.
    #[test]
    fn verify_chain_rejects_an_epoch_set_that_is_missing_or_not_the_one_the_replay_derives() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let gs = genesis_of(7, &[&key(1), &key(2)], vec![], 2);
        s.init_genesis(&gs).unwrap();
        let both = [&key(1), &key(2)];
        let mut ledger = gs.ledger.clone();
        ledger.set_height(1);
        let b1 = make_block(&gs.block, &mut ledger, vec![], leader_among(&gs.validators, 1, &both));
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        // Nobody unbonded, so epoch 1's set is still both validators.
        let epoch1 = ledger.derive_next_set(1);
        ledger.set_height(2);
        let b2 = make_block(&b1, &mut ledger, vec![], leader_among(&epoch1, 2, &both));
        s.commit(std::slice::from_ref(&b2), &ledger, &[], &StubExecutor).unwrap();

        let missing = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert_eq!(missing.last_good, 1, "the chain is good up to the block before the boundary");
        assert_eq!(missing.problem.as_deref(), Some("no stored validator set for epoch 1"));

        // A set that is there but is not the one this register derives is no better.
        let wrong = ValidatorSet::from_entries([(key(1).public_key(), randprotocol_core::ledger::staking::MIN_STAKE)]);
        s.commit(&[], &ledger, &[(1, wrong)], &StubExecutor).unwrap();
        let c = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert_eq!(c.last_good, 1);
        assert!(c.problem.as_deref().unwrap_or_default().contains("epoch 1"), "{:?}", c.problem);

        // Writing what the replay does derive is what repairs it.
        s.commit(&[], &ledger, &[(1, epoch1)], &StubExecutor).unwrap();
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);
    }

    /// Epoch 0 is seeded from `gs.validators` by definition, but `resume` reads its set from the
    /// stored row like any other epoch — so a corrupt row there is invisible to a chain with no
    /// epoch boundaries yet unless the audit compares the two. It must.
    #[test]
    fn verify_chain_rejects_a_tampered_epoch_0_row() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let gs = genesis_of(7, &[&key(1), &key(2)], vec![], 2);
        s.init_genesis(&gs).unwrap();
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);

        let tampered = ValidatorSet::from_entries([(key(1).public_key(), randprotocol_core::ledger::staking::MIN_STAKE)]);
        s.commit(&[], &gs.ledger, &[(0, tampered)], &StubExecutor).unwrap();
        let c = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert_eq!(c.last_good, 0);
        assert!(c.problem.as_deref().unwrap_or_default().contains("epoch 0"), "{:?}", c.problem);

        // Writing the genesis set back is what repairs it.
        s.commit(&[], &gs.ledger, &[(0, gs.validators.clone())], &StubExecutor).unwrap();
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);
    }

    #[test]
    fn witness_paths_verify_against_the_current_root() {
        let (_d, s, gs) = genesis_with_two_notes();
        s.init_genesis(&gs).unwrap();
        let proposer = key(1);
        let mut ledger = gs.ledger.clone();
        ledger.set_height(1);
        let tx = bundle_tx(&ledger, [[1; 8], [2; 8]], [[3; 8], [4; 8]], bundle_fee());
        let b1 = make_block(&gs.block, &mut ledger, vec![tx], &proposer);
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();

        for index in 0..6 {
            let (root, path) = s.witness(index, &StubExecutor).unwrap().expect("leaf exists");
            assert_eq!(root, ledger.root(), "witness root at {index}");
            let leaf = s.note(index).unwrap().unwrap().cm;
            assert_eq!(fold(leaf, index, &path), root, "path at {index}");
        }
        assert_eq!(s.witness(6, &StubExecutor).unwrap(), None);
    }

    /// Audit v3, RPC-1: the tree is built once per change, not once per read.
    ///
    /// Every witness used to rebuild the whole tree from every leaf, so a wallet proving a
    /// two-input bundle paid for two full rebuilds and a hundred callers paid for a hundred — the
    /// amplification the concurrency cap bounds but does not remove. The cache is keyed on the
    /// leaf count, so every path that moves the tree invalidates it: a commit that appends, and a
    /// truncate that rewinds.
    #[test]
    fn the_tree_is_built_once_per_change_and_its_paths_stay_correct() {
        let (_d, s, gs) = genesis_with_two_notes();
        s.init_genesis(&gs).unwrap();
        let proposer = key(1);
        let mut ledger = gs.ledger.clone();
        ledger.set_height(1);
        let tx = bundle_tx(&ledger, [[1; 8], [2; 8]], [[3; 8], [4; 8]], bundle_fee());
        let b1 = make_block(&gs.block, &mut ledger, vec![tx], &proposer);
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let ledger_at_1 = ledger.clone();

        let check_all = |s: &Storage, root: Word8, n: u64| {
            for index in 0..n {
                let (r, path) = s.witness(index, &StubExecutor).unwrap().expect("leaf exists");
                assert_eq!(r, root, "witness root at {index}");
                let leaf = s.note(index).unwrap().unwrap().cm;
                assert_eq!(fold(leaf, index, &path), r, "path at {index}");
            }
        };

        let n1 = ledger_at_1.next_index();
        let before = s.tree_builds();
        check_all(&s, ledger_at_1.root(), n1);
        // Several single-leaf reads and a batch: one build between them all, not one each.
        let (root, paths) = s.witnesses(&(0..n1).collect::<Vec<_>>(), &StubExecutor).unwrap();
        assert_eq!(root, ledger_at_1.root());
        assert!(paths.iter().all(|p| p.is_some()));
        assert_eq!(s.tree_builds(), before + 1, "the tree was rebuilt per read");

        // A commit moves the tree, so the next read rebuilds — once.
        ledger.set_height(2);
        let tx2 = bundle_tx(&ledger, [[5; 8], [6; 8]], [[7; 8], [8; 8]], bundle_fee());
        let b2 = make_block(&b1, &mut ledger, vec![tx2], &proposer);
        s.commit(std::slice::from_ref(&b2), &ledger, &[], &StubExecutor).unwrap();
        let after_commit = s.tree_builds();
        check_all(&s, ledger.root(), ledger.next_index());
        assert_eq!(s.tree_builds(), after_commit + 1, "a commit must invalidate the cache exactly once");

        // And a truncate rewinds it: the cache must not serve the longer tree it just built.
        s.truncate_to(&gs, 1, &ledger_at_1).unwrap();
        let (root, _) = s.witness(0, &StubExecutor).unwrap().expect("leaf 0 survives");
        assert_eq!(root, ledger_at_1.root(), "the cache served a tree the truncate removed");
        assert_eq!(s.witness(n1, &StubExecutor).unwrap(), None, "the truncated leaves are gone");
        check_all(&s, ledger_at_1.root(), n1);
    }

    #[test]
    fn truncate_rewinds_notes_nullifiers_anchors_and_the_tree() {
        let (_d, s, gs) = genesis_with_two_notes();
        s.init_genesis(&gs).unwrap();
        let proposer = key(1);
        let mut ledger = gs.ledger.clone();
        // A real vote on each certificate, so the `VerifyMode::Full` check at the end of this
        // test is actually checking something: `make_block`'s placeholder QC carries no votes
        // and would fail the quorum check for reasons that have nothing to do with truncation.
        let certify = |cb: CommittedBlock| {
            let qc = QuorumCertificate {
                view: cb.block.view(),
                block_hash: cb.block.hash(),
                votes: vec![randprotocol_core::Vote::sign(&randprotocol_core::consensus::SigningDomain::v0(Hash::ZERO), cb.block.view(), cb.block.hash(), &key(1))],
            };
            CommittedBlock { qc, ..cb }
        };
        ledger.set_height(1);
        let tx1 = bundle_tx(&ledger, [[1; 8], [2; 8]], [[3; 8], [4; 8]], bundle_fee());
        let b1 = certify(make_block(&gs.block, &mut ledger, vec![tx1], &proposer));
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let ledger_at_1 = ledger.clone();

        ledger.set_height(2);
        let tx2 = bundle_tx(&ledger, [[5; 8], [6; 8]], [[7; 8], [8; 8]], bundle_fee());
        let b2 = certify(make_block(&b1, &mut ledger, vec![tx2.clone()], &proposer));
        s.commit(std::slice::from_ref(&b2), &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(s.notes_count().unwrap(), 10);
        assert_eq!(s.nullifier_height(&[5; 8]).unwrap(), Some(2));

        s.truncate_to(&gs, 1, &ledger_at_1).unwrap();
        assert_eq!(s.head().unwrap().height, 1);
        assert_eq!(s.notes_count().unwrap(), ledger_at_1.next_index());
        assert_eq!(s.notes_count().unwrap(), 6);
        assert_eq!(s.note(6).unwrap(), None);
        assert_eq!(s.nullifier_height(&[5; 8]).unwrap(), None);
        assert_eq!(s.nullifier_height(&[1; 8]).unwrap(), Some(1));
        assert_eq!(s.anchor(2).unwrap(), None);
        assert_eq!(s.anchor(1).unwrap(), Some(ledger_at_1.root()));
        assert_eq!(&s.tree().unwrap(), ledger_at_1.tree());
        assert_eq!(s.load_ledger(&StubExecutor).unwrap(), ledger_at_1);
        assert!(s.tx_location(&tx2.hash()).unwrap().is_none());
        assert_eq!(s.verify_chain(&gs, VerifyMode::Full, &StubExecutor).unwrap().problem, None);
    }

    /// The heights `CF_QCS` holds a row for, in order.
    fn qc_rows(s: &Storage) -> Vec<u64> {
        s.db
            .iterator_cf(s.cf(CF_QCS), IteratorMode::Start)
            .map(|item| be_u64(&item.unwrap().0, "qc key").unwrap())
            .collect()
    }

    /// Three committed blocks on the two-note genesis, each certified by a real vote (so
    /// `VerifyMode::Full` checks something) and each carrying its parent's certificate as its
    /// `justify`, the way a chain that consensus committed does. Returns the ledger after each.
    fn three_certified_blocks() -> (tempfile::TempDir, Storage, GenesisState, Vec<CommittedBlock>, Vec<Ledger>) {
        let (d, s, gs) = genesis_with_two_notes();
        s.init_genesis(&gs).unwrap();
        let proposer = key(1);
        let mut ledger = gs.ledger.clone();
        let certify = |cb: CommittedBlock| {
            let qc = QuorumCertificate {
                view: cb.block.view(),
                block_hash: cb.block.hash(),
                votes: vec![randprotocol_core::Vote::sign(&randprotocol_core::consensus::SigningDomain::v0(Hash::ZERO), cb.block.view(), cb.block.hash(), &key(1))],
            };
            CommittedBlock { qc, ..cb }
        };
        let mut blocks: Vec<CommittedBlock> = Vec::new();
        let mut ledgers = Vec::new();
        for h in 1..=3u64 {
            let seed = (h * 4) as u32;
            ledger.set_height(h);
            let tx = bundle_tx(&ledger, [[seed; 8], [seed + 1; 8]], [[seed + 2; 8], [seed + 3; 8]], bundle_fee());
            let cb = match blocks.last() {
                None => certify(make_block(&gs.block, &mut ledger, vec![tx], &proposer)),
                Some(parent) => certify(make_block(parent, &mut ledger, vec![tx], &proposer)),
            };
            s.commit(std::slice::from_ref(&cb), &ledger, &[], &StubExecutor).unwrap();
            blocks.push(cb);
            ledgers.push(ledger.clone());
        }
        (d, s, gs, blocks, ledgers)
    }

    /// Audit v5, OPS-4: a committed block's certificate is stored once. Every block but the head
    /// has a committed child whose `justify` *is* its certificate, so `CF_QCS` keeps only
    /// genesis' row and the head's, and `committed_block(h)` reads the rest off the child.
    #[test]
    fn the_qc_of_a_committed_block_lives_in_its_childs_justify() {
        let (_d, s, gs, blocks, _) = three_certified_blocks();
        assert_eq!(qc_rows(&s), vec![0, 3], "genesis' row and the head's, nothing between");
        let b2 = s.block_by_height(2).unwrap().unwrap();
        assert_eq!(s.committed_block(1).unwrap().unwrap().qc, b2.header.justify);
        for (h, cb) in (1..=3u64).zip(&blocks) {
            assert_eq!(s.committed_block(h).unwrap().as_ref(), Some(cb), "block {h} comes back as committed");
            assert_eq!(s.qc_by_height(h).unwrap().as_ref(), Some(&cb.qc));
        }
        assert_eq!(s.qc_by_height(0).unwrap(), Some(QuorumCertificate::genesis(gs.hash())));
        assert_eq!(s.qc_by_height(4).unwrap(), None, "nothing above the head");
        assert_eq!(s.head_qc().unwrap(), blocks[2].qc);
        assert_eq!(s.verify_chain(&gs, VerifyMode::Full, &StubExecutor).unwrap().problem, None);
        assert!(s.get_meta_raw(META_QCS_PRUNED).unwrap().is_some(), "a fresh database is marked pruned at open");
    }

    /// A truncation makes a new head, and the head is the one block whose certificate no child
    /// carries: `truncate_to` writes it from the child it is about to delete, or the next
    /// `head_qc()` is `Corrupt` (review focus 2).
    #[test]
    fn truncate_leaves_the_new_head_a_qc_row() {
        let (_d, s, gs, blocks, ledgers) = three_certified_blocks();
        s.truncate_to(&gs, 2, &ledgers[1]).unwrap();
        assert_eq!(qc_rows(&s), vec![0, 2]);
        assert_eq!(s.head_qc().unwrap().block_hash, blocks[1].block.hash());
        assert_eq!(s.head_qc().unwrap(), blocks[1].qc, "the certificate block 3 carried for it");
        assert_eq!(s.committed_block(2).unwrap().as_ref(), Some(&blocks[1]));
        assert_eq!(s.committed_block(1).unwrap().as_ref(), Some(&blocks[0]));
        assert_eq!(s.verify_chain(&gs, VerifyMode::Full, &StubExecutor).unwrap().problem, None);
        // Truncating to genesis rewrites genesis' own row, as before.
        s.truncate_to(&gs, 0, &gs.ledger).unwrap();
        assert_eq!(qc_rows(&s), vec![0]);
        assert_eq!(s.head_qc().unwrap(), QuorumCertificate::genesis(gs.hash()));
    }

    /// A database written by v0.5.4 holds a `CF_QCS` row for every height (chain 14's). The
    /// first open on this build deletes every row strictly between genesis and the head, once,
    /// and answers `committed_block(h)` exactly as before; the marker skips the pass next time.
    #[test]
    fn a_database_with_a_row_per_height_is_pruned_once_at_open() {
        let (dir, s, gs, blocks, _) = three_certified_blocks();
        let before: Vec<CommittedBlock> = (1..=3).map(|h| s.committed_block(h).unwrap().unwrap()).collect();
        assert_eq!(before, blocks);
        // What v0.5.4 left behind: the row for every height, and no marker.
        for cb in &blocks {
            s.overwrite_qc_for_testing(cb.block.height(), &cb.qc).unwrap();
        }
        s.db.delete_cf(s.cf(CF_META), META_QCS_PRUNED.as_bytes()).unwrap();
        assert_eq!(qc_rows(&s), vec![0, 1, 2, 3]);
        drop(s);

        let s = Storage::open(dir.path()).unwrap();
        assert_eq!(qc_rows(&s), vec![0, 3], "pruned at open");
        assert!(s.get_meta_raw(META_QCS_PRUNED).unwrap().is_some(), "and marked");
        let after: Vec<CommittedBlock> = (1..=3).map(|h| s.committed_block(h).unwrap().unwrap()).collect();
        assert_eq!(after, before, "the same answers as before the prune");
        assert_eq!(s.head_qc().unwrap(), blocks[2].qc);
        assert_eq!(s.verify_chain(&gs, VerifyMode::Full, &StubExecutor).unwrap().problem, None);

        // A second open writes nothing: a stray row planted after the marker survives it, which
        // is how the test tells "skipped" from "pruned again to the same result".
        s.overwrite_qc_for_testing(2, &blocks[1].qc).unwrap();
        drop(s);
        let s = Storage::open(dir.path()).unwrap();
        assert_eq!(qc_rows(&s), vec![0, 2, 3], "the marker skips the pass");
        assert_eq!(s.committed_block(1).unwrap().unwrap(), blocks[0]);
        assert_eq!(s.committed_block(2).unwrap().unwrap(), blocks[1], "a row below the head is not read");
    }

    #[test]
    fn non_contiguous_commit_rejected() {
        let (_d, s, gs) = genesis_with_two_notes();
        s.init_genesis(&gs).unwrap();
        let k = key(1);
        let mut ledger = gs.ledger.clone();
        let b1 = make_block(&gs.block, &mut ledger, vec![], &k);
        let b2 = make_block(&b1, &mut ledger, vec![], &k);
        assert!(matches!(s.commit(std::slice::from_ref(&b2), &ledger, &[], &StubExecutor), Err(StorageError::Corrupt(_))));
        assert_eq!(s.head().unwrap().height, 0);
        let mut bad = b1.clone();
        bad.qc.block_hash = Hash::ZERO;
        assert!(matches!(s.commit(&[bad], &ledger, &[], &StubExecutor), Err(StorageError::Corrupt(_))));
        s.commit(&[b1, b2], &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(s.head().unwrap().height, 2);
    }

    /// Two blocks in one `commit`, against the ledger that describes both.
    ///
    /// This is the shape `Node::handle_actions` produces when a replica resolves a run of
    /// orphans and commits in one step, and the shape that was silently writing the wrong
    /// snapshot before: `hs.committed_ledger()` is the state after the *last* block of the
    /// batch, so every per-height thing the batch writes — anchors above all — has to be taken
    /// from the right place rather than from that final ledger's tip.
    #[test]
    fn a_two_block_commit_records_each_height_from_the_right_state() {
        let (_d, s, gs) = genesis_with_two_notes();
        s.init_genesis(&gs).unwrap();
        let k = key(1);
        let mut ledger = gs.ledger.clone();

        // Block 1: a bundle (2 commitments, 2 nullifiers). Block 2: a mint (1 commitment).
        ledger.set_height(1);
        let tx1 = bundle_tx(&ledger, [[41; 8], [42; 8]], [[43; 8], [44; 8]], bundle_fee());
        let b1 = make_block(&gs.block, &mut ledger, vec![tx1], &k);
        let root_at_1 = ledger.root();
        let tx2 = mint_tx(gs.chain_id, [45; 8], 7, &k);
        let b2 = make_block(&b1, &mut ledger, vec![tx2], &k);
        let root_at_2 = ledger.root();
        assert_ne!(root_at_1, root_at_2, "each block moved the tree");

        // One commit, both blocks, the ledger after block 2 — exactly what the node does.
        s.commit(&[b1.clone(), b2.clone()], &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(s.head().unwrap().height, 2);

        // Each height's anchor is that height's own end-of-block root, not the batch's last.
        assert_eq!(s.anchor(0).unwrap(), Some(gs.ledger.root()));
        assert_eq!(s.anchor(1).unwrap(), Some(root_at_1));
        assert_eq!(s.anchor(2).unwrap(), Some(root_at_2));
        assert_eq!(s.anchor(3).unwrap(), None);

        // Two genesis notes, then the bundle's four outputs, then the mint's note — dense, in
        // order, each stamped with the height that created it.
        assert_eq!(s.notes_count().unwrap(), 7);
        assert_eq!(s.notes_count().unwrap(), ledger.next_index());
        let [c0, c1, c2, c3] = pad4([[43; 8], [44; 8]]);
        for (index, (cm, height)) in
            [([20; 8], 0), ([21; 8], 0), (c0, 1), (c1, 1), (c2, 1), (c3, 1), (b2.block.transactions[0].commitments()[0], 2)]
                .into_iter()
                .enumerate()
        {
            let row = s.note(index as u64).unwrap().unwrap_or_else(|| panic!("note {index} missing"));
            assert_eq!(row.cm, cm, "note {index} commitment");
            assert_eq!(row.height, height, "note {index} height");
        }
        assert_eq!(s.note(7).unwrap(), None);

        // Nullifiers carry the height that spent them.
        assert_eq!(s.nullifier_height(&[41; 8]).unwrap(), Some(1));
        assert_eq!(s.nullifier_height(&[42; 8]).unwrap(), Some(1));
        assert_eq!(s.nullifiers_count().unwrap(), 4, "the bundle's four, dummies included");

        // And the whole snapshot reloads to exactly the ledger the batch was committed against.
        let reloaded = s.load_ledger(&StubExecutor).unwrap();
        assert_eq!(reloaded, ledger);
        assert_eq!(reloaded.state_root(), ledger.state_root());
        assert!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().is_ok());
    }

    #[test]
    fn safety_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let gs = genesis(1);
        s.init_genesis(&gs).unwrap();
        let state = SafetyState {
            view: 9,
            high_qc: QuorumCertificate::genesis(gs.hash()),
            locked_qc: QuorumCertificate::genesis(gs.hash()),
            last_voted_view: 8,
            voted: vec![(7, Hash([7; 32])), (8, Hash([8; 32]))],
            last_proposed_view: 6,
        };
        s.save_safety(&state).unwrap();
        assert_eq!(s.load_safety().unwrap(), Some(state));
    }

    /// Audit v6, CON-4: the safety state gained the `voted` record, appended last, and bincode is
    /// positional — a row every build through v0.6.7 wrote is four fields and would not decode as
    /// five. A rolled validator must come back with its lock and its last voted view, not with
    /// "no safety state" (which resumes at the head's QC: the lock gone, a second vote in the
    /// last voted view possible).
    #[test]
    fn a_safety_row_written_before_the_voted_record_still_loads() {
        #[derive(serde::Serialize)]
        struct V067 {
            view: u64,
            high_qc: QuorumCertificate,
            locked_qc: QuorumCertificate,
            last_voted_view: u64,
        }
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let gs = genesis(1);
        s.init_genesis(&gs).unwrap();
        let qc = QuorumCertificate::genesis(gs.hash());
        let old = V067 { view: 41, high_qc: qc.clone(), locked_qc: qc.clone(), last_voted_view: 40 };
        s.db.put_cf(s.cf(CF_META), META_SAFETY, bincode::serialize(&old).unwrap()).unwrap();
        let got = s.load_safety().unwrap().expect("the v0.6.7 row is read, not lost");
        assert_eq!((got.view, got.last_voted_view, &got.high_qc, &got.locked_qc), (41, 40, &qc, &qc));
        assert!(got.voted.is_empty(), "with an empty vote record");
        // And what this build writes, a v0.6.7 build reads: the new field is a suffix.
        let new = SafetyState { view: 50, high_qc: qc.clone(), locked_qc: qc.clone(), last_voted_view: 49, voted: vec![(49, Hash([1; 32]))], last_proposed_view: 50 };
        s.save_safety(&new).unwrap();
        #[derive(serde::Deserialize)]
        struct V067Read {
            view: u64,
            #[allow(dead_code)]
            high_qc: QuorumCertificate,
            #[allow(dead_code)]
            locked_qc: QuorumCertificate,
            last_voted_view: u64,
        }
        let bytes = s.get_meta_raw(META_SAFETY).unwrap().unwrap();
        let back: V067Read = bincode::deserialize(&bytes).expect("a rollback reads the prefix it knows");
        assert_eq!((back.view, back.last_voted_view), (50, 49));
    }

    /// Audit v6, CON-5: the halt is written down, survives a reopen, and is cleared only on request.
    #[test]
    fn a_safety_halt_survives_a_reopen_until_it_is_cleared() {
        let dir = tempfile::tempdir().unwrap();
        let halt = SafetyHalt { committed: Hash([1; 32]), attempted: Hash([2; 32]), height: 77, at_ms: 1_759_000_000_000 };
        {
            let s = Storage::open(dir.path()).unwrap();
            s.init_genesis(&genesis(1)).unwrap();
            assert_eq!(s.safety_halt().unwrap(), None);
            s.save_safety_halt(&halt).unwrap();
        }
        let s = Storage::open(dir.path()).unwrap();
        assert_eq!(s.safety_halt().unwrap(), Some(halt.clone()));
        assert_eq!(s.clear_safety_halt().unwrap(), Some(halt));
        assert_eq!(s.safety_halt().unwrap(), None);
        assert_eq!(s.clear_safety_halt().unwrap(), None, "nothing to clear twice");
    }

    /// The certified chain above the head (audit v5, CON-4) round-trips in order, replaces the
    /// previous set whole, and an empty set deletes the key — what `resume_consensus` reads back.
    #[test]
    fn pending_blocks_round_trip_and_an_empty_set_deletes_the_key() {
        let (_d, s, _gs, blocks, _) = three_certified_blocks();
        assert_eq!(s.pending_blocks().unwrap(), Vec::<Block>::new(), "nothing until a QC forms above the head");
        let two: Vec<Block> = blocks[..2].iter().map(|cb| cb.block.clone()).collect();
        s.save_pending_blocks(&two).unwrap();
        assert_eq!(s.pending_blocks().unwrap(), two, "in the order written");
        let one = vec![blocks[2].block.clone()];
        s.save_pending_blocks(&one).unwrap();
        assert_eq!(s.pending_blocks().unwrap(), one, "replaced whole, never appended");
        s.save_pending_blocks(&[]).unwrap();
        assert_eq!(s.pending_blocks().unwrap(), Vec::<Block>::new());
        assert_eq!(s.get_meta_raw(META_PENDING_BLOCKS).unwrap(), None, "an empty set is no key at all");
    }

    /// The v0.5.4 locked-block key (audit v4, CON-4) is read once and retired: this build never
    /// writes it, and `clear_locked_block` is what the first startup does after folding it in.
    #[test]
    fn the_v054_locked_block_is_read_once_then_cleared() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let gs = genesis(1);
        s.init_genesis(&gs).unwrap();
        assert_eq!(s.locked_block().unwrap(), None);
        let b = gs.block.clone();
        s.put_locked_block_v054_for_testing(&b).unwrap();
        assert_eq!(s.locked_block().unwrap(), Some(b));
        s.clear_locked_block().unwrap();
        assert_eq!(s.locked_block().unwrap(), None);
        s.clear_locked_block().unwrap();
        assert_eq!(s.locked_block().unwrap(), None, "clearing twice is harmless");
    }

    #[test]
    fn verify_chain_accepts_a_good_chain_in_both_modes() {
        let (_d, st, gs, _) = chain_fixture(6);
        for mode in [VerifyMode::Quick, VerifyMode::Full] {
            let c = st.verify_chain(&gs, mode, &StubExecutor).unwrap();
            assert!(c.is_ok(), "{:?}", c.problem);
            assert_eq!(c.last_good, 6);
            assert_eq!(c.ledger.state_root(), st.load_ledger(&StubExecutor).unwrap().state_root());
            assert_eq!(c.ledger.next_index(), 26, "2 alloc notes + 4 per block");
        }
    }

    /// Block 4's bytes are garbage. Block 3 is intact, but its certificate lived in block 4's
    /// `justify` (audit v5, OPS-4) and is lost with it, so the last block that can be a head
    /// — a head needs a certificate row — is 2, and the repair truncates there.
    #[test]
    fn corrupted_block_is_detected_and_truncated() {
        let (_d, st, gs, blocks) = chain_fixture(6);
        st.overwrite_block_bytes_for_testing(4, b"garbage").unwrap();
        let c = st.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert!(!c.is_ok());
        assert_eq!(c.last_good, 2);
        assert!(c.problem.as_deref().unwrap_or_default().starts_with("block 3's certificate is lost: block 4 unreadable"), "{:?}", c.problem);
        assert!(c.genesis_ok);
        st.truncate_to(&gs, c.last_good, &c.ledger).unwrap();
        assert_eq!(st.head().unwrap().height, 2);
        assert_eq!(st.head_qc().unwrap(), blocks[1].qc, "the new head's certificate, from block 3's justify");
        assert!(st.block_by_height(3).unwrap().is_none());
        assert!(st.block_by_hash(&blocks[2].block.hash()).unwrap().is_none());
        assert!(st.block_by_hash(&blocks[4].block.hash()).unwrap().is_none());
        assert!(st.tx_location(&blocks[5].block.transactions[0].hash()).unwrap().is_none());
        assert!(st.tx_location(&blocks[1].block.transactions[0].hash()).unwrap().is_some());
        // The pool rewound with the chain: 2 alloc notes plus 4 per surviving block.
        assert_eq!(st.notes_count().unwrap(), 10);
        assert_eq!(st.nullifiers_count().unwrap(), 8);
        let again = st.verify_chain(&gs, VerifyMode::Full, &StubExecutor).unwrap();
        assert!(again.is_ok(), "{:?}", again.problem);
        assert_eq!(again.last_good, 2);
        // Chain can be re-extended from the truncated head.
        let mut ledger = again.ledger.clone();
        let cb = &blocks[2]; // height 3 again
        ledger.apply_block(&cb.block, &StubExecutor).unwrap();
        st.commit(std::slice::from_ref(cb), &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(st.head().unwrap().height, 3);
        assert_eq!(qc_rows(&st), vec![0, 3]);
        assert!(st.verify_chain(&gs, VerifyMode::Full, &StubExecutor).unwrap().is_ok());
    }

    #[test]
    fn swapped_block_with_wrong_parent_is_detected() {
        let (_d, st, gs, blocks) = chain_fixture(5);
        // Put block 2's bytes at height 3: decodes fine, but height/parent are wrong. It is
        // caught while block 2 looks for its certificate in it (audit v5, OPS-4), which block 2
        // has therefore lost: the last good block is 1.
        st.overwrite_block_bytes_for_testing(3, &blocks[1].block.encode()).unwrap();
        let c = st.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert_eq!(c.last_good, 1);
        assert!(c.problem.unwrap().contains("block at height 3"));
    }

    #[test]
    fn validator_snapshot_corruption_is_detected_and_repaired() {
        let (_d, st, gs, _) = chain_fixture(3);
        let addr = key(1).address();
        let good = st.validator(&addr).unwrap().unwrap();
        st.overwrite_validator_for_testing(&addr, &ValidatorEntry { rewards: 99, ..good.clone() }).unwrap();
        let c = st.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert!(!c.is_ok());
        assert_eq!(c.last_good, 3, "blocks are fine, only the snapshot is wrong");
        st.truncate_to(&gs, 3, &c.ledger).unwrap();
        assert_eq!(st.validator(&addr).unwrap().unwrap(), good);
        assert!(st.verify_chain(&gs, VerifyMode::Full, &StubExecutor).unwrap().is_ok());
    }

    /// The tree meta is the one piece of consensus state the families do not re-derive, so a
    /// damaged frontier must be caught rather than believed.
    #[test]
    fn a_frontier_that_does_not_match_the_notes_is_corrupt() {
        let (_d, st, gs, _) = chain_fixture(2);
        let other = genesis_with(7, vec![alloc_note(30, 1)]);
        st.db
            .put_cf(st.cf(CF_META), META_TREE, bincode::serialize(other.ledger.tree()).unwrap())
            .unwrap();
        match st.load_ledger(&StubExecutor) {
            Err(StorageError::Corrupt(m)) => assert!(m.contains("leaves"), "{m}"),
            other => panic!("expected Corrupt, got {other:?}"),
        }
        let c = st.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert!(!c.is_ok());
        st.truncate_to(&gs, 2, &c.ledger).unwrap();
        assert!(st.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().is_ok());
    }

    #[test]
    fn corrupted_genesis_is_rewritten() {
        let (_d, st, gs, _) = chain_fixture(2);
        st.overwrite_block_bytes_for_testing(0, b"zzz").unwrap();
        let c = st.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert!(!c.genesis_ok);
        st.truncate_to(&gs, 0, &gs.ledger).unwrap();
        assert_eq!(st.head().unwrap(), Head { height: 0, hash: gs.hash() });
        assert_eq!(st.notes_count().unwrap(), 2);
        assert_eq!(st.nullifiers_count().unwrap(), 0);
        assert_eq!(st.load_ledger(&StubExecutor).unwrap(), gs.ledger);
        assert!(st.verify_chain(&gs, VerifyMode::Full, &StubExecutor).unwrap().is_ok());
        assert!(st.load_safety().is_ok());
    }

    /// More blocks than the anchor window: the stored window is what a reloaded ledger accepts
    /// as an anchor, and it is exactly the newest `ANCHOR_WINDOW` roots.
    #[test]
    fn the_anchor_window_slides_with_the_chain() {
        let n = ANCHOR_WINDOW as u64 + 5;
        let (_d, st, _gs, blocks) = chain_fixture(n);
        let l = st.load_ledger(&StubExecutor).unwrap();
        assert_eq!(l.anchors().len(), ANCHOR_WINDOW);
        assert_eq!(l.anchors().back().map(|(h, _)| *h), Some(n));
        assert_eq!(l.anchors().front().map(|(h, _)| *h), Some(n - ANCHOR_WINDOW as u64 + 1));
        assert!(l.is_anchor(&st.anchor(n).unwrap().unwrap()));
        assert_eq!(st.latest_anchor().unwrap().map(|(h, _)| h), Some(n));
        let _ = blocks;
    }

    /// Issue #118: on a chain whose genesis sets `proof_window_blocks` past 256, a restart keeps
    /// every anchor of the window — `load_ledger` reads `ANCHOR_WINDOW` rows, not knowing the
    /// genesis, so `reload_ledger` sets the window and re-reads the deeper rows — and a replaying
    /// verify finds the stored snapshot equal to the chain. Without either, the restarted node
    /// would refuse bundles anchored 257..window blocks back that its peers apply.
    #[test]
    fn a_wider_proof_window_survives_a_restart_and_a_verify() {
        let n = ANCHOR_WINDOW as u64 + 44;
        let (_d, st, gs, _blocks) = chain_fixture_with(n, |gs| gs.ledger.set_proof_window_blocks(Some(1024)));
        let reloaded = crate::node::reload_ledger(&st, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.proof_window_blocks(), Some(1024), "restored from the genesis state");
        assert_eq!(reloaded.anchors().len() as u64, n + 1, "every block-end root since genesis is still an anchor");
        assert!(reloaded.is_anchor(&st.anchor(10).unwrap().unwrap()), "an anchor 290 blocks back");
        let check = st.verify_chain(&gs, VerifyMode::Full, &StubExecutor).unwrap();
        assert_eq!(check.problem, None);
        // And without the field, the same chain reloads to today's 256.
        let (_d, st, gs, _blocks) = chain_fixture(n);
        let reloaded = crate::node::reload_ledger(&st, &gs, &StubExecutor).unwrap();
        assert_eq!((reloaded.proof_window_blocks(), reloaded.anchors().len()), (None, ANCHOR_WINDOW));
    }

    #[test]
    fn programs_and_receipts_round_trip_and_truncate() {
        let (_d, st, gs, blocks) = chain_fixture(2);
        let k = key(1);
        let mut ledger = st.load_ledger(&StubExecutor).unwrap();
        ledger.set_faucet(true);
        let words = vec![0x13u32; 3];
        ledger.set_height(3);
        let deploy_bundle = bundle_tx(&ledger, [[90; 8], [91; 8]], [[92; 8], [93; 8]], randprotocol_core::gas::fee_floor(&Action::Deploy { base_pc: 0, words: words.clone(), public: vec![] }));
        let deploy = randprotocol_core::confidential::StubExecutor::bound(Transaction::shielded(gs.chain_id, deploy_bundle.bundle.clone().unwrap(), Action::Deploy { base_pc: 0, words: words.clone(), public: vec![] }));
        // The bundle's digest commits to its own fields only, so swapping the action is fine.
        let cb3 = make_block(&blocks[1].block, &mut ledger, vec![deploy.clone()], &k);
        let pid = randprotocol_core::program::program_id(0, &words);
        st.commit(std::slice::from_ref(&cb3), &ledger, &[], &StubExecutor).unwrap();
        let rec = st.program(&pid).unwrap().expect("program stored");
        assert_eq!(rec.words, words);
        assert_eq!(rec.deployed_at, 3);
        assert_eq!(st.load_ledger(&StubExecutor).unwrap().programs().len(), 1);
        assert_eq!(st.programs_count().unwrap(), 1);
        // truncating below the deploy removes it
        let two = st.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert!(two.is_ok(), "{:?}", two.problem);
        let at_two = {
            let mut l = gs.ledger.clone();
            for cb in &blocks {
                l.apply_block(&cb.block, &StubExecutor).unwrap();
            }
            l
        };
        st.truncate_to(&gs, 2, &at_two).unwrap();
        assert!(st.program(&pid).unwrap().is_none());
        assert_eq!(st.load_ledger(&StubExecutor).unwrap(), at_two);
    }

    /// The call limits (spec §5): a deploy's public words land in `program_public` under the
    /// program's id, with the record holding only their digest; a plain deploy stores none; a
    /// restart keeps them, and truncating below the deploy removes them with the program.
    #[test]
    fn program_public_words_round_trip_survive_a_restart_and_truncate() {
        let (dir, st, gs, blocks) = chain_fixture(2);
        let k = key(1);
        let mut ledger = st.load_ledger(&StubExecutor).unwrap();
        ledger.set_faucet(true);
        ledger.set_max_program_public_words(8);
        ledger.set_height(3);
        let words = vec![0x13u32; 3];
        let public = vec![7u32, 8, 9];
        let with = Action::Deploy { base_pc: 0, words: words.clone(), public: public.clone() };
        let plain = Action::Deploy { base_pc: 0, words: words.clone(), public: vec![] };
        let b1 = bundle_tx(&ledger, [[90; 8], [91; 8]], [[92; 8], [93; 8]], randprotocol_core::gas::fee_floor(&with));
        let b2 = bundle_tx(&ledger, [[94; 8], [95; 8]], [[96; 8], [97; 8]], randprotocol_core::gas::fee_floor(&plain));
        let txs = vec![
            randprotocol_core::confidential::StubExecutor::bound(Transaction::shielded(gs.chain_id, b1.bundle.clone().unwrap(), with)),
            randprotocol_core::confidential::StubExecutor::bound(Transaction::shielded(gs.chain_id, b2.bundle.clone().unwrap(), plain)),
        ];
        let cb3 = make_block(&blocks[1].block, &mut ledger, txs, &k);
        st.commit(std::slice::from_ref(&cb3), &ledger, &[], &StubExecutor).unwrap();
        let pid = randprotocol_core::program::program_id_with_public(0, &words, &public);
        let plain_id = randprotocol_core::program::program_id(0, &words);
        assert_eq!(st.program_public(&pid).unwrap(), Some(public.clone()));
        assert_eq!(st.program(&pid).unwrap().unwrap().public_digest, Some(StubExecutor.public_digest(&public)));
        assert_eq!(st.program_public(&plain_id).unwrap(), None, "no public input, no row");
        assert!(st.program(&plain_id).unwrap().is_some());
        // A restart keeps them.
        drop(st);
        let st = Storage::open(dir.path()).unwrap();
        assert_eq!(st.program_public(&pid).unwrap(), Some(public.clone()));
        assert_eq!(st.load_ledger(&StubExecutor).unwrap().program(&pid).unwrap().public_digest, Some(StubExecutor.public_digest(&public)));
        // And the ledger's own copy is restored from them (issue #55: a call under `hardening_v6`
        // is verified over them); a row that does not hash to its record's digest is corruption.
        assert_eq!(st.load_ledger(&StubExecutor).unwrap().program_public(&pid), Some(&public[..]));
        st.db.put_cf(st.cf(CF_PROGRAM_PUBLIC), pid.as_bytes(), bincode::serialize(&vec![7u32, 8, 10]).unwrap()).unwrap();
        assert!(matches!(st.load_ledger(&StubExecutor), Err(StorageError::Corrupt(_))), "a tampered row");
        st.db.put_cf(st.cf(CF_PROGRAM_PUBLIC), pid.as_bytes(), bincode::serialize(&public).unwrap()).unwrap();
        // Truncating below the deploy removes them with the program.
        let at_two = {
            let mut l = gs.ledger.clone();
            for cb in &blocks {
                l.apply_block(&cb.block, &StubExecutor).unwrap();
            }
            l
        };
        st.truncate_to(&gs, 2, &at_two).unwrap();
        assert!(st.program(&pid).unwrap().is_none());
        assert_eq!(st.program_public(&pid).unwrap(), None);
    }

    #[test]
    fn receipts_by_program_index_round_trips_pages_and_truncates() {
        let (_d, st, gs, blocks) = chain_fixture(2);
        let k = key(1);
        let mut ledger = st.load_ledger(&StubExecutor).unwrap();
        ledger.set_faucet(true);
        ledger.set_height(3);
        // Two programs, three calls at height 3 (index order 1, 2 for pid_a; 3 for pid_b), plus
        // one more pid_a call alone at height 4 — enough for a `limit` that lands inside height
        // 3's pair to prove a page never splits a height.
        // Build receipts by hand: the index only needs (program, height, index, tx).
        let pid_a = randprotocol_core::program::program_id(0, &[0x13u32; 3]);
        let pid_b = randprotocol_core::program::program_id(0, &[0x14u32; 3]);
        let mut cb3 = make_block(&blocks[1].block, &mut ledger, vec![], &k);
        let rec = |pid, height, index, tx: u8| randprotocol_core::program::CallReceipt {
            tx: Hash([tx; 32]), program: pid, tier: 1, outputs: [0; 8], height, index, h_in: [0; 8], h_pub: None,
            input_envelope: None,
        };
        cb3.receipts = vec![rec(pid_a, 3, 1, 1), rec(pid_a, 3, 2, 2), rec(pid_b, 3, 3, 3)];
        st.commit(std::slice::from_ref(&cb3), &ledger, &[], &StubExecutor).unwrap();
        let mut cb4 = make_block(&cb3.block, &mut ledger, vec![], &k);
        cb4.receipts = vec![rec(pid_a, 4, 0, 4)];
        st.commit(std::slice::from_ref(&cb4), &ledger, &[], &StubExecutor).unwrap();

        let (page, next) = st.receipts_for_program(&pid_a, 0, 10, 10).unwrap();
        assert_eq!(page.iter().map(|r| (r.height, r.index)).collect::<Vec<_>>(), vec![(3, 1), (3, 2), (4, 0)]);
        assert_eq!(next, None);
        // `limit` 1 lands inside height 3's pair: the page keeps both rather than splitting the
        // height, and `next` is the first height it did not serve at all.
        let (page, next) = st.receipts_for_program(&pid_a, 0, 10, 1).unwrap();
        assert_eq!(page.iter().map(|r| (r.height, r.index)).collect::<Vec<_>>(), vec![(3, 1), (3, 2)]);
        assert_eq!(next, Some(4), "next is strictly above every height the page served");
        // Resuming from that cursor picks up exactly where the last page left off.
        let (page, next) = st.receipts_for_program(&pid_a, 4, 10, 1).unwrap();
        assert_eq!(page.iter().map(|r| (r.height, r.index)).collect::<Vec<_>>(), vec![(4, 0)]);
        assert_eq!(next, None, "nothing above height 4 to resume from");
        let (page, next) = st.receipts_for_program(&pid_a, 0, 10, 0).unwrap();
        assert!(page.is_empty(), "limit 0 consumes nothing");
        assert_eq!(next, None, "and must not hand back a cursor a caller could loop on forever");
        let (page, _) = st.receipts_for_program(&pid_b, 4, 10, 10).unwrap();
        assert!(page.is_empty(), "from above the receipt's height");
        // Truncating below height 3 drops both heights' index rows with the receipts.
        let at_two = { let mut l = gs.ledger.clone(); for cb in &blocks { l.apply_block(&cb.block, &StubExecutor).unwrap(); } l };
        st.truncate_to(&gs, 2, &at_two).unwrap();
        assert!(st.receipts_for_program(&pid_a, 0, 10, 10).unwrap().0.is_empty());
    }

    #[test]
    fn receipts_index_is_backfilled_once_on_open() {
        let dir = tempfile::tempdir().unwrap();
        let gs = genesis_with_two_notes_state();
        let pid = randprotocol_core::program::program_id(0, &[0x13u32; 3]);
        {
            let st = Storage::open(dir.path()).unwrap();
            st.init_genesis(&gs).unwrap();
            // Write a receipt straight into the receipts family, as a pre-v0.3 node would have.
            let r = randprotocol_core::program::CallReceipt {
                tx: Hash([9; 32]), program: pid, tier: 1, outputs: [0; 8], height: 1, index: 0, h_in: [0; 8], h_pub: None,
                input_envelope: None,
            };
            st.db.put_cf(st.cf(CF_RECEIPTS), r.tx.as_bytes(), bincode::serialize(&r).unwrap()).unwrap();
            st.db.delete_cf(st.cf(CF_META), META_RECEIPTS_INDEX_BUILT.as_bytes()).unwrap();
        }
        let st = Storage::open(dir.path()).unwrap();
        assert!(st.receipts_index_built().unwrap());
        assert_eq!(st.receipts_for_program(&pid, 0, 5, 10).unwrap().0.len(), 1);
    }

    /// A chain without an aggregation section reads back `None`, and so does a database whose
    /// meta predates the key; the gated half of this is in `seal_tests`.
    #[test]
    fn aggregation_config_is_none_on_an_ungated_genesis() {
        let (_d, s, gs) = genesis_with_two_notes();
        assert!(gs.ledger.aggregation().is_none());
        s.init_genesis(&gs).unwrap();
        assert_eq!(s.aggregation_config().unwrap(), None);
        s.db.delete_cf(s.cf(CF_META), META_AGGREGATION.as_bytes()).unwrap();
        assert_eq!(s.aggregation_config().unwrap(), None, "a key never written is no section");
    }

    /// `tx_location` decodes only the two leading fields of a record; for both forms it must
    /// agree with the full decode, including when the rest of the record is a large proof it
    /// never reads.
    #[test]
    fn tx_location_reads_the_location_of_either_record_form_without_the_rest() {
        let (_d, s, gs) = genesis_with_two_notes();
        s.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();
        ledger.set_height(1);
        let mut tx = bundle_tx(&ledger, [[1; 8], [2; 8]], [[3; 8], [4; 8]], bundle_fee());
        // A proof the size a real one is, so the record's tail is nowhere near empty.
        tx.bundle.as_mut().unwrap().proof = vec![0xab; 1 << 20];
        let raw = TxRecord::Raw { height: 7, index: 3, tx: tx.clone() };
        let pruned = TxRecord::Pruned {
            height: u64::MAX - 1,
            index: u32::MAX,
            tx_hash: Hash([5; 32]),
            tx,
            proof_hash: Hash([6; 32]),
            public_values: vec![11; randprotocol_core::types::pv::NUM],
            shape: randprotocol_core::types::DeclaredShape {
                profile: randprotocol_core::types::FriProfile::Test,
                tier: 14,
                program_log_height: 13,
                input_log_height: 12,
                keccak_log_height: 0,
                sha256_log_height: 0,
                public_log_height: 2,
                mem_log_height: 18,
            },
        };
        for (key, rec) in [(Hash([1; 32]), &raw), (Hash([2; 32]), &pruned)] {
            s.db.put_cf(s.cf(CF_TXS), key.as_bytes(), bincode::serialize(rec).unwrap()).unwrap();
            let full = s.tx_record(&key).unwrap().unwrap();
            assert_eq!(&full, rec);
            assert_eq!(s.tx_location(&key).unwrap(), Some(full.location()));
        }
        assert_eq!(s.tx_location(&Hash([1; 32])).unwrap(), Some((7, 3)));
        assert_eq!(s.tx_location(&Hash([2; 32])).unwrap(), Some((u64::MAX - 1, u32::MAX)));
        assert_eq!(s.tx_location(&Hash([3; 32])).unwrap(), None);
    }

    /// The column families a pre-v0.3 build opens with: `ALL_CFS` without
    /// `receipts_by_program` — and without `program_public`, which arrived later still (the call
    /// limits, on a fresh chain, so no database ever needs rolling back across it), nor RPL-3's
    /// `perp_inputs` (created on every database at first open, so it does need rolling back
    /// across — `rand-node db drop-perp-inputs`, [`Storage::drop_perp_inputs`] — but that is its
    /// own rollback, tested on its own). Exactly the list the build the fleet rolls back to
    /// passes RocksDB.
    fn pre_v03_cfs() -> Vec<&'static str> {
        let cfs: Vec<&str> = ALL_CFS
            .iter()
            .copied()
            .filter(|c| *c != CF_RECEIPTS_BY_PROGRAM && *c != CF_PROGRAM_PUBLIC && *c != CF_PERP_INPUTS && *c != CF_MULTISIG_ACCOUNTS)
            .collect();
        assert_eq!(cfs.len(), 15);
        cfs
    }

    /// Open `<dir>/db` the way a pre-v0.3 binary does: its fifteen families, nothing else.
    fn open_as_pre_v03(dir: &Path, create: bool) -> std::result::Result<DB, rocksdb::Error> {
        let mut opts = Options::default();
        opts.create_if_missing(create);
        opts.create_missing_column_families(create);
        let cfs = pre_v03_cfs().into_iter().map(|n| ColumnFamilyDescriptor::new(n, Options::default()));
        DB::open_cf_descriptors(&opts, dir.join("db"), cfs)
    }

    fn a_receipt(pid: ProgramId) -> CallReceipt {
        randprotocol_core::program::CallReceipt {
            tx: Hash([9; 32]), program: pid, tier: 1, outputs: [0; 8], height: 1, index: 0, h_in: [0; 8], h_pub: None,
            input_envelope: None,
        }
    }

    /// The forward path: a database a pre-v0.3 build wrote — fifteen families, a genesis, a
    /// receipt — gains the family and the marker on its first v0.3 open, and the receipt is
    /// served by program.
    #[test]
    fn a_pre_v03_database_gains_the_receipts_index_on_open() {
        let dir = tempfile::tempdir().unwrap();
        let gs = genesis_with_two_notes_state();
        let pid = randprotocol_core::program::program_id(0, &[0x13u32; 3]);
        {
            // `init_genesis` touches no family the old build lacks, so it runs over the raw
            // fifteen-family handle exactly as the old build's own did.
            let old = Storage { db: open_as_pre_v03(dir.path(), true).unwrap(), tree_cache: Default::default(), tree_builds: Default::default(), checkpoint_build: Default::default(), ledger_loads: Default::default(), torn_floor_warned: std::sync::atomic::AtomicU64::new(u64::MAX), seal_rows_examined: Default::default(), token_rows: Default::default(), token_rows_written: Default::default(), multisig_rows: Default::default(), multisig_rows_written: Default::default() };
            old.init_genesis(&gs).unwrap();
            let r = a_receipt(pid);
            old.db.put_cf(old.cf(CF_RECEIPTS), r.tx.as_bytes(), bincode::serialize(&r).unwrap()).unwrap();
        }
        let names = DB::list_cf(&Options::default(), dir.path().join("db")).unwrap();
        assert!(!names.iter().any(|n| n == CF_RECEIPTS_BY_PROGRAM), "the old layout has no index family");

        let st = Storage::open(dir.path()).unwrap();
        let names = DB::list_cf(&Options::default(), dir.path().join("db")).unwrap();
        assert!(names.iter().any(|n| n == CF_RECEIPTS_BY_PROGRAM), "open created the family");
        assert!(st.receipts_index_built().unwrap(), "and set the marker");
        let (page, _) = st.receipts_for_program(&pid, 0, 5, 10).unwrap();
        assert_eq!(page, vec![a_receipt(pid)]);
        assert_eq!(st.genesis_hash().unwrap(), gs.hash());
    }

    /// The rollback path: once v0.3 has opened a database the old build cannot, the drop makes
    /// it openable with the old fifteen-family list again, and a later v0.3 open rebuilds the
    /// index from scratch because the marker went with the family.
    #[test]
    fn dropping_the_receipts_index_lets_the_old_build_open_and_v03_rebuild() {
        let dir = tempfile::tempdir().unwrap();
        let gs = genesis_with_two_notes_state();
        let pid = randprotocol_core::program::program_id(0, &[0x13u32; 3]);
        {
            // A v0.3 database, as `Storage::open` wrote it before `program_public` existed: the
            // rollback this command serves is v0.3 to pre-v0.3, and a database with the call
            // limits' family belongs to a later chain no pre-v0.3 build could follow anyway (as
            // does one with RPL-3's `perp_inputs`).
            let mut opts = Options::default();
            opts.create_if_missing(true);
            opts.create_missing_column_families(true);
            let cfs = ALL_CFS
                .iter()
                .filter(|c| **c != CF_PROGRAM_PUBLIC && **c != CF_PERP_INPUTS && **c != CF_MULTISIG_ACCOUNTS)
                .map(|n| ColumnFamilyDescriptor::new(*n, Options::default()));
            let st = Storage { db: DB::open_cf_descriptors(&opts, dir.path().join("db"), cfs).unwrap(), tree_cache: Default::default(), tree_builds: Default::default(), checkpoint_build: Default::default(), ledger_loads: Default::default(), torn_floor_warned: std::sync::atomic::AtomicU64::new(u64::MAX), seal_rows_examined: Default::default(), token_rows: Default::default(), token_rows_written: Default::default(), multisig_rows: Default::default(), multisig_rows_written: Default::default() };
            st.backfill_receipts_index().unwrap();
            st.init_genesis(&gs).unwrap();
            let r = a_receipt(pid);
            st.db.put_cf(st.cf(CF_RECEIPTS), r.tx.as_bytes(), bincode::serialize(&r).unwrap()).unwrap();
            st.db.put_cf(st.cf(CF_RECEIPTS_BY_PROGRAM), receipt_index_key(&pid, 1, 0), r.tx.as_bytes()).unwrap();
            assert!(st.receipts_index_built().unwrap());
        }
        // This is the halt C1 is about: the old build's list no longer opens the database.
        assert!(open_as_pre_v03(dir.path(), false).is_err(), "sixteen families on disk, fifteen listed");

        let dropped = Storage::drop_receipts_index(dir.path()).unwrap();
        assert_eq!(dropped, DroppedReceiptsIndex { family: true, marker: true });
        {
            let old = open_as_pre_v03(dir.path(), false).expect("the old build opens it again");
            assert!(old.get_cf(old.cf_handle(CF_META).unwrap(), META_RECEIPTS_INDEX_BUILT.as_bytes()).unwrap().is_none());
            assert!(old.get_cf(old.cf_handle(CF_RECEIPTS).unwrap(), Hash([9; 32]).as_bytes()).unwrap().is_some(), "the receipts themselves stay");
        }
        // A rerun finds nothing left to remove and says so.
        assert_eq!(Storage::drop_receipts_index(dir.path()).unwrap(), DroppedReceiptsIndex { family: false, marker: false });

        let st = Storage::open(dir.path()).unwrap();
        assert!(st.receipts_index_built().unwrap(), "the marker was deleted, so the backfill ran again");
        assert_eq!(st.receipts_for_program(&pid, 0, 5, 10).unwrap().0, vec![a_receipt(pid)]);
    }

    #[test]
    fn dropping_the_receipts_index_refuses_a_directory_with_no_database() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(Storage::drop_receipts_index(dir.path()), Err(StorageError::Corrupt(_))));
        assert!(!dir.path().join("db").exists(), "and does not create one");
    }

    #[test]
    fn notes_in_heights_returns_one_blocks_slice() {
        // Genesis with two deposit notes (height 0), then two blocks each spending two
        // notes and creating two: leaves 0,1 at height 0; 2,3 at height 1; 4,5 at height 2.
        let gs = genesis_with(1, vec![alloc_note(20, 1_000), alloc_note(21, 2_000)]);
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        storage.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();
        let t1 = bundle_tx(&ledger, [[1; 8], [2; 8]], [[3; 8], [4; 8]], bundle_fee());
        let b1 = make_block(&gs.block, &mut ledger, vec![t1], &key(1));
        storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let t2 = bundle_tx(&ledger, [[5; 8], [6; 8]], [[7; 8], [8; 8]], bundle_fee());
        let b2 = make_block(&b1, &mut ledger, vec![t2], &key(1));
        storage.commit(std::slice::from_ref(&b2), &ledger, &[], &StubExecutor).unwrap();

        let all = storage.notes_in_heights(0, 2, 1000).unwrap();
        assert_eq!(all.iter().map(|(i, _)| *i).collect::<Vec<_>>(), (0..10).collect::<Vec<_>>());
        let one = storage.notes_in_heights(1, 1, 1000).unwrap();
        assert_eq!(one.iter().map(|(i, r)| (*i, r.height)).collect::<Vec<_>>(), vec![(2, 1), (3, 1), (4, 1), (5, 1)]);
        // A height past the head, and an empty height, are empty rather than errors.
        assert!(storage.notes_in_heights(9, 9, 1000).unwrap().is_empty());
        // max_rows truncates rather than failing.
        assert_eq!(storage.notes_in_heights(0, 2, 3).unwrap().len(), 3);
    }

    #[test]
    fn derived_note_count_covers_the_notes_the_wire_does_not_carry() {
        let envelope = Envelope { kem_ct: vec![1; 8], to_receiver: vec![], to_sender: vec![], body: vec![2; 8] };
        let w = Transaction {
            chain_id: 1,
            bundle: None,
            action: Action::Withdraw {
                validator: Address([3; 32]), amount: 9, nonce: 0, time: 1, r: [5; 8],
                envelope: envelope.clone(), signature: randprotocol_core::Signature::empty(),
            },
        };
        assert_eq!(derived_note_count(&w), 1, "the ledger derives a withdraw's deposit note");
        assert_eq!(w.commitments().len(), 0, "and the wire does not carry it");
        // A plain transfer carries all four of its notes itself.
        let gs = fixtures::genesis_with(1, vec![]);
        let t = fixtures::bundle_tx(&gs.ledger, [[1; 8], [2; 8]], [[3; 8], [4; 8]], bundle_fee());
        assert_eq!(derived_note_count(&t), 0);
        assert_eq!(t.commitments().len(), 4);

        // An attestation that decodes to a transfer deposits one note the wire does not carry,
        // on top of the four its bundle does.
        let (bgs, secrets) = bridged_genesis(3);
        let att = attest_tx(&bgs.ledger, attestation(&secrets, &recipient(), 1_000, 0), 20);
        assert_eq!(derived_note_count(&att), 1, "the ledger derives the attestation's deposit note");
        assert_eq!(att.commitments().len(), 4, "and the wire carries only the bundle's four slots");
        let with_attestation = |bytes: Vec<u8>| {
            let mut t = att.clone();
            if let Action::BridgeAttest { attestation, .. } = &mut t.action {
                *attestation = bytes;
            }
            t
        };

        // A guardian-set rotation decodes and deposits nothing, so its transaction owns only what
        // it carries. (No signature is recovered here, so the body alone decides.)
        let rotation = {
            use randprotocol_core::bridge::{Attestation, Body, GuardianSetUpgrade, Payload};
            let body = Body {
                timestamp: 1,
                nonce: 0,
                emitter_chain: 1,
                emitter_address: [9; 32],
                sequence: 0,
                consistency_level: 0,
                payload: Payload::GuardianSetUpgrade(GuardianSetUpgrade { new_index: 1, keys: vec![] }).encode(),
            };
            Attestation { guardian_set_index: 0, signatures: vec![], body }.encode()
        };
        assert!(
            randprotocol_core::ledger::bridge_notes::attested_transfer(&rotation).is_none(),
            "a rotation is not a transfer"
        );
        assert_eq!(derived_note_count(&with_attestation(rotation)), 0);

        // Over `MAX_ATTESTATION_BYTES` the blob is never decoded at all — the cap comes first,
        // exactly as `Ledger::derived_commitment` applies it, so an unvalidated transaction
        // cannot buy the parse. `created_notes` has no cap and agrees anyway, because `validate`
        // refuses such a transaction and a committed block never holds one.
        let mut oversized = attestation(&secrets, &recipient(), 1_000, 1);
        assert!(
            randprotocol_core::ledger::bridge_notes::attested_transfer(&oversized).is_some(),
            "the unpadded attestation does decode to a transfer"
        );
        oversized.resize(randprotocol_core::gas::MAX_ATTESTATION_BYTES + 1, 0);
        assert_eq!(derived_note_count(&with_attestation(oversized)), 0);
    }

    /// A genesis with the audit-v4 `staking` section (STAKE-2) on a faucet chain.
    fn staking_genesis(budget: u64) -> GenesisState {
        let mut g = genesis_file_of(7, &[&key(1)], vec![], 2);
        g.staking = Some(randprotocol_core::genesis::StakingConfig { faucet_budget_per_epoch: budget, bond_activation_epochs: 1, ..Default::default() });
        g.build(&StubExecutor).unwrap()
    }

    /// Phase 2 (spec §7.1): the live gas prices are consensus state beside `META_SUPPLY` —
    /// written at genesis init, committed with the state, restored by `load_ledger` (and not
    /// clobbered by `reload_ledger`'s `set_gas`), audited by `verify_chain`'s replay, rewritten by
    /// the repair — and a database written before the key reads as the section's prices.
    #[test]
    fn the_gas_prices_are_persisted_restored_and_audited() {
        use randprotocol_core::gas::{DynamicGas, GasConfig, GasMetering, GasPrices};
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let mut g = genesis_file_of(7, &[&key(1)], vec![], 2);
        g.gas = Some(GasConfig {
            gas_price: 200,
            byte_price: 1_600,
            bundle_gas_limit: 22_527,
            metering: GasMetering::Circuit,
            dynamic: Some(DynamicGas {
                target_block_bytes: 4096,
                target_block_gas: 20_000,
                adjust_bps: 1250,
                min_gas_price: 100,
                min_byte_price: 800,
                max_gas_price: None,
                max_byte_price: None,
                byte_load: None,
            }),
        });
        let gs = g.build(&StubExecutor).unwrap();
        let start = GasPrices { gas_price: 200, byte_price: 1_600 };
        s.init_genesis(&gs).unwrap();
        assert_eq!(s.gas_prices().unwrap(), Some(start), "written at genesis init");
        assert_eq!(s.load_ledger(&StubExecutor).unwrap().gas_prices(), start);

        // An empty block: both prices fall toward their floors, and the header commits to them.
        let mut ledger = gs.ledger.clone();
        ledger.set_height(1);
        ledger.set_timestamp_ms(1);
        ledger.apply_transactions(&[], &key(1).address(), &StubExecutor).unwrap();
        ledger.close_block(1, &key(1).address(), 0, 0, &StubExecutor);
        let moved = ledger.gas_prices();
        assert_eq!(moved, GasPrices { gas_price: 175, byte_price: 1_400 });
        let b1 = make_block_unchecked(&gs.block, &ledger, vec![], &key(1));
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(s.gas_prices().unwrap(), Some(moved), "committed with the state");
        assert_eq!(s.load_ledger(&StubExecutor).unwrap().gas_prices(), moved, "restored");
        let reloaded = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.gas_prices(), moved, "set_gas after load_ledger keeps the restored prices");
        assert_eq!(reloaded.state_root(), ledger.state_root());
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);

        // Stale prices are named by the audit, not folded into a generic snapshot mismatch.
        s.db.put_cf(s.cf(CF_META), META_GAS_PRICES, bincode::serialize(&start).unwrap()).unwrap();
        let check = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        let problem = check.problem.expect("stale prices are a problem");
        assert!(problem.contains("gas prices"), "{problem}");
        assert_eq!(check.last_good, 1, "the block itself is fine");
        // The repair rewrites them from the replay (`truncate_to` at the head).
        s.truncate_to(&gs, 1, &check.ledger).unwrap();
        assert_eq!(s.gas_prices().unwrap(), Some(moved));
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);

        // A database written before the key existed: the section's prices, once it is set.
        s.db.delete_cf(s.cf(CF_META), META_GAS_PRICES).unwrap();
        assert_eq!(s.gas_prices().unwrap(), None);
        assert_eq!(crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap().gas_prices(), start);
    }

    /// Review item 3: a ledger without a `gas` section (every chain before chain 18, and any
    /// ledger `load_ledger` built before `set_gas`) never stores `(0, 0)` as its prices.
    #[test]
    fn a_chain_without_a_gas_section_stores_no_gas_prices() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let gs = genesis_file_of(7, &[&key(1)], vec![], 2).build(&StubExecutor).unwrap();
        assert!(gs.ledger.gas().is_none());
        s.init_genesis(&gs).unwrap();
        assert_eq!(s.gas_prices().unwrap(), None, "not at genesis init");
        let mut ledger = gs.ledger.clone();
        let b1 = make_block(&gs.block, &mut ledger, vec![], &key(1));
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(s.gas_prices().unwrap(), None, "not at a commit");
        s.truncate_to(&gs, 1, &ledger).unwrap();
        assert_eq!(s.gas_prices().unwrap(), None, "not at the repair");
    }

    /// Audit v5, TOK-2: the burned registration fees are a supply counter beside `META_SUPPLY`
    /// — committed with the state, restored by `load_ledger`, audited by `verify_chain`'s replay
    /// and rewritten by the repair — and the supply identity holds with them on its right.
    #[test]
    fn the_burned_registration_fees_are_persisted_beside_the_supply_restored_and_audited() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let (mut gs, _) = bridged_genesis(1);
        let fee = gs.ledger.tokens().unwrap().registration_fee;
        gs.ledger.set_tokens(Some(gs.ledger.tokens().unwrap().clone().with_burn_registration_fee(true)));
        // The fixture allocates nothing, so the audit is told what genesis issued (ten fees'
        // worth of notes) for its identity to be checkable at all.
        gs.ledger.set_genesis_supply(10 * fee, gs.ledger.supply().genesis_staked);
        s.init_genesis(&gs).unwrap();
        assert_eq!(s.registration_fees_burned().unwrap(), 0);
        assert!(gs.ledger.audit().invariant_holds(), "{:?}", gs.ledger.audit());

        let mut ledger = gs.ledger.clone();
        let register = register_token_tx(&ledger, 5_000, 40);
        let b1 = make_block(&gs.block, &mut ledger, vec![register], &key(1));
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        assert_eq!((ledger.registration_fees_burned(), ledger.supply().burned), (fee, fee));
        assert_eq!(ledger.supply().fees_paid, randprotocol_core::gas::BUNDLE_BASE, "the proposer got the base only");
        assert!(ledger.audit().invariant_holds(), "{:?}", ledger.audit());
        assert_eq!(s.registration_fees_burned().unwrap(), fee, "committed with the state");
        assert_eq!(s.load_ledger(&StubExecutor).unwrap().registration_fees_burned(), fee, "restored");
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);

        // A stale counter is named by the audit, not folded into a generic snapshot mismatch.
        s.db.put_cf(s.cf(CF_META), META_REGISTRATION_FEES_BURNED, bincode::serialize(&0u64).unwrap()).unwrap();
        let check = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        let problem = check.problem.expect("a stale counter is a problem");
        assert!(problem.contains("registration fees burned"), "{problem}");
        assert_eq!(check.last_good, 1, "the block itself is fine");
        // The repair rewrites it from the replay (`truncate_to` at the head).
        s.truncate_to(&gs, 1, &check.ledger).unwrap();
        assert_eq!(s.registration_fees_burned().unwrap(), fee);
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);
        // A database written before the key existed reads 0, like the supply.
        s.db.delete_cf(s.cf(CF_META), META_REGISTRATION_FEES_BURNED).unwrap();
        assert_eq!(s.registration_fees_burned().unwrap(), 0);
    }

    /// Fee feedback (`fees.burn_base`, `docs/fees.md` §1.3): the burned bases are a supply counter
    /// beside `META_SUPPLY` — committed with the state, restored by `load_ledger`, audited by
    /// `verify_chain`'s replay — and the `fees` section is stored at genesis and restored by both
    /// `load_ledger` and `reload_ledger`. A database written before either key existed opens with
    /// the defaults: no rule, nothing burned.
    #[test]
    fn reload_ledger_restores_the_fees_section_and_the_burned_bases() {
        use randprotocol_core::gas::BUNDLE_BASE;
        use randprotocol_core::ledger::FeesConfig;
        let (_d, s, mut gs) = genesis_with_two_notes();
        let burn = FeesConfig { burn_base: Some(true), subsidy_net_of_fees: None, burn_floor: None, proposer_share_bps: None, prove_base: None, usd_subsidy: None };
        gs.ledger.set_fees(burn.clone());
        // The fixture's notes are tiny; tell the audit what genesis issued so its identity holds
        // after a fee is paid out of the pool.
        gs.ledger.set_genesis_supply(1_000 * BUNDLE_BASE, gs.ledger.supply().genesis_staked);
        s.init_genesis(&gs).unwrap();
        assert_eq!((s.fees_config().unwrap(), s.base_fees_burned().unwrap()), (burn.clone(), 0));

        let mut ledger = gs.ledger.clone();
        let tx = bundle_tx(&ledger, [[1; 8], [2; 8]], [[3; 8], [4; 8]], BUNDLE_BASE + 5);
        let b1 = make_block(&gs.block, &mut ledger, vec![tx], &key(1));
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        assert_eq!((ledger.base_fees_burned(), ledger.supply().burned, ledger.supply().fees_paid), (BUNDLE_BASE, BUNDLE_BASE, 5));
        assert!(ledger.audit().invariant_holds(), "{:?}", ledger.audit());
        assert_eq!(s.base_fees_burned().unwrap(), BUNDLE_BASE, "committed with the state");
        let loaded = s.load_ledger(&StubExecutor).unwrap();
        assert_eq!((loaded.fees(), loaded.base_fees_burned()), (&burn, BUNDLE_BASE), "restored by load_ledger");
        let reloaded = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
        assert_eq!((reloaded.fees(), reloaded.base_fees_burned()), (&burn, BUNDLE_BASE), "and by reload_ledger");
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);

        // A stale counter is named by the audit, and the repair rewrites it from the replay.
        s.db.put_cf(s.cf(CF_META), META_BASE_FEES_BURNED, bincode::serialize(&0u64).unwrap()).unwrap();
        let check = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        let problem = check.problem.expect("a stale counter is a problem");
        assert!(problem.contains("base fees burned"), "{problem}");
        s.truncate_to(&gs, 1, &check.ledger).unwrap();
        assert_eq!(s.base_fees_burned().unwrap(), BUNDLE_BASE);

        // A database from before the keys: both absent, both read as the defaults, and the
        // ledger opens without the rule (the genesis file, through `reload_ledger`, still has it).
        s.db.delete_cf(s.cf(CF_META), META_FEES).unwrap();
        s.db.delete_cf(s.cf(CF_META), META_BASE_FEES_BURNED).unwrap();
        assert_eq!((s.fees_config().unwrap(), s.base_fees_burned().unwrap()), (FeesConfig::default(), 0));
        let old = s.load_ledger(&StubExecutor).unwrap();
        assert_eq!((old.fees(), old.base_fees_burned()), (&FeesConfig::default(), 0));
        assert_eq!(crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap().fees(), &burn, "the file is the authority");
    }

    /// Issue #135's variant of the repair above: under `fees { burn_base, burn_floor }` and a
    /// fixed-price `gas` section, `base_fees_burned` is a sum of *whole floors* — a Deploy's base
    /// plus per-word term, a tier-14 Call's `circuit_call_floor` at its declared limit, a
    /// transfer's base — that only the replay's own decode of the call proof can recompute. A
    /// counter corrupted by a few units (not zeroed: the drift a torn write or a stale snapshot
    /// leaves) is named by `verify_chain`, the served audit reads it (`rand_getSupply.
    /// invariant_holds` false), and the repair rewrites it from the replay to exactly the three
    /// floors, after which the served identity holds again and a second check finds nothing.
    #[test]
    fn verify_chain_repairs_a_stale_base_fees_burned_under_burn_floor_with_a_call() {
        use randprotocol_core::gas::{self, BUNDLE_BASE};
        let (_d, s, mut gs) = genesis_with_two_notes();
        gs.ledger.set_gas(Some(fixed_gas()));
        gs.ledger.set_fees(burn_floor_rules(false));
        gs.ledger.set_genesis_supply(1_000 * randprotocol_core::UNITS_PER_RAND, gs.ledger.supply().genesis_staked);
        s.init_genesis(&gs).unwrap();

        let mut ledger = gs.ledger.clone();
        let (program, deploy) = deploy_program_tx(&ledger, 81, 0x13, 3);
        let deploy_floor = gas::fee_floor(&deploy.action);
        let b1 = make_block(&gs.block, &mut ledger, vec![deploy], &key(1));
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();

        let limit = gas::gas_max(14, 0, 0);
        let prices = ledger.gas_prices();
        let floor = gas::circuit_call_floor(prices.gas_price, prices.byte_price, limit, call_tx_bytes(&gas_call_tx(&ledger, 91, &program, 14, limit, 0)));
        let call = gas_call_tx(&ledger, 91, &program, 14, limit, floor + 11);
        let transfer = bundle_tx(&ledger, [[95; 8], [96; 8]], [[97; 8], [98; 8]], BUNDLE_BASE + 5);
        let before = ledger.clone();
        let mut b2 = make_block(&b1, &mut ledger, vec![call, transfer], &key(1));
        b2.receipts = before.clone().apply_block(&b2.block, &StubExecutor).expect("a replica applies block 2");
        s.commit(std::slice::from_ref(&b2), &ledger, &[], &StubExecutor).unwrap();

        let want = deploy_floor + floor + BUNDLE_BASE;
        assert_eq!(s.base_fees_burned().unwrap(), want, "the deploy's, the call's and the transfer's whole floors");
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None, "a good store checks clean");
        let s = std::sync::Arc::new(s);
        let supply = || crate::rpc::tests::served_now(s.clone(), &gs, "rand_getSupply");
        assert_eq!(supply()["invariant_holds"], true, "{}", supply());

        // Off by three units: named, visible in the served audit, and repaired from the replay.
        s.db.put_cf(s.cf(CF_META), META_BASE_FEES_BURNED, bincode::serialize(&(want - 3)).unwrap()).unwrap();
        assert_eq!(supply()["invariant_holds"], false, "a stale counter breaks the served identity");
        let check = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        let problem = check.problem.clone().expect("a counter three units stale is a problem");
        assert!(problem.contains("base fees burned"), "{problem}");
        assert_eq!(check.ledger.base_fees_burned(), want, "the replay recomputed the floors from the blocks");
        s.truncate_to(&gs, 2, &check.ledger).unwrap();
        assert_eq!(s.base_fees_burned().unwrap(), want, "the repair rewrote the counter");
        let after = supply();
        assert_eq!(after["base_fees_burned"], want.to_string());
        assert_eq!(after["invariant_holds"], true, "{after}");
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None, "and a second check finds nothing");
    }

    /// Fee feedback: a chain without a `fees` section stores the default section and a zero
    /// counter, and reads them back as such.
    #[test]
    fn a_chain_without_a_fees_section_stores_the_defaults() {
        let (_d, s, gs) = genesis_with_two_notes();
        s.init_genesis(&gs).unwrap();
        assert_eq!(s.fees_config().unwrap(), randprotocol_core::ledger::FeesConfig::default());
        assert_eq!(s.base_fees_burned().unwrap(), 0);
        let reloaded = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
        assert!(!reloaded.fees().any());
        assert_eq!(reloaded, gs.ledger);
    }

    /// Audit v4, STAKE-2 rule 2: the faucet's two epoch counters are consensus state on a
    /// chain with the section, so they are persisted beside `META_SUPPLY` on every commit,
    /// restored by `load_ledger`, and audited by `verify_chain`'s replay — a node that came
    /// back with a stale pair would compute a different `rand-state-5` root from its next mint.
    #[test]
    fn the_faucet_epoch_counters_are_persisted_beside_the_supply_restored_and_audited() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let rand = randprotocol_core::UNITS_PER_RAND;
        let gs = staking_genesis(100 * rand);
        s.init_genesis(&gs).unwrap();
        assert_eq!(s.faucet_epoch_counters().unwrap(), (0, 0));
        assert_eq!(s.load_ledger(&StubExecutor).unwrap().faucet_epoch_counters(), (0, 0));

        // Block 1 (epoch 0) mints 60; block 2 opens epoch 1 and mints 70 — over the budget
        // had the counter not reset on the ledger's boundary.
        let mut ledger = gs.ledger.clone();
        let b1 = make_block(&gs.block, &mut ledger, vec![mint_tx(7, [21; 8], 60 * rand, &key(1))], &key(1));
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(ledger.faucet_epoch_counters(), (0, 60 * rand));
        assert_eq!(s.faucet_epoch_counters().unwrap(), (0, 60 * rand), "committed with the state");
        let epoch1 = ledger.derive_next_set(1);
        let b2 = make_block(&b1, &mut ledger, vec![mint_tx(7, [22; 8], 70 * rand, &key(1))], &key(1));
        s.commit(std::slice::from_ref(&b2), &ledger, &[(1, epoch1)], &StubExecutor).unwrap();
        assert_eq!(ledger.faucet_epoch_counters(), (1, 70 * rand));
        assert_eq!(s.faucet_epoch_counters().unwrap(), (1, 70 * rand));

        // Restored, and the reloaded ledger (the gate re-set from genesis) hashes the same root.
        let loaded = s.load_ledger(&StubExecutor).unwrap();
        assert_eq!(loaded.faucet_epoch_counters(), (1, 70 * rand));
        let reloaded = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.staking(), gs.ledger.staking());
        assert_eq!(reloaded.state_root(), ledger.state_root());
        assert_eq!(reloaded, ledger);
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);

        // A stale pair is named by the audit, not folded into a generic snapshot mismatch.
        s.db.put_cf(s.cf(CF_META), META_FAUCET_EPOCH, bincode::serialize(&(1u64, 60 * rand)).unwrap()).unwrap();
        let check = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        let problem = check.problem.expect("a stale counter is a problem");
        assert!(problem.contains("faucet epoch counters"), "{problem}");
        assert_eq!(check.last_good, 2, "the blocks themselves are fine");
        // The repair rewrites them from the replay (`truncate_to` at the head).
        s.truncate_to(&gs, 2, &check.ledger).unwrap();
        assert_eq!(s.faucet_epoch_counters().unwrap(), (1, 70 * rand));
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);
        // A database written before the key existed reads as `(0, 0)`, like the supply.
        s.db.delete_cf(s.cf(CF_META), META_FAUCET_EPOCH).unwrap();
        assert_eq!(s.faucet_epoch_counters().unwrap(), (0, 0));
    }

    /// The perps engine-v2 fork across a restart: the fork entry is outside the store (the
    /// activation table, or the genesis section), so `reload_ledger` restores it from the genesis
    /// state as it does the hardening height; the fork's state (`Perps::v2`: the upgrade, the
    /// mirrored marks, the pending refunds) rides the stored perps row and reads back. A node
    /// restarted in the drain and after the upgrade comes back with the same ledger, and the
    /// audit replays the chain from genesis to the same roots. Below the fork height the row is
    /// byte-identical to a chain without the fork.
    #[test]
    fn the_engine_v2_fork_and_its_state_survive_a_restart_and_replay() {
        use randprotocol_core::ledger::perps;
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let fork = perps::EngineV2Fork {
            fork_height: 2,
            hc: perps::ENGINE_V2_HC,
            program_log_height: 14,
            heartbeat_move_bps: 62,
            heartbeat_min_heights: 10,
        };
        let plain = perps_genesis(7);
        let mut gs = perps_genesis(7);
        gs.ledger.set_perps_engine_v2(Some(fork));
        s.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();
        let mut unforked = plain.ledger.clone();
        let trader = key(9);
        let d1 = perp_deposit_tx(&ledger, &trader, 300, 5_000);
        let b1 = make_perps_block(&gs.block, &mut ledger, vec![d1.clone()], &key(1));
        let _ = make_perps_block(&plain.block, &mut unforked, vec![d1], &key(1));
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(ledger.state_root(), unforked.state_root(), "below the height the root is unchanged");
        assert_eq!(s.get_meta_raw(META_PERPS).unwrap(), Some(unforked.perps().unwrap().encode_persisted_head()), "and the row");

        // Block 2, the fork height: a withdrawal request is refused (the drain), and with none
        // pending the close fixes the upgrade for block 3.
        ledger.set_height(2);
        let w = perp_withdraw_tx(7, &trader, 1, 10, 1);
        assert!(matches!(ledger.validate(&w, &StubExecutor), Err(randprotocol_core::TxError::Perps(perps::PerpError::UpgradePending))));
        let b2 = make_perps_block(&b1, &mut ledger, vec![], &key(1));
        s.commit(std::slice::from_ref(&b2), &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(ledger.perps().unwrap().upgraded_height(), Some(3));
        let reloaded = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.perps_engine_v2(), Some(&fork), "the fork entry is restored");
        assert_eq!(reloaded.state_root(), ledger.state_root());
        assert_eq!(reloaded, ledger);

        // Block 3, the upgrade block: a refundable deposit, recorded after the Upgrade.
        let refundable = perp_refundable_tx(&ledger, &key(10), 400, 5_000, 77);
        let b3 = make_perps_block(&b2, &mut ledger, vec![refundable], &key(1));
        assert_eq!(b3.perp_words.as_ref().map(|(_, w)| w[0]), Some(6), "the Upgrade first");
        s.commit(std::slice::from_ref(&b3), &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(ledger.perps().unwrap().refunds().count(), 1);
        let reloaded = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded, ledger, "the refund and the upgrade read back");
        assert_eq!(reloaded.state_root(), ledger.state_root());
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None, "the audit replays across the fork");
        drop(dir);
    }

    /// The hardening fork (monorepo #94): the per-minter faucet counters are consensus state
    /// from the fork's height — in the root while they hold a row — so they are committed with
    /// the state, restored by `load_ledger`, audited by `verify_chain`'s replay and rewritten by
    /// the repair, like the epoch counters beside them. Before the height no row is written: the
    /// database, the ledger and the root are exactly what they are without the fork.
    #[test]
    fn the_per_minter_faucet_counters_are_persisted_restored_and_audited() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let rand = randprotocol_core::UNITS_PER_RAND;
        // The same chain twice: `plain` has no activation, `gs` activates the fork at block 2.
        let plain = staking_genesis(100 * rand);
        let mut gs = staking_genesis(100 * rand);
        gs.ledger.set_hardening_from(Some(2));
        s.init_genesis(&gs).unwrap();
        assert!(s.faucet_minted_by().unwrap().is_empty());
        assert!(s.get_meta_raw(META_FAUCET_MINTERS).unwrap().is_none(), "an empty map writes no row");

        // Block 1, below the height: the mint is counted per epoch only, and the root is the
        // one the chain without the fork computes.
        let mut ledger = gs.ledger.clone();
        let mut unforked = plain.ledger.clone();
        let b1 = make_block(&gs.block, &mut ledger, vec![mint_tx(7, [21; 8], 60 * rand, &key(1))], &key(1));
        let _ = make_block(&plain.block, &mut unforked, vec![mint_tx(7, [21; 8], 60 * rand, &key(1))], &key(1));
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        assert!(ledger.faucet_minted_by().is_empty());
        assert_eq!(ledger.state_root(), unforked.state_root(), "below the height the root is unchanged");
        assert!(s.get_meta_raw(META_FAUCET_MINTERS).unwrap().is_none());

        // Block 2, at the height (and the first of epoch 1): the minter's own row.
        let epoch1 = ledger.derive_next_set(1);
        let b2 = make_block(&b1, &mut ledger, vec![mint_tx(7, [22; 8], 70 * rand, &key(1))], &key(1));
        s.commit(std::slice::from_ref(&b2), &ledger, &[(1, epoch1)], &StubExecutor).unwrap();
        let want: BTreeMap<Address, u64> = [(key(1).address(), 70 * rand)].into_iter().collect();
        assert_eq!(ledger.faucet_minted_by(), &want);
        assert_eq!(s.faucet_minted_by().unwrap(), want, "committed with the state");

        // Restored, and the reloaded ledger (the height re-set from genesis) hashes the same root.
        assert_eq!(s.load_ledger(&StubExecutor).unwrap().faucet_minted_by(), &want);
        let reloaded = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.hardening_from(), Some(2));
        assert_eq!(reloaded.state_root(), ledger.state_root());
        assert_eq!(reloaded, ledger);
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);

        // A lost row is named by the audit and rewritten from the replay.
        s.db.delete_cf(s.cf(CF_META), META_FAUCET_MINTERS).unwrap();
        let check = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        let problem = check.problem.expect("a lost row is a problem");
        assert!(problem.contains("per-minter faucet counters"), "{problem}");
        s.truncate_to(&gs, 2, &check.ledger).unwrap();
        assert_eq!(s.faucet_minted_by().unwrap(), want);
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);
    }

    /// The second hardening fork (v0.8.11, monorepo #94): the stake ceilings an `AdmitStake` writes
    /// are consensus state — in the root while they hold a row — so they are committed with the
    /// state, restored by `load_ledger` and `reload_ledger` (which also restores the fork's height
    /// from genesis), audited by `verify_chain`'s replay and rewritten by the repair. Before the
    /// first vote no row is written.
    #[test]
    fn the_stake_ceilings_are_persisted_restored_and_audited() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let mut gs = admission_genesis(&[&key(1)]);
        gs.ledger.set_hardening2_from(Some(1));
        s.init_genesis(&gs).unwrap();
        assert!(s.stake_ceilings().unwrap().is_empty());
        assert!(s.get_meta_raw(META_STAKE_CEILINGS).unwrap().is_none(), "an empty map writes no row");

        // Block 1, at the height: the one validator (a quorum of its own set) votes itself a ceiling.
        let mut ledger = gs.ledger.clone();
        let ceiling = 5 * randprotocol_core::ledger::staking::MIN_STAKE;
        let message = randprotocol_core::types::actions::admit_stake_message(&ledger.signing_domain().genesis, &key(1).address(), ceiling);
        let vote = Transaction {
            chain_id: ledger.chain_id(),
            bundle: None,
            action: Action::AdmitStake {
                validator: key(1).address(),
                ceiling,
                signatures: vec![(key(1).public_key().clone(), key(1).sign(message.as_bytes()))],
            },
        };
        let b1 = make_block(&gs.block, &mut ledger, vec![vote], &key(1));
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let want: BTreeMap<Address, u64> = [(key(1).address(), ceiling)].into_iter().collect();
        assert_eq!(ledger.stake_ceilings(), &want);
        assert_eq!(s.stake_ceilings().unwrap(), want, "committed with the state");

        assert_eq!(s.load_ledger(&StubExecutor).unwrap().stake_ceilings(), &want);
        let reloaded = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.hardening2_from(), Some(1), "the height is restored from genesis");
        assert_eq!(reloaded.state_root(), ledger.state_root());
        assert_eq!(reloaded, ledger);
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);

        // A lost row is named by the audit and rewritten from the replay.
        s.db.delete_cf(s.cf(CF_META), META_STAKE_CEILINGS).unwrap();
        let check = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        let problem = check.problem.expect("a lost row is a problem");
        assert!(problem.contains("stake ceilings"), "{problem}");
        s.truncate_to(&gs, 1, &check.ledger).unwrap();
        assert_eq!(s.stake_ceilings().unwrap(), want);
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);
        s.truncate_to(&gs, 0, &gs.ledger).unwrap();
        assert!(s.get_meta_raw(META_STAKE_CEILINGS).unwrap().is_none());
    }

    /// The hardening fork above the height, by a fixed-seed random walk (monorepo #94): eighteen
    /// blocks of random mints by three minters over four-block epochs, committed one by one. After
    /// every block the stored per-minter counters are the ledger's, they sum to the epoch counter
    /// and none passes its share, and a ledger reloaded from the store compares equal and hashes
    /// the same root. Every third block the store is closed and reopened and the chain continues
    /// from what the disk holds — a crash in the middle of an epoch, and one on the block that
    /// reset the counters. The whole chain then replays clean.
    #[test]
    fn above_the_hardening_height_a_random_walk_of_mints_survives_every_commit_reload_and_reopen() {
        const EPOCH: u64 = 4;
        let rand = randprotocol_core::UNITS_PER_RAND;
        let keys = [key(1), key(2), key(3)];
        let refs: Vec<_> = keys.iter().collect();
        let mut g = genesis_file_of(7, &refs, vec![], EPOCH);
        g.staking = Some(randprotocol_core::genesis::StakingConfig { faucet_budget_per_epoch: 300 * rand, bond_activation_epochs: 1, ..Default::default() });
        let mut gs = g.build(&StubExecutor).unwrap();
        gs.ledger.set_hardening_from(Some(1));
        let share = 100 * rand;
        let dir = tempfile::tempdir().unwrap();
        let mut s = Storage::open(dir.path()).unwrap();
        s.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();
        let mut set = gs.validators.clone();
        let mut parent: Option<CommittedBlock> = None;
        // xorshift64, fixed seed: the same walk on every machine.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut tag = 100u32;
        let (mut resets, mut reopens, mut mints, mut probed) = (0u32, 0u32, 0u32, 0u32);
        for h in 1..=18u64 {
            // An epoch's first block: its set is derived from the ledger the block before left.
            let mut sets = Vec::new();
            if h % EPOCH == 0 {
                set = ledger.derive_next_set(h / EPOCH);
                sets.push((h / EPOCH, set.clone()));
            }
            let proposer = leader_among(&set, h, &refs);
            // Random mints, kept when they apply in order; an epoch's first block always has one,
            // so every epoch resets the counters.
            let mut scratch = ledger.clone();
            scratch.set_height(h);
            let mut txs = Vec::new();
            let wanted = next() % 4 + u64::from(h % EPOCH == 0);
            for _ in 0..wanted {
                tag += 1;
                let tx = mint_tx(7, [tag; 8], (1 + next() % 60) * rand, &keys[(next() % 3) as usize]);
                if scratch.apply_tx(&tx, &proposer.address(), &StubExecutor).is_ok() {
                    mints += 1;
                    txs.push(tx);
                }
            }
            let epoch_before = ledger.faucet_epoch_counters().0;
            let b = match &parent {
                None => make_block(&gs.block, &mut ledger, txs, proposer),
                Some(p) => make_block(p, &mut ledger, txs, proposer),
            };
            s.commit(std::slice::from_ref(&b), &ledger, &sets, &StubExecutor).unwrap();
            parent = Some(b);
            if ledger.faucet_epoch_counters().0 != epoch_before {
                resets += 1;
            }
            let by = ledger.faucet_minted_by().clone();
            assert_eq!(by.values().sum::<u64>(), ledger.faucet_epoch_counters().1, "block {h}: the rows sum to the epoch counter");
            assert!(by.values().all(|m| *m <= share), "block {h}: {by:?}");
            assert_eq!(s.faucet_minted_by().unwrap(), by, "block {h}: committed with the state");
            assert_eq!(s.get_meta_raw(META_FAUCET_MINTERS).unwrap().is_some(), !by.is_empty(), "block {h}");
            let reloaded = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
            assert_eq!(reloaded.faucet_minted_by(), &by, "block {h}");
            assert_eq!(reloaded.state_root(), ledger.state_root(), "block {h}");
            assert_eq!(reloaded, ledger, "block {h}");
            // What the counters are for: on the reloaded ledger, inside the same epoch, one unit
            // past a minter's share is still refused (by the share, or by the epoch budget where
            // that runs out first).
            if (h + 1) % EPOCH != 0 {
                let mut tip = reloaded.clone();
                tip.set_height(h + 1);
                for (i, k) in keys.iter().enumerate() {
                    let Some(minted) = by.get(&k.address()).copied() else { continue };
                    let probe = mint_tx(7, [9_000 + 10 * h as u32 + i as u32; 8], share - minted + 1, k);
                    let verdict = tip.validate(&probe, &StubExecutor);
                    assert!(
                        matches!(
                            verdict,
                            Err(randprotocol_core::TxError::FaucetMinterShareExhausted { .. } | randprotocol_core::TxError::FaucetBudgetExhausted { .. })
                        ),
                        "block {h}, minter {i}: {verdict:?}"
                    );
                    probed += 1;
                }
            }
            // The crash: the handle is dropped, the database reopened, and the chain goes on from
            // the ledger the disk gives back.
            if h % 3 == 0 {
                drop(s);
                s = Storage::open(dir.path()).unwrap();
                ledger = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
                assert_eq!(ledger.faucet_minted_by(), &by, "block {h}: after the reopen");
                assert_eq!(ledger.hardening_from(), Some(1));
                reopens += 1;
            }
        }
        assert_eq!((resets, reopens), (4, 6), "four epochs opened with a mint, six reopens (three of them mid-epoch, one on a reset block)");
        assert!(mints >= 12 && probed >= 6, "the walk minted {mints} times and probed {probed} shares");
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);
    }

    /// A genesis with one vesting entry for `holder`: 10 RAND from t = 0, no cliff, 2 ms linear
    /// — half vested at block 1 (`make_block` stamps each block with its height in ms).
    fn vesting_genesis(holder: &randprotocol_core::crypto::Keypair) -> GenesisState {
        use randprotocol_core::ledger::vesting::{Class, VestingConfig, VestingEntryConfig};
        let mut g = genesis_file_of(7, &[&key(1)], vec![], 2);
        g.vesting = Some(VestingConfig {
            entries: vec![VestingEntryConfig {
                id: [7; 32],
                class: Class::Investor,
                beneficiary: holder.public_key().clone(),
                revokers: Vec::new(),
                threshold: None,
                treasury: None,
                amount: 10 * randprotocol_core::UNITS_PER_RAND,
                start_ms: 0,
                cliff_ms: 0,
                linear_ms: 2,
                step_ms: None,
            }],
        });
        g.build(&StubExecutor).unwrap()
    }

    /// A `ClaimVested` of `amount` from entry `[7; 32]`, signed by `holder`.
    fn claim_vested_tx(ledger: &Ledger, holder: &randprotocol_core::crypto::Keypair, amount: u64, nonce: u64) -> Transaction {
        let to = randprotocol_core::notes::ShieldedAddress { pk: [5; 8], kem_ek: vec![5; randprotocol_core::notes::KEM_EK_BYTES] };
        let (time, r, envelope) = (ledger.height() as u32, [3; 8], env(4));
        let m = randprotocol_core::types::actions::claim_vested_message(
            &ledger.signing_domain().genesis,
            7,
            &[7; 32],
            amount,
            nonce,
            &to,
            time,
            &r,
            &envelope,
        );
        let signature = holder.sign(m.as_bytes());
        Transaction { chain_id: 7, bundle: None, action: Action::ClaimVested { entry: [7; 32], amount, nonce, to, time, r, envelope, signature } }
    }

    /// Genesis vesting: the register is consensus state, so it is committed beside the rest of
    /// the head's state, restored by `load_ledger` (and the reloaded ledger hashes the same
    /// `rand-state-6` root), named by `verify_chain` when stale and rewritten by the repair —
    /// and a node whose database and genesis file disagree about having one refuses to start.
    #[test]
    fn the_vesting_register_is_persisted_restored_and_audited() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let holder = key(40);
        let gs = vesting_genesis(&holder);
        s.init_genesis(&gs).unwrap();
        assert_eq!(s.vesting().unwrap().as_ref(), gs.ledger.vesting());

        let mut ledger = gs.ledger.clone();
        let amount = 5 * randprotocol_core::UNITS_PER_RAND;
        let claim = claim_vested_tx(&ledger, &holder, amount, 0);
        let b1 = make_block(&gs.block, &mut ledger, vec![claim], &key(1));
        assert_eq!(b1.deposits.len(), 1, "the claim note is a ledger deposit, like a withdraw's");
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let stored = s.vesting().unwrap().expect("committed with the state");
        assert_eq!((stored.entries[0].claimed, stored.entries[0].nonce), (amount, 1));
        assert!(ledger.audit().invariant_holds(), "{:?}", ledger.audit());

        let reloaded = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.vesting(), ledger.vesting());
        assert_eq!(reloaded.state_root(), ledger.state_root());
        assert_eq!(reloaded, ledger);
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);

        // A stale register (the genesis one: the claim lost) is named, and repaired from replay.
        s.db.put_cf(s.cf(CF_META), META_VESTING, serde_json::to_vec(gs.ledger.vesting().unwrap()).unwrap()).unwrap();
        let check = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        let problem = check.problem.expect("a stale register is a problem");
        assert!(problem.contains("vesting register"), "{problem}");
        assert_eq!(check.last_good, 1, "the block itself is fine");
        s.truncate_to(&gs, 1, &check.ledger).unwrap();
        assert_eq!(s.vesting().unwrap().as_ref(), ledger.vesting());
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);

        // A database without the register under a genesis with the section: refuse to start.
        s.db.delete_cf(s.cf(CF_META), META_VESTING).unwrap();
        let err = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap_err().to_string();
        assert!(err.contains("vesting"), "{err}");
    }

    /// Audit v6, STAKE-2: the admitted set is consensus state under `staking.admission_by_vote`
    /// — a registration is valid or not by it, and it is in the state root — so, like the bond
    /// queue, it is committed with the state, restored by `load_ledger`, audited by
    /// `verify_chain`'s replay and rewritten by the repair. A node that came back without it
    /// would refuse the admitted key's registration, which its peers apply.
    #[test]
    fn the_admitted_set_is_persisted_restored_and_audited() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let gs = admission_genesis(&[&key(1)]);
        s.init_genesis(&gs).unwrap();
        assert!(s.admitted().unwrap().is_empty());
        assert!(s.get_meta_raw(META_ADMITTED).unwrap().is_none(), "an empty set writes no row");

        // Block 1: the one validator (a quorum of its own set) admits a newcomer.
        let newcomer = key(9);
        let mut ledger = gs.ledger.clone();
        let vote = admit_tx(&ledger, &newcomer, &[&key(1)]);
        let b1 = make_block(&gs.block, &mut ledger, vec![vote], &key(1));
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let admitted: BTreeSet<Address> = [newcomer.address()].into_iter().collect();
        assert_eq!(ledger.admitted(), &admitted);
        assert_eq!(s.admitted().unwrap(), admitted, "committed with the state");

        // Restored, and the reloaded ledger hashes the same root.
        assert_eq!(s.load_ledger(&StubExecutor).unwrap().admitted(), &admitted);
        let reloaded = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.admitted(), &admitted);
        assert_eq!(reloaded.state_root(), ledger.state_root());
        assert_eq!(reloaded, ledger);
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);

        // A lost set is named by the audit, and the repair rewrites it from the replay.
        s.db.delete_cf(s.cf(CF_META), META_ADMITTED).unwrap();
        let check = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        let problem = check.problem.expect("a lost admitted set is a problem");
        assert!(problem.contains("admitted set"), "{problem}");
        assert_eq!(check.last_good, 1, "the block itself is fine");
        s.truncate_to(&gs, 1, &check.ledger).unwrap();
        assert_eq!(s.admitted().unwrap(), admitted);
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);

        // A truncation to genesis empties it again, and drops the row.
        s.truncate_to(&gs, 0, &gs.ledger).unwrap();
        assert!(s.get_meta_raw(META_ADMITTED).unwrap().is_none());
    }

    /// Audit v6, STAKE-1: the jail is consensus state under `staking.slashing` — the next set and
    /// every top-up are judged by it, and it is in the state root — so it is committed with the
    /// state, restored by `load_ledger`, audited by `verify_chain`'s replay and rewritten by the
    /// repair; the slash's `slashed` counter rides the supply blob and is audited the same way.
    #[test]
    fn the_jail_is_persisted_restored_and_audited() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let gs = slashing_genesis(&[&key(1), &key(2), &key(3), &key(4)]);
        s.init_genesis(&gs).unwrap();
        assert!(s.jailed().unwrap().is_empty());
        assert!(s.get_meta_raw(META_JAILED).unwrap().is_none(), "an empty jail writes no row");
        let mut ledger = gs.ledger.clone();
        let proposer = [key(1), key(2), key(3), key(4)].into_iter().find(|k| k.address() == gs.validators.leader(1)).unwrap();
        let offender = if proposer.address() == key(2).address() { key(3) } else { key(2) };
        let evidence = slash_tx(&ledger, &offender, 1, 1);
        let mut b1 = make_block(&gs.block, &mut ledger, vec![evidence], &proposer);
        // The fixture signs under domain 0; this chain signs under v1, and the replay checks it.
        b1.block = Block::sign(&gs.signing_domain(), b1.block.header.clone(), b1.block.transactions.clone(), &proposer);
        b1.qc.block_hash = b1.block.hash();
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let jailed = s.jailed().unwrap();
        assert_eq!(jailed.get(&offender.address()), Some(&5), "epoch 0 + 1 + 4");
        assert_eq!(s.supply().unwrap().slashed, randprotocol_core::ledger::staking::MIN_STAKE / 10);
        assert!(ledger.audit().invariant_holds(), "{:?}", ledger.audit());
        let reloaded = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.jailed(), ledger.jailed());
        assert_eq!(reloaded.state_root(), ledger.state_root());
        assert_eq!(reloaded, ledger);
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);
        // A lost jail is named by the audit and repaired from the replay.
        s.db.delete_cf(s.cf(CF_META), META_JAILED).unwrap();
        let check = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        let problem = check.problem.expect("a lost jail is a problem");
        assert!(problem.contains("jail"), "{problem}");
        s.truncate_to(&gs, 1, &check.ledger).unwrap();
        assert_eq!(s.jailed().unwrap(), jailed);
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);
    }

    /// RPL-2: program state is consensus state, so it is committed beside the rest of the head's
    /// state, restored by `load_ledger` (and the reloaded ledger hashes the same `rand-state-8`
    /// root), named by `verify_chain` when stale and rewritten by the repair; a node whose
    /// database and genesis file disagree about having it refuses to start, and the genesis
    /// file's `cell_fee` is what a restarted node runs on whatever the blob says.
    ///
    /// And the notes an invoke pays out are leaves the wire does not carry: a block holding an
    /// invoke with three payouts followed by another transaction indexes every note at the leaf
    /// the ledger gave it (`commit` returns `Corrupt` if the counts disagree).
    /// Issue #168: the reference-block ring is stored beside the anchors and comes back with
    /// them — at a restart (`reload_ledger`), in the replay audit, and after a truncation — so a
    /// restarted node builds the same segment for an `InvokeAt` as the node that admitted it.
    #[test]
    fn block_facts_are_persisted_restored_truncated_and_audited() {
        use randprotocol_core::ledger::program_state::{BlockFacts, ProgramStateError, Transition};
        let (_dir, s, gs, mut ledger, b1) = ref_block_chain(7);
        let fact = |h: u64| BlockFacts { height: h, timestamp_ms: REF_T0_MS + h * 4_000, basefee: 100, randomness: None };
        let rows = |s: &Storage| s.newest_block_facts(usize::MAX).unwrap();
        assert_eq!(rows(&s), vec![fact(1)], "block 1's facts, written with block 1; none for genesis");
        let b2 = ref_block_next(&s, &b1, &mut ledger, vec![]);
        let step = |k| Transition { reads: vec![rpl2_cell(k, 0)], writes: vec![rpl2_cell(k, 5)], ..rpl2_transition() };
        // Built while block 3 is next: it names block 2, and a second one names block 1.
        let tx = rpl2_invoke_at_tx(&ledger, 10, 2, step(1));
        let later = rpl2_invoke_at_tx(&ledger, 30, 1, step(2));
        let b3 = ref_block_next(&s, &b2, &mut ledger, vec![tx.clone()]);
        assert_eq!(b3.receipts.len(), 1, "an invoke-at leaves a call's receipt");
        assert_eq!(rows(&s), vec![fact(1), fact(2), fact(3)]);
        assert_eq!(ledger.block_facts().iter().copied().collect::<Vec<_>>(), rows(&s));

        // A restart: the plain load knows no genesis and holds no ring; the reload restores it.
        let bare = s.load_ledger(&StubExecutor).unwrap();
        assert!(bare.block_facts().is_empty() && bare.reference_block_window() == 0);
        let mut reloaded = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.reference_block_window(), REF_WINDOW);
        assert_eq!(reloaded, ledger);
        // `reload_ledger` leaves the position to its caller (`HotStuff::new` sets the head's).
        reloaded.set_height(3);
        assert_eq!(reloaded.validate(&later, &StubExecutor), Ok(()), "the transaction still validates after the restart");
        let (program, _) = rpl2_program();
        let record = ledger.program(&program).unwrap();
        assert_eq!(reloaded.invoke_segment(record, &later), ledger.invoke_segment(record, &later));
        // The replay audit rebuilds the ring from the blocks and finds the stored one equal.
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);

        // A stale row (block 2's time, a second off) is a snapshot that does not match the chain,
        // and the repair rewrites the rows from the replay.
        let stale = BlockFacts { timestamp_ms: fact(2).timestamp_ms + 1_000, ..fact(2) };
        s.db.put_cf(s.cf(CF_META), Storage::block_facts_key(2), bincode::serialize(&stale).unwrap()).unwrap();
        let check = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert!(check.problem.is_some(), "a ring that is not the chain's is a problem");
        assert_eq!(check.last_good, 3, "the blocks themselves are fine");
        s.truncate_to(&gs, 3, &check.ledger).unwrap();
        assert_eq!(rows(&s), vec![fact(1), fact(2), fact(3)]);
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);

        // A truncation to block 1 drops the rows above it: block 2 is no reference block there.
        let at_1 = {
            let mut l = gs.ledger.clone();
            l.apply_block(&b1.block, &StubExecutor).unwrap();
            l
        };
        s.truncate_to(&gs, 1, &at_1).unwrap();
        assert_eq!(rows(&s), vec![fact(1)]);
        let back = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
        assert_eq!(
            back.block_facts_at(2),
            Err(ProgramStateError::FutureReferenceBlock { ref_height: 2, newest: Some(1) }),
            "nothing above the new head is served"
        );
        assert_eq!(back.block_facts_at(1), Ok(&fact(1)));

        // More blocks than the window: the rows that left the ring are deleted at the commit.
        let (_dir, s, gs, mut ledger, mut parent) = ref_block_chain(7);
        for _ in 0..REF_WINDOW + 2 {
            parent = ref_block_next(&s, &parent, &mut ledger, vec![]);
        }
        let kept = rows(&s);
        assert_eq!(kept.len() as u64, REF_WINDOW);
        assert_eq!((kept[0].height, kept.last().unwrap().height), (4, REF_WINDOW + 3));
        assert_eq!(crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap(), ledger);
    }

    /// The randomness beacon is consensus state under the genesis `beacon` section: written with
    /// genesis, committed with the state after every block's reveal and after a `BeaconCommit`,
    /// restored at a restart (`reload_ledger`) so the node computes the same root and opens the
    /// same commitment, rebuilt and compared by the replay audit, named when stale and rewritten
    /// by the repair; a truncation rewrites it to the head it truncates to. The block facts carry
    /// each block's value, and a chain with the section whose database lost the row does not load.
    #[test]
    fn the_beacon_is_persisted_restored_truncated_and_audited() {
        use randprotocol_core::ledger::beacon::BeaconState;
        let (_dir, s, gs, mut ledger, seeds, b1) = beacon_chain(7);
        let genesis = gs.ledger.beacon().unwrap().clone();
        assert_eq!(genesis.commit_delay_blocks, BEACON_DELAY);
        assert_eq!(s.beacon().unwrap().as_ref(), ledger.beacon(), "committed with block 1");
        assert_ne!(ledger.beacon().unwrap().value, genesis.value, "block 1's reveal moved the value");
        let after_1 = ledger.beacon().unwrap().clone();
        // Block 2 carries a recommit by the validator; block 3 is plain.
        let fresh = randprotocol_core::ledger::beacon::SeedChain::new(7, key(1).address(), [0xee; 32], 16);
        let message = randprotocol_core::types::actions::beacon_commit_message(&gs.hash(), &fresh.commitment(), 1);
        let commit = Transaction {
            chain_id: 7,
            bundle: None,
            action: Action::BeaconCommit { validator: key(1).address(), commitment: fresh.commitment(), nonce: 1, signature: key(1).sign(message.as_bytes()) },
        };
        let b2 = beacon_next(&s, &b1, &mut ledger, &seeds, vec![commit]);
        let b3 = beacon_next(&s, &b2, &mut ledger, &seeds, vec![]);
        let entry = ledger.beacon().unwrap().entries[&key(1).address()].clone();
        assert_eq!((entry.nonce, entry.pending), (1, Some((2 + BEACON_DELAY, fresh.commitment()))));
        assert_eq!(s.beacon().unwrap().as_ref(), ledger.beacon());
        // Every block's facts carry the beacon's value after that block.
        let facts = s.newest_block_facts(usize::MAX).unwrap();
        assert_eq!(facts.len(), 3);
        assert_eq!(facts[0].randomness, Some(after_1.value));
        assert_eq!(facts[2].randomness, Some(ledger.beacon().unwrap().value));
        assert!(facts.windows(2).all(|w| w[0].randomness != w[1].randomness));

        // A restart: the plain load knows no genesis and holds no beacon; the reload restores it.
        assert!(s.load_ledger(&StubExecutor).unwrap().beacon().is_none());
        let reloaded = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.beacon(), ledger.beacon());
        assert_eq!(reloaded.state_root(), ledger.state_root());
        assert_eq!(reloaded, ledger);
        assert_eq!(reloaded.state_root(), b3.block.header.state_root);
        // The delay is the genesis file's, whatever the row says.
        let mut odd = ledger.beacon().unwrap().clone();
        odd.commit_delay_blocks = 999;
        s.db.put_cf(s.cf(CF_META), META_BEACON, bincode::serialize(&odd).unwrap()).unwrap();
        assert_eq!(crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap().beacon().unwrap().commit_delay_blocks, BEACON_DELAY);
        s.db.put_cf(s.cf(CF_META), META_BEACON, bincode::serialize(ledger.beacon().unwrap()).unwrap()).unwrap();
        // The replay audit rebuilds the state from the blocks and finds the stored one equal.
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);

        // A stale row is named by the audit and rewritten by the repair.
        let stale = BeaconState { value: [0x55; 32], ..ledger.beacon().unwrap().clone() };
        s.db.put_cf(s.cf(CF_META), META_BEACON, bincode::serialize(&stale).unwrap()).unwrap();
        let check = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        let problem = check.problem.clone().expect("a beacon that is not the chain's is a problem");
        assert!(problem.contains("beacon"), "{problem}");
        assert_eq!(check.last_good, 3, "the blocks themselves are fine");
        s.truncate_to(&gs, 3, &check.ledger).unwrap();
        assert_eq!(s.beacon().unwrap().as_ref(), ledger.beacon());
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);

        // A truncation to block 1 puts the state of block 1 back: the commit is gone.
        let at_1 = {
            let mut l = gs.ledger.clone();
            l.apply_block(&b1.block, &StubExecutor).unwrap();
            l
        };
        s.truncate_to(&gs, 1, &at_1).unwrap();
        assert_eq!(s.beacon().unwrap(), Some(after_1.clone()));
        let back = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
        assert_eq!(back.beacon(), Some(&after_1));
        assert_eq!(back.block_facts().back().unwrap().randomness, Some(after_1.value));
        // And the chain goes on from there, with the same reveal block 2 used.
        let mut again = at_1.clone();
        let b2_again = beacon_next(&s, &b1, &mut again, &seeds, vec![]);
        assert_eq!(b2_again.block.transactions[0], b2.block.transactions[0], "the reveal is determined by the commitment");

        // A lost row on a beacon chain: the database is not this chain's.
        s.db.delete_cf(s.cf(CF_META), META_BEACON).unwrap();
        let e = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap_err();
        assert!(format!("{e:#}").contains("beacon"), "{e:#}");
    }

    /// The other side: on a chain without the `beacon` section — chain 21 — no beacon row is
    /// ever written, by genesis, a commit or a truncation, the loaded ledger holds no beacon, and
    /// a row another build left there is not taken up.
    #[test]
    fn a_chain_without_the_beacon_stores_no_beacon_row() {
        for (_dir, s, gs, mut ledger, b1) in [rpl2_chain(7), ref_block_chain(7)] {
            assert!(gs.ledger.beacon().is_none());
            let meta_keys = |s: &Storage| -> Vec<Vec<u8>> {
                s.db.iterator_cf(s.cf(CF_META), IteratorMode::Start).map(|r| r.unwrap().0.to_vec()).collect()
            };
            assert!(s.get_meta_raw(META_BEACON).unwrap().is_none(), "none with genesis or block 1");
            let mut parent = b1;
            for _ in 0..2 {
                ledger.set_height(parent.block.height() + 1);
                ledger.close_block(parent.block.height() + 1, &key(1).address(), 0, 0, &StubExecutor);
                let b = make_block_unchecked(&parent, &ledger, vec![], &key(1));
                s.commit(std::slice::from_ref(&b), &ledger, &[], &StubExecutor).unwrap();
                parent = b;
            }
            assert!(ledger.beacon().is_none());
            assert!(ledger.block_facts().iter().all(|f| f.randomness.is_none()));
            s.truncate_to(&gs, 3, &ledger).unwrap();
            assert!(!meta_keys(&s).iter().any(|k| k == META_BEACON.as_bytes()), "no commit and no truncation wrote one");
            assert_eq!(s.beacon().unwrap(), None);
            let stray = randprotocol_core::ledger::beacon::BeaconState { commit_delay_blocks: 1, value: [1; 32], entries: Default::default() };
            s.db.put_cf(s.cf(CF_META), META_BEACON, bincode::serialize(&stray).unwrap()).unwrap();
            let reloaded = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
            assert!(reloaded.beacon().is_none());
            assert_eq!(reloaded, ledger);
            assert_eq!(reloaded.state_root(), ledger.state_root());
        }
    }

    /// Issue #168, the other side: on a chain without the window — chain 21 — no block-facts
    /// row is ever written, by a commit or a truncation, so the store's layout is what it was;
    /// and a row another build left there is not taken up.
    #[test]
    fn a_chain_without_the_window_stores_no_block_facts() {
        let (_dir, s, gs, mut ledger, b1) = rpl2_chain(7);
        let meta_keys = |s: &Storage| -> Vec<Vec<u8>> {
            s.db.iterator_cf(s.cf(CF_META), IteratorMode::Start).map(|r| r.unwrap().0.to_vec()).collect()
        };
        let before = meta_keys(&s);
        let mut parent = b1;
        for _ in 0..3 {
            ledger.set_height(parent.block.height() + 1);
            ledger.close_block(parent.block.height() + 1, &key(1).address(), 0, 0, &StubExecutor);
            let b = make_block_unchecked(&parent, &ledger, vec![], &key(1));
            s.commit(std::slice::from_ref(&b), &ledger, &[], &StubExecutor).unwrap();
            parent = b;
        }
        assert!(ledger.block_facts().is_empty());
        assert_eq!(meta_keys(&s), before, "three commits added no meta key");
        assert!(s.newest_block_facts(usize::MAX).unwrap().is_empty());
        s.truncate_to(&gs, 4, &ledger).unwrap();
        assert_eq!(meta_keys(&s), before, "nor did a truncation");
        let facts = randprotocol_core::ledger::program_state::BlockFacts { height: 2, timestamp_ms: 2, basefee: 0, randomness: None };
        s.db.put_cf(s.cf(CF_META), Storage::block_facts_key(2), bincode::serialize(&facts).unwrap()).unwrap();
        let reloaded = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
        assert!(reloaded.block_facts().is_empty() && reloaded.reference_block_window() == 0);
        assert_eq!(reloaded, ledger);
    }

    #[test]
    fn program_state_is_persisted_restored_and_audited() {
        use randprotocol_core::ledger::program_state::{payout_commitment, Inflow, ProgramState, Transition};
        let (_dir, s, gs, mut ledger, b1) = rpl2_chain(7);
        let (program, _) = rpl2_program();
        assert_eq!(s.program_state().unwrap().as_ref(), ledger.program_state(), "written with genesis and block 1");
        assert_eq!(s.program_state().unwrap().unwrap().cell_fee, CELL_FEE);

        // Deposit 1 000 RAND units and 500 of token 1, create cell 1, pay two RAND notes out of
        // the vault and mint 40 of the program's own token 2 — then a plain transfer behind it.
        let transition = Transition {
            reads: vec![rpl2_cell(1, 0)],
            writes: vec![rpl2_cell(1, 5)],
            inflow: Inflow::Deposit,
            pays: vec![rpl2_payout(0, 300, 1), rpl2_payout(0, 200, 2)],
            mints: vec![rpl2_payout(2, 40, 3)],
        };
        let invoke = rpl2_invoke_tx(&ledger, 10, RPL2_FEE, (1_000, 1, 500), transition.clone());
        let transfer = v3_tx(&ledger, 20, bundle_fee(), Action::None);
        assert_eq!(derived_note_count(&invoke), 3, "one leaf per payout");
        let first = ledger.next_index();
        let mut probe = ledger.clone();
        let mut b2 = make_block(&b1, &mut ledger, vec![invoke.clone(), transfer.clone()], &key(1));
        assert!(b2.deposits.is_empty(), "a payout note is not a ledger `Deposit`: storage rebuilds it from the transaction");
        b2.receipts = probe.apply_block(&b2.block, &StubExecutor).unwrap();
        assert_eq!(b2.receipts.len(), 1, "an invoke leaves a call's receipt");
        s.commit(std::slice::from_ref(&b2), &ledger, &[], &StubExecutor).unwrap();

        // Every leaf of the block, in the ledger's order: the invoke's four slots, its three
        // payouts (pays, then mints) with the payouts' own envelopes, then the transfer's four.
        let time = invoke.bundle.as_ref().unwrap().time;
        let mut want: Vec<(Word8, Envelope)> = Vec::new();
        let ib = invoke.bundle.as_ref().unwrap();
        want.extend(ib.commitments.iter().copied().zip(ib.envelopes.iter().cloned()));
        want.extend(transition.payouts().map(|p| (payout_commitment(p, time, &StubExecutor), p.envelope.clone())));
        let tb = transfer.bundle.as_ref().unwrap();
        want.extend(tb.commitments.iter().copied().zip(tb.envelopes.iter().cloned()));
        let rows = s.notes_in_heights(2, 2, usize::MAX).unwrap();
        assert_eq!(rows.len(), 11);
        for (k, ((index, row), (cm, envelope))) in rows.iter().zip(&want).enumerate() {
            assert_eq!(*index, first + k as u64, "leaf {k}");
            assert_eq!((&row.cm, &row.envelope), (cm, envelope), "leaf {k}");
            assert!(ledger.has_commitment(cm));
        }
        assert_eq!(ledger.next_index(), first + 11);

        let stored = s.program_state().unwrap().expect("committed with the state");
        assert_eq!(stored.cell(&program, &rpl2_cell(1, 0).key), rpl2_cell(1, 5).value);
        assert_eq!(stored.vault_of(&program), vec![(0, 500), (1, 500)]);
        assert_eq!((stored.rand_in, stored.rand_out), (1_000, 500));
        assert_eq!(s.tokens().unwrap().unwrap().get(2).unwrap().total_supply, 40);
        assert!(ledger.audit().invariant_holds(), "{:?}", ledger.audit());

        let reloaded = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.program_state(), ledger.program_state());
        assert_eq!(reloaded.state_root(), ledger.state_root());
        assert_eq!(reloaded, ledger);
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);

        // A stale blob (the genesis one: the invoke lost) is named, and repaired from replay.
        let put = |p: &ProgramState| s.db.put_cf(s.cf(CF_META), META_PROGRAM_STATE, bincode::serialize(p).unwrap()).unwrap();
        put(gs.ledger.program_state().unwrap());
        let check = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        let problem = check.problem.expect("a stale program state is a problem");
        assert!(problem.contains("program state"), "{problem}");
        assert_eq!(check.last_good, 2, "the blocks themselves are fine");
        s.truncate_to(&gs, 2, &check.ledger).unwrap();
        assert_eq!(s.program_state().unwrap().as_ref(), ledger.program_state());
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);

        // A blob whose `cell_fee` is not the genesis file's: the file wins on reload (the fee is
        // a genesis parameter, outside the state root), and the audit names the blob.
        let mut cheap = ledger.program_state().unwrap().clone();
        cheap.cell_fee = 1;
        put(&cheap);
        let reloaded = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.program_state().unwrap().cell_fee, CELL_FEE, "the genesis file's fee");
        assert_eq!(reloaded, ledger);
        let check = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert!(check.problem.expect("a wrong fee is a wrong blob").contains("program state"));
        s.truncate_to(&gs, 2, &check.ledger).unwrap();
        assert_eq!(s.program_state().unwrap().unwrap().cell_fee, CELL_FEE);

        // A database without the blob under a genesis with the section: refuse to start. And the
        // other way round.
        s.db.delete_cf(s.cf(CF_META), META_PROGRAM_STATE).unwrap();
        let err = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap_err().to_string();
        assert!(err.contains("has a program_state section but the database holds no program state"), "{err}");
        put(ledger.program_state().unwrap());
        let mut without = rpl2_genesis_file(7);
        without.program_state = None;
        let err = crate::node::reload_ledger(&s, &without.build(&StubExecutor).unwrap(), &StubExecutor).unwrap_err().to_string();
        assert!(err.contains("has no program_state section but the database holds program state"), "{err}");

        // A chain without the section never gains the key.
        let (_d2, plain, plain_gs) = genesis_with_two_notes();
        plain.init_genesis(&plain_gs).unwrap();
        assert_eq!(plain.program_state().unwrap(), None);
        assert!(plain.get_meta_raw(META_PROGRAM_STATE).unwrap().is_none());
    }

    /// RPL-3: the perps state is consensus state like RPL-2's, so it is committed beside the
    /// rest of the head's state, restored by `load_ledger`, named by `verify_chain` when stale and
    /// rewritten by the repair; a node whose database and genesis file disagree about having it
    /// refuses to start. Each block's perp input words are stored in the same batch as the block
    /// (`perp_inputs`, keyed by height), their digest the one the ledger recorded; a committed
    /// state proof prunes every row at or under its height; `truncate_to` drops the rows above
    /// its height; and the repair puts back what the replay can re-derive — the words of every
    /// height no proof covers — so a truncation below a proof leaves no prover without its input.
    /// I-2: the perps row a v0.8.x node wrote (no trailer: the counters at 0) reads back equal to
    /// the replayed state on a chain without `bound_payouts` — the comparison the first start on
    /// a new build makes (`verify_chain`) — and this build's row keeps the counters.
    #[test]
    fn a_v080_perps_row_compares_equal_to_the_replay_after_a_roll() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let gs = perps_genesis(7);
        s.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();
        let deposit = perp_deposit_tx(&ledger, &key(50), 300, 5_000_000);
        let b1 = make_perps_block(&gs.block, &mut ledger, vec![deposit], &key(1));
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let replayed = ledger.perps().unwrap();
        assert_eq!(replayed.collateral_in, 5_000_000);
        assert_eq!(s.perps().unwrap().unwrap().collateral_in, 5_000_000, "this build's row keeps them");
        let mut as_v080 = replayed.clone();
        as_v080.collateral_in = 0;
        as_v080.collateral_out = 0;
        s.db.put_cf(s.cf(CF_META), META_PERPS, as_v080.encode_persisted()).unwrap();
        let stored = s.perps().unwrap().unwrap();
        assert_eq!(stored.collateral_in, 0);
        assert!(&stored == replayed, "no CORRUPT CHAIN: the counters are not consensus here");
    }

    /// PERP-101: on a `sparse_windows` chain a block without perp inputs records no digest and
    /// carries no words, and storage commits it without a row; a block that did record one must
    /// still carry its words. The ledger reloads as stored.
    #[test]
    fn a_sparse_chains_input_less_blocks_store_no_words() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let mut file = perps_genesis_file(7);
        let c = file.perps.as_mut().unwrap();
        c.sparse_windows = true;
        c.max_window_heights = 16;
        let gs = file.build(&StubExecutor).unwrap();
        s.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();
        let deposit = perp_deposit_tx(&ledger, &key(50), 300, 5_000_000);
        let b1 = make_perps_block(&gs.block, &mut ledger, vec![deposit], &key(1));
        assert!(b1.perp_words.is_some());
        let b2 = make_perps_block(&b1, &mut ledger, vec![], &key(1));
        assert_eq!(b2.perp_words, None, "an input-less block leaves no words");
        s.commit(&[b1.clone(), b2.clone()], &ledger, &[], &StubExecutor).unwrap();
        assert!(s.perp_inputs(1).unwrap().is_some());
        assert_eq!(s.perp_inputs(2).unwrap(), None);
        assert_eq!(s.perps().unwrap().unwrap().pending_heights(), vec![1]);
        // A recorded block without its words is still torn.
        let mut probe = ledger.clone();
        let deposit = perp_deposit_tx(&probe, &key(51), 400, 5_000_000);
        let mut torn = make_perps_block(&b2, &mut probe, vec![deposit], &key(1));
        torn.perp_words = None;
        assert!(s.commit(std::slice::from_ref(&torn), &probe, &[], &StubExecutor).is_err());
        let reloaded = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.perps(), ledger.perps());
    }

    #[test]
    fn perp_readers_take_only_what_they_ask_for() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let gs = perps_genesis(7);
        s.init_genesis(&gs).unwrap();
        let (mut ledger, mut parent) = (gs.ledger.clone(), gs.block.clone());
        for _ in 0..5 {
            let cb = make_perps_block(&parent, &mut ledger, vec![], &key(1));
            s.commit(std::slice::from_ref(&cb), &ledger, &[], &StubExecutor).unwrap();
            parent = cb.block.clone();
        }
        assert_eq!(s.perp_pending_heights(3).unwrap(), (vec![1, 2, 3], true));
        assert_eq!(s.perp_pending_heights(5).unwrap(), (vec![1, 2, 3, 4, 5], false));
        assert_eq!(s.perp_pending_heights(9).unwrap(), (vec![1, 2, 3, 4, 5], false));
        assert_eq!(s.perp_digest(4).unwrap(), ledger.perps().unwrap().digest(4));
        assert_eq!(s.perp_digest(6).unwrap(), None);
        assert!(s.perps_head().unwrap().unwrap().digest_log().is_empty(), "the head row carries no digests");
    }

    #[test]
    fn perp_digests_are_rows_and_a_commit_writes_only_what_is_new() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let gs = perps_genesis(7);
        s.init_genesis(&gs).unwrap();
        let (mut ledger, mut parent) = (gs.ledger.clone(), gs.block.clone());
        let mut heads = Vec::new();
        for _ in 0..20 {
            let cb = make_perps_block(&parent, &mut ledger, vec![], &key(1));
            s.commit(std::slice::from_ref(&cb), &ledger, &[], &StubExecutor).unwrap();
            parent = cb.block.clone();
            heads.push(s.get_meta_raw(META_PERPS).unwrap().unwrap().len());
        }
        assert_eq!(heads.iter().min(), heads.iter().max(), "the head row does not grow with the log: {heads:?}");
        let perps = ledger.perps().unwrap();
        assert_eq!(perps.pending_digests(), 20);
        assert_eq!(s.perp_digest_rows().unwrap().len(), 20);
        assert_eq!(s.perps().unwrap().as_ref(), Some(perps));
        assert_eq!(s.perps().unwrap().unwrap().root(), perps.root());
    }

    /// A store a pre-v0.8.4 node wrote holds the digests inline. It must read as the same state,
    /// and the next commit must move them to rows in one batch.
    #[test]
    fn inline_perp_digests_from_before_the_rows_are_read_then_moved() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let gs = perps_genesis(7);
        s.init_genesis(&gs).unwrap();
        let (mut ledger, mut parent) = (gs.ledger.clone(), gs.block.clone());
        for _ in 0..5 {
            let cb = make_perps_block(&parent, &mut ledger, vec![], &key(1));
            s.commit(std::slice::from_ref(&cb), &ledger, &[], &StubExecutor).unwrap();
            parent = cb.block.clone();
        }
        // The old layout: everything inline, no rows.
        let mut old = WriteBatch::default();
        s.stage_delete_perp_digests(&mut old, 0, u64::MAX).unwrap();
        old.put_cf(s.cf(CF_META), META_PERPS, ledger.perps().unwrap().encode_persisted());
        s.db.write_opt(old, &sync_opts()).unwrap();
        assert!(s.perp_digest_rows().unwrap().is_empty());
        assert_eq!(s.perps().unwrap().as_ref(), ledger.perps(), "inline digests read as before");

        let cb = make_perps_block(&parent, &mut ledger, vec![], &key(1));
        s.commit(std::slice::from_ref(&cb), &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(s.perp_digest_rows().unwrap().len(), 6, "moved, with the new block's");
        let head = s.get_meta_raw(META_PERPS).unwrap().unwrap();
        assert!(randprotocol_core::ledger::perps::Perps::decode_persisted(&head).unwrap().digest_log().is_empty());
        assert_eq!(s.perps().unwrap().as_ref(), ledger.perps());
    }

    #[test]
    fn perps_are_persisted_restored_and_truncated() {
        use randprotocol_core::ledger::perps::{self, PerpPayout};
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let gs = perps_genesis(7);
        s.init_genesis(&gs).unwrap();
        assert_eq!(s.perps().unwrap().as_ref(), gs.ledger.perps(), "written with genesis");
        assert!(s.perps().unwrap().is_some());

        // Block 1: a deposit and an oracle price. Blocks 2 and 3, committed together: a
        // withdrawal request, then nothing (a block closes its inputs whatever it holds).
        let trader = key(50);
        let mut ledger = gs.ledger.clone();
        let deposit = perp_deposit_tx(&ledger, &trader, 300, 5_000_000);
        let oracle = perp_oracle_tx(7, &key(1), 1_000_000, 1);
        let b1 = make_perps_block(&gs.block, &mut ledger, vec![deposit, oracle], &key(1));
        let (h1, w1) = b1.perp_words.clone().expect("a perps block carries its words");
        assert_eq!(h1, 1);
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(s.perp_inputs(1).unwrap().as_ref(), Some(&w1));
        assert_eq!(
            perps::perp_digest(&StubExecutor, perps::domain::BLOCK, &w1),
            ledger.perps().unwrap().digest(1).unwrap()
        );
        assert_eq!(s.perps().unwrap().as_ref(), ledger.perps());

        let withdraw = perp_withdraw_tx(7, &trader, 1, 1_500_000, 1);
        let request = word8_from_bytes(withdraw.hash().as_bytes()).unwrap();
        let b2 = make_perps_block(&b1, &mut ledger, vec![withdraw], &key(1));
        let at2 = ledger.clone();
        let b3 = make_perps_block(&b2, &mut ledger, vec![], &key(1));
        let (w2, w3) = (b2.perp_words.clone().unwrap().1, b3.perp_words.clone().unwrap().1);
        s.commit(&[b2.clone(), b3.clone()], &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(s.perp_inputs(2).unwrap().as_ref(), Some(&w2));
        assert_eq!(s.perp_inputs(3).unwrap().as_ref(), Some(&w3));
        assert_eq!(s.perp_inputs(4).unwrap(), None);
        assert!(s.perps().unwrap().unwrap().withdrawal(&request).is_some());

        // A block of a perps chain without its words, or with another height's, is refused.
        let mut probe = ledger.clone();
        let mut torn = make_perps_block(&b3, &mut probe, vec![], &key(1));
        torn.perp_words = None;
        assert!(s.commit(std::slice::from_ref(&torn), &probe, &[], &StubExecutor).is_err());
        torn.perp_words = Some((3, w3.clone()));
        assert!(s.commit(std::slice::from_ref(&torn), &probe, &[], &StubExecutor).is_err());

        // Block 4: a state proof of 0..=3 that pays the request in full. Its rows at or under 3
        // go; block 4's own stays, the one height a next proof covers.
        let proof = perp_state_proof_tx(&ledger, 3, [77; 8], vec![PerpPayout { request, amount: 1_500_000 }], 10);
        let first = ledger.next_index();
        let b4 = make_perps_block(&b3, &mut ledger, vec![proof], &key(1));
        assert_eq!(b4.deposits.len(), 1, "the payout note is a ledger deposit");
        let w4 = b4.perp_words.clone().unwrap().1;
        s.commit(std::slice::from_ref(&b4), &ledger, &[], &StubExecutor).unwrap();
        let stored = s.perps().unwrap().unwrap();
        assert_eq!((stored.proved_height, stored.proved_root, stored.pending_heights()), (3, [77; 8], vec![4]));
        assert_eq!(stored.withdrawal(&request), None, "paid");
        for h in 1..=3 {
            assert_eq!(s.perp_inputs(h).unwrap(), None, "height {h} is proved: pruned");
        }
        assert_eq!(s.perp_inputs(4).unwrap().as_ref(), Some(&w4));
        let rows = s.notes_in_heights(4, 4, usize::MAX).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].0, rows[0].1.cm), (first, b4.deposits[0].cm));

        let reloaded = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.perps(), ledger.perps());
        assert_eq!(reloaded.state_root(), ledger.state_root());
        assert_eq!(reloaded, ledger);
        assert!(reloaded.audit().invariant_holds(), "{:?}", reloaded.audit());
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);

        // A lost row of a height no proof covers is named, and the repair puts it back.
        s.db.delete_cf(s.cf(CF_PERP_INPUTS), height_key(4)).unwrap();
        let check = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert!(check.problem.expect("a lost input row is a problem").contains("perp input"));
        assert_eq!(crate::node::check_and_repair_chain(&s, &gs, VerifyMode::Quick, &StubExecutor).unwrap(), 4);
        assert_eq!(s.perp_inputs(4).unwrap().as_ref(), Some(&w4));

        // A stale blob (the genesis one) is named, and repaired from replay.
        let put = |p: &perps::Perps| s.db.put_cf(s.cf(CF_META), META_PERPS, p.encode_persisted()).unwrap();
        put(gs.ledger.perps().unwrap());
        let check = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert!(check.problem.as_deref().unwrap().contains("perps"), "{:?}", check.problem);
        assert_eq!(check.last_good, 4, "the blocks themselves are fine");
        s.truncate_to(&gs, 4, &check.ledger).unwrap();
        assert_eq!(s.perps().unwrap().as_ref(), ledger.perps());
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);

        // Truncating to 2 rewinds the section and drops the rows above 2. Rows 1 and 2 went with
        // the proof, so the store now lacks words the replay has: named, and the repair (which
        // truncates to the same height) restores them.
        s.truncate_to(&gs, 2, &at2).unwrap();
        assert_eq!(s.perps().unwrap().as_ref(), at2.perps());
        assert_eq!(s.perp_inputs(3).unwrap(), None);
        assert_eq!(s.perp_inputs(4).unwrap(), None);
        let check = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert!(check.problem.expect("the proved rows are gone").contains("perp input"));
        assert_eq!(crate::node::check_and_repair_chain(&s, &gs, VerifyMode::Quick, &StubExecutor).unwrap(), 2);
        assert_eq!(s.perp_inputs(1).unwrap().as_ref(), Some(&w1));
        assert_eq!(s.perp_inputs(2).unwrap().as_ref(), Some(&w2));
        assert_eq!(s.perps().unwrap().as_ref(), at2.perps());
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);

        // `prune_perp_inputs` on its own: every row at or under the height goes.
        s.prune_perp_inputs(1).unwrap();
        assert_eq!((s.perp_inputs(1).unwrap(), s.perp_inputs(2).unwrap().as_ref()), (None, Some(&w2)));
        s.put_perp_inputs(1, &w1).unwrap();
        assert_eq!(s.perp_inputs(1).unwrap().as_ref(), Some(&w1));

        // A database without the blob under a genesis with the section: refuse to start. And the
        // other way round.
        s.db.delete_cf(s.cf(CF_META), META_PERPS).unwrap();
        let err = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap_err().to_string();
        assert!(err.contains("has a perps section but the database holds no perps state"), "{err}");
        put(at2.perps().unwrap());
        let mut without = perps_genesis_file(7);
        without.perps = None;
        let err = crate::node::reload_ledger(&s, &without.build(&StubExecutor).unwrap(), &StubExecutor)
            .unwrap_err()
            .to_string();
        assert!(err.contains("has no perps section but the database holds perps state"), "{err}");

        // A chain without the section never gains the key or a row.
        let (_d2, plain, plain_gs) = genesis_with_two_notes();
        plain.init_genesis(&plain_gs).unwrap();
        assert_eq!(plain.perps().unwrap(), None);
        assert!(plain.get_meta_raw(META_PERPS).unwrap().is_none());
        assert_eq!(plain.db.iterator_cf(plain.cf(CF_PERP_INPUTS), IteratorMode::Start).count(), 0);
    }

    /// Task 5 review: `perp_inputs` is created on every database at first open, so a build from
    /// before RPL-3 (v0.7.1 lists seventeen families) can no longer open one this build has
    /// opened. `drop_perp_inputs` drops the empty family so it can; a rerun finds nothing; a later
    /// open re-creates it. A perps chain's database, or one with rows, is refused untouched.
    #[test]
    fn dropping_perp_inputs_lets_the_pre_rpl3_build_open_and_refuses_a_perps_chain() {
        let pre_rpl3: Vec<&str> = ALL_CFS.iter().copied().filter(|c| *c != CF_PERP_INPUTS && *c != CF_MULTISIG_ACCOUNTS).collect();
        assert_eq!(pre_rpl3.len(), 17);
        let open_as_pre_rpl3 = |dir: &Path| {
            let cfs = pre_rpl3.iter().map(|n| ColumnFamilyDescriptor::new(*n, Options::default()));
            DB::open_cf_descriptors(&Options::default(), dir.join("db"), cfs)
        };
        let dir = tempfile::tempdir().unwrap();
        {
            let st = Storage::open(dir.path()).unwrap();
            st.init_genesis(&genesis_with_two_notes_state()).unwrap();
        }
        assert!(open_as_pre_rpl3(dir.path()).is_err(), "nineteen families on disk, seventeen listed");
        assert!(Storage::drop_perp_inputs(dir.path()).unwrap(), "dropped");
        // This build's MSA-4 family is the other one an older build lacks: its own rollback.
        assert!(open_as_pre_rpl3(dir.path()).is_err(), "multisig_accounts is still there");
        assert!(Storage::restore_multisig_blob(dir.path()).unwrap().family);
        drop(open_as_pre_rpl3(dir.path()).expect("the pre-RPL-3 build opens it again"));
        assert!(!Storage::drop_perp_inputs(dir.path()).unwrap(), "a rerun finds nothing to drop");
        let st = Storage::open(dir.path()).unwrap();
        assert_eq!(st.perp_inputs(1).unwrap(), None, "a later open re-creates the family, empty");
        drop(st);

        // A perps chain: refused, and the family stays.
        let perps_dir = tempfile::tempdir().unwrap();
        {
            let st = Storage::open(perps_dir.path()).unwrap();
            st.init_genesis(&perps_genesis(7)).unwrap();
        }
        let err = Storage::drop_perp_inputs(perps_dir.path()).unwrap_err().to_string();
        assert!(err.contains("perps chain"), "{err}");
        assert!(open_as_pre_rpl3(perps_dir.path()).is_err(), "untouched");
        // Rows without the blob (a damaged store): refused too.
        {
            let st = Storage::open(perps_dir.path()).unwrap();
            st.db.delete_cf(st.cf(CF_META), META_PERPS).unwrap();
            st.put_perp_inputs(3, &[1, 2, 3]).unwrap();
        }
        let err = Storage::drop_perp_inputs(perps_dir.path()).unwrap_err().to_string();
        assert!(err.contains("holds rows"), "{err}");
        assert!(Storage::drop_perp_inputs(&perps_dir.path().join("nowhere")).is_err(), "no database");
    }

    /// Audit v10, MSA-4's rollback: `restore_multisig_blob` turns a migrated store back into the
    /// v0.8.0 layout — the eighteen families v0.8.0 lists open it, and its one blob decodes to
    /// the same register (accounts, fee, totals) — a rerun finds nothing, and this build's next
    /// open splits it into rows again with the same register. A capped register is refused.
    #[test]
    fn restore_multisig_blob_round_trips_to_the_v080_layout_and_back() {
        let v080: Vec<&str> = ALL_CFS.iter().copied().filter(|c| *c != CF_MULTISIG_ACCOUNTS).collect();
        assert_eq!(v080.len(), 18);
        let open_as_v080 = |dir: &Path| {
            let cfs = v080.iter().map(|n| ColumnFamilyDescriptor::new(*n, Options::default()));
            DB::open_cf_descriptors(&Options::default(), dir.join("db"), cfs)
        };
        let dir = tempfile::tempdir().unwrap();
        let gs = multisig_genesis(7);
        let reg = gs.ledger.multisig().unwrap().clone();
        {
            let st = Storage::open(dir.path()).unwrap();
            st.init_genesis(&gs).unwrap();
            assert!(st.get_meta_raw(META_MULTISIG).unwrap().is_none(), "this build's layout: rows");
        }
        assert!(open_as_v080(dir.path()).is_err(), "nineteen families on disk, eighteen listed");
        let r = Storage::restore_multisig_blob(dir.path()).unwrap();
        assert_eq!(r, RestoredMultisigBlob { accounts: Some(reg.len()), family: true });
        {
            let db = open_as_v080(dir.path()).expect("v0.8.0 opens it again");
            let meta = db.cf_handle(CF_META).unwrap();
            assert!(db.get_cf(meta, META_MULTISIG_TOTALS).unwrap().is_none(), "no totals row left");
            let legacy: LegacyMultisigRegister = bincode::deserialize(&db.get_cf(meta, META_MULTISIG).unwrap().expect("the blob")).unwrap();
            let back = randprotocol_core::ledger::multisig::MultisigRegister::assemble(
                randprotocol_core::ledger::multisig::RegisterTotals {
                    create_fee: legacy.create_fee,
                    max_accounts: None,
                    issued: legacy.issued,
                    rand_in: legacy.rand_in,
                    rand_out: legacy.rand_out,
                    base_out: legacy.base_out,
                    accounts: legacy.accounts.len() as u64,
                },
                legacy.accounts,
            )
            .unwrap();
            assert_eq!(back, reg, "the blob is the register v0.8.0 wrote");
        }
        assert_eq!(Storage::restore_multisig_blob(dir.path()).unwrap(), RestoredMultisigBlob { accounts: None, family: false }, "a rerun finds nothing");
        let st = Storage::open(dir.path()).unwrap();
        assert_eq!(st.multisig().unwrap().as_ref(), Some(&reg), "this build splits it again");
        assert!(st.get_meta_raw(META_MULTISIG).unwrap().is_none());
        drop(st);

        // A capped register (a chain v0.8.0 cannot follow): refused, untouched.
        let capped_dir = tempfile::tempdir().unwrap();
        {
            let mut file = multisig_genesis_file(7);
            file.multisig.as_mut().unwrap().max_accounts = Some(5);
            let st = Storage::open(capped_dir.path()).unwrap();
            st.init_genesis(&file.build(&StubExecutor).unwrap()).unwrap();
        }
        let err = Storage::restore_multisig_blob(capped_dir.path()).unwrap_err().to_string();
        assert!(err.contains("max_accounts"), "{err}");
        assert!(open_as_v080(capped_dir.path()).is_err(), "untouched");
        assert!(Storage::restore_multisig_blob(&capped_dir.path().join("nowhere")).is_err(), "no database");
    }

    /// Task 5 review: a state proof committed in the same batch as blocks it covers (a sync
    /// batch, or HotStuff committing several blocks after a view change) leaves no row for them —
    /// the prune scans the stored family, which does not see the batch's own puts, so the covered
    /// blocks are given no row at all. Rows of earlier commits go by the scan; the proof's own
    /// block keeps its row; and the replay agrees.
    #[test]
    fn a_proof_committed_with_the_blocks_it_covers_leaves_no_row_for_them() {
        use randprotocol_core::ledger::perps::PerpPayout;
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let gs = perps_genesis(7);
        s.init_genesis(&gs).unwrap();
        let trader = key(50);
        let mut ledger = gs.ledger.clone();
        let deposit = perp_deposit_tx(&ledger, &trader, 300, 5_000_000);
        let b1 = make_perps_block(&gs.block, &mut ledger, vec![deposit], &key(1));
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        assert!(s.perp_inputs(1).unwrap().is_some());

        let withdraw = perp_withdraw_tx(7, &trader, 1, 1_000_000, 1);
        let request = word8_from_bytes(withdraw.hash().as_bytes()).unwrap();
        let b2 = make_perps_block(&b1, &mut ledger, vec![withdraw], &key(1));
        let b3 = make_perps_block(&b2, &mut ledger, vec![], &key(1));
        let proof = perp_state_proof_tx(&ledger, 3, [77; 8], vec![PerpPayout { request, amount: 1_000_000 }], 0);
        let b4 = make_perps_block(&b3, &mut ledger, vec![proof], &key(1));
        let w4 = b4.perp_words.clone().unwrap().1;
        s.commit(&[b2, b3, b4], &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(s.perps().unwrap().unwrap().proved_height, 3);
        for h in 1..=3 {
            assert_eq!(s.perp_inputs(h).unwrap(), None, "height {h} is proved: no row");
        }
        assert_eq!(s.perp_inputs(4).unwrap().as_ref(), Some(&w4));
        assert_eq!(s.db.iterator_cf(s.cf(CF_PERP_INPUTS), IteratorMode::Start).count(), 1);
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);
    }

    /// Multisig accounts: the register is consensus state (`rand-state-multisig-1` in the state
    /// root), so it is written with genesis and every block at the three state-write sites,
    /// restored by `load_ledger`, named by `verify_chain` when stale and rewritten by the repair;
    /// a node whose database and genesis file disagree about having it refuses to start, and the
    /// genesis file's `create_fee` is what a restarted node runs on whatever the blob says.
    ///
    /// And a pay's notes are leaves the wire does not carry: storage rebuilds them from the
    /// transaction (stamped with the action's own `time`) and indexes each at the leaf the
    /// ledger gave it, with the payout's own envelope (`commit` is `Corrupt` if the counts
    /// disagree).
    #[test]
    fn the_multisig_register_is_persisted_restored_and_audited() {
        use randprotocol_core::ledger::multisig::MultisigRegister;
        use randprotocol_core::ledger::program_state::payout_commitment;
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let gs = multisig_genesis(7);
        s.init_genesis(&gs).unwrap();
        let id = multisig_id(7);
        assert_eq!(s.multisig().unwrap().as_ref(), gs.ledger.multisig(), "written with genesis");
        assert_eq!(s.multisig().unwrap().unwrap().get(&id).unwrap().balance(0), MULTISIG_BALANCE);

        // Block 1: a pay of two notes (1 RAND and 2 RAND) out of the account, signed by signers
        // 0 and 2 of the three.
        let mut ledger = gs.ledger.clone();
        let u = randprotocol_core::UNITS_PER_RAND;
        let pays = vec![rpl2_payout(0, u, 1), rpl2_payout(0, 2 * u, 2)];
        let pay = multisig_pay_tx(&ledger, id, 0, pays.clone(), &[0, 2]);
        assert_eq!(derived_note_count(&pay), 2, "one leaf per payout");
        let first = ledger.next_index();
        let b1 = make_block(&gs.block, &mut ledger, vec![pay.clone()], &key(1));
        assert!(b1.deposits.is_empty(), "a payout note is not a ledger `Deposit`: storage rebuilds it from the transaction");
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let Action::MultisigPay { time, .. } = &pay.action else { unreachable!() };
        let rows = s.notes_in_heights(1, 1, usize::MAX).unwrap();
        assert_eq!(rows.len(), 2);
        for (k, ((index, row), p)) in rows.iter().zip(&pays).enumerate() {
            assert_eq!(*index, first + k as u64, "leaf {k}");
            assert_eq!(row.cm, payout_commitment(p, *time, &StubExecutor), "leaf {k}: stamped with the action's time");
            assert_eq!(row.envelope, p.envelope, "leaf {k}: the payout's own envelope");
            assert!(ledger.has_commitment(&row.cm));
        }
        assert_eq!(ledger.next_index(), first + 2);

        let stored = s.multisig().unwrap().expect("committed with the state");
        let account = stored.get(&id).unwrap();
        assert_eq!(account.nonce, 1);
        assert_eq!(account.balance(0), MULTISIG_BALANCE - 3 * u - randprotocol_core::gas::BUNDLE_BASE, "the payouts and the base");
        assert_eq!((stored.rand_out, stored.base_out), (3 * u, randprotocol_core::gas::BUNDLE_BASE));
        assert_eq!(stored.root(), ledger.multisig().unwrap().root());
        assert!(ledger.audit().invariant_holds(), "{:?}", ledger.audit());

        // Review focus 4: the restarted node is the running one, state root and all.
        let reloaded = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.multisig(), ledger.multisig());
        assert_eq!(reloaded.state_root(), ledger.state_root());
        assert_eq!(reloaded, ledger);
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);

        // A stale register (the genesis one: the pay lost) is named, and repaired from replay.
        let put = |m: &MultisigRegister| s.put_multisig_for_testing(Some(m)).unwrap();
        put(gs.ledger.multisig().unwrap());
        let check = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        let problem = check.problem.expect("a stale multisig register is a problem");
        assert!(problem.contains("multisig register"), "{problem}");
        assert_eq!(check.last_good, 1, "the blocks themselves are fine");
        s.truncate_to(&gs, 1, &check.ledger).unwrap();
        assert_eq!(s.multisig().unwrap().as_ref(), ledger.multisig());
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);

        // A blob whose `create_fee` is not the genesis file's: the file wins on reload, and the
        // audit names the blob (the fee is inside the register's root).
        let mut cheap = ledger.multisig().unwrap().clone();
        cheap.create_fee = 1;
        put(&cheap);
        let reloaded = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.multisig().unwrap().create_fee, MULTISIG_CREATE_FEE, "the genesis file's fee");
        assert_eq!(reloaded, ledger);
        let check = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert!(check.problem.expect("a wrong fee is a wrong blob").contains("multisig register"));
        s.truncate_to(&gs, 1, &check.ledger).unwrap();
        assert_eq!(s.multisig().unwrap().unwrap().create_fee, MULTISIG_CREATE_FEE);

        // A database without the register under a genesis with the section: refuse to start.
        s.put_multisig_for_testing(None).unwrap();
        assert!(!s.multisig_enabled().unwrap() && s.multisig_account(&id).unwrap().is_none(), "totals and rows gone");
        let err = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap_err().to_string();
        assert!(err.contains("has a multisig section but the database holds no multisig register"), "{err}");
        put(ledger.multisig().unwrap());
        assert_eq!(s.multisig_account(&id).unwrap().as_ref(), ledger.multisig().unwrap().get(&id), "one row read answers the account");

        // A chain without the section never gains the keys.
        let (_d2, plain, plain_gs) = genesis_with_two_notes();
        plain.init_genesis(&plain_gs).unwrap();
        assert_eq!(plain.multisig().unwrap(), None);
        assert!(plain.get_meta_raw(META_MULTISIG).unwrap().is_none() && plain.get_meta_raw(META_MULTISIG_TOTALS).unwrap().is_none());
        assert!(!plain.multisig_enabled().unwrap());
        assert_eq!(plain.db.iterator_cf(plain.cf(CF_MULTISIG_ACCOUNTS), IteratorMode::Start).count(), 0);
    }

    /// Audit v10, MSA-4: the register is stored as one totals row plus one row per account, and
    /// a commit writes only the accounts its blocks changed — a pay on one of two accounts writes
    /// one row — against a leaf cache loaded once from the rows; a reopened store compares
    /// against what is on disk and writes nothing for an unchanged register.
    #[test]
    fn a_commit_writes_only_the_multisig_accounts_its_blocks_changed() {
        use randprotocol_core::ledger::multisig::MultisigAccountConfig;
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let mut file = multisig_genesis_file(7);
        let second = MultisigAccountConfig { salt: [61; 32], ..multisig_account_config(MULTISIG_BALANCE) };
        file.multisig.as_mut().unwrap().accounts.push(second.clone());
        let gs = file.build(&StubExecutor).unwrap();
        s.init_genesis(&gs).unwrap();
        let (a, b) = (multisig_id(7), second.id(7));
        assert_eq!(s.multisig_rows_written(), 2, "genesis writes both accounts");
        assert_eq!(s.multisig().unwrap().as_ref(), gs.ledger.multisig());

        let mut ledger = gs.ledger.clone();
        let u = randprotocol_core::UNITS_PER_RAND;
        let pay = multisig_pay_tx(&ledger, a, 0, vec![rpl2_payout(0, u, 1)], &[0, 2]);
        let b1 = make_block(&gs.block, &mut ledger, vec![pay], &key(1));
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(s.multisig_rows_written(), 3, "the pay's account and no other");
        assert_eq!(s.multisig().unwrap().as_ref(), ledger.multisig(), "the assembled register is the ledger's");
        assert_eq!(s.multisig_account(&a).unwrap().unwrap().nonce, 1);
        assert_eq!(s.multisig_account(&b).unwrap().as_ref(), ledger.multisig().unwrap().get(&b), "untouched, and still there");
        assert_eq!(s.multisig().unwrap().unwrap().root(), ledger.multisig().unwrap().root());

        // A block that touches no account writes no row (the totals row is not counted).
        let after_b1 = ledger.clone();
        let b2 = make_block(&b1, &mut ledger, vec![], &key(1));
        s.commit(std::slice::from_ref(&b2), &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(s.multisig_rows_written(), 3);
        assert_eq!(ledger.multisig(), after_b1.multisig());

        // Reopened: the cache is rebuilt from the rows, so an unchanged register writes nothing
        // and a changed account writes its row.
        drop(s);
        let s = Storage::open(dir.path()).unwrap();
        assert_eq!(s.multisig_rows_written(), 0);
        let pay_b = multisig_pay_tx(&ledger, b, 0, vec![rpl2_payout(0, u, 3)], &[1, 2]);
        let b3 = make_block(&b2, &mut ledger, vec![pay_b], &key(1));
        s.commit(std::slice::from_ref(&b3), &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(s.multisig_rows_written(), 1, "the second account's row, loaded cache or not");
        assert_eq!(s.multisig().unwrap().as_ref(), ledger.multisig());
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);
    }

    /// Audit v10, MSA-4: a store a pre-v10 build wrote holds the register as one bincode blob
    /// under `meta/multisig`; the first open of this build splits it into the totals row and
    /// the account rows, deletes the blob, and `load_ledger`, `rand-node verify` and the
    /// account read all answer from the rows.
    #[test]
    fn a_pre_v10_one_blob_multisig_register_is_split_into_rows_at_open() {
        use randprotocol_core::ledger::multisig::Account;
        /// The one-blob layout as the pre-v10 derive serialized it, field for field.
        #[derive(serde::Serialize)]
        struct LegacyRegister {
            accounts: BTreeMap<[u8; 32], Account>,
            create_fee: u64,
            issued: u64,
            rand_in: u64,
            rand_out: u64,
            base_out: u64,
        }
        let dir = tempfile::tempdir().unwrap();
        let gs = multisig_genesis(7);
        let id = multisig_id(7);
        let reg = gs.ledger.multisig().unwrap();
        {
            let s = Storage::open(dir.path()).unwrap();
            s.init_genesis(&gs).unwrap();
            // Back to the pre-v10 layout: the blob in, the rows and totals out.
            let legacy = LegacyRegister {
                accounts: reg.iter().map(|(id, a)| (*id, a.clone())).collect(),
                create_fee: reg.create_fee,
                issued: reg.issued,
                rand_in: reg.rand_in,
                rand_out: reg.rand_out,
                base_out: reg.base_out,
            };
            s.put_multisig_for_testing(None).unwrap();
            s.db.put_cf(s.cf(CF_META), META_MULTISIG, bincode::serialize(&legacy).unwrap()).unwrap();
            assert!(!s.multisig_enabled().unwrap() && s.multisig().unwrap().is_none(), "the blob alone is not a register to this build");
        }
        let s = Storage::open(dir.path()).unwrap();
        assert!(s.get_meta_raw(META_MULTISIG).unwrap().is_none(), "the blob is gone");
        assert!(s.multisig_enabled().unwrap());
        assert_eq!(s.multisig().unwrap().as_ref(), Some(reg), "the rows are the register");
        assert_eq!(s.multisig_account(&id).unwrap().as_ref(), reg.get(&id));
        assert_eq!(s.multisig_rows_written(), 1, "one row per account, written by the migration");
        let reloaded = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.multisig(), Some(reg));
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);
        drop(s);
        let s = Storage::open(dir.path()).unwrap();
        assert_eq!(s.multisig().unwrap().as_ref(), Some(reg), "a second open finds nothing to migrate");
    }

    /// The voted RAND price (`fees.usd_subsidy`) is consensus state under the section: written
    /// with genesis (the genesis price), committed with the state after a `SetRandPrice`,
    /// restored by `reload_ledger` (state root and all), replayed by `verify_chain` — a replica
    /// replaying the block computes the same root — named when stale and repaired from the
    /// replay; a chain without the section never gains the key.
    #[test]
    fn the_rand_price_is_persisted_restored_replayed_and_audited() {
        use randprotocol_core::ledger::rand_price::RandPrice;
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let gs = usd_genesis(&[&key(1)]);
        s.init_genesis(&gs).unwrap();
        let genesis_price = RandPrice { price_micros_per_rand: 150_000, set_at_height: 0, nonce: 0 };
        assert_eq!(s.rand_price().unwrap(), Some(genesis_price), "written with genesis");

        let mut ledger = gs.ledger.clone();
        let replica = gs.ledger.clone();
        let tx = set_price_tx(&ledger, 200_000, 1, &[&key(1)]);
        let b1 = make_block(&gs.block, &mut ledger, vec![tx], &key(1));
        let set = RandPrice { price_micros_per_rand: 200_000, set_at_height: 1, nonce: 1 };
        assert_eq!(ledger.rand_price(), Some(&set));
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(s.rand_price().unwrap(), Some(set), "committed with the state");

        // A replica applying the same block lands on the same price and root.
        let mut replica = replica;
        replica.apply_block(&b1.block, &StubExecutor).unwrap();
        assert_eq!(replica.rand_price(), ledger.rand_price());
        assert_eq!(replica.state_root(), ledger.state_root());

        let reloaded = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.rand_price(), Some(&set));
        assert_eq!(reloaded.state_root(), ledger.state_root());
        assert_eq!(reloaded, ledger);
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);

        // A stale row (the genesis price: the update lost) is named, and repaired from replay.
        s.db.put_cf(s.cf(CF_META), META_RAND_PRICE, bincode::serialize(&genesis_price).unwrap()).unwrap();
        let check = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        let problem = check.problem.expect("a stale price is a problem");
        assert!(problem.contains("rand price"), "{problem}");
        assert_eq!(check.last_good, 1, "the blocks themselves are fine");
        s.truncate_to(&gs, 1, &check.ledger).unwrap();
        assert_eq!(s.rand_price().unwrap(), Some(set));
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);

        // A chain without the section never gains the key.
        let (_d2, plain, plain_gs) = genesis_with_two_notes();
        plain.init_genesis(&plain_gs).unwrap();
        assert_eq!(plain.rand_price().unwrap(), None);
        assert!(plain.get_meta_raw(META_RAND_PRICE).unwrap().is_none());
    }

    /// The v4 re-review's bond queue is consensus state under a `staking` section, so — like
    /// the faucet's counters — it is persisted beside `META_SUPPLY` on every commit, restored by
    /// `load_ledger`, audited by `verify_chain`'s replay and rewritten by the repair: a node that
    /// came back without it would seat stake its peers still hold back.
    #[test]
    fn the_bond_queue_is_persisted_beside_the_supply_restored_and_audited() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let gs = staking_genesis(100 * randprotocol_core::UNITS_PER_RAND);
        s.init_genesis(&gs).unwrap();
        assert!(s.bond_queue().unwrap().is_empty());

        // Block 1 tops up the genesis validator: bonded at once, queued until epoch 2.
        let amount = 5 * randprotocol_core::ledger::staking::MIN_STAKE;
        let mut ledger = gs.ledger.clone();
        let mut b = bundle(&ledger, [[31; 8], [32; 8]], [[33; 8], [34; 8]], randprotocol_core::gas::BUNDLE_BASE);
        b.burn_r = amount;
        b.proof = StubExecutor::make_bundle_proof(&HC, &StubExecutor.bundle_digest(&b.digest_input()), &[0; 8]);
        let action = Action::Bond { validator: key(1).address(), amount, registration: None };
        let top_up = StubExecutor::bound(Transaction::shielded(7, b, action));
        let b1 = make_block(&gs.block, &mut ledger, vec![top_up], &key(1));
        s.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let queued = vec![randprotocol_core::ledger::QueuedStake { validator: key(1).address(), amount, epoch: 2 }];
        assert_eq!(ledger.bond_queue(), &queued[..]);
        assert_eq!(s.bond_queue().unwrap(), queued, "committed with the state");

        // Restored, and the reloaded ledger hashes the same root.
        let reloaded = crate::node::reload_ledger(&s, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.bond_queue(), &queued[..]);
        assert_eq!(reloaded.state_root(), ledger.state_root());
        assert_eq!(reloaded, ledger);
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);

        // A stale queue is named by the audit, and the repair rewrites it from the replay.
        s.db.put_cf(s.cf(CF_META), META_BOND_QUEUE, bincode::serialize(&Vec::<randprotocol_core::ledger::QueuedStake>::new()).unwrap()).unwrap();
        let check = s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        let problem = check.problem.expect("a stale queue is a problem");
        assert!(problem.contains("bond queue"), "{problem}");
        assert_eq!(check.last_good, 1, "the block itself is fine");
        s.truncate_to(&gs, 1, &check.ledger).unwrap();
        assert_eq!(s.bond_queue().unwrap(), queued);
        assert_eq!(s.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap().problem, None);
        // A database written before the key existed reads as empty.
        s.db.delete_cf(s.cf(CF_META), META_BOND_QUEUE).unwrap();
        assert!(s.bond_queue().unwrap().is_empty());
    }

    /// STAKE-2 rule 3 added `activation_epoch` as the last field of the stored validator row.
    /// Every row on chain 14's fleet was written without it: the new build must read those
    /// (as 0 — a genesis validator's or an old bond's value), and the row it writes back is
    /// readable by the old build, whose `bincode::deserialize` ignores trailing bytes — the
    /// same-chain roll's rollback path.
    #[test]
    fn a_validator_row_stored_before_the_activation_epoch_decodes_as_zero() {
        #[derive(serde::Serialize, serde::Deserialize, PartialEq, Debug)]
        struct LegacyEntry {
            public_key: randprotocol_core::crypto::PublicKey,
            stake: u64,
            pending: Vec<(u64, u64)>,
            rewards: u64,
            payout: randprotocol_core::notes::ShieldedAddress,
            nonce: u64,
        }
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let gs = genesis_of(7, &[&key(1)], vec![], 2);
        s.init_genesis(&gs).unwrap();
        let old = key(2);
        let legacy = LegacyEntry {
            public_key: old.public_key().clone(),
            stake: 700,
            pending: vec![(4, 250)],
            rewards: 11,
            payout: payout(2),
            nonce: 3,
        };
        s.db.put_cf(s.cf(CF_VALIDATORS), old.address().as_bytes(), bincode::serialize(&legacy).unwrap()).unwrap();
        let expected = ValidatorEntry {
            public_key: old.public_key().clone(),
            stake: 700,
            pending: vec![(4, 250)],
            rewards: 11,
            payout: payout(2),
            nonce: 3,
            activation_epoch: 0,
        };
        assert_eq!(s.validator(&old.address()).unwrap(), Some(expected.clone()), "the single-row read");
        assert_eq!(s.register().unwrap()[&old.address()], expected, "and the whole-register read");
        assert_eq!(s.register().unwrap().len(), 2);
        // The new shape is what the current build writes, and the old build reads it back: the
        // trailing eight bytes are ignored by `bincode::deserialize`.
        let new_bytes = bincode::serialize(&expected).unwrap();
        assert_eq!(new_bytes.len(), bincode::serialize(&legacy).unwrap().len() + 8);
        assert_eq!(bincode::deserialize::<LegacyEntry>(&new_bytes).unwrap(), legacy);
        // A row that is neither shape is still corrupt, not silently zeroed.
        s.db.put_cf(s.cf(CF_VALIDATORS), old.address().as_bytes(), &new_bytes[..new_bytes.len() - 12]).unwrap();
        assert!(s.validator(&old.address()).is_err());
        assert!(s.register().is_err());
    }


    const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn commit_carries_this_builds_marker_to_the_new_head() {
        let (_d, st, _gs, blocks) = chain_fixture_hooked(4, |_| {}, |st, h| {
            if h == 2 {
                st.set_checkpoint_build_for_testing(Some(SHA_A));
                assert!(st.mark_verified_head().unwrap(), "marker at height 1");
            }
        });
        let head = blocks.last().unwrap().block.clone();
        assert_eq!(
            st.verified_head().unwrap(),
            Some(VerifiedHead { height: 4, block_hash: head.hash(), state_root: head.header.state_root, build_sha: SHA_A.into() })
        );
    }

    #[test]
    fn commit_does_not_create_a_marker() {
        let (_d, st, _gs, _) = chain_fixture_hooked(3, |_| {}, |st, h| {
            if h == 1 {
                st.set_checkpoint_build_for_testing(Some(SHA_A));
            }
        });
        assert_eq!(st.verified_head().unwrap(), None);
    }

    #[test]
    fn commit_does_not_carry_another_builds_marker() {
        let (_d, st, _gs, _) = chain_fixture_hooked(3, |_| {}, |st, h| {
            if h == 2 {
                st.set_checkpoint_build_for_testing(Some(SHA_A));
                st.mark_verified_head().unwrap();
                st.set_checkpoint_build_for_testing(Some(SHA_B));
            }
        });
        let m = st.verified_head().unwrap().expect("the old row stays");
        assert_eq!((m.height, m.build_sha.as_str()), (1, SHA_A), "not carried: it is another build's");
    }

    #[test]
    fn commit_does_not_carry_a_stale_marker() {
        let (_d, st, _gs, _) = chain_fixture_hooked(4, |_| {}, |st, h| {
            if h == 2 {
                st.set_checkpoint_build_for_testing(Some(SHA_A));
                st.mark_verified_head().unwrap();
                // As if another build committed block 2 without carrying it.
                st.set_checkpoint_build_for_testing(None);
            }
            if h == 3 {
                st.set_checkpoint_build_for_testing(Some(SHA_A));
            }
        });
        let m = st.verified_head().unwrap().expect("the old row stays");
        assert_eq!(m.height, 1, "head moved past it without this build, so it is never carried again");
    }

    #[test]
    fn truncate_to_clears_the_marker() {
        let (_d, st, gs, _) = chain_fixture(4);
        st.set_checkpoint_build_for_testing(Some(SHA_A));
        st.mark_verified_head().unwrap();
        let c = st.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        st.truncate_to(&gs, 2, &c.ledger).unwrap();
        assert_eq!(st.verified_head().unwrap(), None);
    }

    #[test]
    fn only_a_clean_forty_hex_sha_is_a_trusted_build() {
        assert_eq!(trusted_build(SHA_A), Some(SHA_A));
        assert_eq!(trusted_build(&format!("{SHA_A}-dirty")), None);
        assert_eq!(trusted_build("unknown"), None);
        assert_eq!(trusted_build(&SHA_A[..39]), None);
        assert_eq!(trusted_build(&SHA_A.to_uppercase()), None);
        assert_eq!(trusted_build("gggggggggggggggggggggggggggggggggggggggg"), None);
    }

    #[test]
    fn a_test_store_has_no_trusted_build_until_one_is_set() {
        let (_d, st, _gs, _) = chain_fixture(2);
        assert_eq!(st.checkpoint_build(), None);
        assert!(!st.mark_verified_head().unwrap(), "no trusted build, no marker");
        assert_eq!(st.verified_head().unwrap(), None);
        st.set_checkpoint_build_for_testing(Some("unknown"));
        assert_eq!(st.checkpoint_build(), None, "an untrusted sha stays untrusted");
    }

    #[test]
    fn mark_verified_head_records_the_head_and_the_build() {
        let (_d, st, _gs, blocks) = chain_fixture(3);
        st.set_checkpoint_build_for_testing(Some(SHA_A));
        assert!(st.mark_verified_head().unwrap());
        let head = blocks.last().unwrap().block.clone();
        assert_eq!(
            st.verified_head().unwrap(),
            Some(VerifiedHead { height: 3, block_hash: head.hash(), state_root: head.header.state_root, build_sha: SHA_A.into() })
        );
    }

    #[test]
    fn an_undecodable_marker_reads_as_none() {
        let (_d, st, _gs, _) = chain_fixture(1);
        st.db.put_cf(st.cf(CF_META), META_VERIFIED_HEAD, b"\x01\x02").unwrap();
        assert_eq!(st.verified_head().unwrap(), None);
    }

    #[test]
    fn replay_parses_and_unknown_modes_name_all_four() {
        assert_eq!("replay".parse::<VerifyMode>().unwrap(), VerifyMode::Replay);
        let err = "fast".parse::<VerifyMode>().unwrap_err();
        assert_eq!(err, "unknown verify mode fast (off|quick|replay|full)");
    }

    #[test]
    fn ledger_loads_counts_each_load() {
        let (_d, st, _gs, _) = chain_fixture(1);
        let before = st.ledger_loads();
        st.load_ledger(&StubExecutor).unwrap();
        assert_eq!(st.ledger_loads(), before + 1);
    }
}

// ── sealing and pruning (block aggregation, spec §6) ─────────────────────────────────────────
#[cfg(test)]
mod seal_tests {
    use super::fixtures::*;
    use super::*;
    use randprotocol_core::confidential::StubExecutor;
    use randprotocol_core::ledger::aggregation::{AdmittedShape, AggregationConfig};
    use randprotocol_core::types::actions::{aggregate_signing_hash, aggregator_register_message, AggregatorRegistration};
    use randprotocol_core::types::{CoveredBundle, DeclaredShape, FriProfile};
    use randprotocol_core::{Keypair, Transaction};

    fn fixture_shape(p: &randprotocol_zkvm::machine::Proof) -> DeclaredShape {
        DeclaredShape {
            profile: FriProfile::Test,
            tier: p.tier.0 as u8,
            program_log_height: p.program_log_height,
            input_log_height: p.input_log_height,
            keccak_log_height: p.keccak_log_height,
            sha256_log_height: p.sha256_log_height,
            public_log_height: p.public_log_height,
            mem_log_height: p.mem_log_height,
        }
    }

    fn fixture_hc(p: &randprotocol_zkvm::machine::Proof) -> Hash {
        let words: [u32; 8] = std::array::from_fn(|k| {
            u32::try_from(p.public_values[randprotocol_core::types::pv::HC0 + k]).expect("a guest digest word is u32-range")
        });
        Hash(randprotocol_core::notes::word8_to_bytes(&words))
    }

    fn gated_cfg(shape: DeclaredShape, hc: Hash, window: u64) -> AggregationConfig {
        AggregationConfig {
            bond: 100 * randprotocol_core::UNITS_PER_RAND,
            max_covers: 3,
            subsidy_base: 100 * randprotocol_core::UNITS_PER_RAND,
            halving_blocks: 210_000,
            window,
            admitted_shapes: vec![AdmittedShape { shape, hc, aggregate_program_digest: StubExecutor.aggregate_program_digest(&shape).unwrap() }],
        }
    }

    /// An aggregate signed for the payout `l` pays now (`Ledger::payout_total_for`).
    fn aggregate_tx(l: &Ledger, kp: &Keypair, nonce: u64, time: u32, covers: Vec<Hash>, proof: Vec<u8>) -> Transaction {
        let aggregator = kp.public_key().address();
        let r = [9; 8];
        let payout_total = l.payout_total_for(&covers).unwrap_or(0);
        let signature = kp.sign(
            aggregate_signing_hash(7, nonce, time, &r, &covers, &Hash::digest(&proof), &randprotocol_core::types::actions::envelope_digest(&env(9)), payout_total)
                .as_bytes(),
        );
        Transaction {
            chain_id: 7,
            bundle: None,
            action: Action::Aggregate { covers, proof, aggregator, nonce, time, r, envelope: env(9), signature, payout_total, layout: randprotocol_core::types::AggregateLayout::Flat },
        }
    }

    fn register_tx(l: &Ledger, kp: &Keypair, bond: u64) -> Transaction {
        let payout = randprotocol_core::notes::ShieldedAddress { pk: [7; 8], kem_ek: vec![8; randprotocol_core::notes::KEM_EK_BYTES] };
        let registration = AggregatorRegistration {
            public_key: kp.public_key().clone(),
            payout: payout.clone(),
            signature: kp.sign(aggregator_register_message(7, &payout).as_bytes()),
        };
        let mut b = randprotocol_core::notes::Bundle {
            anchor: l.root(),
            nullifiers: crate::storage::fixtures::pad4([[11; 8], [12; 8]]),
            commitments: crate::storage::fixtures::pad4([[13; 8], [14; 8]]),
            fee: randprotocol_core::gas::BUNDLE_BASE,
            burn_a: 0,
            burn_r: bond,
            burn_asset: 0,
            time: 1,
            envelopes: [env(1), env(2), env(1), env(2)],
            proof: vec![],
            auth_commit: [0; 8],
            auth_proof: Vec::new(),
        };
        let d = StubExecutor.bundle_digest(&b.digest_input());
        b.proof = StubExecutor::make_bundle_proof(&HC, &d, &[0; 8]);
        randprotocol_core::confidential::StubExecutor::bound(Transaction::shielded(7, b, Action::RegisterAggregator { registration }))
    }

    /// A gated chain of two committed blocks: block 1 carries the covered bundle (a real
    /// fixture proof) and the aggregator's registration; block 2 carries the aggregate covering
    /// it — committed atomically with the sealing marks. The applied sets use the stub twins
    /// where the stored bytes are a real proof, exactly the worker-arm tests' construction.
    fn chain_with_an_aggregate(window: u64) -> (tempfile::TempDir, Storage, GenesisState, Transaction, Transaction) {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let proof = crate::agg_executor::fixture_proof(0);
        let cfg = gated_cfg(fixture_shape(&proof), fixture_hc(&proof), window);
        let mut gs = genesis_of(7, &[&key(1)], vec![], 2);
        gs.ledger.set_aggregation(Some(cfg.clone()));
        storage.init_genesis(&gs).unwrap();

        let fee = randprotocol_core::gas::BUNDLE_BASE + 60;
        let mut covered_tx = bundle_tx(&gs.ledger, [[21; 8], [22; 8]], [[23; 8], [24; 8]], fee);
        covered_tx.bundle.as_mut().unwrap().proof = proof.to_bytes();
        let stub_twin = bundle_tx(&gs.ledger, [[21; 8], [22; 8]], [[23; 8], [24; 8]], fee);
        let register = register_tx(&gs.ledger, &key(7), cfg.bond);
        let mut l1 = gs.ledger.clone();
        l1.set_height(1);
        l1.set_timestamp_ms(1);
        l1.apply_transactions(&[stub_twin.clone(), register.clone()], &key(1).address(), &StubExecutor).unwrap();
        l1.record_anchor(1);
        // The ledger applied the stub twin, so its coverable entry is keyed by the twin's hash;
        // the stored bundle (and the aggregate's cover) is the real-proof one. Re-key it.
        let mut fees = l1.unsealed_fees().clone();
        let entry = fees.remove(&stub_twin.hash()).expect("the twin was bucketed");
        fees.insert(covered_tx.hash(), entry);
        l1.set_unsealed_fees(fees);
        let b1 = make_block_unchecked(&gs.block, &l1, vec![covered_tx.clone(), register], &key(1));
        storage.commit(std::slice::from_ref(&b1), &l1, &[], &StubExecutor).unwrap();

        let aggregate = aggregate_tx(&l1, &key(7), 0, 2, vec![covered_tx.hash()], b"ok".to_vec());
        let record = storage.covered_record(&covered_tx.hash(), FriProfile::Test).unwrap().unwrap();
        let sidecar: BTreeMap<usize, Vec<CoveredBundle>> = [(0usize, vec![record])].into_iter().collect();
        let mut l2 = l1.clone();
        l2.set_height(2);
        l2.set_timestamp_ms(2);
        l2.apply_transactions_with_covered(std::slice::from_ref(&aggregate), &key(1).address(), &sidecar, &StubExecutor).unwrap();
        l2.record_anchor(2);
        let b2 = make_block_unchecked(&b1, &l2, vec![aggregate.clone()], &key(1));
        storage.commit(std::slice::from_ref(&b2), &l2, &[], &StubExecutor).unwrap();
        (dir, storage, gs, covered_tx, aggregate)
    }

    /// The sealing marks (spec §6.1): the per-bundle mark lands atomically with the committing
    /// block, and the block's flag only once every bundle in it has one.
    #[test]
    fn the_sealing_marks_land_per_bundle_and_per_block() {
        let (_d, storage, _gs, covered_tx, aggregate) = chain_with_an_aggregate(256);
        assert_eq!(
            storage.sealed_by(&covered_tx.hash()).unwrap(),
            Some((aggregate.hash(), 2)),
            "the mark: sealed by this aggregate, at its block"
        );
        // Block 1 carries the register's bundle too, which nobody covers: its flag stays down...
        let block1 = storage.block_by_height(1).unwrap().unwrap();
        assert!(!storage.block_sealed(&block1.hash()).unwrap(), "a bundle short of full coverage keeps the flag down");
        // ...until a second aggregate covers the register's bundle as well.
        let register_tx = &block1.transactions[1];
        let second = aggregate_tx(&storage.load_ledger(&StubExecutor).unwrap(), &key(7), 1, 3, vec![register_tx.hash()], b"ok".to_vec());
        let l3 = {
            let mut l = storage.load_ledger(&StubExecutor).unwrap();
            l.set_height(3);
            l.set_timestamp_ms(3);
            l.record_anchor(3);
            l
        };
        let block2 = storage.block_by_height(2).unwrap().unwrap();
        let b3 = make_block_unchecked(&block2, &l3, vec![second], &key(1));
        storage.commit(std::slice::from_ref(&b3), &l3, &[], &StubExecutor).unwrap();
        assert!(storage.block_sealed(&block1.hash()).unwrap(), "every bundle in it sealed: the flag lands");
    }

    /// The pruning gate (spec §6.2): before `sealed_at + window` the record stays raw; at it,
    /// the pass rewrites it — and the never-prune list (the aggregate's own record, every
    /// unsealed bundle) is untouched either way.
    #[test]
    fn the_gate_holds_then_the_pruned_record_round_trips_and_the_never_prune_list_holds() {
        let (_d, storage, _gs, covered_tx, aggregate) = chain_with_an_aggregate(4);
        let raw = storage.covered_record(&covered_tx.hash(), FriProfile::Test).unwrap().unwrap();

        assert_eq!(storage.prune_sealed(5, 4, FriProfile::Test).unwrap(), 0, "sealed at 2, gated until 6");
        assert!(matches!(storage.tx_record(&covered_tx.hash()).unwrap().unwrap(), TxRecord::Raw { .. }));

        assert_eq!(storage.prune_sealed(6, 4, FriProfile::Test).unwrap(), 1, "the window passed: one record rewrites");
        let record = storage.tx_record(&covered_tx.hash()).unwrap().unwrap();
        let TxRecord::Pruned { height, index, tx_hash, tx, proof_hash, public_values, shape } = record else {
            panic!("expected the pruned form, got {record:?}")
        };
        assert_eq!((height, index), (1, 0));
        assert_eq!(tx_hash, covered_tx.hash(), "the raw hash rides the record");
        let fixture = crate::agg_executor::fixture_proof(0);
        let expect: Vec<u64> = fixture.public_values.clone();
        assert_eq!(public_values, expect, "the pv::NUM public values ride the record");
        assert_eq!(shape, fixture_shape(&fixture), "and the declared shape, 7 bytes' worth");
        let stored_proof = crate::agg_executor::fixture_proof(0).to_bytes();
        assert_eq!(proof_hash, Hash::digest(&stored_proof));
        let proof_field = tx.bundle.as_ref().unwrap().proof.clone();
        assert!(proof_field.starts_with(PRUNED_PROOF_MARKER), "the marker form, not a proof");
        assert_eq!(proof_field.len(), PRUNED_PROOF_MARKER.len() + 32);
        // The two forms read one way: admission's record is identical before and after pruning.
        let pruned = storage.covered_record(&covered_tx.hash(), FriProfile::Test).unwrap().unwrap();
        assert_eq!(pruned, raw);

        // The never-prune list: the aggregate's own (bundle-less) record and the register's
        // unsealed bundle both stay raw.
        assert!(matches!(storage.tx_record(&aggregate.hash()).unwrap().unwrap(), TxRecord::Raw { .. }), "an aggregate is never pruned");
        let block1 = storage.block_by_height(1).unwrap().unwrap();
        let register_tx = &block1.transactions[1];
        assert!(matches!(storage.tx_record(&register_tx.hash()).unwrap().unwrap(), TxRecord::Raw { .. }), "an unsealed bundle is never pruned");
    }

    /// The interface review's INTERFACE-3: a block that arrived in sealed (marker) form is
    /// committed as served — its pruned bundles become `Pruned` records, the block row keeps the
    /// marker — and the startup replay must apply it the way sync did, with the side table
    /// rebuilt from those records. Before the fix `verify_chain` replayed it with an empty side
    /// table, `check_bundle_proof` refused the marker as a malformed proof, and
    /// `check_and_repair_chain` truncated the store to just before the first sealed-synced block
    /// at every restart. Stub-consistent end to end (no recursion fixture): the side table's
    /// `OUT` words are the bundle's stub digest, exactly what the pruned branch binds.
    #[test]
    fn verify_chain_replays_a_block_that_was_synced_in_sealed_form() {
        use randprotocol_core::confidential::ConfidentialExecutor as _;
        use randprotocol_core::types::pv;
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let gs = genesis_of(7, &[&key(1)], vec![], 100);
        storage.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();
        let raw = bundle_tx(&ledger, [[21; 8], [22; 8]], [[23; 8], [24; 8]], bundle_fee());
        let raw_cb = make_block(&gs.block, &mut ledger, vec![raw.clone()], &key(1));

        // The block as a sealed-form peer serves it: the marker in place of the proof, and the
        // side-table entry attesting the raw hash, the proof hash, `pv::NUM` (35) public values whose `OUT`
        // words are the bundle's digest, and a declared shape.
        let bundle = raw.bundle.as_ref().unwrap();
        let digest = StubExecutor.bundle_digest(&bundle.digest_input());
        let mut public_values = vec![0u64; pv::NUM];
        public_values[pv::TIER] = 14;
        // The covered proof's H_PUB is its transaction's binding (INTERFACE-6 checks it).
        let hpub = StubExecutor.public_digest(&raw.binding(&randprotocol_core::BindingDomain::ChainId));
        for k in 0..8 {
            public_values[pv::OUT0 + k] = digest[k] as u64;
            public_values[pv::PUB0 + k] = hpub[k] as u64;
        }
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
        let proof_hash = Hash::digest(&bundle.proof);
        let mut served = raw_cb.clone();
        served.block.transactions[0].bundle.as_mut().unwrap().proof =
            [PRUNED_PROOF_MARKER, proof_hash.as_bytes().as_slice()].concat();
        served.pruned = vec![randprotocol_core::consensus::PrunedBundle {
            tx_hash: raw.hash(),
            proof_hash,
            public_values: public_values.clone(),
            shape,
        }];
        // Sync's own acceptance: the ledger applies the sealed form to the raw block's root.
        let mut synced = gs.ledger.clone();
        synced
            .apply_block_for_sync(&served.block, &BTreeMap::new(), &served.pruned, &StubExecutor)
            .unwrap();
        assert_eq!(synced.state_root(), ledger.state_root());
        storage.commit(std::slice::from_ref(&served), &synced, &[], &StubExecutor).unwrap();
        assert!(matches!(storage.tx_record(&raw.hash()).unwrap(), Some(TxRecord::Pruned { .. })), "committed as served");

        // The restart's replay (`Quick`: the fixture's QCs carry no votes): the sealed block
        // verifies, nothing is truncated.
        let check = storage.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert_eq!(check.problem, None);
        assert_eq!(check.last_good, 1);
        assert_eq!(check.ledger.state_root(), ledger.state_root());

        // And the rebuilt side table binds what the sync one bound: a stored record whose `OUT`
        // words vouch for another digest fails the replay at that block.
        let Some(TxRecord::Pruned { height, index, tx_hash, tx, proof_hash, mut public_values, shape }) =
            storage.tx_record(&raw.hash()).unwrap()
        else {
            unreachable!()
        };
        public_values[pv::OUT0] ^= 1;
        storage
            .put_pruned(&TxRecord::Pruned { height, index, tx_hash, tx, proof_hash, public_values, shape })
            .unwrap();
        let check = storage.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert_eq!(check.last_good, 0);
        assert!(check.problem.as_deref().is_some_and(|p| p.starts_with("block 1 does not apply")), "{:?}", check.problem);
    }

    /// A committed block as a sealed-form peer serves it (`node::sealed_form_of`, spec §7): every
    /// transaction whose record is `Pruned` rides as the record's marker form, found by the proof
    /// hash its marker carries, with a side-table entry in transaction order.
    fn served_sealed(storage: &Storage, h: u64) -> CommittedBlock {
        let cb = storage.committed_block(h).unwrap().expect("a committed height");
        let mut pruned = Vec::new();
        for tx in &cb.block.transactions {
            let Some(ph) = tx.bundle.as_ref().and_then(|b| randprotocol_core::notes::pruned_proof_hash(&b.proof)) else { continue };
            let raw = storage.tx_hash_by_proof_hash(&ph).unwrap().expect("a marker names a stored record");
            let Some(TxRecord::Pruned { tx_hash, proof_hash, public_values, shape, .. }) = storage.tx_record(&raw).unwrap() else {
                panic!("block {h}: a marker without its pruned record")
            };
            pruned.push(randprotocol_core::consensus::PrunedBundle { tx_hash, proof_hash, public_values, shape });
        }
        CommittedBlock { pruned, ..cb }
    }

    /// The fee-feedback rules through the sealed form (spec §6.2, §7; `docs/fees.md` §1.3). Under
    /// `fees { burn_base, burn_floor }` on an aggregating chain, block 1 carries two bundles an
    /// aggregate will cover — a transfer 60 over its floor and a Deploy 7 over its (base plus
    /// per-word) floor — and the aggregator's registration; block 2 the aggregate. The live store
    /// prunes both covers to the marker form; a second store syncs the chain as a sealed-form peer
    /// serves it (the side table rebuilt from the pruned records, the aggregate's sidecar read
    /// from the records the first block left), exactly as `apply_synced` applies it. The split
    /// reads the bundle's fee and its settled floor — the action and the fee, both of which the
    /// marker form keeps (only `bundle.proof` is replaced) — so the synced store must end where
    /// the live one did: `base_fees_burned`, `fees_paid`, `burned`, `subsidised`, the aggregate's
    /// `a` record and the state root; and its own startup replay (`verify_chain`) must pass.
    #[test]
    fn a_sealed_sync_under_burn_base_and_burn_floor_ends_at_the_live_stores_counters_and_root() {
        use randprotocol_core::gas::{self, BUNDLE_BASE};
        let dir = tempfile::tempdir().unwrap();
        let live = Storage::open(dir.path()).unwrap();
        let mut gs = genesis_of(7, &[&key(1)], vec![], 100);
        let probe = bundle_tx(&gs.ledger, [[1; 8], [2; 8]], [[3; 8], [4; 8]], BUNDLE_BASE);
        let hc = Hash(randprotocol_core::notes::word8_to_bytes(&HC));
        gs.ledger.set_aggregation(Some(gated_cfg(stub_pruned_facts(&probe).shape, hc, 4)));
        gs.ledger.set_fees(burn_floor_rules(false));
        gs.ledger.set_genesis_supply(1_000 * randprotocol_core::UNITS_PER_RAND, gs.ledger.supply().genesis_staked);
        live.init_genesis(&gs).unwrap();

        let mut l1 = gs.ledger.clone();
        let transfer = bundle_tx(&l1, [[21; 8], [22; 8]], [[23; 8], [24; 8]], BUNDLE_BASE + 60);
        let (_, deploy) = deploy_program_tx(&l1, 31, 0x13, 7);
        let deploy_floor = gas::fee_floor(&deploy.action);
        assert!(deploy_floor > BUNDLE_BASE, "a Deploy's floor is more than the base, so the floor rule shows");
        let register = register_tx(&l1, &key(7), 100 * randprotocol_core::UNITS_PER_RAND);
        let b1 = make_block(&gs.block, &mut l1, vec![transfer.clone(), deploy.clone(), register], &key(1));
        assert_eq!(l1.unsealed_fees()[&transfer.hash()].0, 60, "the transfer buckets fee − floor");
        assert_eq!(l1.unsealed_fees()[&deploy.hash()].0, 7, "the Deploy buckets fee − its whole floor, not fee − BUNDLE_BASE");
        live.commit(std::slice::from_ref(&b1), &l1, &[], &StubExecutor).unwrap();

        let covers = vec![transfer.hash(), deploy.hash()];
        let aggregate = aggregate_tx(&l1, &key(7), 0, 2, covers, b"ok".to_vec());
        let sidecar: BTreeMap<usize, Vec<CoveredBundle>> =
            [(0usize, vec![stub_pruned_facts(&transfer), stub_pruned_facts(&deploy)])].into_iter().collect();
        let mut l2 = l1.clone();
        l2.set_height(2);
        l2.set_timestamp_ms(2);
        l2.apply_transactions_with_covered(std::slice::from_ref(&aggregate), &key(1).address(), &sidecar, &StubExecutor).unwrap();
        l2.record_anchor(2);
        let b2 = make_block_unchecked(&b1, &l2, vec![aggregate.clone()], &key(1));
        live.commit(std::slice::from_ref(&b2), &l2, &[], &StubExecutor).unwrap();

        // Both covers' windows pass: the live store prunes them to the marker form.
        assert_eq!(live.prune_sealed_with(6, 4, u64::MAX, &stub_proof_reader(&[transfer.clone(), deploy.clone()])).unwrap(), 2);
        for tx in [&transfer, &deploy] {
            assert!(matches!(live.tx_record(&tx.hash()).unwrap(), Some(TxRecord::Pruned { .. })), "pruned");
        }
        let check = live.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert_eq!((check.problem, check.last_good), (None, 2), "the live store replays its own pruned form");
        let want_burned = BUNDLE_BASE + deploy_floor + BUNDLE_BASE;
        assert_eq!(live.base_fees_burned().unwrap(), want_burned, "the transfer's base, the Deploy's floor, the registration's base");

        // The sync: a fresh store, the chain as a sealed-form peer serves it.
        let dir2 = tempfile::tempdir().unwrap();
        let synced = Storage::open(dir2.path()).unwrap();
        synced.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();
        for h in 1..=2 {
            let served = served_sealed(&live, h);
            assert_eq!(served.pruned.len(), if h == 1 { 2 } else { 0 }, "block {h}'s side table");
            let mut sidecar = BTreeMap::new();
            for (i, tx) in served.block.transactions.iter().enumerate() {
                if let Action::Aggregate { covers, .. } = &tx.action {
                    let records = covers.iter().map(|c| synced.covered_record(c, FriProfile::Test).unwrap().expect("the cover synced")).collect();
                    sidecar.insert(i, records);
                }
            }
            let receipts = ledger
                .apply_block_for_sync(&served.block, &sidecar, &served.pruned, &StubExecutor)
                .unwrap_or_else(|e| panic!("the sealed block {h} applies: {e}"));
            let cb = CommittedBlock { receipts, deposits: ledger.take_deposits(), aggregates: ledger.take_paid_aggregates(), ..served };
            synced.commit(std::slice::from_ref(&cb), &ledger, &[], &StubExecutor).unwrap();
        }

        assert_eq!(synced.base_fees_burned().unwrap(), want_burned, "base_fees_burned survives the marker form");
        let (s, l) = (synced.supply().unwrap(), live.supply().unwrap());
        assert_eq!(s.fees_paid, l.fees_paid, "fees_paid");
        assert_eq!(s.burned, l.burned, "burned");
        assert_eq!(s.subsidised, l.subsidised, "subsidised");
        assert_eq!(s, l, "the whole supply");
        assert_eq!(synced.aggregate_payment(&aggregate.hash()).unwrap(), live.aggregate_payment(&aggregate.hash()).unwrap(), "the a record");
        assert_eq!(
            synced.aggregate_payment(&aggregate.hash()).unwrap().map(|(_, share, _)| share),
            Some(60 + 7),
            "the covers' shares are fee − floor"
        );
        assert_eq!(synced.head_block().unwrap().header.state_root, live.head_block().unwrap().header.state_root, "one state root");
        let check = synced.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert_eq!((check.problem, check.last_good), (None, 2), "the synced store's startup replay passes");
        assert_eq!(check.ledger.base_fees_burned(), want_burned, "and recomputes the same burn");
    }

    /// The interface review's INTERFACE-2: `truncate_to` deleted the dropped blocks' records and
    /// rows but not their seal rows. An aggregate's block truncated away left its covers'
    /// `sealed_by` marks (and the covered block's `sealed` flag) behind, and
    /// `check_sealed_coverage` trusts exactly those marks — a pruned bundle whose cover this
    /// chain no longer carries would be accepted as sealed. A truncated bundle's own rows (the
    /// proof-hash index, its mark) likewise outlived it.
    #[test]
    fn truncation_drops_the_seal_rows_of_the_blocks_it_drops() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let gs = genesis_of(7, &[&key(1)], vec![], 100);
        storage.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();
        let covered = bundle_tx(&ledger, [[21; 8], [22; 8]], [[23; 8], [24; 8]], bundle_fee());
        let b1 = make_block(&gs.block, &mut ledger, vec![covered.clone()], &key(1));
        storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let at_1 = ledger.clone();
        // Block 2 carries the aggregate over it (stored unchecked: the seal rows are storage's,
        // written by `commit` off the transaction, whatever the ledger made of it); block 3 a
        // second bundle, sealed and pruned by hand so it owns every row a bundle can own.
        let aggregate = aggregate_tx(&ledger, &key(7), 0, 2, vec![covered.hash()], b"ok".to_vec());
        let b2 = make_block_unchecked(&b1, &ledger, vec![aggregate.clone()], &key(1));
        storage.commit(std::slice::from_ref(&b2), &ledger, &[], &StubExecutor).unwrap();
        let later = bundle_tx(&ledger, [[31; 8], [32; 8]], [[33; 8], [34; 8]], bundle_fee());
        let b3 = make_block(&b2, &mut ledger, vec![later.clone()], &key(1));
        storage.commit(std::slice::from_ref(&b3), &ledger, &[], &StubExecutor).unwrap();
        storage.mark_sealed(later.hash(), Hash::digest(b"a later aggregate"), 3).unwrap();
        let later_proof = Hash::digest(&later.bundle.as_ref().unwrap().proof);
        storage
            .db
            .put_cf(storage.cf(CF_SEALS), [b"p".as_slice(), later_proof.as_bytes()].concat(), bincode::serialize(&later.hash()).unwrap())
            .unwrap();
        assert!(storage.sealed_by(&covered.hash()).unwrap().is_some(), "the aggregate's commit sealed it");
        assert!(storage.block_sealed(&b1.block.hash()).unwrap(), "and flagged its block");

        storage.truncate_to(&gs, 1, &at_1).unwrap();

        assert_eq!(storage.sealed_by(&covered.hash()).unwrap(), None, "the aggregate is gone, so is its mark");
        assert!(!storage.block_sealed(&b1.block.hash()).unwrap(), "and the kept block's flag");
        assert_eq!(storage.aggregate_payment(&aggregate.hash()).unwrap(), None);
        assert_eq!(storage.sealed_by(&later.hash()).unwrap(), None, "a dropped bundle's own mark");
        assert_eq!(storage.tx_hash_by_proof_hash(&later_proof).unwrap(), None, "its proof-hash row");
        assert!(!storage.block_sealed(&b3.block.hash()).unwrap(), "its block's flag");
        // The kept block is untouched and the store verifies at the new head.
        assert!(storage.tx_record(&covered.hash()).unwrap().is_some());
        let check = storage.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert_eq!((check.problem, check.last_good), (None, 1));
    }

    /// AGG-TRUNC-1 (the v0.6 rescan, a residual of INTERFACE-2): `truncate_to` staged a block's
    /// seal rows only for a block it could decode — and a block row that no longer decodes is
    /// exactly when `check_and_repair_chain` truncates. So a corrupt aggregate's cover marks, and
    /// the covered block's `sealed` flag, outlived the truncation, and `check_sealed_coverage`
    /// trusts exactly those marks. Block 1 carries a bundle, block 2 another, block 3 the
    /// aggregate over block 1's, block 4 a sealed bundle pruned by hand (so it owns every row a
    /// bundle can own); 3 and 4 are then garbage. `verify_chain` lands on 1 (block 2's
    /// certificate lived in block 3's `justify`), and the repair's truncation leaves no mark of
    /// either undecodable block, found from the seal rows' own recorded heights.
    #[test]
    fn truncation_over_undecodable_blocks_drops_their_seal_rows() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let gs = genesis_of(7, &[&key(1)], vec![], 100);
        storage.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();
        let covered = bundle_tx(&ledger, [[21; 8], [22; 8]], [[23; 8], [24; 8]], bundle_fee());
        let b1 = make_block(&gs.block, &mut ledger, vec![covered.clone()], &key(1));
        storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let second = bundle_tx(&ledger, [[25; 8], [26; 8]], [[27; 8], [28; 8]], bundle_fee());
        let b2 = make_block(&b1, &mut ledger, vec![second], &key(1));
        storage.commit(std::slice::from_ref(&b2), &ledger, &[], &StubExecutor).unwrap();
        let aggregate = aggregate_tx(&ledger, &key(7), 0, 2, vec![covered.hash()], b"ok".to_vec());
        let b3 = make_block_unchecked(&b2, &ledger, vec![aggregate.clone()], &key(1));
        storage.commit(std::slice::from_ref(&b3), &ledger, &[], &StubExecutor).unwrap();
        let later = bundle_tx(&ledger, [[31; 8], [32; 8]], [[33; 8], [34; 8]], bundle_fee());
        let b4 = make_block(&b3, &mut ledger, vec![later.clone()], &key(1));
        storage.commit(std::slice::from_ref(&b4), &ledger, &[], &StubExecutor).unwrap();
        storage.mark_sealed(later.hash(), Hash::digest(b"a later aggregate"), 4).unwrap();
        let later_proof = Hash::digest(&later.bundle.as_ref().unwrap().proof);
        storage
            .db
            .put_cf(storage.cf(CF_SEALS), [b"p".as_slice(), later_proof.as_bytes()].concat(), bincode::serialize(&later.hash()).unwrap())
            .unwrap();
        assert!(storage.sealed_by(&covered.hash()).unwrap().is_some(), "the aggregate's commit sealed it");
        assert!(storage.block_sealed(&b1.block.hash()).unwrap(), "and flagged its block");
        // The payment facts: the aggregate is stored unchecked, so its record is the fixture's
        // zero placeholder (`make_block_unchecked_at`) — present, which is what lets its removal show.
        assert!(storage.aggregate_payment(&aggregate.hash()).unwrap().is_some(), "commit wrote the aggregate's record");
        assert!(storage.block_sealed(&b4.block.hash()).unwrap(), "the later block is flagged too");
        // The corruption: neither the aggregate's block nor the later one decodes any more.
        for h in [3u64, 4] {
            storage.overwrite_block_bytes_for_testing(h, b"garbage").unwrap();
            assert!(storage.block_by_height(h).is_err(), "block {h} no longer decodes");
        }
        let c = storage.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert_eq!(c.last_good, 1, "{:?}", c.problem);

        storage.truncate_to(&gs, c.last_good, &c.ledger).unwrap();

        assert_eq!(storage.sealed_by(&covered.hash()).unwrap(), None, "the undecodable aggregate's cover mark");
        assert!(!storage.block_sealed(&b1.block.hash()).unwrap(), "and the kept block's flag it earned");
        assert_eq!(storage.aggregate_payment(&aggregate.hash()).unwrap(), None, "its payment facts");
        assert_eq!(storage.sealed_by(&later.hash()).unwrap(), None, "an undecodable block's bundle's own mark");
        assert_eq!(storage.tx_hash_by_proof_hash(&later_proof).unwrap(), None, "its proof-hash row");
        assert!(!storage.block_sealed(&b4.block.hash()).unwrap(), "its block's flag");
        assert!(storage.tx_record(&covered.hash()).unwrap().is_some(), "the kept block's own record stays");
        let check = storage.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert_eq!((check.problem, check.last_good), (None, 1));
    }

    /// IFACE-6's floors are state-root state, so they persist beside the register and
    /// `load_ledger` restores them — a restarted node that lost one would start a
    /// re-registration at another nonce than its peers and fork at the root. Written only on an
    /// aggregating chain, and dropped when a truncation empties the map.
    #[test]
    fn the_retired_aggregator_nonces_persist_and_reload() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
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
        let mut gs = genesis_of(7, &[&key(1)], vec![], 100);
        gs.ledger.set_aggregation(Some(gated_cfg(shape, Hash::digest(b"the bundle guest"), 256)));
        storage.init_genesis(&gs).unwrap();
        assert!(storage.retired_aggregator_nonces().unwrap().is_empty());
        let mut l = gs.ledger.clone();
        let floors: BTreeMap<randprotocol_core::Address, u64> = [(key(7).address(), 3)].into_iter().collect();
        l.set_retired_aggregator_nonces(floors.clone());
        storage.truncate_to(&gs, 0, &l).unwrap();
        let loaded = storage.load_ledger(&StubExecutor).unwrap();
        assert_eq!(loaded.retired_aggregator_nonces(), &floors);
        assert_eq!(loaded.state_root(), l.state_root(), "the reloaded root carries the floor");
        storage.truncate_to(&gs, 0, &gs.ledger).unwrap();
        assert!(storage.get_meta_raw(META_RETIRED_AGGREGATOR_NONCES).unwrap().is_none(), "an empty map leaves no key");
    }

    /// A gated genesis's section round-trips through the accessor `rand_getEmission` reads, and
    /// agrees with what `load_ledger` restores.
    #[test]
    fn aggregation_config_round_trips_a_gated_genesis() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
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
        let cfg = gated_cfg(shape, Hash::digest(b"the bundle guest"), 256);
        let mut gs = genesis_of(7, &[&key(1)], vec![], 100);
        gs.ledger.set_aggregation(Some(cfg.clone()));
        storage.init_genesis(&gs).unwrap();
        assert_eq!(storage.aggregation_config().unwrap(), Some(cfg.clone()));
        assert_eq!(storage.load_ledger(&StubExecutor).unwrap().aggregation(), Some(&cfg));
    }

    /// `verify_chain` on a pruned store recomputes the direct ledger exactly (spec §6.2's
    /// proof, as a test): the replay's covered-carrying apply reads the pruned record's 34
    /// public values and declared shape where the raw proof's bytes are gone — and without the
    /// record the replay refuses the aggregate's block, so the record is load-bearing, not
    /// decoration. The chain is stub-consistent end to end (a synthetic plaintext can never
    /// replay a real fixture proof — the digest compare binds them — so the pruned record is
    /// written directly; the Raw form's equivalence to it is the round-trip test above's claim).
    #[test]
    fn verify_chain_on_a_pruned_store_recomputes_the_direct_ledger() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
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
        let hc = Hash::digest(b"the bundle guest");
        let mut gs = genesis_of(7, &[&key(1)], vec![], 100);
        gs.ledger.set_aggregation(Some(gated_cfg(shape, hc, 256)));
        storage.init_genesis(&gs).unwrap();

        // Block 1: the bundle the aggregate will cover (stub-proven, so the chain replays) and
        // the registration.
        let fee = randprotocol_core::gas::BUNDLE_BASE + 60;
        let covered_tx = bundle_tx(&gs.ledger, [[21; 8], [22; 8]], [[23; 8], [24; 8]], fee);
        let register = register_tx(&gs.ledger, &key(7), 100 * randprotocol_core::UNITS_PER_RAND);
        let mut l1 = gs.ledger.clone();
        l1.set_height(1);
        l1.set_timestamp_ms(1);
        l1.apply_transactions(&[covered_tx.clone(), register.clone()], &key(1).address(), &StubExecutor).unwrap();
        l1.record_anchor(1);
        let b1 = make_block_unchecked(&gs.block, &l1, vec![covered_tx.clone(), register], &key(1));
        storage.commit(std::slice::from_ref(&b1), &l1, &[], &StubExecutor).unwrap();

        // The covered record as the pruned form carries it: the `pv::NUM` (35) public values (with the
        // guest's hc at HC0..7) and the registered shape.
        let hc_words: [u32; 8] = randprotocol_core::notes::word8_from_bytes(hc.as_bytes()).unwrap();
        let mut pv = [0u64; randprotocol_core::types::pv::NUM];
        pv[randprotocol_core::types::pv::TIER] = shape.tier as u64;
        for k in 0..8 {
            pv[randprotocol_core::types::pv::OUT0 + k] = 100 + k as u64;
            pv[randprotocol_core::types::pv::HC0 + k] = hc_words[k] as u64;
        }
        let covered = CoveredBundle { public_values: pv, shape };

        // Block 2: the aggregate, applied against that record.
        let aggregate = aggregate_tx(&l1, &key(7), 0, 2, vec![covered_tx.hash()], b"ok".to_vec());
        let sidecar: BTreeMap<usize, Vec<CoveredBundle>> = [(0usize, vec![covered.clone()])].into_iter().collect();
        let mut l2 = l1.clone();
        l2.set_height(2);
        l2.set_timestamp_ms(2);
        l2.apply_transactions_with_covered(std::slice::from_ref(&aggregate), &key(1).address(), &sidecar, &StubExecutor).unwrap();
        l2.record_anchor(2);
        let b2 = make_block_unchecked(&b1, &l2, vec![aggregate.clone()], &key(1));
        storage.commit(std::slice::from_ref(&b2), &l2, &[], &StubExecutor).unwrap();

        // Without the record, the replay refuses the aggregate's block: it is load-bearing.
        let without = storage.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert!(without.problem.is_some(), "the replay must refuse without the covered record");

        // Write the pruned record directly — the form the pruning pass would have produced.
        let proof_hash = Hash::digest(&covered_tx.bundle.as_ref().unwrap().proof);
        let mut pruned_tx = covered_tx.clone();
        let mut marker = PRUNED_PROOF_MARKER.to_vec();
        marker.extend_from_slice(proof_hash.as_bytes());
        pruned_tx.bundle.as_mut().unwrap().proof = marker;
        let record = TxRecord::Pruned {
            height: 1,
            index: 0,
            tx_hash: covered_tx.hash(),
            tx: pruned_tx,
            proof_hash,
            public_values: pv.to_vec(),
            shape,
        };
        storage
            .db
            .put_cf(storage.cf(CF_TXS), covered_tx.hash().as_bytes(), bincode::serialize(&record).unwrap())
            .unwrap();

        let replayed = storage.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert!(replayed.problem.is_none(), "pruned replay: {:?}", replayed.problem);
        assert_eq!(replayed.last_good, 2);
        assert_eq!(replayed.ledger, l2, "the same ledger the direct apply computed");
        assert_eq!(replayed.ledger.state_root(), l2.state_root(), "the same root");
        assert_eq!(replayed.ledger.supply(), l2.supply(), "the same counters");
        assert_eq!(replayed.ledger.unsealed_fees(), l2.unsealed_fees(), "the same bucket");
        assert_eq!(
            replayed.stored.as_ref().map(|l| l.state_root()),
            Some(replayed.ledger.state_root()),
            "the stored ledger is handed over"
        );
    }

    #[test]
    fn verify_chain_hands_over_the_stored_ledger_it_loaded() {
        let (_d, st, gs, _) = chain_fixture(5);
        for mode in [VerifyMode::Quick, VerifyMode::Replay, VerifyMode::Full] {
            let loads = st.ledger_loads();
            let c = st.verify_chain(&gs, mode, &StubExecutor).unwrap();
            assert!(c.is_ok(), "{:?}", c.problem);
            assert_eq!(st.ledger_loads(), loads + 1, "{mode:?}: one load");
            let stored = c.stored.expect("the stored ledger is handed over");
            assert_eq!(stored.state_root(), st.load_ledger(&StubExecutor).unwrap().state_root());
        }
    }

    #[test]
    fn verify_chain_hands_over_nothing_when_it_found_a_problem() {
        let (_d, st, gs, _) = chain_fixture(6);
        st.overwrite_block_bytes_for_testing(4, b"garbage").unwrap();
        let c = st.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert!(!c.is_ok());
        assert!(c.stored.is_none());
    }

    /// A committed block 1 carrying `n` stub-proved bundles, each with its own nullifiers and
    /// commitments, and the ledger after it.
    fn block_of_stub_bundles(n: u8) -> (tempfile::TempDir, Storage, GenesisState, Vec<Transaction>, Ledger) {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let gs = genesis_of(7, &[&key(1)], vec![], 100);
        storage.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();
        let txs: Vec<Transaction> = (0..n)
            .map(|i| bundle_tx(&ledger, [[21 + i as u32; 8], [41 + i as u32; 8]], [[61 + i as u32; 8], [81 + i as u32; 8]], bundle_fee()))
            .collect();
        let b1 = make_block(&gs.block, &mut ledger, txs.clone(), &key(1));
        storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        (dir, storage, gs, txs, ledger)
    }

    /// INTERFACE-9 (issue #51), the rescan half: the pruning pass walked every seal mark the
    /// store ever held on every pass — reading each one's mark again, and each eligible one's
    /// record — so its work grew with the chain's whole sealed history, every 16 blocks, for
    /// ever. A pass must visit only the marks whose window has passed and that it has not
    /// already pruned: a height index, drained as it prunes.
    #[test]
    fn the_sealed_pruning_pass_visits_only_the_marks_whose_window_passed_once() {
        let (_d, storage, _gs, txs, _ledger) = block_of_stub_bundles(3);
        let read = stub_proof_reader(&txs);
        let aggregate = Hash::digest(b"the covering aggregate");
        storage.mark_sealed(txs[0].hash(), aggregate, 2).unwrap();
        storage.mark_sealed(txs[1].hash(), aggregate, 2).unwrap();
        storage.mark_sealed(txs[2].hash(), Hash::digest(b"a later aggregate"), 10).unwrap();

        let examined = |f: &dyn Fn() -> u64| {
            let before = storage.seal_rows_examined();
            let pruned = f();
            (pruned, storage.seal_rows_examined() - before)
        };
        let pass = |head: u64, max: u64| storage.prune_sealed_with(head, 4, max, &read).unwrap();

        assert_eq!(examined(&|| pass(6, u64::MAX)), (2, 2), "the two sealed at 2 are due at 6; the third is not visited");
        assert_eq!(examined(&|| pass(6, u64::MAX)), (0, 0), "a second pass has nothing left to visit");
        assert_eq!(examined(&|| pass(13, u64::MAX)), (0, 0), "sealed at 10, due at 14");
        assert_eq!(examined(&|| pass(14, u64::MAX)), (1, 1), "the third, once");
        assert_eq!(examined(&|| pass(100, u64::MAX)), (0, 0), "and nothing after");
        for tx in &txs {
            assert!(matches!(storage.tx_record(&tx.hash()).unwrap(), Some(TxRecord::Pruned { .. })));
        }
    }

    /// The per-pass bound: a backlog (a node that turned pruning on late, or the first pass after
    /// the index is backfilled) drains `max` bundles a pass, visiting no more than it prunes.
    #[test]
    fn the_sealed_pruning_pass_drains_a_backlog_a_bounded_step_at_a_time() {
        let (_d, storage, _gs, txs, _ledger) = block_of_stub_bundles(3);
        let read = stub_proof_reader(&txs);
        for tx in &txs {
            storage.mark_sealed(tx.hash(), Hash::digest(b"the covering aggregate"), 2).unwrap();
        }
        for expect in [2, 1, 0] {
            let before = storage.seal_rows_examined();
            assert_eq!(storage.prune_sealed_with(100, 4, 2, &read).unwrap(), expect);
            assert_eq!(storage.seal_rows_examined() - before, expect, "visited no more than it pruned");
        }
    }

    /// A store sealed by a build without the height index (its marks carry none) gets the index
    /// at open, once, so the pass still reaches every mark.
    #[test]
    fn a_store_sealed_before_the_height_index_gets_it_at_open() {
        let (dir, storage, _gs, txs, _ledger) = block_of_stub_bundles(2);
        // The marks as the older build wrote them: the `t` rows alone, no index, no marker.
        for tx in &txs {
            storage
                .db
                .put_cf(storage.cf(CF_SEALS), [b"t".as_slice(), tx.hash().as_bytes()].concat(), bincode::serialize(&(Hash::digest(b"agg"), 2u64)).unwrap())
                .unwrap();
        }
        storage.db.delete_cf(storage.cf(CF_META), META_SEAL_HEIGHTS_BUILT.as_bytes()).unwrap();
        drop(storage);
        let storage = Storage::open(dir.path()).unwrap();
        assert_eq!(storage.prune_sealed_with(6, 4, u64::MAX, &stub_proof_reader(&txs)).unwrap(), 2, "both marks reached");
        assert!(storage.get_meta_raw(META_SEAL_HEIGHTS_BUILT).unwrap().is_some(), "and the index marked built");
    }

    /// The index's rows are the block's to delete like every other seal row: history pruning and
    /// truncation — over a decodable block or an undecodable one — leave none behind for a
    /// bundle or an aggregate they drop.
    #[test]
    fn history_pruning_and_truncation_drop_the_height_index_rows() {
        let seal_heights = |s: &Storage| {
            s.db.iterator_cf(s.cf(CF_SEALS), IteratorMode::Start)
                .filter(|kv| kv.as_ref().unwrap().0.first() == Some(&b'h'))
                .count()
        };
        // Truncation below the covering aggregate's height drops the index row with the mark.
        let (_d, storage, gs, covered_tx, at_1) = chain_with_a_stub_aggregate();
        assert_eq!(seal_heights(&storage), 1, "the aggregate's commit indexed its cover");
        storage.truncate_to(&gs, 1, &at_1).unwrap();
        assert_eq!(seal_heights(&storage), 0, "truncated with the aggregate");
        assert!(storage.sealed_by(&covered_tx.hash()).unwrap().is_none());
        // Likewise when the aggregate's block no longer decodes (found from the rows themselves).
        let (_d, storage, gs, _covered_tx, at_1) = chain_with_a_stub_aggregate();
        storage.overwrite_block_bytes_for_testing(3, b"garbage").unwrap();
        storage.truncate_to(&gs, 1, &at_1).unwrap();
        assert_eq!(seal_heights(&storage), 0, "truncated over an undecodable aggregate");
        // History pruning of the covered block drops it too.
        let (_d, storage, _gs, _covered_tx, _at_1) = chain_with_a_stub_aggregate();
        assert_eq!(storage.prune_history(u64::MAX, 2, 16).unwrap(), 1);
        assert_eq!(seal_heights(&storage), 0, "history pruning took the index row with the bundle's block");
    }

    /// Block 1 a stub-proved bundle, block 2 empty, block 3 an aggregate covering it — stored
    /// unchecked, the seal rows being storage's, written by `commit` off the transaction (the
    /// truncation tests' construction). Returns the ledger at block 1, what a truncation to it installs.
    fn chain_with_a_stub_aggregate() -> (tempfile::TempDir, Storage, GenesisState, Transaction, Ledger) {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let gs = genesis_of(7, &[&key(1)], vec![], 100);
        storage.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();
        let covered = bundle_tx(&ledger, [[21; 8], [22; 8]], [[23; 8], [24; 8]], bundle_fee());
        let b1 = make_block(&gs.block, &mut ledger, vec![covered.clone()], &key(1));
        storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let aggregate = aggregate_tx(&ledger, &key(7), 0, 2, vec![covered.hash()], b"ok".to_vec());
        let b2 = make_block_unchecked(&b1, &ledger, vec![], &key(1));
        storage.commit(std::slice::from_ref(&b2), &ledger, &[], &StubExecutor).unwrap();
        let b3 = make_block_unchecked(&b2, &ledger, vec![aggregate], &key(1));
        storage.commit(std::slice::from_ref(&b3), &ledger, &[], &StubExecutor).unwrap();
        (dir, storage, gs, covered, ledger)
    }

    /// INTERFACE-9 (issue #51), the second copy: the pruning pass rewrote a sealed bundle's
    /// `CF_TXS` record to the pruned form and left the same transaction, raw ~1.3 MB proof and
    /// all, in its block's `CF_BLOCKS` row — so the disk the pass exists to give back stayed
    /// spent. The block row must shrink with the record, to exactly the form a block synced in
    /// sealed form is stored in (the marker where the proof was, every other transaction as it
    /// was), under the same block hash; and the startup replay, which then meets the marker,
    /// must still verify the block — through the pruned branch, bound to the record.
    #[test]
    fn a_pruned_bundle_shrinks_its_block_row_too_and_the_startup_replay_still_verifies() {
        let (_d, storage, gs, txs, ledger) = block_of_stub_bundles(2);
        let before = storage.block_by_height(1).unwrap().unwrap();
        storage.mark_sealed(txs[0].hash(), Hash::digest(b"the covering aggregate"), 2).unwrap();
        assert_eq!(storage.prune_sealed_with(6, 4, u64::MAX, &stub_proof_reader(&txs)).unwrap(), 1);

        let after = storage.block_by_height(1).unwrap().unwrap();
        let Some(TxRecord::Pruned { tx: pruned_tx, .. }) = storage.tx_record(&txs[0].hash()).unwrap() else {
            panic!("the record is pruned")
        };
        let proof = &after.transactions[0].bundle.as_ref().unwrap().proof;
        assert!(proof.starts_with(PRUNED_PROOF_MARKER), "the block row carries the marker, not the raw proof");
        assert_eq!(proof.len(), PRUNED_PROOF_MARKER.len() + 32);
        assert_eq!(after.transactions[0], pruned_tx, "the block row and the record hold one form");
        assert_eq!(after.transactions[1], txs[1], "the unsealed bundle keeps its raw proof");
        assert_eq!(after.hash(), before.hash(), "the same block");
        assert!(after.verify_tx_root(), "under the same certified root");
        assert_eq!(storage.block_by_hash(&before.hash()).unwrap(), Some(after.clone()));

        // The replay meets the marker and verifies it through the record, to the same state.
        let check = storage.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert_eq!((check.problem, check.last_good), (None, 1));
        assert_eq!(check.ledger.state_root(), ledger.state_root());
        // It really is the pruned branch: a record vouching for another digest fails the block.
        let Some(TxRecord::Pruned { height, index, tx_hash, tx, proof_hash, mut public_values, shape }) =
            storage.tx_record(&txs[0].hash()).unwrap()
        else {
            unreachable!()
        };
        public_values[randprotocol_core::types::pv::OUT0] ^= 1;
        storage.put_pruned(&TxRecord::Pruned { height, index, tx_hash, tx, proof_hash, public_values, shape }).unwrap();
        let check = storage.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert_eq!(check.last_good, 0);
        assert!(check.problem.as_deref().is_some_and(|p| p.starts_with("block 1 does not apply")), "{:?}", check.problem);
    }

    /// A store whose records an older build pruned kept their raw block rows; the next pass that
    /// reaches their marks (the height index is backfilled at open) shrinks those rows too,
    /// rewriting nothing else.
    #[test]
    fn a_block_row_left_raw_behind_a_pruned_record_shrinks_on_the_next_pass() {
        let (_d, storage, gs, txs, ledger) = block_of_stub_bundles(1);
        let facts = stub_pruned_facts(&txs[0]);
        let proof_hash = Hash::digest(&txs[0].bundle.as_ref().unwrap().proof);
        let mut marker_tx = txs[0].clone();
        marker_tx.bundle.as_mut().unwrap().proof = [PRUNED_PROOF_MARKER, proof_hash.as_bytes().as_slice()].concat();
        // The older pass's write: the record and the proof-hash row, the block row untouched.
        let record = TxRecord::Pruned {
            height: 1,
            index: 0,
            tx_hash: txs[0].hash(),
            tx: marker_tx.clone(),
            proof_hash,
            public_values: facts.public_values.to_vec(),
            shape: facts.shape,
        };
        storage.db.put_cf(storage.cf(CF_TXS), txs[0].hash().as_bytes(), bincode::serialize(&record).unwrap()).unwrap();
        storage
            .db
            .put_cf(storage.cf(CF_SEALS), [b"p".as_slice(), proof_hash.as_bytes()].concat(), bincode::serialize(&txs[0].hash()).unwrap())
            .unwrap();
        storage.mark_sealed(txs[0].hash(), Hash::digest(b"the covering aggregate"), 2).unwrap();
        assert_eq!(storage.block_by_height(1).unwrap().unwrap().transactions[0], txs[0], "raw behind the pruned record");

        assert_eq!(storage.prune_sealed_with(6, 4, u64::MAX, &stub_proof_reader(&txs)).unwrap(), 0, "no record to rewrite");
        assert_eq!(storage.block_by_height(1).unwrap().unwrap().transactions[0], marker_tx, "the block row shrank");
        assert_eq!(storage.tx_record(&txs[0].hash()).unwrap(), Some(record));
        let check = storage.verify_chain(&gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert_eq!((check.problem, check.last_good), (None, 1));
        assert_eq!(check.ledger.state_root(), ledger.state_root());
    }
}
