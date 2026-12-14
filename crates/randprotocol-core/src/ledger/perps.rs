//! RPL-3: perpetual futures (`docs/superpowers/plans/2026-10-03-rpl3-perps.md`).
//!
//! The chain does not run the exchange. It records what traders and validators send — deposits,
//! orders, cancels, withdrawal requests, oracle prices — as fixed-width words, closes each block
//! with a digest `D_h` of that block's words, and advances the exchange's state root only when a
//! prover submits one STARK that ran the engine over a window of those digests. This module holds
//! the words and the state the ledger keeps for that:
//!
//! - **The words.** [`PerpInput::words`], [`perp_digest`] and [`state_proof_segment`] are the
//!   encodings the engine's guest recomputes bit for bit; `tests/vectors/perps-v1.json` pins them
//!   so the engine's crate, which cannot depend on this one, can check it agrees.
//! - **The ledger's own state.** Trading keys and their nonce windows, the oracle, the proved
//!   root and height, the digests of the blocks not yet proved, and the withdrawals waiting on a
//!   proof to pay them. The state root ([`Perps::root`]) commits every field of it — the oracle
//!   submissions and nonces too, since they decide whether the next oracle transaction is valid —
//!   except the two per-block transient fields, which are emptied before a block's root is taken.
//!   The genesis section itself is fixed for the chain's life and committed by the genesis.
//!
//! The gate is the genesis `perps` section: without it the chain has no [`Perps`] at all.

use super::digest_log::DigestLog;
use super::{Ledger, TxError};
use crate::confidential::{ConfidentialError, ConfidentialExecutor};
use crate::crypto::{merkle_root, Address, Hash, PublicKey, Signature};
use crate::notes::{word8_from_bytes, word8_to_bytes, Envelope, ShieldedAddress, Word8, MAX_NOTE_VALUE};
use crate::types::transaction::{Action, Transaction};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Word 0 of a state proof's public segment. The guest refuses a version it was not written for.
pub const PERP_VERSION: u32 = 1;
/// The most payout notes one state proof may create: [`super::MAX_LEAVES_PER_TX`] (8), since a
/// `PerpStateProof` carries no bundle whose commitments would share that budget.
pub const MAX_PERP_PAYOUTS: usize = 8;

/// Engine v2 fork: of the [`MAX_PERP_PAYOUTS`] pending requests, at most this many may be
/// refundable deposits, so withdrawals always keep `MAX_PERP_PAYOUTS - MAX_PENDING_REFUNDS` (4) of
/// the window's payout slots: deposits cannot crowd them out (with at most one pending refund per
/// account, [`check_refund_room`]).
pub const MAX_PENDING_REFUNDS: usize = 4;
/// A validator's oracle price older than this many blocks no longer counts towards the median.
pub const ORACLE_STALE_BLOCKS: u64 = 30;
/// The most words [`perp_digest`] absorbs per sponge call: with the domain word and the eight
/// words of the running digest, `1 + 8 + 4000` stays under the `POSEIDON2` syscall's 4 096-word
/// cap, so the guest computes the same digest in the same calls.
pub const DIGEST_CHUNK_WORDS: usize = 4000;

/// The Poseidon2 domains of the perp words, mirrored from `randprotocol-zkvm`'s
/// `perps::{PERP_BLOCK, PERP_STATE, PERP_PAYOUTS}` (core cannot name the zkvm crate; a test
/// there pins the two).
pub mod domain {
    /// A block's input digest `D_h`.
    pub const BLOCK: u32 = 21;
    /// The engine's state root `R`.
    pub const STATE: u32 = 22;
    /// A state proof's payouts digest.
    pub const PAYOUTS: u32 = 23;
}

/// The tiers a zkVM proof can be made at (`randprotocol-zkvm`'s `machine::TIERS`), restated
/// because core cannot import it; a test in the zkvm crate pins the two.
pub const TIERS: [u8; 6] = [10, 12, 14, 16, 18, 20];
/// The `from` field of every withdrawal note a state proof pays: `"rpl3-pay"` in two
/// little-endian words, then zeros. Fixed, so the note's commitment is the chain's to compute
/// from the request alone, and no note made any other way can share one with a payout.
pub const PERP_FROM: Word8 = [u32::from_le_bytes(*b"rpl3"), u32::from_le_bytes(*b"-pay"), 0, 0, 0, 0, 0, 0];
// Every payout is a leaf the ledger appends itself, and a `PerpStateProof` carries no bundle:
// the per-transaction leaf budget the tree-room check reserves must hold all of them.
const _: () = assert!(MAX_PERP_PAYOUTS as u64 <= super::MAX_LEAVES_PER_TX);
/// The most blocks `max_window_blocks` may set one state proof to cover.
pub const MAX_WINDOW_BLOCKS: u64 = 64;
/// CON-60: the canonical state-proof shape (pool policy, never a validity rule). The honest
/// prover pads every proof to it, so a node can warm, reserve and keep exactly these keys: for a
/// chain whose genesis `max_tier` is `T` and a window of `n` recorded blocks,
///
/// - tier `T` (prove at the cap, whatever the window needs);
/// - input height [`canonical_input_log_height`]`(T) = clamp(T − 2, 7, 16)`, reached by appending
///   zero words to the guest's witness until it is [`canonical_witness_words`]`(T) =
///   2^h − 1` words long (the guest reads only the words it counts; the padding is never read).
///   `T − 2` keeps the input digest's Poseidon2 rows (one per four words, so 2^(T−4)) at half
///   the tier's 2^(T−3) budget (16 384 of 32 768 rows at `T` = 18); 16 is the input table's height for the most words a proof may carry
///   (`u16::MAX`). At `T` = 18 that is 65 535 words, past the longest 64-block window at 24
///   inputs a block (≈ 33 000 words with the state); at `T` = 16, 16 383 words — a prover
///   shortens a window that does not fit;
/// - public height [`segment_public_log_height`]`(32 + 8n)` — 7 for 1..=11 blocks, 8 for 12..=27,
///   9 for 28..=59, 10 for 60..=64: at most four shapes per chain;
/// - the engine's program height, and no keccak or sha256 table.
pub fn canonical_input_log_height(max_tier: u8) -> u8 {
    max_tier.saturating_sub(2).clamp(7, 16)
}

/// CON-60: the length the honest prover pads its witness to — the longest witness of
/// [`canonical_input_log_height`]: `2^h − 1` words (the input table holds `n + 1` rows).
pub fn canonical_witness_words(max_tier: u8) -> usize {
    (1usize << canonical_input_log_height(max_tier)) - 1
}

/// The public-table height a segment of `words` words declares — `randprotocol-zkvm`'s
/// `tables::public::public_log_height` restated (core cannot name the zkvm crate; a test there
/// pins the two): `log2(next_pow2(max(words + 1, 4)))`, at least 7.
pub fn segment_public_log_height(words: usize) -> u8 {
    ((words + 1).max(4).next_power_of_two().trailing_zeros() as u8).max(7)
}

/// The highest `engine_program_log_height` a genesis may pin (CON-60): a program table of 2^24
/// rows is far past any image a tier-20 proof can hold.
pub const MAX_ENGINE_PROGRAM_LOG_HEIGHT: u8 = 24;
/// The most heights `max_window_heights` may let one sparse-window state proof span (PERP-101),
/// which is also the longest a sparse chain goes without a recorded `Close`.
pub const MAX_WINDOW_HEIGHTS: u64 = 4096;
/// PERP-5: the largest `max_pending_digests` a genesis may set — a million digests, 40 MB of
/// leaves, far past any prover lag worth waiting out.
pub const MAX_PENDING_DIGESTS: u64 = 1 << 20;
/// The widest a nonce window reaches below its highest nonce: the 64 bits of `used`.
const NONCE_WINDOW: u64 = 64;
/// The most `max_block_inputs` may let one block record: the genesis bound on the perp inputs
/// (deposits, orders, cancels, withdrawals — not the `Close`) a block carries, which is what
/// bounds the engine's work per block and so a window's cycles.
pub const MAX_BLOCK_INPUTS: u32 = 1024;
/// The most perp inputs one account may have recorded in one block (a deposit counts towards the
/// account it credits), so one trader cannot take a block's whole `max_block_inputs`.
pub const MAX_ACCOUNT_INPUTS_PER_BLOCK: u32 = 8;
/// The most markets a genesis may name: the pinned engine's capacity (`perp-core`'s
/// `MAX_MARKETS`); a new engine image may raise it. A market the engine cannot hold would make
/// every window unprovable.
pub const MAX_MARKETS: u32 = 2;

/// A trader's account on the exchange: the eight words of its trading key's address. Words
/// rather than an [`Address`] because the engine, which only sees words, keys accounts by it.
pub type AccountId = Word8;

/// The account a trading key owns.
pub fn account_id(trading_key: &PublicKey) -> AccountId {
    word8_from_bytes(Address::from_public_key(trading_key).as_bytes()).expect("an address is 32 bytes")
}

// ── The perps engine v2 fork (monorepo #103, #104, #105, #107, #110) ───────────────────────────
//
// durian.market's `docs/perp-engine-v2-node-interface.md` is the contract. One activation height
// `F` for everything below; under it, and on every chain without an entry, nothing here is read
// and the state root, the persisted row and every rule are v0.8.9's byte for byte.

/// The engine V2 image's program commitment (durian.market `artifacts/perp-engine-v2.image.bin`,
/// sha256 `ccfa0b8d…3781`): `21e4bb09671077167f586b1ab39699b423af3e715d8b50188158ce0448a564a7` in
/// the chain's spelling (`word8_to_hex`). A test pins the two.
pub const ENGINE_V2_HC: Word8 =
    [0x09bbe421, 0x16771067, 0x1a6b587f, 0xb49996b3, 0x713eaf23, 0x18508b5d, 0x04ce5881, 0xa764a548];
/// The V2 image's program-table height: 14, the live image's, so its proofs are of the shapes
/// chain 22 already pins keys for (the keys are shape-only: `docs/perps.md`, "Engine v2 fork").
pub const ENGINE_V2_PROGRAM_LOG_HEIGHT: u8 = 14;
/// The heartbeat-on-move threshold the contract suggests (§5): half the smallest market's
/// breaker step — BTC-PERP's maintenance rate is 250 bps, its step 125 bps a close, so 62.
pub const ENGINE_V2_HEARTBEAT_MOVE_BPS: u32 = 62;
/// The fewest heights between two heartbeat-on-move closes (§5's suggestion).
pub const ENGINE_V2_HEARTBEAT_MIN_HEIGHTS: u64 = 10;

/// Chain 22's engine-v2 fork height: **block 1 000 000**, set by v0.8.10 (the one place it is
/// set; the table below reads it). Chain 22's head was about 620 000 at 2026-11-29 10:00Z at
/// about 0.866 blocks/s, so the height is expected around 2026-12-04 12:00Z — after the hardening
/// fork at 900 000 (`staking::CHAIN_22_HARDENING_HEIGHT`). Every validator must run a build with
/// the same height before the chain reaches it.
pub const CHAIN_22_ENGINE_V2_HEIGHT: Option<u64> = Some(1_000_000);

/// The engine-v2 fork, by genesis hash (hex): `(chain id, genesis hash, height)` — the shape of
/// `staking::HARDENING_ACTIVATIONS`. The rest of the entry is this build's constants
/// ([`ENGINE_V2_HC`], [`ENGINE_V2_PROGRAM_LOG_HEIGHT`], [`ENGINE_V2_HEARTBEAT_MOVE_BPS`],
/// [`ENGINE_V2_HEARTBEAT_MIN_HEIGHTS`]). Not consensus state: outside the state root and the
/// ledger's equality, set by `Genesis::build` from the genesis hash and restored by the node's
/// `reload_ledger` on every restart — but a consensus rule, so every validator must run a build
/// with the same row before the height arrives. A chain cut with the fork from its genesis (a
/// devnet) names it in its `perps.engine_v2` section instead ([`PerpsConfig::engine_v2`]); a row
/// here wins over the section.
pub const ENGINE_V2_ACTIVATIONS: [(u64, &str, Option<u64>); 1] =
    [(22, "29d67542941f2eb6f2c1bb68c759926f5d814c9e2c7a934292806a2d98b7e9c0", CHAIN_22_ENGINE_V2_HEIGHT)];

/// The engine-v2 fork entry of the chain whose genesis hash is `genesis_hex`, if it has a row and
/// the row's height is set ([`ENGINE_V2_ACTIVATIONS`]).
pub fn engine_v2_activation(genesis_hex: &str) -> Option<EngineV2Fork> {
    ENGINE_V2_ACTIVATIONS
        .iter()
        .find(|(_, h, _)| *h == genesis_hex)
        .and_then(|(_, _, height)| *height)
        .map(EngineV2Fork::this_builds)
}

/// The engine-v2 fork entry (contract §9): the height `F` everything activates at, the V2 image's
/// pin and the heartbeat-on-move parameters (§5).
///
/// From `F` on: a state proof whose window ends at or after `F` is verified against `hc` and
/// `program_log_height` (earlier ones against the genesis `engine_hc`); withdrawal requests are
/// refused until the ledger records the `Upgrade` input — as the first input of the first block
/// whose start finds no withdrawal request pending, with `pool` = the collateral the chain holds
/// for the exchange — and from that block on every deposit is a `RefundableDeposit` and the
/// lifetime cap of 15 accounts is gone; and under `sparse_windows` an input-less block also
/// records its `Close` when a median moved more than `heartbeat_move_bps` from the engine's
/// applied mark, at most once per `heartbeat_min_heights`. `docs/perps.md`, "Engine v2 fork".
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EngineV2Fork {
    pub fork_height: u64,
    /// The V2 image's program commitment, lowercase `word8_to_hex` in a file.
    #[serde(with = "crate::notes::word8_hex")]
    pub hc: Word8,
    pub program_log_height: u8,
    pub heartbeat_move_bps: u32,
    pub heartbeat_min_heights: u64,
}

impl EngineV2Fork {
    /// This build's entry at `fork_height`: [`ENGINE_V2_HC`], [`ENGINE_V2_PROGRAM_LOG_HEIGHT`] and
    /// the contract's heartbeat values.
    pub fn this_builds(fork_height: u64) -> EngineV2Fork {
        EngineV2Fork {
            fork_height,
            hc: ENGINE_V2_HC,
            program_log_height: ENGINE_V2_PROGRAM_LOG_HEIGHT,
            heartbeat_move_bps: ENGINE_V2_HEARTBEAT_MOVE_BPS,
            heartbeat_min_heights: ENGINE_V2_HEARTBEAT_MIN_HEIGHTS,
        }
    }

    /// The entry's own rules against the section it forks: a height of at least 1 (block 0 is the
    /// genesis); a program height a key can be built for and, where the chain pins its
    /// state-proof keys by shape, the pinned engine's height (the same four keys then serve both
    /// images); a threshold in `1..=10000` bps and an interval of at least one.
    pub fn check(&self, section: &PerpsConfig) -> Result<(), String> {
        if self.fork_height == 0 {
            return Err("perps.engine_v2.fork_height is 0 (block 0 is the genesis)".into());
        }
        if !(1..=MAX_ENGINE_PROGRAM_LOG_HEIGHT).contains(&self.program_log_height) {
            return Err(format!(
                "perps.engine_v2.program_log_height {} is outside 1..={MAX_ENGINE_PROGRAM_LOG_HEIGHT}",
                self.program_log_height
            ));
        }
        if !section.state_proof_keys.is_empty() && self.program_log_height != section.engine_program_log_height {
            return Err(format!(
                "perps.engine_v2.program_log_height {} is not the pinned keys' {} (perps.state_proof_keys are by shape)",
                self.program_log_height, section.engine_program_log_height
            ));
        }
        if !(1..=10_000).contains(&self.heartbeat_move_bps) {
            return Err(format!("perps.engine_v2.heartbeat_move_bps {} is outside 1..=10000", self.heartbeat_move_bps));
        }
        if self.heartbeat_min_heights == 0 {
            return Err("perps.engine_v2.heartbeat_min_heights is 0".into());
        }
        Ok(())
    }

    /// What the genesis hash binds for a `perps.engine_v2` section (after the section's other
    /// tagged fields): the height, the hc, the program height and the two heartbeat values.
    fn commit_bytes(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.fork_height.to_be_bytes());
        out.extend_from_slice(&word8_to_bytes(&self.hc));
        out.push(self.program_log_height);
        out.extend_from_slice(&self.heartbeat_move_bps.to_be_bytes());
        out.extend_from_slice(&self.heartbeat_min_heights.to_be_bytes());
    }
}

/// The ledger's mirror of one market's applied mark — the engine's `last_oracle` (contract §5),
/// computed from the medians the ledger records: at every recorded close with a median `m > 0`,
/// `mark = m` before the upgrade (V1 applies the median uncapped) and the breaker's step toward
/// `m` from it after ([`breaker_mark`]); `priced` is whether the last recorded close had a
/// median for the market. Tracked from the fork height on; `(0, false)` before the first
/// recorded close there.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedMark {
    pub mark: u64,
    pub priced: bool,
}

/// The V2 breaker (contract §5; perp-core `applied_mark`): from `last` toward a fresh median `m`
/// by at most `max(1, ⌊⌊last · maintenance_bps / 10 000⌋ / 2⌋)`; a market never priced
/// (`last` = 0) takes `m` as it is.
pub fn breaker_mark(last: u64, m: u64, maintenance_bps: u32) -> u64 {
    if last == 0 {
        return m;
    }
    // ⌊last · bps / 10 000⌋ fits a u64 for bps ≤ 10 000 (the section's bound), as the engine's
    // `bps_floor` computes it.
    let floor = (u128::from(last) * u128::from(maintenance_bps) / 10_000) as u64;
    let step = (floor >> 1).max(1);
    if m > last {
        m.min(last.saturating_add(step))
    } else {
        m.max(last.saturating_sub(step))
    }
}

/// The ledger's engine-v2 state, from the fork height on (`None` before it, and always on a
/// chain without the fork): committed by the root ([`Perps::root`]) and persisted
/// ([`PERSISTED_EXT_TAG_4`]) only once it exists.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineV2State {
    /// The block whose first input is the `Upgrade`, and the `pool` it carries — fixed at the
    /// close of the block before it, the first close at or after the fork height that finds no
    /// withdrawal request pending. `None` during the drain.
    pub upgrade: Option<(u64, u64)>,
    /// The applied-mark mirror by market ([`AppliedMark`]).
    pub marks: BTreeMap<u32, AppliedMark>,
    /// The height of the last heartbeat-on-move close (contract §5), `None` before the first.
    pub last_move_heartbeat: Option<u64>,
    /// Refundable deposits waiting on a state proof (tag 7), by request id — the transaction's
    /// hash, as a withdrawal's. Paid back, as a note to the deposit's refund recipient, when the
    /// engine could not seat the account; settled with no payout when it could. Each counts
    /// toward [`MAX_PERP_PAYOUTS`] with the pending withdrawals.
    pub refunds: BTreeMap<Word8, PendingWithdrawal>,
}

impl EngineV2State {
    /// Whether the `Upgrade` is fixed (it is recorded in, or was recorded before, the block
    /// `upgrade.0`).
    pub fn upgraded(&self) -> bool {
        self.upgrade.is_some()
    }

    /// The commitment [`Perps::root`] folds in.
    fn root(&self) -> Hash {
        let marks: Vec<Hash> = self
            .marks
            .iter()
            .map(|(market, m)| {
                let mut buf = Vec::with_capacity(13);
                buf.extend_from_slice(&market.to_be_bytes());
                buf.extend_from_slice(&m.mark.to_be_bytes());
                buf.push(m.priced as u8);
                Hash::digest_domain(b"rand-perp-v2-mark-1", &buf)
            })
            .collect();
        let refunds: Vec<Hash> = self
            .refunds
            .iter()
            .map(|(request, w)| {
                let buf = bincode::serialize(&(request, w)).expect("a pending refund serializes");
                Hash::digest_domain(b"rand-perp-v2-refund-1", &buf)
            })
            .collect();
        let mut buf = Vec::with_capacity(17 + 9 + 64);
        match self.upgrade {
            Some((h, pool)) => {
                buf.push(1);
                buf.extend_from_slice(&h.to_be_bytes());
                buf.extend_from_slice(&pool.to_be_bytes());
            }
            None => buf.push(0),
        }
        match self.last_move_heartbeat {
            Some(h) => {
                buf.push(1);
                buf.extend_from_slice(&h.to_be_bytes());
            }
            None => buf.push(0),
        }
        buf.extend_from_slice(merkle_root(&marks).as_bytes());
        buf.extend_from_slice(merkle_root(&refunds).as_bytes());
        Hash::digest_domain(b"rand-perps-v2-state-1", &buf)
    }
}

/// One market of the genesis section. The engine's own copy of these numbers is in its state, so
/// the root the genesis names already commits to them; the ledger keeps them to refuse an order
/// for a market that does not exist.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarketSpec {
    pub id: u32,
    pub symbol: String,
    /// The size increment, in base atomic units.
    pub lot: u64,
    /// The price increment, in quote atomic units per `BASE_UNIT` of base.
    pub tick: u64,
    pub max_leverage: u32,
    pub maintenance_bps: u32,
    pub taker_fee_bps: u32,
    pub maker_fee_bps: u32,
}

/// The genesis `perps` section.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PerpsConfig {
    /// The asset deposits are made in and withdrawals paid in: 0 is RAND.
    pub collateral_asset: u32,
    /// The highest tier a state proof may be made at, which bounds what one costs to verify.
    pub max_tier: u8,
    /// The most blocks one state proof may cover.
    pub max_window_blocks: u64,
    /// The most perp inputs (deposits, orders, cancels, withdrawals; not the `Close`) one block
    /// may record, `1..=MAX_BLOCK_INPUTS`. With `max_window_blocks` it bounds a window's engine
    /// work, so an operator sizes the two against the engine's cycle budget at `max_tier`.
    pub max_block_inputs: u32,
    /// The smallest deposit, in collateral units; 0 (the default) is no floor. Below
    /// `MAX_NOTE_VALUE`.
    #[serde(default)]
    pub min_deposit: u64,
    /// The engine guest's program commitment: a state proof of any other program is refused.
    #[serde(with = "crate::notes::word8_hex")]
    pub engine_hc: Word8,
    /// The engine's state root at height 0.
    #[serde(with = "crate::notes::word8_hex")]
    pub genesis_root: Word8,
    pub markets: Vec<MarketSpec>,
    /// Audit v10, PERP-6 (genesis-gated, default off): a state proof whose payouts total more
    /// collateral than the exchange holds — `initial_collateral + collateral_in − collateral_out`
    /// ([`Perps::collateral_held`]) — is refused `PayoutExceedsCollateral`, at validate and at
    /// apply. The engine pays only what it holds, so an honest proof never trips it; a proof that
    /// does is an engine fault, and the chain refuses to mint collateral the exchange was never
    /// given. Off, the payout is bounded by its request alone (the v0 rule; documented as a hole).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bound_payouts: bool,
    /// PERP-6: the collateral the engine's genesis state already holds (its accounts and
    /// insurance fund), in collateral units — what [`Perps::collateral_held`] starts from. 0 for a
    /// fresh engine.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub initial_collateral: u64,
    /// PERP-101 (genesis-gated, default off): sparse windows. A block that records no perp input
    /// records no digest either — the engine is not run over it — unless `max_window_heights`
    /// heights have passed since the last recorded digest (or the proved height), when its
    /// `Close` is recorded as a heartbeat so funding, marks and liquidations still run at least
    /// that often and every window stays reachable. A state proof then spans at most
    /// `max_window_heights` heights, ends at a recorded height and runs the engine over every
    /// digest recorded inside its span — at most `max_window_blocks` of them. Off (chain 21),
    /// every block records a digest and a window is `max_window_blocks` consecutive heights.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sparse_windows: bool,
    /// PERP-101: the most heights one state proof may span under `sparse_windows`, and the
    /// heartbeat interval above; `max_window_blocks..=MAX_WINDOW_HEIGHTS`. 0 (and only 0)
    /// without `sparse_windows`.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub max_window_heights: u64,
    /// CON-60 (genesis-gated, default 0 = unpinned): the program-table height of the engine
    /// image `engine_hc` names (`program::program_log_height` of its word count; `rand perp
    /// image-hc` prints it). Set, a state proof must declare exactly this height and no keccak
    /// or sha256 table — the engine calls neither — or it is refused `ProofRefused` from its
    /// header, before any verifier key is built; what is left free is the tier (at most
    /// `max_tier`) and the input height, a handful of keys. Unset (chain 21), the header is
    /// only ranged, as for any call.
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub engine_program_log_height: u8,
    /// PERP-5 (genesis-gated, default 0 = off): the most recorded digests no state proof has
    /// covered before the exchange takes no more inputs. While the log holds this many, a
    /// deposit, order, cancel or withdrawal request is refused `DigestLogFull` (not permanent:
    /// it is accepted once a proof drains the log), so with no prover the log stops growing with
    /// trading; only the `sparse_windows` heartbeat, one digest per `max_window_heights` heights,
    /// still records, which keeps every window reachable. Requires `sparse_windows` (a dense
    /// chain must record every block); `max_window_blocks..=MAX_PENDING_DIGESTS`. Off (chain
    /// 21), the log grows one digest a block until a proof lands.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub max_pending_digests: u64,
    /// CON-601 (genesis-gated, default empty = unpinned): the state-proof verifier keys this chain
    /// admits, each a shape and the SHA-256 of its precomputed key file. Set, a state proof whose
    /// declared shape is not one listed here is refused `ProofRefused` from its header alone, at
    /// validate and at apply, **before any verifier key is built**; and a node never builds a
    /// listed key either — it loads each from the shipped file whose SHA-256 is listed
    /// (`randprotocol-node`'s `perps_key`), and refuses to start without them. That is what lets a
    /// 2 GB validator apply a block carrying a tier-18 state proof: the build peaks at ~3.3–4 GB,
    /// the loaded key is ~14 KB (`docs/perps.md`, CON-601). Requires `engine_program_log_height`;
    /// at most [`MAX_STATE_PROOF_KEYS`], in strictly increasing shape order. Empty (chain 21),
    /// keys are built on demand under the CON-60 rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub state_proof_keys: Vec<StateProofKeyPin>,
    /// The engine-v2 fork (genesis-gated, default absent), for a chain cut with it — a devnet,
    /// or a later chain that starts on the V1 engine and moves at a height it names. A running
    /// chain gets it from this build's table instead ([`ENGINE_V2_ACTIVATIONS`], which wins).
    /// Absent (chains 21, 22), the genesis hash and the persisted row are unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_v2: Option<EngineV2Fork>,
}

/// CON-601: the most state-proof keys a genesis may pin — the canonical cache's size
/// (`randprotocol-zkvm`'s `PERP_CANONICAL_KEYS`), where the node installs them. A chain's canonical
/// set is four (one per public height of a 1..=64-block window).
pub const MAX_STATE_PROOF_KEYS: usize = 8;

/// CON-601: one pinned state-proof verifier key — the shape a state proof declares (its tier and
/// the declared table heights a key is built for; no keccak or sha256 table, the engine calls
/// neither) and the SHA-256 of the key file, the vendored machine's `VerifierKeyBlob::to_bytes()`
/// for that shape. Field order is the shape order the list is sorted in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateProofKeyPin {
    pub tier: u8,
    pub program_log_height: u8,
    pub input_log_height: u8,
    pub public_log_height: u8,
    pub poseidon2_log_height: u8,
    /// Lowercase hex in the file.
    #[serde(with = "sha256_hex")]
    pub sha256: [u8; 32],
}

impl StateProofKeyPin {
    /// The proof shape this pin admits (no keccak or sha256 table).
    pub fn shape(&self) -> crate::confidential::ProofShape {
        crate::confidential::ProofShape {
            tier: self.tier,
            program_log_height: self.program_log_height,
            input_log_height: self.input_log_height,
            keccak_log_height: 0,
            sha256_log_height: 0,
            public_log_height: self.public_log_height,
            poseidon2_log_height: self.poseidon2_log_height,
        }
    }

    /// Whether a proof declaring `shape` is the one this pin admits.
    pub fn admits(&self, shape: &crate::confidential::ProofShape) -> bool {
        self.shape() == *shape
    }

    /// The pin's SHA-256 as lowercase hex.
    pub fn sha256_hex(&self) -> String {
        self.sha256.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The shape's sort key: the five heights in field order.
    fn shape_key(&self) -> [u8; 5] {
        [self.tier, self.program_log_height, self.input_log_height, self.public_log_height, self.poseidon2_log_height]
    }

    /// What the genesis hash binds per pin: the five heights, then the digest.
    fn commit_bytes(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.shape_key());
        out.extend_from_slice(&self.sha256);
    }
}

/// CON-601: the pinned state-proof shapes of a chain whose max tier is `max_tier` and whose engine
/// image's program height is `engine_program_log_height` — the canonical shapes
/// ([`canonical_input_log_height`]): tier `max_tier`, the tier's full poseidon2 height `t + 2`
/// (`rand perp prove` declares it at a pinned tier), and one per public height a window of
/// `1..=max_window_blocks` recorded blocks declares. The shapes only; the digests come from the key
/// files. What `deploy/cut-chain22-genesis.sh` pins and `rand-node keygen-perp-vk` exports.
pub fn canonical_state_proof_shapes(max_tier: u8, engine_program_log_height: u8, max_window_blocks: u64) -> Vec<crate::confidential::ProofShape> {
    let mut publics: Vec<u8> = (1..=max_window_blocks.max(1)).map(|n| segment_public_log_height(state_proof_segment_words(n as usize))).collect();
    publics.dedup();
    publics
        .into_iter()
        .map(|public_log_height| crate::confidential::ProofShape {
            tier: max_tier,
            program_log_height: engine_program_log_height,
            input_log_height: canonical_input_log_height(max_tier),
            keccak_log_height: 0,
            sha256_log_height: 0,
            public_log_height,
            poseidon2_log_height: max_tier.saturating_add(2),
        })
        .collect()
}

/// The fixed head of a state proof's public segment ([`state_proof_segment`]): the version, the
/// two heights, the two roots, the payouts digest, the fees and the block count.
pub const STATE_PROOF_SEGMENT_HEAD_WORDS: usize = 1 + 2 + 2 + 8 + 8 + 8 + 2 + 1;

/// The length of the public segment of a state proof over `n` recorded blocks
/// ([`state_proof_segment`]): its fixed head and eight words a block.
pub fn state_proof_segment_words(n: usize) -> usize {
    STATE_PROOF_SEGMENT_HEAD_WORDS + 8 * n
}

mod sha256_hex {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(d: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&d.iter().map(|b| format!("{b:02x}")).collect::<String>())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let s = String::deserialize(d)?;
        let bad = || serde::de::Error::custom(format!("sha256 {s:?} is not 64 lowercase hex characters"));
        if s.len() != 64 || !s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
            return Err(bad());
        }
        let mut out = [0u8; 32];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| bad())?;
        }
        Ok(out)
    }
}

// Audit v10's fields are left out of a written genesis file while at their defaults, so a file this
// build writes for a chain that sets none of them is the file v0.8.0 wrote and still reads
// (`PerpsConfig` is `deny_unknown_fields`). JSON only: the section is never bincode-encoded whole
// (the hash takes `commit_bytes`, the store `Perps::encode_persisted`).
fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}
fn is_zero_u8(v: &u8) -> bool {
    *v == 0
}

/// [`PerpsConfig`] as it was bound into the genesis hash before audit v10 (chains up to 21): the
/// shape `PerpsConfig::commit_bytes` serializes first, so a genesis that leaves every later field
/// at its default hashes byte-for-byte as it did.
#[derive(Serialize)]
struct PerpsConfigV0<'a> {
    collateral_asset: u32,
    max_tier: u8,
    max_window_blocks: u64,
    max_block_inputs: u32,
    min_deposit: u64,
    engine_hc: &'a Word8,
    genesis_root: &'a Word8,
    markets: &'a [MarketSpec],
}

impl PerpsConfig {
    /// What the genesis hash binds for this section: the pre-audit-v10 shape's bincode, then
    /// each later field tagged by name and only when it is not its default — `b"bound_payouts"`
    /// ‖ `0x01`, `b"initial_collateral"` ‖ be64 — so chain 21's file (which sets none of them)
    /// commits to exactly the bytes it did at its cut, and any field set is a different chain.
    pub fn commit_bytes(&self) -> Vec<u8> {
        let v0 = PerpsConfigV0 {
            collateral_asset: self.collateral_asset,
            max_tier: self.max_tier,
            max_window_blocks: self.max_window_blocks,
            max_block_inputs: self.max_block_inputs,
            min_deposit: self.min_deposit,
            engine_hc: &self.engine_hc,
            genesis_root: &self.genesis_root,
            markets: &self.markets,
        };
        let mut out = bincode::serialize(&v0).expect("serializes");
        if self.bound_payouts {
            out.extend_from_slice(b"bound_payouts");
            out.push(1);
        }
        if self.initial_collateral != 0 {
            out.extend_from_slice(b"initial_collateral");
            out.extend_from_slice(&self.initial_collateral.to_be_bytes());
        }
        if self.sparse_windows {
            out.extend_from_slice(b"sparse_windows");
            out.push(1);
        }
        if self.max_window_heights != 0 {
            out.extend_from_slice(b"max_window_heights");
            out.extend_from_slice(&self.max_window_heights.to_be_bytes());
        }
        if self.engine_program_log_height != 0 {
            out.extend_from_slice(b"engine_program_log_height");
            out.push(self.engine_program_log_height);
        }
        if self.max_pending_digests != 0 {
            out.extend_from_slice(b"max_pending_digests");
            out.extend_from_slice(&self.max_pending_digests.to_be_bytes());
        }
        // CON-601: the pinned state-proof keys, tagged, counted, each shape and digest.
        if !self.state_proof_keys.is_empty() {
            out.extend_from_slice(b"state_proof_keys");
            out.extend_from_slice(&(self.state_proof_keys.len() as u32).to_be_bytes());
            for k in &self.state_proof_keys {
                k.commit_bytes(&mut out);
            }
        }
        // The engine-v2 fork, when the genesis names one (a devnet's; a running chain's comes
        // from the table and is not in its hash).
        if let Some(f) = &self.engine_v2 {
            out.extend_from_slice(b"engine_v2");
            f.commit_bytes(&mut out);
        }
        out
    }

    /// CON-601: the pin admitting a state proof of `shape`, when this chain pins its keys.
    pub fn pinned_state_proof_key(&self, shape: &crate::confidential::ProofShape) -> Option<&StateProofKeyPin> {
        self.state_proof_keys.iter().find(|k| k.admits(shape))
    }

    /// CON-601: [`PerpsConfig::state_proof_keys`]' own rules (part of [`Self::check`]).
    fn check_state_proof_keys(&self) -> Result<(), String> {
        let keys = &self.state_proof_keys;
        if keys.is_empty() {
            return Ok(());
        }
        if self.engine_program_log_height == 0 {
            return Err("perps.state_proof_keys is set without engine_program_log_height (the keys are for the pinned engine's shape)".into());
        }
        if keys.len() > MAX_STATE_PROOF_KEYS {
            return Err(format!("perps.state_proof_keys lists {} keys, more than {MAX_STATE_PROOF_KEYS}", keys.len()));
        }
        let max_public = segment_public_log_height(state_proof_segment_words(self.max_window_blocks as usize));
        for (i, k) in keys.iter().enumerate() {
            let at = format!("perps.state_proof_keys[{i}]");
            if !TIERS.contains(&k.tier) || k.tier > self.max_tier {
                return Err(format!("{at}: tier {} is not a proof tier at most max_tier {}", k.tier, self.max_tier));
            }
            if k.program_log_height != self.engine_program_log_height {
                return Err(format!("{at}: program height {} is not the engine's {}", k.program_log_height, self.engine_program_log_height));
            }
            if !(1..=k.tier.saturating_add(2).min(16)).contains(&k.input_log_height) {
                return Err(format!("{at}: input height {} is outside 1..={}", k.input_log_height, k.tier.saturating_add(2).min(16)));
            }
            if !(7..=max_public).contains(&k.public_log_height) {
                return Err(format!("{at}: public height {} is outside 7..={max_public}, the heights a window of 1..={} blocks declares", k.public_log_height, self.max_window_blocks));
            }
            let p2_max = k.tier + 2;
            if k.poseidon2_log_height > p2_max || k.poseidon2_log_height < 8 || (p2_max - k.poseidon2_log_height) % 2 != 0 {
                return Err(format!("{at}: poseidon2 height {} is not one a tier-{} proof declares (8, 10, …, {p2_max})", k.poseidon2_log_height, k.tier));
            }
            if i > 0 && keys[i - 1].shape_key() >= k.shape_key() {
                return Err(format!("{at}: the keys are not in strictly increasing shape order (a shape listed twice?)"));
            }
        }
        Ok(())
    }

    pub fn check(&self) -> Result<(), String> {
        if self.initial_collateral >= MAX_NOTE_VALUE {
            return Err(format!(
                "perps.initial_collateral {} is not below the note bound 2^63",
                self.initial_collateral
            ));
        }
        if !TIERS.contains(&self.max_tier) {
            return Err(format!("perps.max_tier {} is not a proof tier ({TIERS:?})", self.max_tier));
        }
        if !(1..=MAX_WINDOW_BLOCKS).contains(&self.max_window_blocks) {
            return Err(format!(
                "perps.max_window_blocks {} is outside 1..={MAX_WINDOW_BLOCKS}",
                self.max_window_blocks
            ));
        }
        if self.sparse_windows {
            if !(self.max_window_blocks..=MAX_WINDOW_HEIGHTS).contains(&self.max_window_heights) {
                return Err(format!(
                    "perps.max_window_heights {} is outside max_window_blocks..={MAX_WINDOW_HEIGHTS} ({}..={MAX_WINDOW_HEIGHTS})",
                    self.max_window_heights, self.max_window_blocks
                ));
            }
        } else if self.max_window_heights != 0 {
            return Err(format!(
                "perps.max_window_heights {} is set without sparse_windows",
                self.max_window_heights
            ));
        }
        if self.max_pending_digests != 0 {
            if !self.sparse_windows {
                return Err(format!("perps.max_pending_digests {} is set without sparse_windows", self.max_pending_digests));
            }
            if !(self.max_window_blocks..=MAX_PENDING_DIGESTS).contains(&self.max_pending_digests) {
                return Err(format!(
                    "perps.max_pending_digests {} is outside max_window_blocks..={MAX_PENDING_DIGESTS} ({}..={MAX_PENDING_DIGESTS})",
                    self.max_pending_digests, self.max_window_blocks
                ));
            }
        }
        self.check_state_proof_keys()?;
        if let Some(f) = &self.engine_v2 {
            f.check(self)?;
        }
        if self.engine_program_log_height > MAX_ENGINE_PROGRAM_LOG_HEIGHT {
            return Err(format!(
                "perps.engine_program_log_height {} is above {MAX_ENGINE_PROGRAM_LOG_HEIGHT}",
                self.engine_program_log_height
            ));
        }
        if !(1..=MAX_BLOCK_INPUTS).contains(&self.max_block_inputs) {
            return Err(format!("perps.max_block_inputs {} is outside 1..={MAX_BLOCK_INPUTS}", self.max_block_inputs));
        }
        if self.min_deposit >= MAX_NOTE_VALUE {
            return Err(format!("perps.min_deposit {} is not below the note bound 2^63", self.min_deposit));
        }
        if !(1..=MAX_MARKETS as usize).contains(&self.markets.len()) {
            return Err(format!(
                "perps.markets has {} markets; a chain has 1 to {MAX_MARKETS}, the engine's capacity",
                self.markets.len()
            ));
        }
        for (i, m) in self.markets.iter().enumerate() {
            if m.id as usize != i {
                return Err(format!("perps.markets[{i}] has id {}; ids are 0, 1, … in order", m.id));
            }
            if m.lot == 0 || m.tick == 0 {
                return Err(format!("perps market {i}: lot and tick must be positive"));
            }
            if !(1..=100).contains(&m.max_leverage) {
                return Err(format!("perps market {i}: max_leverage {} is outside 1..=100", m.max_leverage));
            }
            // The engine divides by it: a market without a maintenance margin cannot be run.
            if m.maintenance_bps == 0 {
                return Err(format!("perps market {i}: maintenance_bps must be at least 1"));
            }
            for (name, bps) in [
                ("maintenance_bps", m.maintenance_bps),
                ("taker_fee_bps", m.taker_fee_bps),
                ("maker_fee_bps", m.maker_fee_bps),
            ] {
                if bps > 10_000 {
                    return Err(format!("perps market {i}: {name} {bps} exceeds 10000"));
                }
            }
        }
        Ok(())
    }
}

/// An order as its trader signs it. `side`: 0 buy, 1 sell. `kind`: 0 limit, 1 market. `tif`:
/// 0 GTC, 1 IOC, 2 post-only. The engine, not the ledger, decides whether the order is good;
/// the ledger only records it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerpOrderBody {
    pub nonce: u64,
    pub market: u32,
    pub side: u8,
    pub kind: u8,
    pub tif: u8,
    pub reduce_only: bool,
    pub price: u64,
    pub size: u64,
}

/// One market's oracle median, as a block's `Close` input carries it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerpPrice {
    pub market: u32,
    pub price: u64,
}

/// What a state proof pays against one pending withdrawal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerpPayout {
    #[serde(with = "crate::notes::word8_hex")]
    pub request: Word8,
    pub amount: u64,
}

/// One input the engine consumes, in block order. A block's inputs end with exactly one `Close`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PerpInput {
    Deposit { account: AccountId, amount: u64 },
    Order { account: AccountId, body: PerpOrderBody },
    Cancel { account: AccountId, nonce: u64, target: u64 },
    Withdraw { account: AccountId, nonce: u64, amount: u64, request: Word8 },
    Close { height: u64, time_ms: u64, medians: Vec<PerpPrice> },
    /// Engine v2 fork (tag 6): the V1 state becomes V2 holding `pool`, the collateral the chain
    /// holds for the exchange. Recorded once, as the first input of its block; no account's.
    Upgrade { pool: u64 },
    /// Engine v2 fork (tag 7): a deposit the engine seats (credited as tag 1) or, when it cannot,
    /// pays back in full as the payout of `request`.
    RefundableDeposit { account: AccountId, amount: u64, request: Word8 },
}

fn push_u64(out: &mut Vec<u32>, v: u64) {
    out.push(v as u32);
    out.push((v >> 32) as u32);
}

impl PerpInput {
    /// The account an input is from — a deposit's is the account it credits; `None` for the
    /// `Close`.
    pub fn account(&self) -> Option<&AccountId> {
        match self {
            PerpInput::Deposit { account, .. }
            | PerpInput::Order { account, .. }
            | PerpInput::Cancel { account, .. }
            | PerpInput::Withdraw { account, .. }
            | PerpInput::RefundableDeposit { account, .. } => Some(account),
            PerpInput::Close { .. } | PerpInput::Upgrade { .. } => None,
        }
    }

    /// Append this input's words: its tag (1–7), then its fields, every `u64` as two words low
    /// first and every `Word8` as its eight words. The layout is the guest's, word for word
    /// (tags 6 and 7: the engine-v2 contract §2, `[6, pool(2)]` and `[7, account(8), amount(2),
    /// request(8)]`).
    pub fn words(&self, out: &mut Vec<u32>) {
        match self {
            PerpInput::Deposit { account, amount } => {
                out.push(1);
                out.extend_from_slice(account);
                push_u64(out, *amount);
            }
            PerpInput::Order { account, body } => {
                out.push(2);
                out.extend_from_slice(account);
                push_u64(out, body.nonce);
                out.push(body.market);
                out.push(body.side as u32);
                out.push(body.kind as u32);
                out.push(body.tif as u32);
                out.push(body.reduce_only as u32);
                push_u64(out, body.price);
                push_u64(out, body.size);
            }
            PerpInput::Cancel { account, nonce, target } => {
                out.push(3);
                out.extend_from_slice(account);
                push_u64(out, *nonce);
                push_u64(out, *target);
            }
            PerpInput::Withdraw { account, nonce, amount, request } => {
                out.push(4);
                out.extend_from_slice(account);
                push_u64(out, *nonce);
                push_u64(out, *amount);
                out.extend_from_slice(request);
            }
            PerpInput::Close { height, time_ms, medians } => {
                out.push(5);
                push_u64(out, *height);
                push_u64(out, *time_ms);
                out.push(medians.len() as u32);
                for m in medians {
                    out.push(m.market);
                    push_u64(out, m.price);
                }
            }
            PerpInput::Upgrade { pool } => {
                out.push(6);
                push_u64(out, *pool);
            }
            PerpInput::RefundableDeposit { account, amount, request } => {
                out.push(7);
                out.extend_from_slice(account);
                push_u64(out, *amount);
                out.extend_from_slice(request);
            }
        }
    }
}

/// The digest of a variable-length word string under `domain`: the length first, then the words
/// in chunks of [`DIGEST_CHUNK_WORDS`], each absorbed after the running digest. The sponge does
/// not pad, so the length word is what keeps `[a]` and `[a, 0]` apart.
pub fn perp_digest(h: &dyn ConfidentialExecutor, domain: u32, words: &[u32]) -> Word8 {
    let mut acc = h.hash_domain(domain, &[words.len() as u32]);
    let mut msg = Vec::with_capacity(8 + DIGEST_CHUNK_WORDS.min(words.len()));
    for chunk in words.chunks(DIGEST_CHUNK_WORDS) {
        msg.clear();
        msg.extend_from_slice(&acc);
        msg.extend_from_slice(chunk);
        acc = h.hash_domain(domain, &msg);
    }
    acc
}

/// `perp_digest(PAYOUTS, [n, (request(8), amount_lo, amount_hi)*])`: what a state proof's
/// segment says it pays, so the ledger can hold the proof to the payouts the transaction lists.
pub fn payouts_digest(h: &dyn ConfidentialExecutor, payouts: &[PerpPayout]) -> Word8 {
    let mut w = Vec::with_capacity(1 + 10 * payouts.len());
    w.push(payouts.len() as u32);
    for p in payouts {
        w.extend_from_slice(&p.request);
        push_u64(&mut w, p.amount);
    }
    perp_digest(h, domain::PAYOUTS, &w)
}

/// A state proof's public segment, `[PERP_VERSION, from, to, R_from, R_to, payouts, fees,
/// n_blocks, D_{from+1}, …, D_to]`. The ledger builds it from its own recorded digests, so a
/// prover cannot choose which block inputs its proof ran over.
pub fn state_proof_segment(
    from: u64,
    to: u64,
    r_from: &Word8,
    r_to: &Word8,
    payouts: &Word8,
    fees: u64,
    digests: &[Word8],
) -> Vec<u32> {
    let mut w = Vec::with_capacity(state_proof_segment_words(digests.len()));
    w.push(PERP_VERSION);
    push_u64(&mut w, from);
    push_u64(&mut w, to);
    w.extend_from_slice(r_from);
    w.extend_from_slice(r_to);
    w.extend_from_slice(payouts);
    push_u64(&mut w, fees);
    w.push(digests.len() as u32);
    for d in digests {
        w.extend_from_slice(d);
    }
    w
}

/// A trading account as the ledger knows it: the key that signs for it and its nonce window.
/// Its collateral and positions are the engine's, not the ledger's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerpAccount {
    pub trading_key: PublicKey,
    /// The highest nonce accepted.
    pub nonce_high: u64,
    /// Bit `i` is set when nonce `nonce_high - i` has been accepted.
    pub used: u64,
}

impl PerpAccount {
    /// Whether nonce `n` has been accepted, as far as the window remembers: `Some(false)` above
    /// the highest or unused inside the window, `Some(true)` used, `None` more than 63 below the
    /// highest (the window has forgotten). For a node's pool (I-4: a cancel must name an order).
    pub fn nonce_seen(&self, n: u64) -> Option<bool> {
        if n > self.nonce_high {
            return Some(false);
        }
        let back = self.nonce_high - n;
        if back >= NONCE_WINDOW {
            return None;
        }
        Some(self.used & (1 << back) != 0)
    }

    /// Accept nonce `n` once. Nonces need not arrive in order — a trader may have several orders
    /// in flight — but each is good once, and one more than 63 below the highest is refused,
    /// since the window no longer remembers whether it was used.
    pub fn accept_nonce(&mut self, n: u64) -> Result<(), PerpError> {
        if n > self.nonce_high {
            let shift = n - self.nonce_high;
            self.used = if shift >= NONCE_WINDOW { 0 } else { self.used << shift };
            self.used |= 1;
            self.nonce_high = n;
            return Ok(());
        }
        let back = self.nonce_high - n;
        if back >= NONCE_WINDOW || self.used & (1 << back) != 0 {
            return Err(PerpError::NonceUsed);
        }
        self.used |= 1 << back;
        Ok(())
    }
}

/// A withdrawal the engine has been asked for and no proof has paid yet. The note it becomes is
/// the chain's to compute — recipient, blinding and envelope are fixed here, the amount by the
/// proof — exactly as an RPL-2 payout's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingWithdrawal {
    pub account: AccountId,
    pub amount: u64,
    pub recipient: ShieldedAddress,
    pub r: Word8,
    pub envelope: Envelope,
    pub time: u32,
    pub height: u64,
}

/// One market's oracle: each validator's latest price and the height it was given at, and the
/// median the last block close computed from the fresh ones.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleState {
    pub submissions: BTreeMap<Address, (u64, u64)>,
    pub median: u64,
}

/// The ledger's perps state under the genesis section.
#[derive(Clone, Debug, Eq, Serialize, Deserialize)]
pub struct Perps {
    pub config: PerpsConfig,
    accounts: BTreeMap<AccountId, PerpAccount>,
    oracle: BTreeMap<u32, OracleState>,
    /// The last oracle nonce each validator used.
    oracle_nonces: BTreeMap<Address, u64>,
    /// The engine state root the last state proof ended at (the genesis root before the first).
    pub proved_root: Word8,
    /// The height that root is at.
    pub proved_height: u64,
    /// `D_h` of every closed block above `proved_height`: what the next state proof must cover.
    digests: DigestLog,
    /// Pending withdrawals by request id.
    withdrawals: BTreeMap<Word8, PendingWithdrawal>,
    /// Σ RAND ever deposited into the exchange (a RAND `PerpDeposit`'s `burn_r`), and Σ RAND
    /// ever paid out of it by state proofs: audit state for the supply identity
    /// ([`super::Ledger::audit`]), as `ProgramState`'s two counters are — derived from the
    /// chain, outside the root. Both 0 on a chain whose collateral is a token.
    pub rand_in: u64,
    pub rand_out: u64,
    /// Audit v10, PERP-6: Σ collateral ever deposited (every `PerpDeposit`'s burn, RAND or the
    /// collateral token) and Σ collateral ever paid out by state proofs — the same two counters
    /// for *any* collateral asset, where `rand_in`/`rand_out` count RAND alone. Derived from the
    /// chain, outside the root, like the RAND pair; what the `bound_payouts` rule and the supply
    /// audit's `perps_collateral_*` read. 0 on a row persisted before this field existed
    /// ([`Perps::decode_persisted`]).
    #[serde(default)]
    pub collateral_in: u64,
    #[serde(default)]
    pub collateral_out: u64,
    /// The engine-v2 fork's state, from the fork height on ([`EngineV2State`]); `None` before it
    /// and on every chain without the fork, where the root and the row are v0.8.9's.
    #[serde(default)]
    v2: Option<EngineV2State>,
    /// The current block's inputs so far. Transient: emptied at every block close.
    #[serde(skip)]
    block_inputs: Vec<PerpInput>,
    /// The last closed block's height and input words, for the node to store and serve to
    /// provers. Transient: the node takes them right after the block applies.
    #[serde(skip)]
    last_block_words: Option<(u64, Vec<u32>)>,
}

/// Consensus fields only — exactly what the root commits, plus the genesis section and the four
/// audit counters (derived from the chain, as `ProgramState`'s are): two ledgers that agree on
/// them are equal whatever their in-flight transient fields hold.
impl PartialEq for Perps {
    fn eq(&self, other: &Perps) -> bool {
        self.config == other.config
            && self.accounts == other.accounts
            && self.oracle == other.oracle
            && self.oracle_nonces == other.oracle_nonces
            && self.proved_root == other.proved_root
            && self.proved_height == other.proved_height
            && self.digests == other.digests
            && self.withdrawals == other.withdrawals
            && self.rand_in == other.rand_in
            && self.rand_out == other.rand_out
            // I-2: the PERP-6 counters are consensus only where they bind (`bound_payouts`).
            // Elsewhere (chain 21) they are reporting state that starts from a node's roll, so
            // a replay from genesis and a rolled node must still compare equal.
            && (!self.config.bound_payouts
                || (self.collateral_in == other.collateral_in && self.collateral_out == other.collateral_out))
            && self.v2 == other.v2
    }
}

/// [`Perps`] as a node persisted it before audit v10 (`META_PERPS`, bincode — which carries no
/// field names, so `serde(default)` cannot fill a field the row lacks): the shape
/// [`Perps::decode_persisted`] falls back to. Its config is the pre-v10 one too.
#[derive(Serialize, Deserialize)]
struct PerpsV0 {
    config: PerpsConfigV0Owned,
    accounts: BTreeMap<AccountId, PerpAccount>,
    oracle: BTreeMap<u32, OracleState>,
    oracle_nonces: BTreeMap<Address, u64>,
    proved_root: Word8,
    proved_height: u64,
    digests: DigestLog,
    withdrawals: BTreeMap<Word8, PendingWithdrawal>,
    rand_in: u64,
    rand_out: u64,
}

/// [`PerpsV0`] by reference, for [`Perps::encode_persisted`]: the same bincode.
#[derive(Serialize)]
struct PerpsV0Ref<'a> {
    config: PerpsConfigV0<'a>,
    accounts: &'a BTreeMap<AccountId, PerpAccount>,
    oracle: &'a BTreeMap<u32, OracleState>,
    oracle_nonces: &'a BTreeMap<Address, u64>,
    proved_root: &'a Word8,
    proved_height: u64,
    digests: &'a DigestLog,
    withdrawals: &'a BTreeMap<Word8, PendingWithdrawal>,
    rand_in: u64,
    rand_out: u64,
}

/// The tag in front of a `META_PERPS` row's trailer (I-2, [`Perps::encode_persisted`]).
pub const PERSISTED_EXT_TAG: &[u8; 16] = b"rand-perps-ext-1";

/// Everything a `META_PERPS` row holds past the v0.8.x shape: the later genesis fields and the
/// PERP-6 counters. Fixed-width bincode behind [`PERSISTED_EXT_TAG`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct PerpsExt {
    bound_payouts: bool,
    initial_collateral: u64,
    sparse_windows: bool,
    max_window_heights: u64,
    engine_program_log_height: u8,
    collateral_in: u64,
    collateral_out: u64,
}

/// PERP-5: the trailer's second version, written instead of the first only when a field the
/// first lacks is set ([`PerpsConfig::max_pending_digests`]): [`PerpsExt`]'s fields, then the
/// new ones. A row whose later fields fit the first version keeps writing it, byte for byte.
pub const PERSISTED_EXT_TAG_2: &[u8; 16] = b"rand-perps-ext-2";

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct PerpsExt2 {
    v1: PerpsExt,
    max_pending_digests: u64,
}

/// CON-601: the trailer's third version, written instead of the second only when the chain pins
/// its state-proof keys ([`PerpsConfig::state_proof_keys`]): [`PerpsExt2`]'s fields, then the
/// pins. A row without pins keeps writing the first or second version, byte for byte.
pub const PERSISTED_EXT_TAG_3: &[u8; 16] = b"rand-perps-ext-3";

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct PerpsExt3 {
    v2: PerpsExt2,
    state_proof_keys: Vec<StateProofKeyPin>,
}

/// Engine v2 fork: the trailer's fourth version, written instead of the third only when the
/// genesis names the fork (`perps.engine_v2`, a devnet's) or the ledger holds the fork's state
/// (from the fork height on): [`PerpsExt3`]'s fields, then those two. Every row before that —
/// chain 22's until its fork height — keeps writing the first, second or third version, byte for
/// byte, so a node can still roll back onto its database until the chain reaches the height.
pub const PERSISTED_EXT_TAG_4: &[u8; 16] = b"rand-perps-ext-4";

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct PerpsExt4 {
    v3: PerpsExt3,
    engine_v2: Option<EngineV2Fork>,
    state: Option<EngineV2State>,
}

/// The owned twin of [`PerpsConfigV0`], for [`PerpsV0`].
#[derive(Serialize, Deserialize)]
struct PerpsConfigV0Owned {
    collateral_asset: u32,
    max_tier: u8,
    max_window_blocks: u64,
    max_block_inputs: u32,
    min_deposit: u64,
    engine_hc: Word8,
    genesis_root: Word8,
    markets: Vec<MarketSpec>,
}

impl Perps {
    /// The state at genesis: the section's root at height 0, nothing else.
    pub fn from_config(c: &PerpsConfig) -> Perps {
        Perps {
            config: c.clone(),
            accounts: BTreeMap::new(),
            oracle: BTreeMap::new(),
            oracle_nonces: BTreeMap::new(),
            proved_root: c.genesis_root,
            proved_height: 0,
            digests: DigestLog::new(),
            withdrawals: BTreeMap::new(),
            rand_in: 0,
            rand_out: 0,
            collateral_in: 0,
            collateral_out: 0,
            v2: None,
            block_inputs: Vec::new(),
            last_block_words: None,
        }
    }

    /// A node's `META_PERPS` row (I-2): the pre-audit-v10 bincode of [`PerpsV0`] — byte for byte
    /// what v0.8.x writes and reads, so a node can roll back onto it with this database — then,
    /// only when one of the later fields is not its default, a trailer: [`PERSISTED_EXT_TAG`] ‖
    /// bincode of [`PerpsExt`]. v0.8.x reads the row with `bincode::deserialize`, which ignores
    /// trailing bytes, so the trailer is invisible to it.
    pub fn encode_persisted(&self) -> Vec<u8> {
        self.encode_with_digests(&self.digests)
    }

    /// [`Self::encode_persisted`] with no digests in the row: a node keeps them as one row per
    /// height beside it, so a commit writes what changed rather than the whole log.
    pub fn encode_persisted_head(&self) -> Vec<u8> {
        self.encode_with_digests(&DigestLog::new())
    }

    /// The recorded digests, in height order.
    pub fn digest_log(&self) -> &DigestLog {
        &self.digests
    }

    /// Put back the digests a node read from its per-height rows.
    pub fn set_digest_log(&mut self, digests: DigestLog) {
        self.digests = digests;
    }

    fn encode_with_digests(&self, digests: &DigestLog) -> Vec<u8> {
        let c = &self.config;
        let v0 = PerpsV0Ref {
            config: PerpsConfigV0 {
                collateral_asset: c.collateral_asset,
                max_tier: c.max_tier,
                max_window_blocks: c.max_window_blocks,
                max_block_inputs: c.max_block_inputs,
                min_deposit: c.min_deposit,
                engine_hc: &c.engine_hc,
                genesis_root: &c.genesis_root,
                markets: &c.markets,
            },
            accounts: &self.accounts,
            oracle: &self.oracle,
            oracle_nonces: &self.oracle_nonces,
            proved_root: &self.proved_root,
            proved_height: self.proved_height,
            digests,
            withdrawals: &self.withdrawals,
            rand_in: self.rand_in,
            rand_out: self.rand_out,
        };
        let mut out = bincode::serialize(&v0).expect("serializes");
        let ext = PerpsExt {
            bound_payouts: c.bound_payouts,
            initial_collateral: c.initial_collateral,
            sparse_windows: c.sparse_windows,
            max_window_heights: c.max_window_heights,
            engine_program_log_height: c.engine_program_log_height,
            collateral_in: self.collateral_in,
            collateral_out: self.collateral_out,
        };
        if c.engine_v2.is_some() || self.v2.is_some() {
            let ext4 = PerpsExt4 {
                v3: PerpsExt3 {
                    v2: PerpsExt2 { v1: ext, max_pending_digests: c.max_pending_digests },
                    state_proof_keys: c.state_proof_keys.clone(),
                },
                engine_v2: c.engine_v2,
                state: self.v2.clone(),
            };
            out.extend_from_slice(PERSISTED_EXT_TAG_4);
            out.extend_from_slice(&bincode::serialize(&ext4).expect("serializes"));
        } else if !c.state_proof_keys.is_empty() {
            let ext3 = PerpsExt3 {
                v2: PerpsExt2 { v1: ext, max_pending_digests: c.max_pending_digests },
                state_proof_keys: c.state_proof_keys.clone(),
            };
            out.extend_from_slice(PERSISTED_EXT_TAG_3);
            out.extend_from_slice(&bincode::serialize(&ext3).expect("serializes"));
        } else if c.max_pending_digests != 0 {
            let ext2 = PerpsExt2 { v1: ext, max_pending_digests: c.max_pending_digests };
            out.extend_from_slice(PERSISTED_EXT_TAG_2);
            out.extend_from_slice(&bincode::serialize(&ext2).expect("serializes"));
        } else if ext != PerpsExt::default() {
            out.extend_from_slice(PERSISTED_EXT_TAG);
            out.extend_from_slice(&bincode::serialize(&ext).expect("serializes"));
        }
        out
    }

    /// [`Self::encode_persisted`]'s inverse: the [`PerpsV0`] prefix, then the trailer when there is
    /// one (every later field at its default when there is none — a row v0.8.x wrote). A trailer
    /// that is not this build's tag and extension, exactly, is an error.
    pub fn decode_persisted(bytes: &[u8]) -> Result<Perps, bincode::Error> {
        use bincode::Options;
        let prefix = bincode::DefaultOptions::new().with_fixint_encoding().allow_trailing_bytes();
        let mut rest: &[u8] = bytes;
        let v0: PerpsV0 = prefix.deserialize_from(&mut rest)?;
        let exact = || bincode::DefaultOptions::new().with_fixint_encoding().reject_trailing_bytes();
        let v3 = |ext3: PerpsExt3| PerpsExt4 { v3: ext3, engine_v2: None, state: None };
        let ext = if rest.is_empty() {
            PerpsExt4::default()
        } else if let Some(body) = rest.strip_prefix(PERSISTED_EXT_TAG.as_slice()) {
            v3(PerpsExt3 { v2: PerpsExt2 { v1: exact().deserialize::<PerpsExt>(body)?, max_pending_digests: 0 }, state_proof_keys: Vec::new() })
        } else if let Some(body) = rest.strip_prefix(PERSISTED_EXT_TAG_2.as_slice()) {
            v3(PerpsExt3 { v2: exact().deserialize::<PerpsExt2>(body)?, state_proof_keys: Vec::new() })
        } else if let Some(body) = rest.strip_prefix(PERSISTED_EXT_TAG_3.as_slice()) {
            v3(exact().deserialize::<PerpsExt3>(body)?)
        } else if let Some(body) = rest.strip_prefix(PERSISTED_EXT_TAG_4.as_slice()) {
            exact().deserialize::<PerpsExt4>(body)?
        } else {
            return Err(Box::new(bincode::ErrorKind::Custom("perps row: an unknown trailer".into())));
        };
        let PerpsExt4 { v3: PerpsExt3 { v2: PerpsExt2 { v1: ext, max_pending_digests }, state_proof_keys }, engine_v2, state } = ext;
        let c = v0.config;
        Ok(Perps {
            config: PerpsConfig {
                collateral_asset: c.collateral_asset,
                max_tier: c.max_tier,
                max_window_blocks: c.max_window_blocks,
                max_block_inputs: c.max_block_inputs,
                min_deposit: c.min_deposit,
                engine_hc: c.engine_hc,
                genesis_root: c.genesis_root,
                markets: c.markets,
                bound_payouts: ext.bound_payouts,
                initial_collateral: ext.initial_collateral,
                sparse_windows: ext.sparse_windows,
                max_window_heights: ext.max_window_heights,
                engine_program_log_height: ext.engine_program_log_height,
                max_pending_digests,
                state_proof_keys,
                engine_v2,
            },
            accounts: v0.accounts,
            oracle: v0.oracle,
            oracle_nonces: v0.oracle_nonces,
            proved_root: v0.proved_root,
            proved_height: v0.proved_height,
            digests: v0.digests,
            withdrawals: v0.withdrawals,
            rand_in: v0.rand_in,
            rand_out: v0.rand_out,
            collateral_in: ext.collateral_in,
            collateral_out: ext.collateral_out,
            v2: state,
            block_inputs: Vec::new(),
            last_block_words: None,
        })
    }

    /// The collateral the exchange holds as the chain counts it (PERP-6): what the genesis
    /// engine state held, plus every deposit, less every payout. In `u128`, since the three
    /// terms are each a `u64`.
    pub fn collateral_held(&self) -> u128 {
        (self.config.initial_collateral as u128 + self.collateral_in as u128).saturating_sub(self.collateral_out as u128)
    }

    /// `blake3("rand-perps-1", proved_root ‖ proved_height ‖ accounts_root ‖ oracle_root ‖
    /// oracle_nonces_root ‖ digests_root ‖ withdrawals_root)`, each a merkle root over its map's
    /// leaves in map order. An oracle leaf is the market's median and every submission behind it
    /// (in validator address order), because the submissions and the nonces decide whether the
    /// next oracle transaction is valid: two nodes that differ in them must differ in root.
    /// Integers are big-endian; a withdrawal's leaf is its bincode, which is length-prefixed
    /// wherever a field is variable. Everything but the two transient per-block fields is here.
    pub fn root(&self) -> Hash {
        let accounts: Vec<Hash> = self
            .accounts
            .iter()
            .map(|(id, a)| {
                let mut buf = Vec::with_capacity(48 + a.trading_key.as_bytes().len());
                buf.extend_from_slice(&word8_to_bytes(id));
                buf.extend_from_slice(&a.nonce_high.to_be_bytes());
                buf.extend_from_slice(&a.used.to_be_bytes());
                buf.extend_from_slice(a.trading_key.as_bytes());
                Hash::digest_domain(b"rand-perp-account-1", &buf)
            })
            .collect();
        let oracle: Vec<Hash> = self
            .oracle
            .iter()
            .map(|(market, o)| {
                let mut buf = Vec::with_capacity(16 + 48 * o.submissions.len());
                buf.extend_from_slice(&market.to_be_bytes());
                buf.extend_from_slice(&o.median.to_be_bytes());
                buf.extend_from_slice(&(o.submissions.len() as u32).to_be_bytes());
                for (validator, (price, height)) in &o.submissions {
                    buf.extend_from_slice(validator.as_bytes());
                    buf.extend_from_slice(&price.to_be_bytes());
                    buf.extend_from_slice(&height.to_be_bytes());
                }
                Hash::digest_domain(b"rand-perp-oracle-1", &buf)
            })
            .collect();
        let oracle_nonces: Vec<Hash> = self
            .oracle_nonces
            .iter()
            .map(|(validator, nonce)| {
                let mut buf = Vec::with_capacity(40);
                buf.extend_from_slice(validator.as_bytes());
                buf.extend_from_slice(&nonce.to_be_bytes());
                Hash::digest_domain(b"rand-perp-oracle-nonce-1", &buf)
            })
            .collect();
        let withdrawals: Vec<Hash> = self
            .withdrawals
            .iter()
            .map(|(request, w)| {
                let buf = bincode::serialize(&(request, w)).expect("a pending withdrawal serializes");
                Hash::digest_domain(b"rand-perp-withdrawal-1", &buf)
            })
            .collect();
        let mut buf = Vec::with_capacity(32 + 8 + 5 * 32);
        buf.extend_from_slice(&word8_to_bytes(&self.proved_root));
        buf.extend_from_slice(&self.proved_height.to_be_bytes());
        buf.extend_from_slice(merkle_root(&accounts).as_bytes());
        buf.extend_from_slice(merkle_root(&oracle).as_bytes());
        buf.extend_from_slice(merkle_root(&oracle_nonces).as_bytes());
        buf.extend_from_slice(self.digests.merkle_root().as_bytes());
        buf.extend_from_slice(merkle_root(&withdrawals).as_bytes());
        let v1 = Hash::digest_domain(b"rand-perps-1", &buf);
        // Engine v2 fork: from the fork height on, `blake3("rand-perps-2", v1 ‖ v2_state_root)`
        // — and only then, so every root before the height (and on a chain without the fork) is
        // the one above, byte for byte.
        match &self.v2 {
            None => v1,
            Some(v2) => {
                let mut buf = Vec::with_capacity(64);
                buf.extend_from_slice(v1.as_bytes());
                buf.extend_from_slice(v2.root().as_bytes());
                Hash::digest_domain(b"rand-perps-2", &buf)
            }
        }
    }

    /// The engine-v2 fork's state, once the chain has reached the fork height.
    pub fn engine_v2_state(&self) -> Option<&EngineV2State> {
        self.v2.as_ref()
    }

    /// The height of the block whose first input is the `Upgrade`, once it is fixed (at the close
    /// of the block before it).
    pub fn upgraded_height(&self) -> Option<u64> {
        self.v2.as_ref().and_then(|v| v.upgrade).map(|(h, _)| h)
    }

    /// Whether the `Upgrade` is fixed: from then on every deposit is refundable and the account
    /// cap is gone.
    pub fn upgraded(&self) -> bool {
        self.v2.as_ref().is_some_and(EngineV2State::upgraded)
    }

    /// The refundable deposits waiting on a proof, by request id (empty before the upgrade).
    pub fn refunds(&self) -> impl Iterator<Item = (&Word8, &PendingWithdrawal)> {
        self.v2.iter().flat_map(|v| v.refunds.iter())
    }

    /// A pending request — a withdrawal, or a refundable deposit's refund — by request id.
    pub fn pending_request(&self, request: &Word8) -> Option<&PendingWithdrawal> {
        self.withdrawals.get(request).or_else(|| self.v2.as_ref().and_then(|v| v.refunds.get(request)))
    }

    /// Pending withdrawals and refunds together: what [`MAX_PERP_PAYOUTS`] caps.
    pub fn pending_requests(&self) -> usize {
        self.withdrawals.len() + self.v2.as_ref().map_or(0, |v| v.refunds.len())
    }

    pub fn account(&self, id: &AccountId) -> Option<&PerpAccount> {
        self.accounts.get(id)
    }

    /// A page of accounts in id order, starting after `after`.
    pub fn accounts(&self, after: Option<&AccountId>, limit: usize) -> Vec<(AccountId, PerpAccount)> {
        use std::ops::Bound;
        let start = match after {
            Some(id) => Bound::Excluded(*id),
            None => Bound::Unbounded,
        };
        self.accounts.range((start, Bound::Unbounded)).take(limit).map(|(id, a)| (*id, a.clone())).collect()
    }

    /// `D_h`, while block `height` is above the proved height.
    pub fn digest(&self, height: u64) -> Option<Word8> {
        self.digests.get(height).copied()
    }

    /// The closed heights no state proof has covered yet, ascending.
    pub fn pending_heights(&self) -> Vec<u64> {
        self.digests.iter().map(|(h, _)| h).collect()
    }

    /// The highest height with a recorded digest, or the proved height when none waits: what a
    /// sparse chain's heartbeat counts from (PERP-101, [`PerpsConfig::sparse_windows`]).
    pub fn last_recorded_height(&self) -> u64 {
        self.digests.last_height().unwrap_or(self.proved_height)
    }

    /// The recorded digests a state proof over `from+1..=to` runs the engine over, in height
    /// order: every height of the span on a dense chain (where each one is recorded), only the
    /// recorded ones under `sparse_windows` (PERP-101).
    pub fn window_heights(&self, from: u64, to: u64) -> impl Iterator<Item = u64> + '_ {
        self.digests.range(from.saturating_add(1)..=to).map(|(h, _)| h)
    }

    /// How many recorded digests no state proof has covered yet — [`Self::pending_heights`]'s
    /// length without the allocation, for a node's back-pressure policy.
    pub fn pending_digests(&self) -> usize {
        self.digests.len()
    }

    /// The market's median as the last block close computed it; 0 ("no price") before any close
    /// had a quorum of fresh stake behind a price, and after one that had none.
    pub fn median(&self, market: u32) -> u64 {
        self.oracle.get(&market).map_or(0, |o| o.median)
    }

    pub fn withdrawal(&self, request: &Word8) -> Option<&PendingWithdrawal> {
        self.withdrawals.get(request)
    }

    /// The last closed block's height and input words, once: the node stores them for provers.
    pub fn take_block_words(&mut self) -> Option<(u64, Vec<u32>)> {
        self.last_block_words.take()
    }

    /// The last closed block's height and input words, without taking them: for a reader that
    /// holds the ledger behind a shared reference (the consensus replica's per-block ledgers).
    pub fn last_block_words(&self) -> Option<&(u64, Vec<u32>)> {
        self.last_block_words.as_ref()
    }

    /// How many trading accounts the ledger holds.
    pub fn account_count(&self) -> usize {
        self.accounts.len()
    }

    /// Every pending withdrawal, by request id.
    pub fn withdrawals(&self) -> impl Iterator<Item = (&Word8, &PendingWithdrawal)> {
        self.withdrawals.iter()
    }
}

/// The most trading accounts the ledger opens: the engine has 16 slots and keeps one for the
/// insurance fund ([`INSURANCE_ACCOUNT`]).
pub const MAX_ACCOUNTS: usize = 15;
/// The engine's insurance fund. No trading key owns it, so no deposit may open it.
pub const INSURANCE_ACCOUNT: AccountId = [0; 8];

/// Whether a deposit may open account `id`: not the insurance fund's, and a slot is free. Engine
/// v2 fork: from the upgrade on there is no lifetime cap — the engine frees a slot whenever an
/// account empties, and a deposit it cannot seat is paid back (contract §4).
fn check_new_account(p: &Perps, id: &AccountId) -> Result<(), PerpError> {
    if *id == INSURANCE_ACCOUNT {
        return Err(PerpError::ReservedAccount);
    }
    if !p.upgraded() && p.accounts.len() >= MAX_ACCOUNTS {
        return Err(PerpError::TooManyAccounts);
    }
    Ok(())
}

/// The engine-v2 fork entry this ledger runs with, if any.
fn fork_of(ledger: &Ledger) -> Option<&EngineV2Fork> {
    ledger.perps_engine_v2()
}

/// Engine v2 fork: whether the block being applied is in the drain — at or past the fork height,
/// with the `Upgrade` not yet fixed — when a withdrawal request is refused (contract §3 rule 2).
fn in_drain(ledger: &Ledger, p: &Perps) -> bool {
    fork_of(ledger).is_some_and(|f| ledger.height() >= f.fork_height) && !p.upgraded()
}

/// The engine image a state proof whose window ends at `to_height` is verified against on
/// `ledger`: the fork's from the fork height on (contract §3, "Which hc verifies which window" —
/// a window ending in `F..upgrade` holds only V1 blocks, which the V2 image proves to the same
/// roots, so the switch can be at `F`, a height known from the start), the genesis pin before it
/// and on every chain without the fork. `(hc, program_log_height)`; the height is the genesis
/// `engine_program_log_height` (0 when unpinned) below the fork. `None` without the section.
pub fn engine_for_window(ledger: &Ledger, to_height: u64) -> Option<(Word8, u8)> {
    let c = &ledger.perps()?.config;
    Some(match fork_of(ledger) {
        Some(f) if to_height >= f.fork_height => (f.hc, f.program_log_height),
        _ => (c.engine_hc, c.engine_program_log_height),
    })
}

/// What a `PerpDeposit`'s bundle brings in: the collateral asset's burn — RAND through `burn_r`
/// with nothing through `burn_a` and `burn_asset`, or the collateral token through `burn_a`
/// with nothing through `burn_r` — and nothing else.
fn deposit_amount(p: &Perps, tx: &Transaction) -> Result<u64, TxError> {
    let b = tx.bundle.as_ref().ok_or(TxError::MissingBundle)?;
    let c = p.config.collateral_asset;
    let amount = match c {
        0 if b.burn_a == 0 && b.burn_asset == 0 => b.burn_r,
        _ if c != 0 && b.burn_asset == c && b.burn_r == 0 => b.burn_a,
        _ => return Err(PerpError::CollateralAssetMismatch.into()),
    };
    if amount == 0 {
        return Err(PerpError::ZeroAmount.into());
    }
    if amount < p.config.min_deposit {
        return Err(PerpError::DepositTooSmall(amount).into());
    }
    Ok(amount)
}

/// The rules of an order's body the chain holds it to: a known market, the side / kind / tif
/// codes, a size in whole lots, a limit price in whole ticks and a market order without one.
/// Whether the order is any good is the engine's business.
fn check_order(p: &Perps, b: &PerpOrderBody) -> Result<(), PerpError> {
    let m = p.config.markets.get(b.market as usize).ok_or(PerpError::UnknownMarket(b.market))?;
    if b.side > 1 {
        return Err(PerpError::BadOrder("side is 0 (buy) or 1 (sell)"));
    }
    if b.kind > 1 {
        return Err(PerpError::BadOrder("kind is 0 (limit) or 1 (market)"));
    }
    if b.tif > 2 {
        return Err(PerpError::BadOrder("tif is 0, 1 or 2"));
    }
    if b.size == 0 || !b.size.is_multiple_of(m.lot) {
        return Err(PerpError::BadOrder("size is a positive multiple of the market's lot"));
    }
    if b.kind == 0 && (b.price == 0 || !b.price.is_multiple_of(m.tick)) {
        return Err(PerpError::BadOrder("a limit price is a positive multiple of the market's tick"));
    }
    if b.kind == 1 && b.price != 0 {
        return Err(PerpError::BadOrder("a market order carries no price"));
    }
    Ok(())
}

/// The account a signed action names, and that `nonce` is still free in its window (tried on
/// a copy: nothing is written).
fn check_account_nonce<'a>(p: &'a Perps, account: &AccountId, nonce: u64) -> Result<&'a PerpAccount, PerpError> {
    let a = p.accounts.get(account).ok_or(PerpError::UnknownAccount)?;
    a.clone().accept_nonce(nonce)?;
    Ok(a)
}

/// Whether another withdrawal may wait: fewer than [`MAX_PERP_PAYOUTS`] are pending — from the
/// engine-v2 upgrade on, withdrawals and refundable deposits together (contract §4: a refund is a
/// payout of the same window).
fn check_withdrawal_room(p: &Perps) -> Result<(), PerpError> {
    if p.pending_requests() >= MAX_PERP_PAYOUTS {
        return Err(PerpError::TooManyWithdrawals);
    }
    Ok(())
}

/// Engine v2 fork: whether `account` may make another refundable deposit — fewer than
/// [`MAX_PENDING_REFUNDS`] refunds are pending (`TooManyRefunds`), and none of them is the
/// account's (`RefundPending`) — on top of the shared cap ([`check_withdrawal_room`]). Like
/// [`check_no_pending_withdrawal`], this keeps one key from holding every slot: a key's own
/// deposits cannot fill the window, and withdrawals keep 4 of the 8 slots whatever deposits do.
fn check_refund_room(p: &Perps, account: &AccountId) -> Result<(), PerpError> {
    let Some(v2) = p.v2.as_ref() else { return Ok(()) };
    if v2.refunds.len() >= MAX_PENDING_REFUNDS {
        return Err(PerpError::TooManyRefunds);
    }
    if v2.refunds.values().any(|w| w.account == *account) {
        return Err(PerpError::RefundPending);
    }
    Ok(())
}

/// Whether `account` may ask for another withdrawal: it has none pending. With the global cap of
/// [`MAX_PERP_PAYOUTS`] this keeps one account from holding every slot.
fn check_no_pending_withdrawal(p: &Perps, account: &AccountId) -> Result<(), PerpError> {
    if p.withdrawals.values().any(|w| w.account == *account) {
        return Err(PerpError::WithdrawalPending);
    }
    Ok(())
}

/// Whether this block may record one more input from `account`: fewer than `max_block_inputs`
/// are recorded (`BlockFull`), and fewer than [`MAX_ACCOUNT_INPUTS_PER_BLOCK`] of them are the
/// account's (`AccountBlockFull`). Read against the transient `block_inputs`, which every block
/// close empties — so at the pool, whose ledger is the tip's, it never refuses, and in a block it
/// refuses exactly the inputs past the caps, which stay pooled for the next one.
fn check_block_room(p: &Perps, account: &AccountId, height: u64) -> Result<(), PerpError> {
    // Engine v2 fork: the block that records the `Upgrade` has one input fewer to give (contract
    // §2: it counts toward `max_block_inputs`, and belongs to no account).
    let upgrade = usize::from(p.upgraded_height() == Some(height));
    if p.block_inputs.len() + upgrade >= p.config.max_block_inputs as usize {
        return Err(PerpError::BlockFull);
    }
    let mine = p.block_inputs.iter().filter(|i| i.account() == Some(account)).count();
    if mine >= MAX_ACCOUNT_INPUTS_PER_BLOCK as usize {
        return Err(PerpError::AccountBlockFull);
    }
    Ok(())
}

/// PERP-5: whether the exchange may take one more input under genesis `max_pending_digests`:
/// fewer than that many recorded digests wait on a state proof. Off (0), always. Read against the
/// committed log, which only a block close grows and only a proof shrinks, so within a block it
/// refuses every input or none.
fn check_digest_room(p: &Perps) -> Result<(), PerpError> {
    let max = p.config.max_pending_digests;
    let pending = p.digests.len() as u64;
    if max != 0 && pending >= max {
        return Err(PerpError::DigestLogFull { pending, max });
    }
    Ok(())
}

/// Whether a withdrawal may name this note opening: no pending request has the same recipient
/// key and blinding. A payout's note is `H(pk, PERP_FROM, amount, asset, time, r)`, and `r` is
/// public on the wire, so a copy of a pending request's `(pk, r)` (with its time and amount) would
/// commit to the same note — and whichever request id sorted first, a grindable hash, would mint
/// it with its own envelope, leaving the victim's never recorded. At most
/// [`MAX_PERP_PAYOUTS`] are pending, so a linear scan.
fn check_opening(p: &Perps, recipient: &ShieldedAddress, r: &Word8) -> Result<(), PerpError> {
    // Engine v2 fork: a refund's opening is a pending request's like a withdrawal's.
    if p.withdrawals.values().chain(p.refunds().map(|(_, w)| w)).any(|w| w.recipient.pk == recipient.pk && w.r == *r) {
        return Err(PerpError::DuplicateOpening);
    }
    Ok(())
}

/// The request id a `PerpWithdraw` is held and paid under: its transaction's hash as words.
fn request_id(tx: &Transaction) -> Word8 {
    word8_from_bytes(tx.hash().as_bytes()).expect("a hash is 32 bytes")
}

/// One of the six perp actions (34–39), its fields borrowed. The
/// one place an [`Action`] is classified here: every variant is spelled out in [`PerpAction::of`],
/// so a new variant does not compile until it is placed.
enum PerpAction<'a> {
    Deposit {
        trading_key: &'a PublicKey,
    },
    /// Engine v2 fork (48): a deposit with the refund note's opening, the form every deposit
    /// takes from the upgrade on.
    RefundableDeposit {
        trading_key: &'a PublicKey,
        recipient: &'a ShieldedAddress,
        r: &'a Word8,
        time: u32,
        envelope: &'a Envelope,
    },
    Order {
        account: &'a AccountId,
        body: &'a PerpOrderBody,
        signature: &'a Signature,
    },
    Cancel {
        account: &'a AccountId,
        nonce: u64,
        target: u64,
        signature: &'a Signature,
    },
    Withdraw {
        account: &'a AccountId,
        nonce: u64,
        amount: u64,
        recipient: &'a ShieldedAddress,
        r: &'a Word8,
        time: u32,
        envelope: &'a Envelope,
        signature: &'a Signature,
    },
    Oracle {
        validator: &'a PublicKey,
        prices: &'a [PerpPrice],
        nonce: u64,
        signature: &'a Signature,
    },
    StateProof {
        from: u64,
        to: u64,
        new_root: &'a Word8,
        payouts: &'a [PerpPayout],
        fees: u64,
    },
}

impl<'a> PerpAction<'a> {
    fn of(action: &'a Action) -> Option<PerpAction<'a>> {
        match action {
            Action::PerpDeposit { trading_key } => Some(PerpAction::Deposit { trading_key }),
            Action::PerpDepositRefundable { trading_key, recipient, r, time, envelope } => {
                Some(PerpAction::RefundableDeposit { trading_key, recipient, r, time: *time, envelope })
            }
            Action::PerpOrder { account, body, signature } => Some(PerpAction::Order { account, body, signature }),
            Action::PerpCancel { account, nonce, target, signature } => {
                Some(PerpAction::Cancel { account, nonce: *nonce, target: *target, signature })
            }
            Action::PerpWithdraw { account, nonce, amount, recipient, r, time, envelope, signature } => {
                Some(PerpAction::Withdraw {
                    account,
                    nonce: *nonce,
                    amount: *amount,
                    recipient,
                    r,
                    time: *time,
                    envelope,
                    signature,
                })
            }
            Action::PerpOracle { validator, prices, nonce, signature } => {
                Some(PerpAction::Oracle { validator, prices, nonce: *nonce, signature })
            }
            // The proof itself is read by `verify_state_proof`, last.
            Action::PerpStateProof { from_height, to_height, new_root, payouts, fees, proof: _ } => {
                Some(PerpAction::StateProof { from: *from_height, to: *to_height, new_root, payouts, fees: *fees })
            }
            Action::None
            | Action::Mint { .. }
            | Action::Deploy { .. }
            | Action::Call { .. }
            | Action::Bond { .. }
            | Action::Unbond { .. }
            | Action::Withdraw { .. }
            | Action::BridgeAttest { .. }
            | Action::BridgeBurn { .. }
            | Action::RegisterAggregator { .. }
            | Action::UnbondAggregator { .. }
            | Action::WithdrawAggregator { .. }
            | Action::SlashAggregator { .. }
            | Action::Aggregate { .. }
            | Action::RegisterToken { .. }
            | Action::TokenMint { .. }
            | Action::SetAuthority { .. }
            | Action::TokenBurn { .. }
            | Action::PauseMints { .. }
            | Action::UnpauseMints { .. }
            | Action::RegisterBridgedToken { .. }
            | Action::ListBacking { .. }
            | Action::RotatePqGuardians { .. }
            | Action::RotatePauseKey { .. }
            | Action::ClaimVested { .. }
            | Action::RevokeVesting { .. }
            | Action::BondVested { .. }
            | Action::UnbondVested { .. }
            | Action::AdmitValidator { .. }
            | Action::SlashEquivocation { .. }
            | Action::RotatePqGuardiansV2 { .. }
            | Action::RotatePauseKeyV2 { .. }
            | Action::CancelRotation { .. }
            | Action::AdmitStake { .. }
            | Action::CancelRotationQuorum { .. }
            | Action::Invoke { .. } | Action::InvokeAt { .. }
            | Action::CreateMultisig { .. }
            | Action::MultisigDeposit { .. }
            | Action::MultisigPay { .. }
            | Action::MultisigRotate { .. }
            | Action::SetRandPrice { .. }
            | Action::BeaconReveal { .. }
            | Action::BeaconCommit { .. } => None,
        }
    }

    /// The account this action records an input for (a deposit's: the account it credits);
    /// `None` for an oracle and a state proof, which are no input of a block.
    fn input_account(&self) -> Option<AccountId> {
        match self {
            PerpAction::Deposit { trading_key } | PerpAction::RefundableDeposit { trading_key, .. } => {
                Some(account_id(trading_key))
            }
            PerpAction::Order { account, .. }
            | PerpAction::Cancel { account, .. }
            | PerpAction::Withdraw { account, .. } => Some(**account),
            PerpAction::Oracle { .. } | PerpAction::StateProof { .. } => None,
        }
    }

    /// The signature over [`Transaction::perp_sign_message`]; `None` for a deposit and a state
    /// proof, which the bundle and the STARK authorise.
    fn signature(&self) -> Option<&'a Signature> {
        match self {
            PerpAction::Deposit { .. } | PerpAction::RefundableDeposit { .. } | PerpAction::StateProof { .. } => None,
            PerpAction::Order { signature, .. }
            | PerpAction::Cancel { signature, .. }
            | PerpAction::Withdraw { signature, .. }
            | PerpAction::Oracle { signature, .. } => Some(signature),
        }
    }
}

/// The refusal for an action this module's rules do not cover — unreachable through
/// `validate_inner` and `apply_tx`, which route only the six here.
const NOT_PERP: TxError = TxError::UnsupportedAction("not a perp action");

/// Every rule of a perp action but its signature, in `validate`'s order, against this ledger's
/// state: map lookups and compares, no hash but a withdrawal's transaction id. Returns the key
/// the signature must verify under (`None` for a deposit, which the bundle authorises).
fn check<'a>(
    ledger: &'a Ledger,
    tx: &Transaction,
    action: &PerpAction<'a>,
    kem: crate::pq_policy::KemGate,
) -> Result<Option<&'a PublicKey>, TxError> {
    // The gate is absolute: on a chain without the section nothing about a perp action is read.
    let p = ledger.perps().ok_or(PerpError::Disabled)?;
    match *action {
        PerpAction::Deposit { trading_key } => {
            // Engine v2 fork: from the upgrade on a deposit carries its refund's opening; the old
            // form has nowhere to send money the engine cannot seat. Permanent for this
            // transaction (the upgrade is never undone), so the pool drops it.
            if p.upgraded() {
                return Err(PerpError::RefundableDepositRequired.into());
            }
            deposit_amount(p, tx)?;
            let id = account_id(trading_key);
            match p.accounts.get(&id) {
                Some(a) if a.trading_key != *trading_key => return Err(PerpError::KeyMismatch.into()),
                Some(_) => {}
                None => check_new_account(p, &id)?,
            }
            Ok(None)
        }
        PerpAction::RefundableDeposit { trading_key, recipient, r, time, envelope } => {
            // Only from the upgrade on: before it the engine runs V1, which cannot read tag 7.
            if !p.upgraded() {
                return Err(PerpError::RefundableDepositEarly.into());
            }
            deposit_amount(p, tx)?;
            let id = account_id(trading_key);
            match p.accounts.get(&id) {
                Some(a) if a.trading_key != *trading_key => return Err(PerpError::KeyMismatch.into()),
                Some(_) => {}
                None => check_new_account(p, &id)?,
            }
            // A refund is a payout like a withdrawal's: a slot among the window's
            // `MAX_PERP_PAYOUTS`, and the same note rules (contract §4) — at most 4 of the 8, and
            // one per account.
            check_withdrawal_room(p)?;
            check_refund_room(p, &id)?;
            // The KEM rules a withdrawal's payout is held to (issue #217): with no KEM height
            // scheduled, exactly the size and recipient-key errors as before.
            ledger.check_note_envelope(envelope, kem)?;
            super::tokens::check_recipient_under(recipient, kem)?;
            ledger.check_time(time)?;
            if p.pending_request(&request_id(tx)).is_some() {
                return Err(PerpError::NonceUsed.into());
            }
            check_opening(p, recipient, r)?;
            Ok(None)
        }
        PerpAction::Order { account, body, .. } => {
            let a = p.accounts.get(account).ok_or(PerpError::UnknownAccount)?;
            check_order(p, body)?;
            a.clone().accept_nonce(body.nonce)?;
            Ok(Some(&a.trading_key))
        }
        PerpAction::Cancel { account, nonce, .. } => Ok(Some(&check_account_nonce(p, account, nonce)?.trading_key)),
        PerpAction::Withdraw { account, nonce, amount, recipient, r, time, envelope, .. } => {
            let a = p.accounts.get(account).ok_or(PerpError::UnknownAccount)?;
            if amount == 0 {
                return Err(PerpError::ZeroAmount.into());
            }
            // Engine v2 fork, the drain (contract §3 rule 2): from the fork height until the
            // `Upgrade` is fixed no withdrawal request is taken, so the set of V1 requests can
            // empty and the pool the upgrade records is exactly what the engine owes. Not
            // permanent: the request is good again from the upgrade block on.
            if in_drain(ledger, p) {
                return Err(PerpError::UpgradePending.into());
            }
            // A note at or above 2^63 is unspendable (the bundle guest range-checks every amount),
            // so a request for one could only fail at payout, holding a slot: refused now, as an
            // RPL-2 payout is.
            if amount >= MAX_NOTE_VALUE {
                return Err(PerpError::AmountTooLarge(amount).into());
            }
            // A state proof pays at most `MAX_PERP_PAYOUTS` withdrawals, so no more may wait:
            // past that, one holder could queue requests no proof can ever pay.
            check_withdrawal_room(p)?;
            // The RPL-2 payout checks (the note this becomes is the chain's to append), and the
            // time window a bundle's `time` is held to, by the same function.
            ledger.check_note_envelope(envelope, kem)?;
            super::tokens::check_recipient_under(recipient, kem)?;
            ledger.check_time(time)?;
            a.clone().accept_nonce(nonce)?;
            if p.pending_request(&request_id(tx)).is_some() {
                return Err(PerpError::NonceUsed.into());
            }
            // After the replay checks, so a replay hears `NonceUsed`, not its own opening.
            check_opening(p, recipient, r)?;
            // One pending request per account: the next waits for a proof to settle this one.
            check_no_pending_withdrawal(p, account)?;
            Ok(Some(&a.trading_key))
        }
        PerpAction::Oracle { validator, prices, nonce, .. } => {
            let address = validator.address();
            // In the register and not jailed (STAKE-1): a jailed key's price would not count
            // towards a median, so it is not taken either.
            if !ledger.validators().contains_key(&address) || ledger.jailed_until(&address).is_some() {
                return Err(PerpError::NotValidator.into());
            }
            // At least one price; strictly ascending and known markets, so at most MAX_MARKETS; every
            // price positive (the engine reads a median of 0 as "no price").
            if prices.is_empty() {
                return Err(PerpError::BadPrice.into());
            }
            let mut last: Option<u32> = None;
            for price in prices {
                if price.market as usize >= p.config.markets.len() {
                    return Err(PerpError::UnknownMarket(price.market).into());
                }
                if last.is_some_and(|l| price.market <= l) {
                    return Err(PerpError::UnorderedPrices.into());
                }
                if price.price == 0 {
                    return Err(PerpError::BadPrice.into());
                }
                last = Some(price.market);
            }
            if nonce <= p.oracle_nonces.get(&address).copied().unwrap_or(0) {
                return Err(PerpError::OracleNonce.into());
            }
            Ok(Some(validator))
        }
        PerpAction::StateProof { from, to, payouts, .. } => {
            check_state_proof(p, from, to, payouts)?;
            Ok(None)
        }
    }
}

/// A state proof's rules against the ledger's state, before its segment is built or its STARK
/// looked at — compares and map lookups only:
///
/// 1. at most [`MAX_PERP_PAYOUTS`] payouts;
/// 2. the window starts at the proved height and covers `1..=max_window_blocks` blocks;
/// 3. every block in it has its digest recorded — so every one of them is closed, which is the
///    whole bound on `to`: a proof ending at the tip is admissible at the pool (whose ledger is
///    the tip's) and in the next block alike;
/// 4. every payout names a pending request, each request at most once and in whatever order the
///    proof lists them (the payouts digest binds that order, and the engine emits payouts in the
///    order the withdrawals were input, unsorted);
/// 5. every such request was input inside the window, `from < height <= to` — the engine sees a
///    request only in the window over its block, so no other window can pay it;
/// 6. every payout is the full request or nothing: at most its amount (`PayoutTooLarge`), and a
///    positive amount below it is `PartialPayout` — the note the request sealed carries the
///    requested amount, and a partial payout's note would not be the one its owner can open.
fn check_state_proof(p: &Perps, from: u64, to: u64, payouts: &[PerpPayout]) -> Result<(), PerpError> {
    if payouts.len() > MAX_PERP_PAYOUTS {
        return Err(PerpError::TooManyPayouts(payouts.len()));
    }
    if p.config.sparse_windows {
        // PERP-101: a span of at most `max_window_heights`, ending at a recorded height, over at
        // most `max_window_blocks` recorded digests — every one recorded inside it, which the
        // ledger, not the prover, picks (`state_segment`).
        let max = p.config.max_window_heights;
        if from != p.proved_height || to <= from || to - from > max {
            return Err(PerpError::WindowMismatch { from, to, proved: p.proved_height, max });
        }
        if !p.digests.contains(to) {
            return Err(PerpError::MissingDigest(to));
        }
        let blocks = p.window_heights(from, to).count() as u64;
        if blocks > p.config.max_window_blocks {
            return Err(PerpError::WindowTooManyBlocks { blocks, max: p.config.max_window_blocks });
        }
    } else {
        let max = p.config.max_window_blocks;
        if from != p.proved_height || to <= from || to - from > max {
            return Err(PerpError::WindowMismatch { from, to, proved: p.proved_height, max });
        }
        if let Some(h) = (from + 1..=to).find(|h| !p.digests.contains(*h)) {
            return Err(PerpError::MissingDigest(h));
        }
    }
    let mut seen = std::collections::BTreeSet::<&Word8>::new();
    for po in payouts {
        if !seen.insert(&po.request) {
            return Err(PerpError::DuplicatePayout);
        }
        // A withdrawal, or (engine v2 fork) a refundable deposit's refund: the same rules.
        let w = p.pending_request(&po.request).ok_or(PerpError::UnknownRequest)?;
        if w.height <= from || w.height > to {
            return Err(PerpError::RequestOutsideWindow { height: w.height, from, to });
        }
        if po.amount > w.amount {
            return Err(PerpError::PayoutTooLarge {
                request: crate::notes::word8_to_hex(&po.request),
                want: po.amount,
                have: w.amount,
            });
        }
        if po.amount != 0 && po.amount != w.amount {
            return Err(PerpError::PartialPayout { want: po.amount, have: w.amount });
        }
    }
    // Audit v10, PERP-6 (under `bound_payouts`): the payouts together never exceed the collateral
    // the chain has seen the exchange take in. A request is bounded only by the note bound, so
    // without this a faulty engine (or a proof of one) could mint collateral nobody deposited.
    // Permanent (`admission::is_permanent`): an honest engine pays at most what it held at `to`,
    // every unit of it deposited at or before `to` and so already counted here; a proof that
    // exceeds the count paid what the engine never had, whatever is deposited after it — an
    // engine fault, which no later state excuses.
    if p.config.bound_payouts {
        let want: u128 = payouts.iter().map(|po| po.amount as u128).sum();
        let have = p.collateral_held();
        if want > have {
            return Err(PerpError::PayoutExceedsCollateral { want, have });
        }
    }
    Ok(())
}

/// The note a payout of `amount` against `w` becomes: the request's recipient, blinding and
/// time, [`PERP_FROM`], the collateral asset — every field fixed by the request but the amount,
/// which the proof decides.
fn payout_commitment(executor: &dyn ConfidentialExecutor, w: &PendingWithdrawal, amount: u64, asset: u32) -> Word8 {
    executor.note_commitment(&w.recipient.pk, &PERP_FROM, amount, asset, w.time, &w.r)
}

/// One note a state proof mints: its commitment, the envelope its owner opens it with, and the
/// amount it carries.
struct PayoutNote {
    cm: Word8,
    envelope: Envelope,
    amount: u64,
}

/// The notes `payouts` mint on `ledger`, in append order — the one list both [`apply`] and the
/// pool's claims ([`payout_commitments`]) read, so they cannot drift: one per payout of a
/// positive amount against a pending request, a note the tree (or an earlier payout of the same
/// list) already holds left out. A payout against no pending request mints nothing here;
/// [`check_state_proof`] refuses it first on the paths that apply.
fn payout_notes(
    ledger: &Ledger,
    p: &Perps,
    payouts: &[PerpPayout],
    executor: &dyn ConfidentialExecutor,
) -> Vec<PayoutNote> {
    let mut out: Vec<PayoutNote> = Vec::with_capacity(payouts.len());
    for po in payouts.iter().filter(|po| po.amount > 0) {
        let Some(w) = p.pending_request(&po.request) else { continue };
        let cm = payout_commitment(executor, w, po.amount, p.config.collateral_asset);
        if !ledger.has_commitment(&cm) && !out.iter().any(|n| n.cm == cm) {
            out.push(PayoutNote { cm, envelope: w.envelope.clone(), amount: po.amount });
        }
    }
    out
}

/// The notes a `PerpStateProof` would make the ledger append, in order ([`payout_notes`],
/// exactly what [`apply`] mints on this ledger). For the pool's conflict index and the node's
/// per-transaction note attribution (`Ledger::derived_commitments`); empty for any other
/// transaction, on a chain without the section, and for a list over [`MAX_PERP_PAYOUTS`]
/// (which `validate` refuses) — capped before anything is hashed.
pub fn payout_commitments(ledger: &Ledger, tx: &Transaction, executor: &dyn ConfidentialExecutor) -> Vec<Word8> {
    let (Action::PerpStateProof { payouts, .. }, Some(p)) = (&tx.action, ledger.perps()) else {
        return Vec::new();
    };
    if payouts.len() > MAX_PERP_PAYOUTS {
        return Vec::new();
    }
    payout_notes(ledger, p, payouts, executor).into_iter().map(|n| n.cm).collect()
}

/// The public segment a state proof that [`check_state_proof`] accepted must verify against,
/// built from the ledger's own proved root and recorded digests and the transaction's claims.
fn state_segment(
    p: &Perps,
    from: u64,
    to: u64,
    new_root: &Word8,
    payouts: &[PerpPayout],
    fees: u64,
    executor: &dyn ConfidentialExecutor,
) -> Result<Vec<u32>, PerpError> {
    let digests = if p.config.sparse_windows {
        // PERP-101: the recorded digests inside the span, in height order; the heights the
        // ledger elided (no input, no heartbeat) are not run.
        p.digests.range(from.saturating_add(1)..=to).map(|(_, d)| *d).collect::<Vec<_>>()
    } else {
        (from + 1..=to)
            .map(|h| p.digests.get(h).copied().ok_or(PerpError::MissingDigest(h)))
            .collect::<Result<Vec<_>, _>>()?
    };
    Ok(state_proof_segment(from, to, &p.proved_root, new_root, &payouts_digest(executor, payouts), fees, &digests))
}

/// The public segment a `PerpStateProof`'s STARK is verified against on `ledger` — after
/// [`validate`]'s cheap rules, which refuse first exactly as `validate` does. The proof's verdict
/// is a function of its own bytes, the genesis section and this segment, so a node may remember a
/// refusal by it (the node's `ProofRefusedCache`). Nothing is verified and nothing written.
pub fn state_proof_segment_on(
    ledger: &Ledger,
    tx: &Transaction,
    executor: &dyn ConfidentialExecutor,
) -> Result<Vec<u32>, TxError> {
    let a = PerpAction::of(&tx.action).ok_or(NOT_PERP)?;
    check(ledger, tx, &a, ledger.kem_gate_for_admission())?;
    let PerpAction::StateProof { from, to, new_root, payouts, fees } = a else {
        return Err(NOT_PERP);
    };
    let p = ledger.perps().ok_or(PerpError::Disabled)?;
    Ok(state_segment(p, from, to, new_root, payouts, fees, executor)?)
}

/// Step 10 of admission for a `PerpStateProof`, after every cheap check: the STARK against the
/// engine commitment and the tier cap of the genesis section, over `segment` ([`validate`]'s);
/// always verified, never decoded — at apply a node's verify cache (`randprotocol-node`'s
/// `CachingExecutor`, keyed on the segment too) answers what admission verified on the same tip
/// (spec `docs/superpowers/specs/2026-10-12-verified-fold-design.md`). Then the engine's own two
/// words: the version it ran and the number of blocks it ran over. A tier refusal keeps its name;
/// any other is `ProofRefused`.
pub(super) fn verify_state_proof(
    ledger: &Ledger,
    action: &Action,
    segment: &[u32],
    executor: &dyn ConfidentialExecutor,
) -> Result<(), TxError> {
    let p = ledger.perps().ok_or(PerpError::Disabled)?;
    let Action::PerpStateProof { from_height, to_height, proof, .. } = action else {
        return Err(NOT_PERP);
    };
    let c = &p.config;
    // Engine v2 fork: the image the window is verified against — the fork's for a window ending
    // at or after the fork height, the genesis pin before it ([`engine_for_window`]).
    let (engine_hc, window_plh) = engine_for_window(ledger, *to_height).ok_or(PerpError::Disabled)?;
    // CON-60, under the genesis pin: the declared shape, from the header alone, before the
    // executor builds a verifier key for it — the engine's program height and no hash table.
    if c.engine_program_log_height != 0 {
        let shape = executor
            .perp_proof_shape(proof)
            .ok_or_else(|| PerpError::ProofRefused("the proof's header does not decode".into()))?;
        if shape.program_log_height != window_plh
            || shape.keccak_log_height != 0
            || shape.sha256_log_height != 0
        {
            return Err(PerpError::ProofRefused(format!(
                "declared shape: program height {} (the engine's is {}), keccak {}, sha256 {}",
                shape.program_log_height, window_plh, shape.keccak_log_height, shape.sha256_log_height
            ))
            .into());
        }
        // CON-601, under the genesis key pins: the declared shape must be one the chain pinned a
        // key for — from the header alone, before the executor touches a key, so no block can
        // make a validator build one (a node loads every pinned key from its file at startup).
        if !c.state_proof_keys.is_empty() && c.pinned_state_proof_key(&shape).is_none() {
            return Err(PerpError::ProofRefused(format!(
                "declared shape {shape:?} is not one of the chain's {} pinned state-proof key shapes (perps.state_proof_keys)",
                c.state_proof_keys.len()
            ))
            .into());
        }
    }
    let outcome = executor.verify_perp(&engine_hc, c.max_tier, segment, proof).map_err(|e| match e {
        ConfidentialError::CallTierTooHigh { tier, max } => PerpError::TierTooHigh { tier, max },
        e => PerpError::ProofRefused(e.to_string()),
    })?;
    // The block count the engine ran over: the span on a dense chain, the recorded digests
    // inside it under `sparse_windows` (PERP-101) — the segment's own `n_blocks` either way.
    let blocks = if c.sparse_windows { p.window_heights(*from_height, *to_height).count() as u64 } else { to_height - from_height };
    if outcome.outputs[0] != PERP_VERSION || u64::from(outcome.outputs[1]) != blocks {
        return Err(PerpError::ProofRefused("outputs".into()).into());
    }
    Ok(())
}

/// Whether `tx`, a perp action [`validate`] accepted on an earlier state, can still apply on
/// `ledger`: [`validate`] without the signature, with the verdict [`validate`] would give — the
/// account still exists, the nonce is still free, the request is not already pending, the
/// oracle nonce is still above the validator's last and the validator still in the set, the
/// withdrawal's time still in the window; for a state proof, the window still starts at the
/// proved height, its digests are recorded and its payouts' requests are still pending. For a
/// node's pool, which asks after every block. No hash, no proof. `Ok` for every other action.
///
/// Not the per-block input caps ([`check_block_room`]): they read the block being built, and the
/// pool's ledger is the tip's, whose block inputs every close empties. An input a full block
/// refused is not stale; it stays pooled for the next block.
pub fn still_applies(ledger: &Ledger, tx: &Transaction) -> Result<(), TxError> {
    match PerpAction::of(&tx.action) {
        Some(a) => check(ledger, tx, &a, ledger.kem_gate_for_admission()).map(|_| ()),
        None => Ok(()),
    }
}

/// The action step of admission for a perp action (34–39): the section's gate, the action's
/// own rules against the ledger, then — last, the one expensive check — the signature over
/// [`Transaction::perp_sign_message`]. A deposit has no signature: its bundle, whose proof the
/// common path verifies after this, authorises it. A state proof has none either: its rules
/// here are the cheap ones ([`check_state_proof`]), and this returns the segment its STARK must
/// verify against, which the common path's step 10 hands to [`verify_state_proof`] — after
/// every other check of the transaction, as a call's proof is.
///
/// Nothing is written: every refusal [`apply`] could make is made here.
pub(super) fn validate(
    ledger: &Ledger,
    tx: &Transaction,
    action: &Action,
    executor: &dyn ConfidentialExecutor,
    kem: crate::pq_policy::KemGate,
) -> Result<Option<Vec<u32>>, TxError> {
    let a = PerpAction::of(action).ok_or(NOT_PERP)?;
    let key = check(ledger, tx, &a, kem)?;
    let p = ledger.perps().ok_or(PerpError::Disabled)?;
    if let PerpAction::StateProof { from, to, new_root, payouts, fees } = a {
        return Ok(Some(state_segment(p, from, to, new_root, payouts, fees, executor)?));
    }
    // The block's input caps, against the inputs this block has recorded so far (C1); after the
    // action's own rules, before the signature.
    if let Some(account) = a.input_account() {
        check_digest_room(p)?;
        check_block_room(p, &account, ledger.height())?;
    }
    let (Some(key), Some(signature)) = (key, a.signature()) else {
        return Ok(None); // a deposit: the bundle authorises it
    };
    // BIND-1: the message is over this chain's binding domain, as every signed action's is.
    let msg =
        Transaction::perp_sign_message(ledger.binding_domain(), tx.chain_id, action).ok_or(PerpError::BadSignature)?;
    if !key.verify(msg.as_bytes(), signature) {
        return Err(PerpError::BadSignature.into());
    }
    Ok(None)
}

/// The apply step, in lockstep with [`validate`]: everything fallible is decided before the
/// first write, so a refusal here leaves the ledger as it was. A deposit opens or tops up the
/// account, an order, a cancel and a withdrawal take their nonce, a withdrawal is held under its
/// request id, and each of those four is recorded as the block's next input; an oracle records
/// its prices at this height and its nonce, and is no input of its own — its prices reach the
/// engine through the block's `Close`. A state proof advances the proved root and height, drops
/// the digests it covered and settles each payout's request: a positive amount becomes the
/// chain-computed note ([`payout_commitment`]), appended with the request's envelope for its
/// owner's wallet — unless the tree already holds that very note (a requester chose an opening
/// another note has — a copy of an already paid request's: that payout mints nothing and adds
/// nothing to the audit's `rand_out`, rather than the proof, and every withdrawal behind it,
/// being refused); a zero amount mints nothing. Two pending requests never share an opening
/// ([`check_opening`]).
pub(super) fn apply(
    ledger: &mut Ledger,
    tx: &Transaction,
    action: &Action,
    executor: &dyn ConfidentialExecutor,
) -> Result<(), TxError> {
    let a = PerpAction::of(action).ok_or(NOT_PERP)?;
    let height = ledger.height();
    let p = ledger.perps().ok_or(PerpError::Disabled)?;
    // The block's input caps before any write, as `validate` holds them.
    if let Some(account) = a.input_account() {
        check_digest_room(p)?;
        check_block_room(p, &account, ledger.height())?;
    }
    match a {
        PerpAction::Deposit { trading_key } => {
            let amount = deposit_amount(p, tx)?;
            let id = account_id(trading_key);
            if !p.accounts.contains_key(&id) {
                check_new_account(p, &id)?;
            }
            // RAND collateral came in through `burn_r`, which the common path counted burned:
            // the audit counts it back as the exchange's (`Ledger::audit`). A token's supply does
            // not move on the way in or out, as a program vault's does not.
            let rand_in = match p.config.collateral_asset {
                0 => p.rand_in.checked_add(amount).ok_or(PerpError::Overflow)?,
                _ => p.rand_in,
            };
            // PERP-6: whatever the asset, the exchange took `amount` of its collateral in.
            // I-1: checked only where the counters bind (`bound_payouts`); elsewhere (chain 21)
            // they are reporting only and saturate, so they add no failure path.
            let collateral_in = if p.config.bound_payouts {
                p.collateral_in.checked_add(amount).ok_or(PerpError::Overflow)?
            } else {
                p.collateral_in.saturating_add(amount)
            };
            let p = ledger.perps_mut().ok_or(PerpError::Disabled)?;
            p.rand_in = rand_in;
            p.collateral_in = collateral_in;
            p.accounts.entry(id).or_insert_with(|| PerpAccount {
                trading_key: trading_key.clone(),
                nonce_high: 0,
                used: 0,
            });
            p.block_inputs.push(PerpInput::Deposit { account: id, amount });
        }
        // Engine v2 fork: a deposit is counted in exactly as tag 1 is (a refund leaves through
        // `collateral_out` when the proof that pays it lands), its refund held as a pending
        // request under the transaction's hash, and the input recorded as tag 7.
        PerpAction::RefundableDeposit { trading_key, recipient, r, time, envelope } => {
            if !p.upgraded() {
                return Err(PerpError::RefundableDepositEarly.into());
            }
            let amount = deposit_amount(p, tx)?;
            let id = account_id(trading_key);
            if !p.accounts.contains_key(&id) {
                check_new_account(p, &id)?;
            }
            let request = request_id(tx);
            if p.pending_request(&request).is_some() {
                return Err(PerpError::NonceUsed.into());
            }
            check_withdrawal_room(p)?;
            check_refund_room(p, &id)?;
            check_opening(p, recipient, r)?;
            let rand_in = match p.config.collateral_asset {
                0 => p.rand_in.checked_add(amount).ok_or(PerpError::Overflow)?,
                _ => p.rand_in,
            };
            let collateral_in = if p.config.bound_payouts {
                p.collateral_in.checked_add(amount).ok_or(PerpError::Overflow)?
            } else {
                p.collateral_in.saturating_add(amount)
            };
            let pending = PendingWithdrawal {
                account: id,
                amount,
                recipient: recipient.clone(),
                r: *r,
                envelope: envelope.clone(),
                time,
                height,
            };
            let p = ledger.perps_mut().ok_or(PerpError::Disabled)?;
            p.rand_in = rand_in;
            p.collateral_in = collateral_in;
            p.accounts.entry(id).or_insert_with(|| PerpAccount {
                trading_key: trading_key.clone(),
                nonce_high: 0,
                used: 0,
            });
            p.v2.as_mut().ok_or(PerpError::RefundableDepositEarly)?.refunds.insert(request, pending);
            p.block_inputs.push(PerpInput::RefundableDeposit { account: id, amount, request });
        }
        PerpAction::Order { account, body, .. } => {
            let mut a = p.accounts.get(account).ok_or(PerpError::UnknownAccount)?.clone();
            a.accept_nonce(body.nonce)?;
            let p = ledger.perps_mut().ok_or(PerpError::Disabled)?;
            p.accounts.insert(*account, a);
            p.block_inputs.push(PerpInput::Order { account: *account, body: body.clone() });
        }
        PerpAction::Cancel { account, nonce, target, .. } => {
            let mut a = p.accounts.get(account).ok_or(PerpError::UnknownAccount)?.clone();
            a.accept_nonce(nonce)?;
            let p = ledger.perps_mut().ok_or(PerpError::Disabled)?;
            p.accounts.insert(*account, a);
            p.block_inputs.push(PerpInput::Cancel { account: *account, nonce, target });
        }
        PerpAction::Withdraw { account, nonce, amount, recipient, r, time, envelope, .. } => {
            let mut a = p.accounts.get(account).ok_or(PerpError::UnknownAccount)?.clone();
            if in_drain(ledger, p) {
                return Err(PerpError::UpgradePending.into());
            }
            a.accept_nonce(nonce)?;
            let request = request_id(tx);
            if p.pending_request(&request).is_some() {
                return Err(PerpError::NonceUsed.into());
            }
            check_withdrawal_room(p)?;
            check_opening(p, recipient, r)?;
            check_no_pending_withdrawal(p, account)?;
            let pending = PendingWithdrawal {
                account: *account,
                amount,
                recipient: recipient.clone(),
                r: *r,
                envelope: envelope.clone(),
                time,
                height,
            };
            let p = ledger.perps_mut().ok_or(PerpError::Disabled)?;
            p.accounts.insert(*account, a);
            p.withdrawals.insert(request, pending);
            p.block_inputs.push(PerpInput::Withdraw { account: *account, nonce, amount, request });
        }
        PerpAction::Oracle { validator, prices, nonce, .. } => {
            let address = validator.address();
            let p = ledger.perps_mut().ok_or(PerpError::Disabled)?;
            for price in prices {
                p.oracle.entry(price.market).or_default().submissions.insert(address, (price.price, height));
            }
            p.oracle_nonces.insert(address, nonce);
        }
        PerpAction::StateProof { from, to, new_root, payouts, .. } => {
            // Everything fallible first: the rules again, each note, the counter.
            check_state_proof(p, from, to, payouts)?;
            let asset = p.config.collateral_asset;
            let notes = payout_notes(ledger, p, payouts, executor);
            // Only what was minted re-enters the pool: a payout whose note already exists adds
            // nothing to it, so it adds nothing to the counter either.
            let paid = notes.iter().try_fold(0u64, |acc, n| acc.checked_add(n.amount)).ok_or(PerpError::Overflow)?;
            let rand_out = match asset {
                0 => p.rand_out.checked_add(paid).ok_or(PerpError::Overflow)?,
                _ => p.rand_out,
            };
            // PERP-6: every payout the proof lists leaves the exchange, minted or not — the
            // engine deducted it from the account either way — so the collateral count (what
            // `bound_payouts` holds the next proof to) is over the listed amounts, where the
            // RAND audit counter above is over what re-entered the pool.
            // I-1: checked under `bound_payouts` (where `check_state_proof` has already held the
            // sum to what was counted in, so it cannot overflow), saturating otherwise.
            let collateral_out = if p.config.bound_payouts {
                let listed = payouts.iter().try_fold(0u64, |acc, po| acc.checked_add(po.amount)).ok_or(PerpError::Overflow)?;
                p.collateral_out.checked_add(listed).ok_or(PerpError::Overflow)?
            } else {
                payouts.iter().fold(p.collateral_out, |acc, po| acc.saturating_add(po.amount))
            };
            let p = ledger.perps_mut().ok_or(PerpError::Disabled)?;
            p.collateral_out = collateral_out;
            p.proved_root = *new_root;
            p.proved_height = to;
            p.digests.drop_through(to);
            for po in payouts {
                p.withdrawals.remove(&po.request);
            }
            // Every request input in a covered block is settled, paid or not (M1): the engine saw
            // it in this window, and a request it skipped can never be paid by a later one.
            p.withdrawals.retain(|_, w| w.height > to);
            // Engine v2 fork: a refundable deposit's request the same way — refunded when the
            // proof lists it, settled with no payout (the engine seated it) when it does not.
            if let Some(v2) = p.v2.as_mut() {
                for po in payouts {
                    v2.refunds.remove(&po.request);
                }
                v2.refunds.retain(|_, w| w.height > to);
            }
            p.rand_out = rand_out;
            for n in notes {
                ledger.append_deposit(n.cm, n.envelope, executor)?;
            }
        }
    }
    Ok(())
}

/// The stake-weighted median of one market's fresh submissions at `height`: the submissions
/// given at `height - ORACLE_STALE_BLOCKS` or later, each weighted by `stake` of its validator
/// now (one that has left the set or is jailed weighs 0 and is dropped), sorted by price; the median is
/// the first price at which the running stake reaches ⌈total / 2⌉.
///
/// Only with a quorum (I6): the fresh stake must be at least half of `active`, the stake of every
/// validator in the register and not jailed. `None` without one — nothing fresh, or too little of
/// the set behind it — and the caller publishes 0, the engine's "no price", rather than the last
/// median: a stale price is not carried forward by a minority, nor by nobody.
fn stake_median(o: &OracleState, stake: &dyn Fn(&Address) -> u64, active: u128, height: u64) -> Option<u64> {
    let mut fresh: Vec<(u64, u128)> = o
        .submissions
        .iter()
        .filter(|(_, (_, at))| at.saturating_add(ORACLE_STALE_BLOCKS) >= height)
        .map(|(address, (price, _))| (*price, stake(address) as u128))
        .filter(|(_, stake)| *stake > 0)
        .collect();
    // Ties in price are interchangeable, so an unstable sort on the price alone is deterministic.
    fresh.sort_unstable_by_key(|(price, _)| *price);
    let total: u128 = fresh.iter().map(|(_, s)| s).sum();
    if total == 0 || total.saturating_mul(2) < active {
        return None;
    }
    let half = total.div_ceil(2);
    let mut running = 0u128;
    for (price, stake) in fresh {
        running += stake;
        if running >= half {
            return Some(price);
        }
    }
    None
}

/// The block-end step under the section (`Ledger::close_block`, before the anchor): each
/// market's median is recomputed from the fresh submissions (0, "no price", without a quorum
/// of fresh stake — [`stake_median`]), the
/// block's `Close` input is appended to its inputs, and the digest `D_height` of the whole word
/// string is recorded for the next state proof to cover. The words themselves are left for the
/// node to take ([`Perps::take_block_words`]); the inputs are emptied for the next block. Every
/// step reads only consensus state, the block's height and its timestamp.
pub(super) fn close_block(ledger: &mut Ledger, height: u64, executor: &dyn ConfidentialExecutor) {
    let time_ms = ledger.timestamp_ms();
    // A submission whose validator has left the register is dropped here, so a departed key
    // does not sit in the root for good; a jailed one stays (it may serve again) and weighs 0.
    let departed: Vec<Address> = match ledger.perps() {
        Some(p) => {
            let mut v: Vec<Address> = p
                .oracle
                .values()
                .flat_map(|o| o.submissions.keys())
                .filter(|a| !ledger.validators().contains_key(a))
                .copied()
                .collect();
            v.sort();
            v.dedup();
            v
        }
        None => return,
    };
    if !departed.is_empty() {
        let Some(p) = ledger.perps_mut() else { return };
        for o in p.oracle.values_mut() {
            o.submissions.retain(|a, _| departed.binary_search(a).is_err());
        }
    }
    // The hardening fork (monorepo #93): from its height on a submission weighs what its
    // validator weighs in consensus — the weight `derive_next_set` gives the key for this block's
    // epoch, from this ledger: stake still in the bond queue is not weight, a key before its
    // activation epoch, below the minimum stake, past the set's size or jailed has none, and the
    // survivors are capped at `staking.max_weight_bps`. A key outside that set weighs 0. (On an
    // epoch's last block the queue's due rows have just been admitted, so they count one block
    // before the next set does — after their delay and inside the entry budget either way.)
    let weights: Option<BTreeMap<Address, u64>> = ledger.hardening().then(|| {
        ledger.derive_next_set(ledger.epoch()).iter().map(|v| (v.address(), u64::try_from(v.stake).unwrap_or(u64::MAX))).collect()
    });
    let stake = |a: &Address| -> u64 {
        if let Some(w) = &weights {
            return w.get(a).copied().unwrap_or(0);
        }
        if ledger.jailed_until(a).is_some() {
            return 0;
        }
        ledger.validators().get(a).map_or(0, |v| v.stake)
    };
    // The quorum's denominator: every registered validator's stake, the jailed ones' excepted —
    // from the hardening height, the capped set's total weight.
    let active: u128 = match &weights {
        Some(w) => w.values().map(|s| *s as u128).sum(),
        None => ledger.validators().keys().map(|a| stake(a) as u128).sum(),
    };
    let Some(p) = ledger.perps() else { return };
    let medians: Vec<PerpPrice> = p
        .config
        .markets
        .iter()
        .map(|m| {
            let fresh = p.oracle.get(&m.id).and_then(|o| stake_median(o, &stake, active, height));
            PerpPrice { market: m.id, price: fresh.unwrap_or(0) }
        })
        .collect();
    // Engine v2 fork: the entry, when this block is at or past its height.
    let fork = fork_of(ledger).filter(|f| height >= f.fork_height).copied();
    let Some(p) = ledger.perps_mut() else { return };
    for m in &medians {
        if let Some(o) = p.oracle.get_mut(&m.market) {
            o.median = m.price;
        }
    }
    // Engine v2 fork: the fork's state exists from the first close at or past the height on
    // (and from then on is in the root).
    if fork.is_some() && p.v2.is_none() {
        p.v2 = Some(EngineV2State::default());
    }
    // The `Upgrade` this block opens with, fixed at the close of the block before it.
    let upgrade_here = p.v2.as_ref().and_then(|v| v.upgrade).filter(|(h, _)| *h == height).map(|(_, pool)| pool);
    // Engine v2 fork, the heartbeat on move (contract §5): an input-less block's `Close` is
    // recorded as well when a fresh median moved more than `heartbeat_move_bps` from the
    // engine's applied mark, or a market's priced state changes — at most once per
    // `heartbeat_min_heights`. Read only where a block can go unrecorded (`sparse_windows`).
    let inputless = p.block_inputs.is_empty() && upgrade_here.is_none();
    let move_heartbeat = match (&fork, &p.v2) {
        (Some(f), Some(v2)) if p.config.sparse_windows && inputless => {
            let rested = v2.last_move_heartbeat.is_none_or(|last| height.saturating_sub(last) >= f.heartbeat_min_heights);
            rested
                && medians.iter().any(|m| {
                    let mirror = v2.marks.get(&m.market).copied().unwrap_or_default();
                    let moved = m.price > 0
                        && mirror.mark > 0
                        && u128::from(m.price.abs_diff(mirror.mark)) * 10_000
                            > u128::from(mirror.mark) * u128::from(f.heartbeat_move_bps);
                    moved || (m.price > 0) != mirror.priced
                })
        }
        _ => false,
    };
    // PERP-101, under `sparse_windows`: a block without perp inputs records nothing — unless
    // `max_window_heights` heights have passed since the last recorded digest (or the proved
    // height), when its `Close` is recorded as a heartbeat. The median above is kept either way.
    // (Engine v2 fork: a block opening with the `Upgrade` has a perp input; and the heartbeat on
    // move above records as well.)
    let elided = p.config.sparse_windows
        && inputless
        && !move_heartbeat
        && height.saturating_sub(p.last_recorded_height()) < p.config.max_window_heights;
    if elided {
        p.last_block_words = None;
    } else {
        let mut words = Vec::new();
        // The `Upgrade` first (contract §3: the whole fork block is then V2).
        if let Some(pool) = upgrade_here {
            PerpInput::Upgrade { pool }.words(&mut words);
        }
        for input in p.block_inputs.drain(..) {
            input.words(&mut words);
        }
        PerpInput::Close { height, time_ms, medians: medians.clone() }.words(&mut words);
        p.digests.insert(height, perp_digest(executor, domain::BLOCK, &words));
        p.last_block_words = Some((height, words));
    }
    let held = p.collateral_held();
    let no_withdrawal_pending = p.withdrawals.is_empty();
    let maintenance: BTreeMap<u32, u32> = p.config.markets.iter().map(|m| (m.id, m.maintenance_bps)).collect();
    let Some(v2) = p.v2.as_mut() else { return };
    // The mirror moves at recorded closes only — the engine sees no other.
    if !elided {
        // The fork block's close is V2 (the `Upgrade` is its first input), so from it on the
        // breaker applies; before it V1 takes the median as it is.
        let breaker = v2.upgrade.is_some_and(|(h, _)| height >= h);
        for m in &medians {
            let e = v2.marks.entry(m.market).or_default();
            if m.price > 0 {
                e.mark = if breaker { breaker_mark(e.mark, m.price, maintenance.get(&m.market).copied().unwrap_or(1)) } else { m.price };
            }
            e.priced = m.price > 0;
        }
        // An input-less block the move recorded is the rate limit's (only those are: a block
        // with inputs is recorded whatever the median does).
        if move_heartbeat {
            v2.last_move_heartbeat = Some(height);
        }
    }
    // The upgrade (contract §3 rules 3–4): at the first close at or past the fork height that
    // leaves no withdrawal request pending, the next block is fixed to open with the `Upgrade`,
    // its pool the collateral the chain holds for the exchange now — at the start of that block.
    // Every V1 request has then been proved, so the pool is exactly what the engine owes plus the
    // deposits V1 refused. Once.
    if v2.upgrade.is_none() && no_withdrawal_pending {
        v2.upgrade = Some((height.saturating_add(1), u64::try_from(held).unwrap_or(u64::MAX)));
    }
}


#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum PerpError {
    #[error("perps are disabled on this chain")]
    Disabled,
    #[error("no perps account has this id; deposit first")]
    UnknownAccount,
    #[error("the trading key does not own this account")]
    KeyMismatch,
    #[error("the nonce has been used or is below the account's window")]
    NonceUsed,
    #[error("the signature does not verify")]
    BadSignature,
    #[error("market {0} does not exist")]
    UnknownMarket(u32),
    #[error("bad order: {0}")]
    BadOrder(&'static str),
    #[error("the amount is zero")]
    ZeroAmount,
    #[error("the oracle key is not in the validator set")]
    NotValidator,
    #[error("the oracle nonce is not above the validator's last")]
    OracleNonce,
    #[error("a state proof pays at most {MAX_PERP_PAYOUTS} withdrawals, this one pays {0}")]
    TooManyPayouts(usize),
    #[error(
        "the proof covers {from}..={to}; it must start at the proved height {proved} and cover at most {max} blocks"
    )]
    WindowMismatch { from: u64, to: u64, proved: u64, max: u64 },
    #[error("no input digest is recorded for height {0}")]
    MissingDigest(u64),
    #[error("no pending withdrawal has this request id")]
    UnknownRequest,
    #[error("a state proof's payouts name each request at most once")]
    DuplicatePayout,
    #[error("a pending withdrawal already names this recipient key and blinding r; choose a fresh r")]
    DuplicateOpening,
    #[error("withdrawal {request} asked for {have}; the payout is {want}")]
    PayoutTooLarge { request: String, want: u64, have: u64 },
    #[error("the proof is at tier {tier}; this chain allows at most {max}")]
    TierTooHigh { tier: u8, max: u8 },
    #[error("the state proof is refused: {0}")]
    ProofRefused(String),
    #[error("the bundle burns a different asset from the perps collateral")]
    CollateralAssetMismatch,
    #[error("an amount overflows")]
    Overflow,
    #[error("an oracle's prices must name each market once, in ascending order")]
    UnorderedPrices,
    #[error("the exchange holds at most 15 trading accounts; this deposit would open a 16th")]
    TooManyAccounts,
    #[error("account id 0 is the engine's insurance fund and no key may own it")]
    ReservedAccount,
    #[error("{MAX_PERP_PAYOUTS} withdrawals are already waiting on a proof; a state proof pays at most that many")]
    TooManyWithdrawals,
    #[error("an oracle submission carries at least one price, and every price is positive")]
    BadPrice,
    #[error("a withdrawal of {0} is at or above the note bound 2^63")]
    AmountTooLarge(u64),
    #[error("this block already records the most perp inputs the chain allows; it waits for the next block")]
    BlockFull,
    #[error(
        "this block already records {MAX_ACCOUNT_INPUTS_PER_BLOCK} perp inputs from this account; it waits for the next block"
    )]
    AccountBlockFull,
    #[error("this account already has a withdrawal waiting on a proof")]
    WithdrawalPending,
    #[error("a deposit of {0} is below this chain's min_deposit")]
    DepositTooSmall(u64),
    #[error("a payout is the full request or nothing: the request asked for {have}, the payout is {want}")]
    PartialPayout { want: u64, have: u64 },
    /// PERP-101, under `sparse_windows`: the span holds `blocks` recorded digests, more than
    /// `max_window_blocks` engine runs.
    #[error("the window holds {blocks} recorded blocks; a state proof runs at most {max}")]
    WindowTooManyBlocks { blocks: u64, max: u64 },
    #[error("the request was input at height {height}, outside the proof's window {from}+1..={to}")]
    RequestOutsideWindow { height: u64, from: u64, to: u64 },
    /// Audit v10, PERP-6, under genesis `bound_payouts`: the proof pays `want` collateral units
    /// where the chain has counted the exchange holding `have` (the genesis engine state's, plus
    /// every deposit, less every payout). An engine fault — permanent.
    #[error("the proof pays {want} collateral units; the exchange holds {have} — an engine that pays more than it was given")]
    PayoutExceedsCollateral { want: u128, have: u128 },
    /// PERP-5, under genesis `max_pending_digests`: the exchange already holds `max` recorded
    /// digests no state proof has covered, so it takes no input until a proof drains them.
    /// Clears with the next proof — never permanent.
    #[error("the exchange holds {pending} unproved block digests, its limit of {max}; no perp input is taken until a state proof lands")]
    DigestLogFull { pending: u64, max: u64 },
    /// Engine v2 fork: from the fork height until the `Upgrade` is fixed, no withdrawal request
    /// is taken (the drain). Clears at the upgrade — never permanent.
    #[error("withdrawals are paused until the exchange's engine upgrade is recorded (the last V1 withdrawal requests are being proved); try again in a few blocks")]
    UpgradePending,
    /// Engine v2 fork: [`MAX_PENDING_REFUNDS`] refundable deposits already wait on a proof (the
    /// rest of the 8 slots are kept for withdrawals). Clears with the next proof.
    #[error("{MAX_PENDING_REFUNDS} refundable deposits are already waiting on a proof; deposits take at most that many of the {MAX_PERP_PAYOUTS} payout slots, the rest are kept for withdrawals")]
    TooManyRefunds,
    /// Engine v2 fork: this account already has a refundable deposit waiting on a proof.
    #[error("this account already has a deposit waiting on a proof; one at a time (it settles with the next state proof)")]
    RefundPending,
    /// Engine v2 fork: from the upgrade on a deposit must be `PerpDepositRefundable`.
    #[error("the exchange runs engine v2: a deposit must carry its refund note (PerpDepositRefundable); update the wallet")]
    RefundableDepositRequired,
    /// Engine v2 fork: a `PerpDepositRefundable` before the upgrade (or on a chain without the
    /// fork), which the V1 engine cannot read.
    #[error("refundable deposits are taken only once the exchange's engine v2 upgrade is recorded; use PerpDeposit")]
    RefundableDepositEarly,
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::confidential::StubExecutor;

    fn acct(n: u8) -> AccountId {
        [n as u32; 8]
    }

    #[test]
    fn input_words_follow_the_layout() {
        let mut w = Vec::new();
        PerpInput::Deposit { account: acct(1), amount: (7u64 << 32) | 5 }.words(&mut w);
        assert_eq!(w, [vec![1], vec![1; 8], vec![5, 7]].concat());
        w.clear();
        PerpInput::Order {
            account: acct(2),
            body: PerpOrderBody {
                nonce: 9,
                market: 1,
                side: 1,
                kind: 0,
                tif: 2,
                reduce_only: true,
                price: 10,
                size: 20,
            },
        }
        .words(&mut w);
        assert_eq!(w.len(), 20);
        assert_eq!(&w[..], &[vec![2], vec![2; 8], vec![9, 0, 1, 1, 0, 2, 1, 10, 0, 20, 0]].concat()[..]);
        w.clear();
        PerpInput::Close { height: 3, time_ms: 4, medians: vec![PerpPrice { market: 0, price: 11 }] }.words(&mut w);
        assert_eq!(w, vec![5, 3, 0, 4, 0, 1, 0, 11, 0]);
        w.clear();
        PerpInput::Cancel { account: acct(3), nonce: 9, target: 4 }.words(&mut w);
        assert_eq!(w.len(), 13);
        assert_eq!(w, [vec![3], vec![3; 8], vec![9, 0, 4, 0]].concat());
        w.clear();
        PerpInput::Withdraw { account: acct(4), nonce: 5, amount: (1u64 << 32) | 6, request: [7; 8] }.words(&mut w);
        assert_eq!(w.len(), 21);
        assert_eq!(w, [vec![4], vec![4; 8], vec![5, 0, 6, 1], vec![7; 8]].concat());
    }

    #[test]
    fn digest_chunks_at_4000_words_and_binds_the_length() {
        let h = StubExecutor;
        let a = perp_digest(&h, domain::BLOCK, &[1, 2, 3]);
        let b = perp_digest(&h, domain::BLOCK, &[1, 2, 3, 0]);
        assert_ne!(a, b, "a trailing zero changes the digest");
        let long: Vec<u32> = (0..9000).collect();
        let _ = perp_digest(&h, domain::BLOCK, &long); // three chunks, no panic
    }

    #[test]
    fn nonce_window_accepts_out_of_order_and_refuses_reuse() {
        let mut a =
            PerpAccount { trading_key: crate::Keypair::generate().public_key().clone(), nonce_high: 0, used: 0 };
        a.accept_nonce(10).unwrap();
        a.accept_nonce(8).unwrap();
        assert_eq!(a.accept_nonce(8), Err(PerpError::NonceUsed));
        assert_eq!(a.accept_nonce(10), Err(PerpError::NonceUsed));
        a.accept_nonce(100).unwrap();
        assert_eq!(a.accept_nonce(36), Err(PerpError::NonceUsed), "below the 64-wide window");
        a.accept_nonce(37).unwrap();
    }

    #[test]
    fn segment_layout_is_pinned() {
        let seg = state_proof_segment(5, 7, &[1; 8], &[2; 8], &[3; 8], 99, &[[4; 8], [5; 8]]);
        assert_eq!(seg[0], PERP_VERSION);
        assert_eq!(&seg[1..5], &[5, 0, 7, 0]);
        assert_eq!(&seg[5..13], &[1; 8]);
        assert_eq!(&seg[13..21], &[2; 8]);
        assert_eq!(&seg[21..29], &[3; 8]);
        assert_eq!(&seg[29..32], &[99, 0, 2]);
        assert_eq!(seg.len(), 32 + 16);
    }

    #[test]
    fn root_changes_with_every_component_and_config_check_bounds() {
        let c = sample_config();
        assert!(c.check().is_ok());
        let refused = |f: &dyn Fn(&mut PerpsConfig)| {
            let mut bad = c.clone();
            f(&mut bad);
            bad.check().is_err()
        };
        assert!(refused(&|b| b.max_tier = 11), "not a tier");
        assert!(refused(&|b| b.max_tier = 22), "above the highest tier");
        assert!(refused(&|b| b.max_window_blocks = 0), "an empty window");
        assert!(refused(&|b| b.max_window_blocks = MAX_WINDOW_BLOCKS + 1), "a 65-block window");
        assert!(refused(&|b| b.max_block_inputs = 0), "a block that records nothing");
        assert!(refused(&|b| b.max_block_inputs = MAX_BLOCK_INPUTS + 1), "past the input bound");
        assert!(refused(&|b| b.min_deposit = MAX_NOTE_VALUE), "a floor no note can meet");
        assert!(refused(&|b| b.markets[0].id = 1), "a market id out of order");
        assert!(refused(&|b| b.markets[0].maintenance_bps = 10_001), "more than 100%");
        assert!(refused(&|b| b.markets.clear()), "no market");
        assert!(refused(&|b| b.markets[0].maintenance_bps = 0), "the engine needs a maintenance margin");
        let market = |id: u32| MarketSpec { id, ..c.markets[0].clone() };
        assert!(!refused(&|b| b.markets = vec![market(0), market(1)]), "the engine's two markets");
        assert!(refused(&|b| b.markets = vec![market(0), market(1), market(2)]), "past the engine's capacity");
        let mut ok = c.clone();
        ok.max_window_blocks = MAX_WINDOW_BLOCKS;
        ok.max_block_inputs = MAX_BLOCK_INPUTS;
        ok.min_deposit = MAX_NOTE_VALUE - 1;
        assert!(ok.check().is_ok(), "the bound itself is allowed");

        // Each consensus field moves the root; each step keeps the earlier ones' changes.
        let mut p = Perps::from_config(&c);
        let mut seen = vec![p.root()];
        let mut moved = |p: &Perps, what: &str| {
            let r = p.root();
            assert!(!seen.contains(&r), "{what} does not change the root");
            seen.push(r);
        };
        p.proved_root = [1; 8];
        moved(&p, "proved_root");
        p.proved_height = 1;
        moved(&p, "proved_height");
        let key = crate::Keypair::from_seed([3; 32]).unwrap().public_key().clone();
        p.accounts.insert(account_id(&key), PerpAccount { trading_key: key.clone(), nonce_high: 0, used: 0 });
        moved(&p, "a new account");
        p.accounts.get_mut(&account_id(&key)).unwrap().accept_nonce(4).unwrap();
        moved(&p, "an account's nonce window");
        let validator = Address([5; 32]);
        p.oracle.entry(0).or_default().submissions.insert(validator, (100, 1));
        moved(&p, "an oracle submission");
        p.oracle.get_mut(&0).unwrap().submissions.insert(validator, (101, 1));
        moved(&p, "an oracle submission's price");
        p.oracle.get_mut(&0).unwrap().median = 100;
        moved(&p, "a median");
        p.oracle_nonces.insert(validator, 1);
        moved(&p, "an oracle nonce");
        p.oracle_nonces.insert(validator, 2);
        moved(&p, "an oracle nonce's value");
        p.digests.insert(2, [6; 8]);
        moved(&p, "a digest");
        let pending = PendingWithdrawal {
            account: account_id(&key),
            amount: 5,
            recipient: ShieldedAddress { pk: [8; 8], kem_ek: vec![1; 4] },
            r: [9; 8],
            envelope: Envelope { kem_ct: vec![1], to_receiver: vec![], to_sender: vec![], body: vec![2] },
            time: 7,
            height: 2,
        };
        p.withdrawals.insert([7; 8], pending);
        moved(&p, "a withdrawal");
        p.withdrawals.get_mut(&[7; 8]).unwrap().amount = 6;
        moved(&p, "a withdrawal's amount");

        // The transient fields are outside both the root and equality.
        let before = (p.root(), p.clone());
        p.block_inputs.push(PerpInput::Deposit { account: acct(1), amount: 1 });
        p.last_block_words = Some((3, vec![1]));
        assert_eq!(p.root(), before.0);
        assert_eq!(p, before.1);
    }

    pub(crate) fn sample_config() -> PerpsConfig {
        PerpsConfig {
            collateral_asset: 0,
            max_tier: 16,
            max_window_blocks: 8,
            max_block_inputs: 64,
            min_deposit: 0,
            engine_hc: [9; 8],
            genesis_root: [8; 8],
            bound_payouts: false,
            initial_collateral: 0,
            sparse_windows: false,
            max_window_heights: 0,
            engine_program_log_height: 0,
            max_pending_digests: 0,
            state_proof_keys: Vec::new(),
            engine_v2: None,
            markets: vec![MarketSpec {
                id: 0,
                symbol: "X-PERP".into(),
                lot: 1_000_000,
                tick: 1_000,
                max_leverage: 10,
                maintenance_bps: 500,
                taker_fee_bps: 5,
                maker_fee_bps: 2,
            }],
        }
    }

    /// Writes the golden vectors perp-core's `tests/vectors.rs` reads; run with
    /// `PERPS_WRITE_VECTORS=1 cargo test -p randprotocol-core perps::tests::golden_vectors`.
    /// This test owns `block_words` and `segment`; the Poseidon2 digests beside them
    /// (`digest_4000`, `digest_4001`, `digest_8001`) are `randprotocol-zkvm`'s
    /// `tests/perps_vectors.rs`, which has the real executor. Each writes only its own keys.
    #[test]
    fn golden_vectors() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/perps-v1.json");
        let mut cases = serde_json::Map::new();
        let mut w = Vec::new();
        let inputs = vec![
            PerpInput::Deposit { account: acct(1), amount: 1_000_000_000 },
            PerpInput::Order {
                account: acct(1),
                body: PerpOrderBody {
                    nonce: 1,
                    market: 0,
                    side: 0,
                    kind: 0,
                    tif: 0,
                    reduce_only: false,
                    price: 2_000_000_000,
                    size: 500_000_000,
                },
            },
            PerpInput::Cancel { account: acct(1), nonce: 2, target: 1 },
            PerpInput::Withdraw { account: acct(1), nonce: 3, amount: 5, request: acct(7) },
            PerpInput::Close {
                height: 1,
                time_ms: 1_700_000_000_000,
                medians: vec![PerpPrice { market: 0, price: 2_000_000_000 }],
            },
        ];
        for i in &inputs {
            i.words(&mut w);
        }
        cases.insert("block_words".into(), serde_json::json!(w));
        cases.insert(
            "segment".into(),
            serde_json::json!(state_proof_segment(0, 1, &[1; 8], &[2; 8], &[3; 8], 0, &[[4; 8]])),
        );
        let read = || -> serde_json::Map<String, serde_json::Value> {
            let text =
                std::fs::read_to_string(path).expect("vectors file exists; regenerate with PERPS_WRITE_VECTORS=1");
            let map: serde_json::Map<String, serde_json::Value> = serde_json::from_str(&text).unwrap();
            let pretty = serde_json::to_string_pretty(&serde_json::Value::Object(map.clone())).unwrap();
            assert_eq!(text.trim(), pretty.trim(), "perps-v1.json is serde_json's pretty form");
            map
        };
        if std::env::var("PERPS_WRITE_VECTORS").is_ok() {
            let mut map = read();
            map.extend(cases.clone());
            std::fs::write(path, serde_json::to_string_pretty(&serde_json::Value::Object(map)).unwrap()).unwrap();
        }
        let on_disk = read();
        for (k, v) in &cases {
            assert_eq!(on_disk.get(k), Some(v), "perps-v1.json's {k} is stale");
        }
    }

    // ---- Task 3: the ledger rules, the block close and the root ----

    use crate::crypto::{Keypair, Signature};
    use crate::gas;
    use crate::ledger::tokens::{TokenError, TokenRegistry};
    use crate::ledger::{Ledger, TxError, ValidatorEntry};
    use crate::notes::{Bundle, KEM_EK_BYTES};
    use crate::types::transaction::{Action, Transaction};

    const HC: Word8 = [11; 8];
    const CHAIN: u64 = 7;
    const RAND: u64 = 1_000_000_000;
    /// `state_root()` of `ledger_with(false)`, and of it with an RPL-2 `program_state` section,
    /// computed on the parent commit (f942259c) before this task touched the root: a chain
    /// without the `perps` section keeps its root byte for byte.
    const ROOT_BEFORE: &str = "167a98459b148598751726f1a50bb0d096dcbedf879cd8dac71f7422f52c251a";
    const ROOT_BEFORE_PSTATE: &str = "ebe3c658a3678fb43943b5577932ace50f53af66980d1988b3503a88a5060050";

    fn kp(n: u8) -> Keypair {
        Keypair::from_seed([n; 32]).unwrap()
    }

    fn env() -> Envelope {
        Envelope { kem_ct: vec![1; 8], to_receiver: vec![], to_sender: vec![], body: vec![2; 8] }
    }

    fn recipient() -> ShieldedAddress {
        ShieldedAddress { pk: [4; 8], kem_ek: vec![6; KEM_EK_BYTES] }
    }

    /// Three validators — keys 1, 2 and 3 at stakes 1, 1 and 10 — the token registry, and the
    /// `perps` section (one market, lot 1 000 000, tick 1 000) when `section`.
    fn ledger_with(section: bool) -> Ledger {
        let entry = |n: u8, stake: u64| {
            let k = kp(n);
            let e = ValidatorEntry {
                public_key: k.public_key().clone(),
                stake,
                pending: Vec::new(),
                rewards: 0,
                payout: ShieldedAddress { pk: [1; 8], kem_ek: vec![2; 32] },
                nonce: 0,
                activation_epoch: 0,
            };
            (k.address(), e)
        };
        let validators = [entry(1, 1), entry(2, 1), entry(3, 10)].into_iter().collect();
        let mut l = Ledger::new(CHAIN, HC, validators, &StubExecutor);
        l.set_tokens(Some(TokenRegistry::new(1_000_000_000)));
        if section {
            l.set_perps(Some(Perps::from_config(&sample_config())));
        }
        l.set_genesis_supply(1_000_000_000_000, 12);
        l.set_height(1);
        l.set_timestamp_ms(1_700_000_000_000);
        l
    }

    fn bundle(l: &Ledger, seed: u32, fee: u64, burns: (u64, u32, u64)) -> Bundle {
        let mut b = Bundle {
            anchor: l.anchors().back().expect("the genesis anchor").1,
            nullifiers: crate::notes::pad4([[seed; 8], [seed + 1; 8]]),
            commitments: crate::notes::pad4([[seed + 2; 8], [seed + 3; 8]]),
            fee,
            burn_r: burns.0,
            burn_asset: burns.1,
            burn_a: burns.2,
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

    fn apply(l: &mut Ledger, tx: &Transaction) -> Result<(), TxError> {
        l.apply_tx(tx, &kp(1).address(), &StubExecutor).map(|_| ())
    }

    fn refusal(l: &Ledger, tx: &Transaction) -> TxError {
        l.validate(tx, &StubExecutor).expect_err("refused")
    }

    fn pe(e: PerpError) -> TxError {
        TxError::Perps(e)
    }

    fn close(l: &mut Ledger, height: u64) {
        l.set_height(height);
        l.close_block(height, &kp(1).address(), 0, 0, &StubExecutor);
    }

    /// `a` with its signature made by `k` over `perp_sign_message(chain, a)`, under the chain-id
    /// binding domain `ledger_with` keeps.
    fn signed(chain: u64, k: &Keypair, a: Action) -> Action {
        signed_in(&crate::types::BindingDomain::ChainId, chain, k, a)
    }

    /// [`signed`] under `domain`.
    fn signed_in(domain: &crate::types::BindingDomain, chain: u64, k: &Keypair, a: Action) -> Action {
        let msg = Transaction::perp_sign_message(domain, chain, &a).expect("a signed perp action");
        let sig = k.sign(msg.as_bytes());
        let mut a = a;
        match &mut a {
            Action::PerpOrder { signature, .. }
            | Action::PerpCancel { signature, .. }
            | Action::PerpWithdraw { signature, .. }
            | Action::PerpOracle { signature, .. } => *signature = sig,
            _ => panic!("not a signed perp action"),
        }
        a
    }

    fn bare(a: Action) -> Transaction {
        Transaction { chain_id: CHAIN, bundle: None, action: a }
    }

    fn deposit_with(l: &Ledger, k: &Keypair, seed: u32, burns: (u64, u32, u64)) -> Transaction {
        let a = Action::PerpDeposit { trading_key: k.public_key().clone() };
        let fee = gas::fee_floor(&a);
        StubExecutor::bound(Transaction::shielded(CHAIN, bundle(l, seed, fee, burns), a))
    }

    fn deposit(l: &Ledger, k: &Keypair, seed: u32, amount: u64) -> Transaction {
        deposit_with(l, k, seed, (amount, 0, 0))
    }

    fn dep_with(l: &mut Ledger, k: &Keypair, seed: u32, burns: (u64, u32, u64)) -> Result<(), TxError> {
        let tx = deposit_with(l, k, seed, burns);
        apply(l, &tx)
    }

    fn dep(l: &mut Ledger, k: &Keypair, seed: u32, amount: u64) -> Result<(), TxError> {
        dep_with(l, k, seed, (amount, 0, 0))
    }

    fn id(k: &Keypair) -> AccountId {
        account_id(k.public_key())
    }

    fn body(nonce: u64) -> PerpOrderBody {
        PerpOrderBody {
            nonce,
            market: 0,
            side: 0,
            kind: 0,
            tif: 0,
            reduce_only: false,
            price: 2_000_000,
            size: 1_000_000,
        }
    }

    fn order_by(signer: &Keypair, account: AccountId, b: PerpOrderBody) -> Transaction {
        bare(signed(CHAIN, signer, Action::PerpOrder { account, body: b, signature: Signature::empty() }))
    }

    fn order(k: &Keypair, b: PerpOrderBody) -> Transaction {
        order_by(k, id(k), b)
    }

    /// A withdrawal request to `recipient()`, blinding `[5; 8]` at nonce 1 and one fresh per nonce
    /// after it (a pending request's opening cannot be reused).
    fn withdraw(k: &Keypair, nonce: u64, amount: u64, time: u32) -> Action {
        let mut r = [5u32; 8];
        r[7] = 4 + nonce as u32;
        Action::PerpWithdraw {
            account: id(k),
            nonce,
            amount,
            recipient: recipient(),
            r,
            time,
            envelope: env(),
            signature: Signature::empty(),
        }
    }

    fn oracle(k: &Keypair, prices: &[(u32, u64)], nonce: u64) -> Transaction {
        let prices = prices.iter().map(|&(market, price)| PerpPrice { market, price }).collect();
        bare(signed(
            CHAIN,
            k,
            Action::PerpOracle { validator: k.public_key().clone(), prices, nonce, signature: Signature::empty() },
        ))
    }

    fn close_words(l: &Ledger, height: u64, median: u64) -> Vec<u32> {
        let mut w = Vec::new();
        PerpInput::Close { height, time_ms: l.timestamp_ms(), medians: vec![PerpPrice { market: 0, price: median }] }
            .words(&mut w);
        w
    }

    #[test]
    fn a_deposit_creates_the_account_and_records_an_input() {
        let mut l = ledger_with(true);
        let k = kp(50);
        dep(&mut l, &k, 10, RAND).unwrap();
        let p = l.perps().unwrap();
        assert_eq!(p.account(&id(&k)).map(|a| (&a.trading_key, a.nonce_high, a.used)), Some((k.public_key(), 0, 0)));
        assert_eq!(p.digest(1), None, "nothing is digested before the block closes");
        close(&mut l, 1);
        let d = l.perps().unwrap().digest(1).expect("the block's digest");
        let (h, words) = l.take_perp_block_words().expect("the block's words");
        assert_eq!(h, 1);
        let mut want = vec![1];
        want.extend_from_slice(&id(&k));
        want.extend([RAND as u32, 0]);
        assert_eq!(&words[..11], &want[..], "the deposit's words first");
        assert_eq!(words, [want, close_words(&l, 1, 0)].concat(), "then the Close record, and nothing else");
        assert_eq!(d, perp_digest(&StubExecutor, domain::BLOCK, &words));
        assert_eq!(l.take_perp_block_words(), None, "taken once");
        assert_eq!(l.perps().unwrap().pending_heights(), vec![1]);
        // An empty block still closes with its Close record, and a top-up keeps the account.
        close(&mut l, 2);
        assert_eq!(l.take_perp_block_words(), Some((2, close_words(&l, 2, 0))));
        dep(&mut l, &k, 20, 5).unwrap();
        assert_eq!(l.perps().unwrap().accounts(None, 10).len(), 1);

        // The collateral rule: RAND through `burn_r` only; a zero burn; a token burn on a RAND chain.
        assert_eq!(refusal(&l, &deposit(&l, &k, 30, 0)), pe(PerpError::ZeroAmount));
        assert_eq!(refusal(&l, &deposit_with(&l, &k, 40, (0, 1, 5))), pe(PerpError::CollateralAssetMismatch));
        assert_eq!(refusal(&l, &deposit_with(&l, &k, 50, (5, 1, 5))), pe(PerpError::CollateralAssetMismatch));
        // A chain whose collateral is token 1: `burn_a` of token 1, nothing through `burn_r`.
        let mut tok = ledger_with(false);
        let mut c = sample_config();
        c.collateral_asset = 1;
        tok.set_perps(Some(Perps::from_config(&c)));
        assert_eq!(refusal(&tok, &deposit(&tok, &k, 60, RAND)), pe(PerpError::CollateralAssetMismatch));
        assert_eq!(refusal(&tok, &deposit_with(&tok, &k, 70, (1, 1, 5))), pe(PerpError::CollateralAssetMismatch));
        assert_eq!(refusal(&tok, &deposit_with(&tok, &k, 80, (0, 2, 5))), pe(PerpError::CollateralAssetMismatch));
        dep_with(&mut tok, &k, 90, (0, 1, 5)).unwrap();
        close(&mut tok, 1);
        let (_, words) = tok.take_perp_block_words().unwrap();
        assert_eq!(&words[9..11], &[5, 0], "the amount is the token burn");
    }

    /// A `PerpDeposit`'s bundle goes through the ledger's fee split (`bundle_fee_split`) like any
    /// other: at the floor the proposer keeps it all without a `fees` section, the tip (nothing,
    /// here) under `burn_base`, and nothing under `burn_floor`, the burned part counted in
    /// `base_fees_burned` — the collateral burn (`burn_r`) beside it untouched.
    #[test]
    fn a_deposits_bundle_pays_the_floor_through_the_fee_split() {
        let floor = gas::fee_floor(&Action::PerpDeposit { trading_key: kp(50).public_key().clone() });
        let rewards = |l: &Ledger| l.validators()[&kp(1).address()].rewards;
        for (fees, burned) in [
            (crate::ledger::fees::FeesConfig::default(), 0),
            (crate::ledger::fees::FeesConfig { burn_base: Some(true), ..Default::default() }, gas::BUNDLE_BASE),
            (crate::ledger::fees::FeesConfig { burn_base: Some(true), burn_floor: Some(true), ..Default::default() }, floor),
        ] {
            let mut l = ledger_with(true);
            l.set_fees(fees.clone());
            dep(&mut l, &kp(50), 10, RAND).unwrap();
            assert_eq!(l.base_fees_burned(), burned, "{fees:?}");
            assert_eq!(rewards(&l), floor - burned, "{fees:?}: the proposer keeps what is not burned");
            assert!(l.perps().unwrap().account(&id(&kp(50))).is_some(), "{fees:?}: the deposit applied");
        }
    }

    #[test]
    fn deposits_stop_at_fifteen_accounts_and_the_insurance_id_is_reserved() {
        let mut l = ledger_with(true);
        for n in 0..15u8 {
            dep(&mut l, &kp(100 + n), 1000 + 10 * n as u32, RAND).unwrap();
        }
        assert_eq!(refusal(&l, &deposit(&l, &kp(200), 2000, RAND)), pe(PerpError::TooManyAccounts));
        dep(&mut l, &kp(100), 2010, RAND).expect("an existing account still tops up");
        // `[0; 8]` is the engine's insurance fund: no key may own it, and nothing addresses it.
        assert_eq!(check_new_account(l.perps().unwrap(), &[0; 8]), Err(PerpError::ReservedAccount));
        assert_eq!(check_new_account(l.perps().unwrap(), &id(&kp(200))), Err(PerpError::TooManyAccounts));
        assert_eq!(refusal(&l, &order_by(&kp(100), [0; 8], body(1))), pe(PerpError::UnknownAccount));
    }

    #[test]
    fn an_order_from_an_unknown_account_is_refused() {
        let mut l = ledger_with(true);
        let k = kp(50);
        assert_eq!(refusal(&l, &order(&k, body(1))), pe(PerpError::UnknownAccount));
        let cancel = bare(signed(
            CHAIN,
            &k,
            Action::PerpCancel { account: id(&k), nonce: 2, target: 1, signature: Signature::empty() },
        ));
        assert_eq!(refusal(&l, &cancel), pe(PerpError::UnknownAccount));
        assert_eq!(refusal(&l, &bare(signed(CHAIN, &k, withdraw(&k, 1, 5, 1)))), pe(PerpError::UnknownAccount));
        assert_eq!(still_applies(&l, &order(&k, body(1))), Err(pe(PerpError::UnknownAccount)));
        dep(&mut l, &k, 10, RAND).unwrap();
        apply(&mut l, &order(&k, body(1))).unwrap();
        apply(&mut l, &cancel).unwrap();
        assert_eq!(refusal(&l, &order(&k, PerpOrderBody { market: 1, ..body(3) })), pe(PerpError::UnknownMarket(1)));
        close(&mut l, 1);
        let (_, words) = l.take_perp_block_words().unwrap();
        let mut want = Vec::new();
        PerpInput::Deposit { account: id(&k), amount: RAND }.words(&mut want);
        PerpInput::Order { account: id(&k), body: body(1) }.words(&mut want);
        PerpInput::Cancel { account: id(&k), nonce: 2, target: 1 }.words(&mut want);
        assert_eq!(words, [want, close_words(&l, 1, 0)].concat(), "every input in block order");
    }

    #[test]
    fn an_order_with_a_bad_signature_or_reused_nonce_is_refused() {
        let mut l = ledger_with(true);
        let k = kp(50);
        dep(&mut l, &k, 10, RAND).unwrap();
        let forged = order_by(&kp(51), id(&k), body(1));
        assert_eq!(refusal(&l, &forged), pe(PerpError::BadSignature));
        let other_chain = bare(signed(
            CHAIN + 1,
            &k,
            Action::PerpOrder { account: id(&k), body: body(1), signature: Signature::empty() },
        ));
        assert_eq!(refusal(&l, &other_chain), pe(PerpError::BadSignature));
        let mut tampered = order(&k, body(1));
        let Action::PerpOrder { body: b, .. } = &mut tampered.action else { unreachable!() };
        b.size = 2_000_000;
        assert_eq!(refusal(&l, &tampered), pe(PerpError::BadSignature), "the signature covers the body");
        // `still_applies` is `validate` without the signature.
        assert_eq!(still_applies(&l, &forged), Ok(()));
        let first = order(&k, body(5));
        apply(&mut l, &first).unwrap();
        assert_eq!(l.perps().unwrap().account(&id(&k)).map(|a| a.nonce_high), Some(5));
        assert_eq!(refusal(&l, &first), pe(PerpError::NonceUsed), "a replay");
        assert_eq!(refusal(&l, &order(&k, PerpOrderBody { side: 1, ..body(5) })), pe(PerpError::NonceUsed));
        assert_eq!(still_applies(&l, &first), Err(pe(PerpError::NonceUsed)));
        assert_eq!(still_applies(&l, &forged), Ok(()), "nonce 1 is still free");
        apply(&mut l, &order(&k, body(3))).expect("out of order, inside the window");
        // A cancel's nonce shares the window.
        let cancel = |n| {
            bare(signed(
                CHAIN,
                &k,
                Action::PerpCancel { account: id(&k), nonce: n, target: 5, signature: Signature::empty() },
            ))
        };
        assert_eq!(refusal(&l, &cancel(3)), pe(PerpError::NonceUsed));
        apply(&mut l, &cancel(4)).unwrap();
        // A refusal leaves the ledger as it was.
        let before = l.clone();
        assert!(l.apply_transactions(&[order(&k, body(6)), first.clone()], &kp(1).address(), &StubExecutor).is_err());
        assert!(l == before && l.state_root() == before.state_root());
        assert_eq!(still_applies(&l, &deposit(&l, &k, 20, 0)), Err(pe(PerpError::ZeroAmount)));
        // Not a perp action: nothing to ask.
        assert_eq!(still_applies(&l, &bare(Action::None)), Ok(()));
    }

    #[test]
    fn an_order_off_tick_or_off_lot_is_refused() {
        let mut l = ledger_with(true);
        let k = kp(50);
        dep(&mut l, &k, 10, RAND).unwrap();
        let bad = |b: PerpOrderBody| matches!(refusal(&l, &order(&k, b)), TxError::Perps(PerpError::BadOrder(_)));
        assert!(bad(PerpOrderBody { price: 2_000_500, ..body(1) }), "off tick");
        assert!(bad(PerpOrderBody { size: 1_500_000, ..body(1) }), "off lot");
        assert!(bad(PerpOrderBody { size: 0, ..body(1) }), "no size");
        assert!(bad(PerpOrderBody { price: 0, ..body(1) }), "a limit order without a price");
        assert!(bad(PerpOrderBody { kind: 1, ..body(1) }), "a market order with a price");
        assert!(bad(PerpOrderBody { side: 2, ..body(1) }));
        assert!(bad(PerpOrderBody { kind: 2, ..body(1) }));
        assert!(bad(PerpOrderBody { tif: 3, ..body(1) }));
        assert_eq!(
            still_applies(&l, &order(&k, PerpOrderBody { tif: 3, ..body(1) })),
            Err(pe(PerpError::BadOrder("tif is 0, 1 or 2")))
        );
        apply(&mut l, &order(&k, PerpOrderBody { kind: 1, price: 0, tif: 1, ..body(1) })).expect("a market order");
        apply(&mut l, &order(&k, PerpOrderBody { side: 1, tif: 2, reduce_only: true, size: 3_000_000, ..body(2) }))
            .unwrap();
    }

    #[test]
    fn an_oracle_from_a_non_validator_or_old_nonce_is_refused_and_the_median_is_stake_weighted() {
        let mut l = ledger_with(true);
        assert_eq!(refusal(&l, &oracle(&kp(9), &[(0, 100)], 1)), pe(PerpError::NotValidator));
        assert_eq!(refusal(&l, &oracle(&kp(1), &[(0, 100)], 0)), pe(PerpError::OracleNonce), "nonces start above 0");
        assert_eq!(refusal(&l, &oracle(&kp(1), &[(1, 100)], 1)), pe(PerpError::UnknownMarket(1)));
        assert_eq!(refusal(&l, &oracle(&kp(1), &[(0, 100), (0, 101)], 1)), pe(PerpError::UnorderedPrices));
        let mut forged = oracle(&kp(2), &[(0, 100)], 1);
        let Action::PerpOracle { validator, .. } = &mut forged.action else { unreachable!() };
        *validator = kp(1).public_key().clone();
        assert_eq!(refusal(&l, &forged), pe(PerpError::BadSignature));
        assert_eq!(still_applies(&l, &forged), Ok(()));

        // Stakes 1, 1, 10 at prices 100, 200, 300: the heavy validator is the median.
        apply(&mut l, &oracle(&kp(1), &[(0, 100)], 7)).unwrap();
        apply(&mut l, &oracle(&kp(2), &[(0, 200)], 1)).unwrap();
        apply(&mut l, &oracle(&kp(3), &[(0, 300)], 1)).unwrap();
        assert_eq!(refusal(&l, &oracle(&kp(1), &[(0, 100)], 7)), pe(PerpError::OracleNonce), "a replay");
        assert_eq!(refusal(&l, &oracle(&kp(1), &[(0, 100)], 6)), pe(PerpError::OracleNonce));
        assert_eq!(still_applies(&l, &oracle(&kp(1), &[(0, 100)], 7)), Err(pe(PerpError::OracleNonce)));
        assert_eq!(l.perps().unwrap().median(0), 0, "the median moves at the close");
        close(&mut l, 1);
        assert_eq!(l.perps().unwrap().median(0), 300);
        let (_, words) = l.take_perp_block_words().unwrap();
        assert_eq!(words, close_words(&l, 1, 300), "an oracle submission is no input; the Close carries the median");

        // Still fresh 30 blocks on; the two light validators resubmit at 32, and at 32 the heavy
        // one's height-1 price is 31 blocks old and drops: stakes 1 and 1 at 100 and 200 — 2 of
        // the set's 12, short of the half the quorum needs (I6), so the close publishes 0, the
        // engine's "no price", not the old 300.
        close(&mut l, 31);
        assert_eq!(l.perps().unwrap().median(0), 300);
        l.set_height(32);
        apply(&mut l, &oracle(&kp(1), &[(0, 100)], 8)).unwrap();
        apply(&mut l, &oracle(&kp(2), &[(0, 200)], 2)).unwrap();
        close(&mut l, 32);
        assert_eq!(l.perps().unwrap().median(0), 0, "two light validators are no quorum");
        assert_eq!(l.take_perp_block_words().map(|(_, w)| w), Some(close_words(&l, 32, 0)));
        // The heavy validator back: 12 of 12 fresh, and the median is the first price reaching
        // half of it.
        apply(&mut l, &oracle(&kp(3), &[(0, 300)], 2)).unwrap();
        close(&mut l, 33);
        assert_eq!(l.perps().unwrap().median(0), 300);
        // Every price stale: no price, not the last one.
        close(&mut l, 64);
        assert_eq!(l.perps().unwrap().median(0), 0);
        assert_eq!(l.take_perp_block_words().map(|(_, w)| w), Some(close_words(&l, 64, 0)));
    }

    /// I6: the quorum is half of the *active* stake — a jailed validator's is outside it, and a
    /// lone validator (a devnet) is its own quorum.
    #[test]
    fn the_median_needs_half_the_active_stake_fresh() {
        let mut l = ledger_with(true);
        // Keys 1 and 2 (stake 1 each) of 12: no quorum.
        apply(&mut l, &oracle(&kp(1), &[(0, 100)], 1)).unwrap();
        apply(&mut l, &oracle(&kp(2), &[(0, 200)], 1)).unwrap();
        close(&mut l, 1);
        assert_eq!(l.perps().unwrap().median(0), 0);
        // Key 3 jailed: the active stake is 2, both fresh — a quorum.
        l.set_jailed([(kp(3).address(), u64::MAX)].into_iter().collect());
        close(&mut l, 2);
        assert_eq!(l.perps().unwrap().median(0), 100);
        // A chain of one validator: its own price is the median.
        let mut solo = ledger_with(true);
        solo.validators.retain(|a, _| *a == kp(3).address());
        apply(&mut solo, &oracle(&kp(3), &[(0, 700)], 1)).unwrap();
        close(&mut solo, 1);
        assert_eq!(solo.perps().unwrap().median(0), 700);
        // Exactly half is enough: stakes 1 + 1 fresh of an active 4.
        let (mut o, mut vals) = (OracleState::default(), BTreeMap::new());
        add(&mut o, &mut vals, 1, 1, 100, 10);
        add(&mut o, &mut vals, 2, 1, 200, 10);
        let stake = |a: &Address| vals.get(a).map_or(0, |v| v.stake);
        assert_eq!(stake_median(&o, &stake, 4, 10), Some(100));
        assert_eq!(stake_median(&o, &stake, 5, 10), None, "2 of 5 is under half");
    }

    // ---- The hardening fork (monorepo #93): the oracle weighs consensus weight ----

    use crate::ledger::staking::{QueuedStake, StakingConfig, MIN_STAKE};

    /// [`ledger_with`]'s chain with validators `stakes` (key `n` at `stakes[n - 1]`) under a
    /// `staking` section capping any one weight at a third, at height 1 of epoch 0.
    fn weight_capped_ledger(stakes: &[u64]) -> Ledger {
        let mut l = ledger_with(true);
        l.validators = stakes
            .iter()
            .enumerate()
            .map(|(i, stake)| {
                let k = kp(i as u8 + 1);
                let e = ValidatorEntry {
                    public_key: k.public_key().clone(),
                    stake: *stake,
                    pending: Vec::new(),
                    rewards: 0,
                    payout: ShieldedAddress { pk: [1; 8], kem_ek: vec![2; 32] },
                    nonce: 0,
                    activation_epoch: 0,
                };
                (k.address(), e)
            })
            .collect();
        l.set_staking(Some(StakingConfig { bond_activation_epochs: 1, max_weight_bps: Some(3333), ..Default::default() }));
        l
    }

    /// The median one close publishes for `l` as it stands, on a copy.
    fn median_now(l: &Ledger) -> u64 {
        let mut l = l.clone();
        let height = l.height();
        close(&mut l, height);
        l.perps().unwrap().median(0)
    }

    /// A validator whose register stake is more than everyone else's together. Before the fork
    /// its one submission is the quorum and the median; from the height on it weighs what it
    /// weighs in consensus — a third at most — so alone it is no quorum, and with others its
    /// price is the median only if theirs agree.
    #[test]
    fn from_the_hardening_height_a_whale_capped_at_a_third_cannot_carry_the_median_alone() {
        let whale = kp(5);
        let mut l = weight_capped_ledger(&[MIN_STAKE, MIN_STAKE, MIN_STAKE, MIN_STAKE, 100 * MIN_STAKE]);
        // The consensus set's own weights: the whale is levelled to a third of the capped total.
        let set = l.derive_next_set(l.epoch());
        let capped = set.get(&whale.address()).unwrap().stake;
        assert!(capped < 2 * MIN_STAKE as u128 && capped * 3 <= set.total_stake(), "{capped} of {}", set.total_stake());
        apply(&mut l, &oracle(&whale, &[(0, 999)], 1)).unwrap();
        assert_eq!(median_now(&l), 999, "today: raw stake, 100 of 104, carries it alone");
        let mut on = l.clone();
        on.set_hardening_from(Some(l.height() + 1));
        assert_eq!(median_now(&on), 999, "below the height: unchanged");
        on.set_hardening_from(Some(l.height()));
        assert_eq!(median_now(&on), 0, "a third of the weight is no quorum: no price");
        // One honest validator beside it: a hair under half the capped weight — still no price.
        apply(&mut on, &oracle(&kp(1), &[(0, 100)], 1)).unwrap();
        assert_eq!(median_now(&on), 0, "the whale and one other are just under half");
        // Two honest validators: a quorum, and their price — not the whale's — is the median.
        apply(&mut on, &oracle(&kp(2), &[(0, 100)], 1)).unwrap();
        assert_eq!(median_now(&on), 100);
        // The same three submissions before the fork: the whale's price.
        apply(&mut l, &oracle(&kp(1), &[(0, 100)], 1)).unwrap();
        apply(&mut l, &oracle(&kp(2), &[(0, 100)], 1)).unwrap();
        assert_eq!(median_now(&l), 999);
        // A jailed key weighs nothing either way.
        on.set_jailed([(kp(1).address(), u64::MAX), (kp(2).address(), u64::MAX)].into_iter().collect());
        assert_eq!(median_now(&on), 0, "the whale beside two jailed keys: one weight of three, no quorum");
    }

    /// Stake that is bonded but not yet weight — a top-up still in the bond queue, a new key
    /// before its activation epoch — counts for nothing from the height on, in the median and in
    /// the quorum's denominator alike; before it, it is raw stake like any other.
    #[test]
    fn from_the_hardening_height_queued_and_not_yet_active_stake_counts_for_nothing() {
        let topped = kp(4);
        let newcomer = kp(6);
        let mut l = weight_capped_ledger(&[MIN_STAKE, MIN_STAKE, MIN_STAKE, MIN_STAKE]);
        // Key 4 topped up 100 × its stake this epoch: in `stake` at once, in the queue until its
        // epoch. And a new key bonded 1 000 × the minimum, active three epochs from now.
        l.validators.get_mut(&topped.address()).unwrap().stake += 100 * MIN_STAKE;
        l.set_bond_queue(vec![QueuedStake { validator: topped.address(), amount: 100 * MIN_STAKE, epoch: 2 }]);
        let mut entry = l.validators[&topped.address()].clone();
        entry.public_key = newcomer.public_key().clone();
        entry.stake = 1_000 * MIN_STAKE;
        entry.activation_epoch = 3;
        l.validators.insert(newcomer.address(), entry);
        apply(&mut l, &oracle(&topped, &[(0, 999)], 1)).unwrap();
        apply(&mut l, &oracle(&newcomer, &[(0, 999)], 1)).unwrap();
        assert_eq!(median_now(&l), 999, "today: 1 101 of 1 104 thousand RAND of raw stake");
        let mut on = l.clone();
        on.set_hardening_from(Some(l.height()));
        assert_eq!(median_now(&on), 0, "one active weight of four, and a key outside the set: no quorum");
        // Half the active weight fresh is a quorum, and the lower price reaches half first.
        apply(&mut on, &oracle(&kp(1), &[(0, 100)], 1)).unwrap();
        assert_eq!(median_now(&on), 100);
        // The newcomer alone, with every active validator silent, is nobody.
        let mut silent = weight_capped_ledger(&[MIN_STAKE, MIN_STAKE, MIN_STAKE, MIN_STAKE]);
        let mut e = silent.validators[&kp(1).address()].clone();
        e.public_key = newcomer.public_key().clone();
        e.stake = 1_000 * MIN_STAKE;
        e.activation_epoch = 3;
        silent.validators.insert(newcomer.address(), e);
        silent.set_hardening_from(Some(0));
        apply(&mut silent, &oracle(&newcomer, &[(0, 999)], 1)).unwrap();
        assert_eq!(median_now(&silent), 0);
    }

    /// The variant: stake bonded to a validator that submits no price. Before the fork it swells
    /// the quorum's denominator at once and the three honest submissions are "no price"; from the
    /// height on it is nothing while queued, and once it is weight the cap bounds it — the silent
    /// validator holds a third at most, and the other three still make a quorum.
    #[test]
    fn from_the_hardening_height_stake_bonded_to_a_silent_validator_cannot_silence_the_oracle() {
        let silent = kp(4);
        let mut l = weight_capped_ledger(&[MIN_STAKE, MIN_STAKE, MIN_STAKE, MIN_STAKE]);
        l.validators.get_mut(&silent.address()).unwrap().stake += 100 * MIN_STAKE;
        l.set_bond_queue(vec![QueuedStake { validator: silent.address(), amount: 100 * MIN_STAKE, epoch: 2 }]);
        for n in 1..=3 {
            apply(&mut l, &oracle(&kp(n), &[(0, 100 * n as u64)], 1)).unwrap();
        }
        assert_eq!(median_now(&l), 0, "today: 3 of 104 fresh is no quorum");
        let mut on = l.clone();
        on.set_hardening_from(Some(l.height()));
        assert_eq!(median_now(&on), 200, "queued stake is not in the denominator: 3 of 4, the middle price");
        // The queue admitted (the stake is weight now): capped, the silent key holds a third.
        on.set_bond_queue(Vec::new());
        let set = on.derive_next_set(on.epoch());
        assert!(set.get(&silent.address()).unwrap().stake * 3 <= set.total_stake());
        assert_eq!(median_now(&on), 200, "three of four and a half weights fresh: still a price");
        // Without a cap the same stake would silence it — the cap is what bounds the variant.
        let mut uncapped = on.clone();
        uncapped.set_staking(Some(StakingConfig { bond_activation_epochs: 1, ..Default::default() }));
        assert_eq!(median_now(&uncapped), 0);
    }

    /// The fork boundary, through block application (monorepo #93): the same oracle submission,
    /// from a validator with more raw stake than everyone else together, is the block's median
    /// when the block is at height H − 1 and "no price" when it is at H. On a chain that crosses
    /// the height the price it carried at H − 1 is gone at H, still fresh, weighed anew.
    #[test]
    fn across_the_hardening_height_the_same_submission_is_the_median_in_block_h_minus_1_and_no_price_in_block_h() {
        use crate::ledger::hardening_tests::apply_as_block;
        const H: u64 = 40;
        let whale = kp(5);
        let mut l = weight_capped_ledger(&[MIN_STAKE, MIN_STAKE, MIN_STAKE, MIN_STAKE, 100 * MIN_STAKE]);
        l.set_hardening_from(Some(H));
        l.set_height(H - 2);
        let tx = oracle(&whale, &[(0, 999)], 1);
        let median_of_block = |height: u64| {
            let mut at = l.clone();
            apply_as_block(&mut at, vec![tx.clone()], &kp(1), height).unwrap();
            assert_eq!(at.height(), height);
            at.perps().unwrap().median(0)
        };
        assert_eq!(median_of_block(H - 1), 999);
        assert_eq!(median_of_block(H), 0);
        let mut chain = l.clone();
        apply_as_block(&mut chain, vec![tx.clone()], &kp(1), H - 1).unwrap();
        assert_eq!(chain.perps().unwrap().median(0), 999);
        apply_as_block(&mut chain, vec![], &kp(1), H).unwrap();
        assert_eq!(chain.perps().unwrap().median(0), 0, "one block later the same fresh submission is a third of the weight");
        // Two honest submissions in block H + 1 make a quorum, and theirs is the price.
        let honest = vec![oracle(&kp(1), &[(0, 100)], 1), oracle(&kp(2), &[(0, 100)], 1)];
        apply_as_block(&mut chain, honest, &kp(1), H + 1).unwrap();
        assert_eq!(chain.perps().unwrap().median(0), 100);
    }

    /// The register moving inside an epoch (monorepo #93): the weights are read from the register
    /// at each block close, so an unbond lowers a validator's weight in the same epoch and a jail
    /// removes it at once — the oracle never weighs stake the register no longer holds.
    #[test]
    fn from_the_hardening_height_an_unbond_or_a_jail_inside_the_epoch_moves_the_weights_at_once() {
        let mut l = weight_capped_ledger(&[3 * MIN_STAKE, MIN_STAKE, MIN_STAKE, MIN_STAKE]);
        l.set_hardening_from(Some(0));
        apply(&mut l, &oracle(&kp(1), &[(0, 999)], 1)).unwrap();
        apply(&mut l, &oracle(&kp(2), &[(0, 100)], 1)).unwrap();
        // Key 1 is capped at a third of the set (about 1.5 minimum stakes of 4.5): with key 2
        // that is a quorum, and key 1's price is the first to reach half of the fresh weight.
        let epoch = l.epoch();
        assert_eq!(median_now(&l), 999);
        // Key 1 unbonds down to the minimum, in the same epoch: four equal weights, two of them
        // fresh — exactly half, a quorum — and the lower price reaches half first.
        l.validators.get_mut(&kp(1).address()).unwrap().stake = MIN_STAKE;
        assert_eq!(l.epoch(), epoch);
        assert_eq!(median_now(&l), 100);
        // Key 2 is jailed: key 1 alone is one weight of three, no quorum.
        l.set_jailed([(kp(2).address(), u64::MAX)].into_iter().collect());
        assert_eq!(median_now(&l), 0);
        // And a key that unbonds below the minimum stake is in no set: it weighs nothing, and
        // the three that are left decide (keys 3 and 4 are two weights of three).
        l.set_jailed(BTreeMap::new());
        l.validators.get_mut(&kp(1).address()).unwrap().stake = MIN_STAKE - 1;
        apply(&mut l, &oracle(&kp(3), &[(0, 300)], 1)).unwrap();
        apply(&mut l, &oracle(&kp(4), &[(0, 400)], 1)).unwrap();
        let set = l.derive_next_set(l.epoch());
        assert!(!set.contains(&kp(1).address()) && set.len() == 3);
        assert_eq!(median_now(&l), 300, "100, 300, 400 at one weight each: the middle price");
    }

    /// The quorum boundary `2 × fresh ≥ active` on both sides, under capped weights, for sets of
    /// four, five and twenty-five equal validators: exactly half is a quorum, one weight less is
    /// not; of twenty-five, twelve submitters are no quorum and thirteen are. The verdict is the
    /// same before the fork, where equal stakes are equal weights already.
    #[test]
    fn the_oracle_quorum_boundary_is_the_same_on_both_sides_of_the_hardening_height_for_equal_validators() {
        for (n, short, enough) in [(4u8, 1u8, 2u8), (5, 2, 3), (25, 12, 13)] {
            let base = weight_capped_ledger(&vec![MIN_STAKE; n as usize]);
            for (submitters, quorum) in [(short, false), (enough, true)] {
                let mut l = base.clone();
                for k in 1..=submitters {
                    apply(&mut l, &oracle(&kp(k), &[(0, 100 + k as u64)], 1)).unwrap();
                }
                let mut on = l.clone();
                on.set_hardening_from(Some(0));
                let set = on.derive_next_set(on.epoch());
                assert_eq!((set.len(), set.total_stake()), (n as usize, n as u128 * MIN_STAKE as u128), "the cap does not bind on equal stakes");
                let (before, after) = (median_now(&l), median_now(&on));
                assert_eq!(before, after, "{submitters} of {n}: the fork does not move the honest case");
                assert_eq!(after != 0, quorum, "{submitters} of {n}");
                if quorum {
                    // The first price at which the running weight reaches ⌈fresh / 2⌉.
                    assert_eq!(after, 100 + submitters.div_ceil(2) as u64, "{submitters} of {n}");
                }
            }
        }
        // And where the cap does bind, the boundary is taken on the capped weights: keys 1 to 3
        // at one stake and key 4 at three, capped to a third. Keys 1 and 2 are two weights of
        // about 4.5 — short of half; keys 1, 2 and 3 are three — past it.
        let mut l = weight_capped_ledger(&[MIN_STAKE, MIN_STAKE, MIN_STAKE, 3 * MIN_STAKE]);
        l.set_hardening_from(Some(0));
        let set = l.derive_next_set(l.epoch());
        let total = set.total_stake();
        assert!(4 * (MIN_STAKE as u128) < total && 6 * (MIN_STAKE as u128) >= total, "{total}");
        apply(&mut l, &oracle(&kp(1), &[(0, 100)], 1)).unwrap();
        apply(&mut l, &oracle(&kp(2), &[(0, 200)], 1)).unwrap();
        assert_eq!(median_now(&l), 0);
        apply(&mut l, &oracle(&kp(3), &[(0, 300)], 1)).unwrap();
        assert_eq!(median_now(&l), 200);
    }

    /// Stale submissions beside fresh ones (monorepo #93): a submission older than
    /// `ORACLE_STALE_BLOCKS` is out of the median and out of the fresh weight, while its validator
    /// stays in the quorum's denominator — the same on both sides of the height.
    #[test]
    fn from_the_hardening_height_a_stale_submission_counts_for_nothing_and_its_validator_still_counts_in_the_quorum() {
        let mut l = weight_capped_ledger(&[MIN_STAKE, MIN_STAKE, MIN_STAKE, MIN_STAKE]);
        let submit = |l: &mut Ledger, n: u8, price: u64, height: u64, nonce: u64| {
            l.set_height(height);
            apply(l, &oracle(&kp(n), &[(0, price)], nonce)).unwrap();
        };
        let both = |l: &Ledger, height: u64| {
            let (mut off, mut on) = (l.clone(), l.clone());
            on.set_hardening_from(Some(0));
            close(&mut off, height);
            close(&mut on, height);
            let (before, after) = (off.perps().unwrap().median(0), on.perps().unwrap().median(0));
            assert_eq!(before, after, "height {height}: equal validators, the same median on both sides");
            after
        };
        submit(&mut l, 1, 100, 1, 1);
        submit(&mut l, 2, 100, 1, 1);
        submit(&mut l, 3, 999, 20, 1);
        assert_eq!(both(&l, 1 + ORACLE_STALE_BLOCKS), 100, "all three fresh: 100 holds two weights of three");
        assert_eq!(both(&l, 2 + ORACLE_STALE_BLOCKS), 0, "the two at height 1 are stale: one fresh weight of four");
        submit(&mut l, 4, 500, 2 + ORACLE_STALE_BLOCKS, 1);
        assert_eq!(both(&l, 2 + ORACLE_STALE_BLOCKS), 500, "two fresh of four is a quorum; 500 reaches half first");
        // A stale validator that submits again is fresh again.
        submit(&mut l, 1, 400, 3 + ORACLE_STALE_BLOCKS, 2);
        assert_eq!(both(&l, 3 + ORACLE_STALE_BLOCKS), 500, "400, 500, 999: the middle price");
        assert_eq!(both(&l, 21 + ORACLE_STALE_BLOCKS), 400, "key 3's is stale now: 400 and 500, the lower reaches half");
    }

    /// The honest case does not shift at the height (monorepo #93): with equal stakes at or above
    /// the minimum, an empty bond queue and nobody jailed — chain 22's register — the capped
    /// weights are the raw stakes, so for random sets of submitters and random prices (fixed seed)
    /// the median before the fork and the median from it are the same number, price or no price.
    #[test]
    fn with_equal_stakes_the_median_is_the_same_on_both_sides_of_the_hardening_height() {
        use crate::ledger::hardening_tests::Rng;
        let mut rng = Rng(0x0dac_1e5e_ed00_0001);
        let (mut priced, mut unpriced) = (0, 0);
        for n in [4u8, 7, 25] {
            let base = weight_capped_ledger(&vec![3 * MIN_STAKE; n as usize]);
            for round in 0..12 {
                let mut l = base.clone();
                // Rounds alternate between about a third and about two thirds of the set submitting.
                let odds: u64 = if round % 2 == 0 { 3 } else { 2 };
                for k in 1..=n {
                    if rng.below(3) < odds - 1 {
                        apply(&mut l, &oracle(&kp(k), &[(0, 1 + rng.below(1_000))], 1)).unwrap();
                    }
                }
                let mut on = l.clone();
                on.set_hardening_from(Some(0));
                let (before, after) = (median_now(&l), median_now(&on));
                assert_eq!(before, after, "{n} validators, round {round}");
                if after == 0 {
                    unpriced += 1;
                } else {
                    priced += 1;
                }
            }
        }
        assert!(priced >= 6 && unpriced >= 6, "both verdicts were exercised: {priced} priced, {unpriced} not");
    }

    fn add(
        o: &mut OracleState,
        vals: &mut BTreeMap<Address, ValidatorEntry>,
        n: u8,
        stake: u64,
        price: u64,
        height: u64,
    ) {
        let k = kp(n);
        let e = ValidatorEntry {
            public_key: k.public_key().clone(),
            stake,
            pending: Vec::new(),
            rewards: 0,
            payout: ShieldedAddress { pk: [1; 8], kem_ek: vec![2; 32] },
            nonce: 0,
            activation_epoch: 0,
        };
        vals.insert(k.address(), e);
        o.submissions.insert(k.address(), (price, height));
    }

    #[test]
    fn the_median_is_the_first_price_reaching_half_the_stake() {
        let (mut o, mut vals) = (OracleState::default(), BTreeMap::new());
        add(&mut o, &mut vals, 1, 2, 100, 10);
        add(&mut o, &mut vals, 2, 2, 300, 10);
        add(&mut o, &mut vals, 3, 0, 50, 10);
        // Stake 4: half is 2, which 100 already reaches; the stake-0 validator counts for nothing.
        assert_eq!(stake_median(&o, &|a| vals.get(a).map_or(0, |v| v.stake), 4, 10), Some(100));
        add(&mut o, &mut vals, 4, 1, 200, 10);
        // Stake 5: ⌈5/2⌉ = 3, reached at 200.
        assert_eq!(stake_median(&o, &|a| vals.get(a).map_or(0, |v| v.stake), 5, 10), Some(200));
        // A submitter that has left the set is dropped.
        o.submissions.insert(Address([0xee; 32]), (1, 10));
        assert_eq!(stake_median(&o, &|a| vals.get(a).map_or(0, |v| v.stake), 5, 10), Some(200));
        assert_eq!(
            stake_median(&o, &|a| vals.get(a).map_or(0, |v| v.stake), 5, 40),
            Some(200),
            "30 blocks on, still fresh"
        );
        assert_eq!(stake_median(&o, &|a| vals.get(a).map_or(0, |v| v.stake), 5, 41), None, "everything is stale");
        assert_eq!(stake_median(&OracleState::default(), &|a| vals.get(a).map_or(0, |v| v.stake), 5, 10), None);
    }

    #[test]
    fn a_withdraw_request_is_held_until_a_proof() {
        let mut l = ledger_with(true);
        let k = kp(50);
        dep(&mut l, &k, 10, RAND).unwrap();
        l.set_height(5);
        let tx = bare(signed(CHAIN, &k, withdraw(&k, 1, 400, 4)));
        apply(&mut l, &tx).unwrap();
        let request = word8_from_bytes(tx.hash().as_bytes()).unwrap();
        let w = l.perps().unwrap().withdrawal(&request).expect("pending").clone();
        assert_eq!(
            w,
            PendingWithdrawal {
                account: id(&k),
                amount: 400,
                recipient: recipient(),
                r: [5; 8],
                envelope: env(),
                time: 4,
                height: 5
            },
            "the note's opening as the request fixed it, and its own time"
        );
        assert_eq!(refusal(&l, &tx), pe(PerpError::NonceUsed), "a replay");
        close(&mut l, 5);
        let (_, words) = l.take_perp_block_words().unwrap();
        let mut want = Vec::new();
        PerpInput::Deposit { account: id(&k), amount: RAND }.words(&mut want);
        PerpInput::Withdraw { account: id(&k), nonce: 1, amount: 400, request }.words(&mut want);
        assert_eq!(words, [want, close_words(&l, 5, 0)].concat());
        assert!(l.perps().unwrap().withdrawal(&request).is_some(), "a close pays nothing");

        // Its own rules: an amount, a note envelope, a recipient key, a time in the window.
        let w = |a: Action| bare(signed(CHAIN, &k, a));
        assert_eq!(refusal(&l, &w(withdraw(&k, 2, 0, 5))), pe(PerpError::ZeroAmount));
        let mut long = withdraw(&k, 2, 1, 5);
        let Action::PerpWithdraw { envelope, .. } = &mut long else { unreachable!() };
        envelope.body = vec![0; crate::notes::MAX_ENVELOPE_BYTES + 1];
        assert_eq!(refusal(&l, &w(long)), TxError::EnvelopeTooLarge);
        let mut short_key = withdraw(&k, 2, 1, 5);
        let Action::PerpWithdraw { recipient, .. } = &mut short_key else { unreachable!() };
        recipient.kem_ek.pop();
        assert_eq!(
            refusal(&l, &w(short_key)),
            TxError::Token(TokenError::BadRecipientKey { expected: KEM_EK_BYTES, got: KEM_EK_BYTES - 1 })
        );
        // The bundle's window, exactly: `height - window ..= height`.
        let window = l.proof_window();
        assert_eq!(refusal(&l, &w(withdraw(&k, 2, 1, 6))), TxError::TimeOutOfWindow { time: 6, height: 5, window });
        l.set_height(window + 10);
        let oldest = 10u32;
        assert_eq!(
            refusal(&l, &w(withdraw(&k, 2, 1, oldest - 1))),
            TxError::TimeOutOfWindow { time: oldest - 1, height: window + 10, window }
        );
        assert_eq!(
            still_applies(&l, &w(withdraw(&k, 2, 1, oldest - 1))),
            Err(TxError::TimeOutOfWindow { time: oldest - 1, height: window + 10, window })
        );
        // The request at nonce 1 still waits on a proof: one pending per account (I2).
        assert_eq!(refusal(&l, &w(withdraw(&k, 2, 1, oldest))), pe(PerpError::WithdrawalPending));
        l.perps_mut().unwrap().withdrawals.clear(); // a proof settles it (simulated)
        apply(&mut l, &w(withdraw(&k, 2, 1, oldest))).expect("the window's oldest time");
    }

    #[test]
    fn without_the_section_every_perp_action_is_unsupported_and_the_root_is_unchanged() {
        let mut l = ledger_with(false);
        let k = kp(1);
        let txs = [
            deposit(&l, &k, 10, RAND),
            order(&k, body(1)),
            bare(signed(
                CHAIN,
                &k,
                Action::PerpCancel { account: id(&k), nonce: 1, target: 0, signature: Signature::empty() },
            )),
            bare(signed(CHAIN, &k, withdraw(&k, 1, 5, 1))),
            oracle(&k, &[(0, 100)], 1),
        ];
        for tx in &txs {
            assert_eq!(refusal(&l, tx), pe(PerpError::Disabled));
            assert_eq!(still_applies(&l, tx), Err(pe(PerpError::Disabled)));
        }
        let proof = bare(Action::PerpStateProof {
            from_height: 0,
            to_height: 1,
            new_root: [0; 8],
            payouts: vec![],
            fees: 0,
            proof: vec![],
        });
        assert_eq!(refusal(&l, &proof), pe(PerpError::Disabled));
        assert_eq!(still_applies(&l, &proof), Err(pe(PerpError::Disabled)));
        // The root is the parent commit's, byte for byte, with and without RPL-2's section.
        assert_eq!(hex::encode(l.state_root().as_bytes()), ROOT_BEFORE);
        close(&mut l, 1);
        assert_eq!(l.take_perp_block_words(), None);
        let mut ps = ledger_with(false);
        ps.set_program_state(Some(crate::ledger::program_state::ProgramState::from_config(
            &crate::ledger::program_state::ProgramStateConfig { cell_fee: 10_000_000, refuse_panics: false, reference_block_window: 0 },
        )));
        assert_eq!(hex::encode(ps.state_root().as_bytes()), ROOT_BEFORE_PSTATE);
    }

    #[test]
    fn the_root_carries_rand_state_9_only_with_the_section() {
        let bare_l = ledger_with(false);
        let with = ledger_with(true);
        let p = with.perps().unwrap();
        // The section wraps exactly the bytes the chain without it commits, under `rand-state-9`.
        let (d0, b0) = bare_l.state_root_preimage();
        let (d1, b1) = with.state_root_preimage();
        assert_eq!(d0, b"rand-state-4".as_slice(), "tokens on, nothing later");
        assert_eq!(d1, b"rand-state-9".as_slice());
        assert_eq!(b1, [b0.clone(), p.root().as_bytes().to_vec()].concat());
        assert_eq!(with.state_root(), Hash::digest_domain(b"rand-state-9", &b1));
        // And beside RPL-2's: the program-state root, then the perps root.
        let pstate = || {
            Some(crate::ledger::program_state::ProgramState::from_config(
                &crate::ledger::program_state::ProgramStateConfig { cell_fee: 1, refuse_panics: false, reference_block_window: 0 },
            ))
        };
        let (mut bare_ps, mut with_ps) = (bare_l.clone(), with.clone());
        bare_ps.set_program_state(pstate());
        with_ps.set_program_state(pstate());
        let (d0, b0) = bare_ps.state_root_preimage();
        let (d1, b1) = with_ps.state_root_preimage();
        assert_eq!((d0, d1), (b"rand-state-8".as_slice(), b"rand-state-9".as_slice()));
        assert_eq!(b1, [b0, p.root().as_bytes().to_vec()].concat());
        // The perps state moves the root; a refused-and-cleared section is the old chain again.
        let mut moved = with.clone();
        dep(&mut moved, &kp(50), 10, RAND).unwrap();
        assert_ne!(moved.perps().unwrap().root(), p.root());
        let mut cleared = with.clone();
        cleared.set_perps(None);
        assert_eq!(cleared.state_root(), bare_l.state_root());
        assert_eq!(hex::encode(cleared.state_root().as_bytes()), ROOT_BEFORE);
        assert!(cleared != with, "the section is inside the ledger's equality");
    }

    // ---- Task 3 review, fix round 1 ----

    #[test]
    fn a_ninth_pending_withdrawal_is_refused_until_one_is_paid() {
        let mut l = ledger_with(true);
        // Nine accounts, one request each (an account holds one at a time, I2).
        let keys: Vec<Keypair> = (0..9u8).map(|n| kp(60 + n)).collect();
        for (n, k) in keys.iter().enumerate() {
            dep(&mut l, k, 10 + 10 * n as u32, RAND).unwrap();
        }
        let w = |k: &Keypair, n: u64| bare(signed(CHAIN, k, withdraw(k, n, 1, 1)));
        for (n, k) in keys[..MAX_PERP_PAYOUTS].iter().enumerate() {
            apply(&mut l, &w(k, n as u64 + 1)).unwrap();
        }
        let ninth = w(&keys[8], 9);
        assert_eq!(refusal(&l, &ninth), pe(PerpError::TooManyWithdrawals));
        assert_eq!(still_applies(&l, &ninth), Err(pe(PerpError::TooManyWithdrawals)));
        // `apply` holds the cap too, before any write.
        let before = l.clone();
        assert_eq!(
            l.apply_tx(&ninth, &kp(1).address(), &StubExecutor).map(|_| ()),
            Err(pe(PerpError::TooManyWithdrawals))
        );
        assert!(l == before);
        // A proof pays one (simulated): a slot is free again.
        let paid = *l.perps().unwrap().withdrawals.keys().next().unwrap();
        l.perps_mut().unwrap().withdrawals.remove(&paid);
        apply(&mut l, &ninth).expect("a slot is free");
    }

    #[test]
    fn an_oracle_needs_a_price_and_every_price_positive() {
        let l = ledger_with(true);
        assert_eq!(refusal(&l, &oracle(&kp(1), &[], 1)), pe(PerpError::BadPrice));
        assert_eq!(refusal(&l, &oracle(&kp(1), &[(0, 0)], 1)), pe(PerpError::BadPrice));
        assert_eq!(still_applies(&l, &oracle(&kp(1), &[(0, 0)], 1)), Err(pe(PerpError::BadPrice)));
        assert_eq!(l.validate(&oracle(&kp(1), &[(0, 1)], 1), &StubExecutor), Ok(()));
    }

    #[test]
    fn a_withdrawal_at_or_above_the_note_bound_is_refused() {
        let mut l = ledger_with(true);
        let k = kp(50);
        dep(&mut l, &k, 10, RAND).unwrap();
        let max = crate::notes::MAX_NOTE_VALUE;
        assert_eq!(refusal(&l, &bare(signed(CHAIN, &k, withdraw(&k, 1, max, 1)))), pe(PerpError::AmountTooLarge(max)));
        assert_eq!(
            refusal(&l, &bare(signed(CHAIN, &k, withdraw(&k, 1, u64::MAX, 1)))),
            pe(PerpError::AmountTooLarge(u64::MAX))
        );
        apply(&mut l, &bare(signed(CHAIN, &k, withdraw(&k, 1, max - 1, 1)))).expect("just under the bound");
    }

    #[test]
    fn a_departed_validators_price_is_pruned_and_a_jailed_one_is_ignored() {
        let mut l = ledger_with(true);
        apply(&mut l, &oracle(&kp(1), &[(0, 100)], 1)).unwrap();
        apply(&mut l, &oracle(&kp(2), &[(0, 200)], 1)).unwrap();
        apply(&mut l, &oracle(&kp(3), &[(0, 300)], 1)).unwrap();
        // Key 3 (stake 10) is jailed: refused as an oracle, and its price does not count.
        l.set_jailed([(kp(3).address(), u64::MAX)].into_iter().collect());
        assert_eq!(refusal(&l, &oracle(&kp(3), &[(0, 300)], 2)), pe(PerpError::NotValidator));
        assert_eq!(still_applies(&l, &oracle(&kp(3), &[(0, 300)], 2)), Err(pe(PerpError::NotValidator)));
        close(&mut l, 1);
        assert_eq!(l.perps().unwrap().median(0), 100, "stakes 1 and 1 at 100 and 200");
        assert!(l.perps().unwrap().oracle[&0].submissions.contains_key(&kp(3).address()), "jailed, not gone");
        // Key 1 leaves the register: its submission is dropped at the next close.
        l.validators.remove(&kp(1).address());
        let root = l.perps().unwrap().root();
        close(&mut l, 2);
        let o = &l.perps().unwrap().oracle[&0];
        assert!(!o.submissions.contains_key(&kp(1).address()));
        assert_eq!(o.submissions.len(), 2);
        assert_eq!(o.median, 200);
        assert_ne!(l.perps().unwrap().root(), root);
    }

    // ---- Task 4: the state proof ----

    /// The engine commitment `sample_config` pins.
    const ENGINE: Word8 = [9; 8];

    /// The stub outputs an honest engine run over `n` blocks publishes.
    fn outs(n: u32) -> [u32; 8] {
        [PERP_VERSION, n, 0, 0, 0, 1, 0, 0]
    }

    /// The segment `l` holds a proof of `from..=to` to, as the ledger builds it (missing digests
    /// read as zeros, so a test can make a proof over a window the ledger does not have).
    fn segment_on(l: &Ledger, from: u64, to: u64, new_root: &Word8, payouts: &[PerpPayout], fees: u64) -> Vec<u32> {
        let p = l.perps().unwrap();
        let digests: Vec<Word8> = (from + 1..=to).map(|h| p.digest(h).unwrap_or([0; 8])).collect();
        state_proof_segment(from, to, &p.proved_root, new_root, &payouts_digest(&StubExecutor, payouts), fees, &digests)
    }

    fn proof_tx(
        from: u64,
        to: u64,
        new_root: Word8,
        payouts: Vec<PerpPayout>,
        fees: u64,
        proof: Vec<u8>,
    ) -> Transaction {
        bare(Action::PerpStateProof { from_height: from, to_height: to, new_root, payouts, fees, proof })
    }

    /// A state proof of `from..=to` the stub accepts on `l`: tier 16, honest outputs.
    fn state_proof(
        l: &Ledger,
        from: u64,
        to: u64,
        new_root: Word8,
        payouts: Vec<PerpPayout>,
        fees: u64,
    ) -> Transaction {
        let seg = segment_on(l, from, to, &new_root, &payouts, fees);
        let proof = StubExecutor::make_perp_proof(&ENGINE, 16, outs((to - from) as u32), &seg);
        proof_tx(from, to, new_root, payouts, fees, proof)
    }

    /// The note a payout of `amount` against the `withdraw(..)` request makes.
    fn payout_cm(amount: u64, time: u32) -> Word8 {
        StubExecutor.note_commitment(&recipient().pk, &PERP_FROM, amount, 0, time, &[5; 8])
    }

    /// A ledger with key 50's deposit of `RAND` and its withdrawal request of `amount` (nonce 1,
    /// time 1) at height 1, blocks 1 and 2 closed. Returns the request id.
    fn withdrawn(amount: u64) -> (Ledger, Word8) {
        let mut l = ledger_with(true);
        let k = kp(50);
        dep(&mut l, &k, 10, RAND).unwrap();
        let tx = bare(signed(CHAIN, &k, withdraw(&k, 1, amount, 1)));
        apply(&mut l, &tx).unwrap();
        close(&mut l, 1);
        close(&mut l, 2);
        (l, word8_from_bytes(tx.hash().as_bytes()).unwrap())
    }

    /// For `ledger::tests::apply_never_decodes_a_proof`: [`withdrawn`]'s ledger (tip 2), a state
    /// proof of `0..=2` paying its request that applies as block 3, and a validator's key.
    pub(crate) fn a_state_proof_that_applies() -> (Ledger, Transaction, Keypair) {
        let (l, request) = withdrawn(5);
        let tx = state_proof(&l, 0, 2, [7; 8], vec![PerpPayout { request, amount: 5 }], 0);
        (l, tx, kp(1))
    }

    #[test]
    fn a_state_proof_advances_the_root_and_pays_a_withdrawal() {
        let (mut l, request) = withdrawn(5);
        let payouts = vec![PerpPayout { request, amount: 5 }];
        let tx = state_proof(&l, 0, 2, [7; 8], payouts, 0);
        // The window ends at the tip: the pool (on the tip ledger, height 2) admits it …
        assert_eq!(l.validate(&tx, &StubExecutor), Ok(()), "a proof over the tip block is admissible at the pool");
        // … and the next block (height 3) applies it.
        l.set_height(3);
        let leaves = l.tree.remaining();
        apply(&mut l, &tx).unwrap();
        let p = l.perps().unwrap();
        assert_eq!((p.proved_height, p.proved_root), (2, [7; 8]));
        assert_eq!(p.pending_heights(), Vec::<u64>::new(), "the covered digests are dropped");
        assert!(p.withdrawal(&request).is_none(), "the request is paid");
        assert_eq!(leaves - l.tree.remaining(), 1, "one note");
        let cm = payout_cm(5, 1);
        assert!(l.has_commitment(&cm), "the chain-computed note");
        let d = l.deposits().last().expect("recorded for storage");
        assert_eq!((d.cm, &d.envelope), (cm, &env()), "with the request's envelope, which the wallet opens");
        // The supply audit: the deposit burned RAND into the exchange, the payout brought 5 back.
        let a = l.audit();
        assert!(a.invariant_holds(), "{a:?}");
        assert_eq!((a.perps_rand_out, a.perps_rand_held), (5, RAND - 5));
        // A replay is stale.
        assert!(matches!(refusal(&l, &tx), TxError::Perps(PerpError::WindowMismatch { .. })));
    }

    #[test]
    fn a_state_proof_from_the_wrong_height_or_with_a_gap_is_refused() {
        let (l, _) = withdrawn(5);
        let window = |from, to| pe(PerpError::WindowMismatch { from, to, proved: 0, max: 8 });
        assert_eq!(refusal(&l, &state_proof(&l, 1, 2, [7; 8], vec![], 0)), window(1, 2), "not the proved height");
        assert_eq!(refusal(&l, &state_proof(&l, 0, 0, [7; 8], vec![], 0)), window(0, 0), "an empty window");
        assert_eq!(
            refusal(&l, &proof_tx(0, 9, [7; 8], vec![], 0, b"junk".to_vec())),
            window(0, 9),
            "past max_window_blocks"
        );
        assert_eq!(
            refusal(&l, &state_proof(&l, 0, 3, [7; 8], vec![], 0)),
            pe(PerpError::MissingDigest(3)),
            "block 3 is not closed"
        );
        // A proof that covers nothing pays nothing but still advances: 0..=1, then 1..=2.
        let mut l = l;
        l.set_height(3);
        let first = state_proof(&l, 0, 1, [6; 8], vec![], 0);
        apply(&mut l, &first).unwrap();
        assert_eq!(l.perps().unwrap().pending_heights(), vec![2]);
        assert_eq!(
            refusal(&l, &state_proof(&l, 0, 2, [7; 8], vec![], 0)),
            pe(PerpError::WindowMismatch { from: 0, to: 2, proved: 1, max: 8 })
        );
        let second = state_proof(&l, 1, 2, [7; 8], vec![], 0);
        apply(&mut l, &second).unwrap();
        assert_eq!(l.perps().unwrap().proved_root, [7; 8]);
    }

    #[test]
    fn a_payout_for_an_unknown_request_or_above_the_request_is_refused_before_verification() {
        let (l, request) = withdrawn(5);
        let junk = |payouts: Vec<PerpPayout>| proof_tx(0, 2, [7; 8], payouts, 0, b"junk".to_vec());
        assert_eq!(refusal(&l, &junk(vec![PerpPayout { request: [3; 8], amount: 1 }])), pe(PerpError::UnknownRequest));
        assert_eq!(
            refusal(&l, &junk(vec![PerpPayout { request, amount: 6 }])),
            pe(PerpError::PayoutTooLarge { request: crate::notes::word8_to_hex(&request), want: 6, have: 5 })
        );
        let twice = vec![PerpPayout { request, amount: 5 }, PerpPayout { request, amount: 5 }];
        assert_eq!(refusal(&l, &junk(twice)), pe(PerpError::DuplicatePayout), "each request at most once");
        let nine = vec![PerpPayout { request, amount: 1 }; MAX_PERP_PAYOUTS + 1];
        assert_eq!(refusal(&l, &junk(nine)), pe(PerpError::TooManyPayouts(MAX_PERP_PAYOUTS + 1)));
        // The same transaction with a good payout reaches the proof, and the junk is refused there.
        assert!(matches!(
            refusal(&l, &junk(vec![PerpPayout { request, amount: 5 }])),
            TxError::Perps(PerpError::ProofRefused(_))
        ));
        // `still_applies` asks the same cheap questions.
        assert_eq!(
            still_applies(&l, &junk(vec![PerpPayout { request: [3; 8], amount: 1 }])),
            Err(pe(PerpError::UnknownRequest))
        );
        assert_eq!(still_applies(&l, &junk(vec![PerpPayout { request, amount: 5 }])), Ok(()));
    }

    /// The engine emits payouts in the order the withdrawals were input and the digest binds that
    /// order, so a list in descending request order must be admitted and pay both requests.
    #[test]
    fn a_state_proof_pays_requests_in_the_order_it_lists_them() {
        let mut l = ledger_with(true);
        let (a, b) = (kp(50), kp(51));
        dep(&mut l, &a, 10, RAND).unwrap();
        dep(&mut l, &b, 20, RAND).unwrap();
        let ta = bare(signed(CHAIN, &a, withdraw(&a, 1, 5, 1)));
        let tb = bare(signed(CHAIN, &b, withdraw(&b, 2, 4, 1)));
        apply(&mut l, &ta).unwrap();
        apply(&mut l, &tb).unwrap();
        close(&mut l, 1);
        close(&mut l, 2);
        let (ra, rb) = (
            word8_from_bytes(ta.hash().as_bytes()).unwrap(),
            word8_from_bytes(tb.hash().as_bytes()).unwrap(),
        );
        // Descending by request id, whichever of the two is larger.
        let (hi, lo) = if ra > rb {
            ((ra, 5), (rb, 4))
        } else {
            ((rb, 4), (ra, 5))
        };
        assert!(hi.0 > lo.0);
        let payouts = vec![
            PerpPayout {
                request: hi.0,
                amount: hi.1,
            },
            PerpPayout {
                request: lo.0,
                amount: lo.1,
            },
        ];
        let tx = state_proof(&l, 0, 2, [7; 8], payouts, 0);
        assert_eq!(l.validate(&tx, &StubExecutor), Ok(()));
        l.set_height(3);
        let leaves = l.tree.remaining();
        apply(&mut l, &tx).unwrap();
        assert_eq!(leaves - l.tree.remaining(), 2, "both notes mint");
        assert!(l.has_commitment(&payout_cm(5, 1)));
        let mut r = [5u32; 8];
        r[7] = 6;
        let cm_b = StubExecutor.note_commitment(&recipient().pk, &PERP_FROM, 4, 0, 1, &r);
        assert!(l.has_commitment(&cm_b));
        let p = l.perps().unwrap();
        assert!(
            p.withdrawal(&ra).is_none() && p.withdrawal(&rb).is_none(),
            "both requests are paid"
        );
    }

    #[test]
    fn a_tier_above_the_cap_is_refused_by_the_executor() {
        let (l, _) = withdrawn(5);
        let seg = segment_on(&l, 0, 2, &[7; 8], &[], 0);
        for (tier, ok) in [(16, true), (14, true), (20, false), (11, false)] {
            let tx = proof_tx(0, 2, [7; 8], vec![], 0, StubExecutor::make_perp_proof(&ENGINE, tier, outs(2), &seg));
            let got = l.validate(&tx, &StubExecutor);
            if ok {
                assert_eq!(got, Ok(()), "tier {tier}");
            } else {
                assert_eq!(got, Err(pe(PerpError::TierTooHigh { tier, max: 16 })), "tier {tier}");
            }
        }
    }

    #[test]
    fn the_segment_binds_the_payouts_and_fees() {
        let (l, request) = withdrawn(5);
        let paid = vec![PerpPayout { request, amount: 5 }];
        let good = state_proof(&l, 0, 2, [7; 8], paid.clone(), 3);
        assert_eq!(l.validate(&good, &StubExecutor), Ok(()));
        let Action::PerpStateProof { proof, .. } = &good.action else { unreachable!() };
        let with = |new_root: Word8, payouts: Vec<PerpPayout>, fees: u64| {
            proof_tx(0, 2, new_root, payouts, fees, proof.clone())
        };
        let refused = |tx: &Transaction| matches!(refusal(&l, tx), TxError::Perps(PerpError::ProofRefused(_)));
        assert!(refused(&with([7; 8], paid.clone(), 4)), "the fees");
        // A payout's amount: anything but the full request or nothing is refused before the
        // proof is looked at (I4); a zero payout reaches the proof, whose digest binds it.
        assert_eq!(
            refusal(&l, &with([7; 8], vec![PerpPayout { request, amount: 4 }], 3)),
            pe(PerpError::PartialPayout { want: 4, have: 5 })
        );
        assert!(refused(&with([7; 8], vec![PerpPayout { request, amount: 0 }], 3)), "a payout's amount");
        assert!(refused(&with([7; 8], vec![], 3)), "the payouts list");
        assert!(refused(&with([8; 8], paid.clone(), 3)), "the new root");
        // Another engine's proof, and an engine run that is not this version or this window.
        let seg = segment_on(&l, 0, 2, &[7; 8], &paid, 3);
        let other = StubExecutor::make_perp_proof(&[1; 8], 16, outs(2), &seg);
        assert!(refused(&proof_tx(0, 2, [7; 8], paid.clone(), 3, other)));
        for o in [[2, 2, 0, 0, 0, 1, 0, 0], [PERP_VERSION, 1, 0, 0, 0, 1, 0, 0]] {
            let p = StubExecutor::make_perp_proof(&ENGINE, 16, o, &seg);
            assert_eq!(
                refusal(&l, &proof_tx(0, 2, [7; 8], paid.clone(), 3, p)),
                pe(PerpError::ProofRefused("outputs".into()))
            );
        }
        // The ledger's own state is in the segment: a different recorded digest refuses the proof.
        let mut moved = l.clone();
        moved.perps_mut().unwrap().digests.insert(2, [0xd; 8]);
        assert!(matches!(refusal(&moved, &good), TxError::Perps(PerpError::ProofRefused(_))));
    }

    #[test]
    fn a_zero_payout_drops_the_request_and_mints_nothing_and_a_refusal_writes_nothing() {
        let (mut l, request) = withdrawn(5);
        l.set_height(3);
        // Refused: the ledger is untouched, and apply refuses with validate's words.
        let bad = state_proof(&l, 0, 2, [7; 8], vec![PerpPayout { request, amount: 6 }], 0);
        let before = l.clone();
        assert_eq!(l.apply_tx(&bad, &kp(1).address(), &StubExecutor).map(|_| ()), Err(refusal(&l, &bad)));
        assert!(l == before);
        let leaves = l.tree.remaining();
        let zero = state_proof(&l, 0, 2, [7; 8], vec![PerpPayout { request, amount: 0 }], 0);
        apply(&mut l, &zero).unwrap();
        assert!(l.perps().unwrap().withdrawal(&request).is_none());
        assert_eq!(l.tree.remaining(), leaves, "no note");
        assert!(l.deposits().is_empty());
        let a = l.audit();
        assert!(a.invariant_holds());
        assert_eq!((a.perps_rand_out, a.perps_rand_held), (0, RAND));
    }

    #[test]
    fn the_pool_claims_a_state_proofs_payout_notes() {
        let (l, request) = withdrawn(5);
        let tx = state_proof(&l, 0, 2, [7; 8], vec![PerpPayout { request, amount: 5 }], 0);
        assert_eq!(l.derived_commitments(&tx, &StubExecutor), vec![payout_cm(5, 1)]);
        let zero = state_proof(&l, 0, 2, [7; 8], vec![PerpPayout { request, amount: 0 }], 0);
        assert_eq!(l.derived_commitments(&zero, &StubExecutor), Vec::<Word8>::new(), "a zero payout makes no note");
        let unknown = state_proof(&l, 0, 2, [7; 8], vec![PerpPayout { request: [3; 8], amount: 5 }], 0);
        assert_eq!(l.derived_commitments(&unknown, &StubExecutor), Vec::<Word8>::new());
        assert_eq!(ledger_with(false).derived_commitments(&tx, &StubExecutor), Vec::<Word8>::new());
    }

    /// A requester chooses its note's opening and `r` is public, so a request can copy one already
    /// paid. Its payout mints nothing (the note exists) rather than the proof being refused,
    /// which would stall every withdrawal behind it; the pool's claims list exactly what apply
    /// mints, and the audit counts only what was minted.
    #[test]
    fn a_payout_whose_note_already_exists_mints_nothing_and_is_not_claimed() {
        let (mut l, paid) = withdrawn(5);
        l.set_height(3);
        let first = state_proof(&l, 0, 2, [7; 8], vec![PerpPayout { request: paid, amount: 5 }], 0);
        apply(&mut l, &first).unwrap();
        // Key 51 copies the paid request's opening — no pending request holds it any more.
        let b = kp(51);
        dep(&mut l, &b, 20, RAND).unwrap();
        let wb = bare(signed(CHAIN, &b, withdraw(&b, 1, 5, 1)));
        apply(&mut l, &wb).unwrap();
        close(&mut l, 3);
        let copy = word8_from_bytes(wb.hash().as_bytes()).unwrap();
        let tx = state_proof(&l, 2, 3, [8; 8], vec![PerpPayout { request: copy, amount: 5 }], 0);
        assert!(l.has_commitment(&payout_cm(5, 1)), "the note is already in the tree");
        assert_eq!(
            l.derived_commitments(&tx, &StubExecutor),
            Vec::<Word8>::new(),
            "nothing to claim: apply mints nothing"
        );
        l.set_height(4);
        let leaves = l.tree.remaining();
        let deposits = l.deposits().len();
        apply(&mut l, &tx).unwrap();
        assert_eq!(l.tree.remaining(), leaves, "no note");
        assert_eq!(l.deposits().len(), deposits, "nothing recorded for storage");
        assert!(l.perps().unwrap().withdrawal(&copy).is_none(), "the request is settled");
        let a = l.audit();
        assert!(a.invariant_holds(), "{a:?}");
        assert_eq!(a.perps_rand_out, 5, "only the minted payout re-entered the pool");
        assert_eq!(a.perps_rand_held, 2 * RAND - 5);
    }

    /// Two pending requests never share an opening: otherwise the one whose (grindable) request
    /// id sorts first would mint the shared note with its envelope, and the other's would never
    /// be recorded.
    #[test]
    fn a_pending_requests_opening_cannot_be_copied() {
        let (mut l, _) = withdrawn(5);
        let b = kp(51);
        dep(&mut l, &b, 20, RAND).unwrap();
        let copy = bare(signed(CHAIN, &b, withdraw(&b, 1, 5, 1)));
        assert_eq!(refusal(&l, &copy), pe(PerpError::DuplicateOpening));
        assert_eq!(still_applies(&l, &copy), Err(pe(PerpError::DuplicateOpening)));
        let before = l.clone();
        assert_eq!(
            l.apply_tx(&copy, &kp(1).address(), &StubExecutor).map(|_| ()),
            Err(pe(PerpError::DuplicateOpening))
        );
        assert!(l == before, "nothing written");
        // Another amount or time does not help: the key and the blinding decide.
        let other_amount = bare(signed(CHAIN, &b, withdraw(&b, 1, 7, 2)));
        assert_eq!(refusal(&l, &other_amount), pe(PerpError::DuplicateOpening));
        // A fresh r is accepted.
        let mut fresh = withdraw(&b, 1, 5, 1);
        let Action::PerpWithdraw { r, .. } = &mut fresh else { unreachable!() };
        *r = [6; 8];
        apply(&mut l, &bare(signed(CHAIN, &b, fresh))).expect("a fresh blinding");
    }

    /// The gate comes before every other check of a state proof, the proof-size cap included.
    #[test]
    fn an_oversized_state_proof_without_the_section_is_disabled() {
        let big = proof_tx(0, 1, [7; 8], vec![], 0, vec![0; 64]);
        let mut off = ledger_with(false);
        off.set_max_proof_bytes(16);
        assert_eq!(refusal(&off, &big), pe(PerpError::Disabled));
        let mut on = ledger_with(true);
        on.set_max_proof_bytes(16);
        assert_eq!(refusal(&on, &big), TxError::ProofTooLarge, "with the section the cap applies");
    }

    // ---- Final fix wave ----

    /// C1: one account records at most `MAX_ACCOUNT_INPUTS_PER_BLOCK` inputs in a block (its
    /// deposit included), refused by `validate` and by `apply` before any write; the pool's
    /// `still_applies` does not refuse it, and the next block takes it.
    #[test]
    fn an_account_records_at_most_eight_inputs_a_block() {
        let mut l = ledger_with(true);
        let k = kp(50);
        dep(&mut l, &k, 10, RAND).unwrap();
        for n in 1..MAX_ACCOUNT_INPUTS_PER_BLOCK as u64 {
            apply(&mut l, &order(&k, body(n))).unwrap();
        }
        let ninth = order(&k, body(8));
        assert_eq!(refusal(&l, &ninth), pe(PerpError::AccountBlockFull));
        assert_eq!(refusal(&l, &deposit(&l, &k, 20, RAND)), pe(PerpError::AccountBlockFull), "a deposit counts");
        assert_eq!(still_applies(&l, &ninth), Ok(()), "not stale: the pool keeps it");
        let before = l.clone();
        assert_eq!(
            l.apply_tx(&ninth, &kp(1).address(), &StubExecutor).map(|_| ()),
            Err(pe(PerpError::AccountBlockFull))
        );
        assert!(l == before, "nothing written");
        // Another account is not held to this one's count, and an oracle is no input.
        let other = kp(51);
        dep(&mut l, &other, 30, RAND).unwrap();
        apply(&mut l, &oracle(&kp(1), &[(0, 100)], 1)).unwrap();
        close(&mut l, 1);
        l.set_height(2);
        apply(&mut l, &ninth).expect("the next block has room");
    }

    /// C1: a block records at most `max_block_inputs` inputs. `apply_block` refuses a block
    /// carrying one more as a whole; the proposer's trial apply (`HotStuff::propose`'s loop: a
    /// candidate kept only when it applies on a clone) packs the first `max_block_inputs` and
    /// leaves the next, which still applies at the tip and goes in the block after.
    #[test]
    fn a_block_records_at_most_max_block_inputs_and_the_overflow_waits() {
        use crate::ledger::BlockError;
        use crate::types::{Block, BlockHeader, QuorumCertificate};
        let mut l = ledger_with(true);
        let keys: Vec<Keypair> = (0..5u8).map(|n| kp(70 + n)).collect();
        for (n, k) in keys.iter().enumerate() {
            dep(&mut l, k, 10 + 10 * n as u32, RAND).unwrap();
        }
        close(&mut l, 1);
        l.perps_mut().unwrap().config.max_block_inputs = 4;
        let orders: Vec<Transaction> = keys.iter().map(|k| order(k, body(1))).collect();
        for tx in &orders {
            assert_eq!(l.validate(tx, &StubExecutor), Ok(()), "every order is admissible at the tip");
        }

        // A block of five: refused at its fifth transaction, nothing applied.
        let proposer = kp(1);
        let header = BlockHeader {
            height: 2,
            view: 2,
            parent: Hash::ZERO,
            proposer: proposer.public_key().clone(),
            timestamp_ms: l.timestamp_ms(),
            tx_root: Block::tx_root(&orders),
            state_root: Hash::ZERO,
            justify: QuorumCertificate::genesis(Hash::ZERO),
        };
        let block = Block::sign(l.signing_domain(), header, orders.clone(), &proposer);
        let before = l.clone();
        assert_eq!(
            l.apply_block(&block, &StubExecutor).map(|_| ()),
            Err(BlockError::InvalidTx { index: 4, error: pe(PerpError::BlockFull) })
        );
        assert!(l == before, "a refused block leaves the ledger as it was");

        // The proposer's build: trial-apply each candidate, keep what applies.
        let mut building = l.clone();
        building.set_height(2);
        let mut packed = Vec::new();
        for tx in &orders {
            let mut trial = building.clone();
            if trial.apply_tx(tx, &proposer.address(), &StubExecutor).is_ok() {
                building = trial;
                packed.push(tx.clone());
            }
        }
        assert_eq!(packed, orders[..4].to_vec(), "the first four");
        assert_eq!(refusal(&building, &orders[4]), pe(PerpError::BlockFull));
        assert_eq!(still_applies(&building, &orders[4]), Ok(()), "still applies: the pool keeps it");
        close(&mut building, 2);
        assert_eq!(still_applies(&building, &orders[4]), Ok(()));
        building.set_height(3);
        apply(&mut building, &orders[4]).expect("the next block takes it");
    }

    /// C1: the guest reads a block's words into an 8 192-word buffer. The ledger keeps every
    /// block inside it whatever `max_block_inputs` says: at most `MAX_ACCOUNTS` accounts, each at
    /// most `MAX_ACCOUNT_INPUTS_PER_BLOCK` inputs — a deposit counting towards the account it
    /// credits — of at most 21 words (a withdrawal's), and one `Close` over `MAX_MARKETS` markets:
    /// 15 × 8 × 21 + 12 = 2 532 words. And a real maximal block: fifteen accounts opened in it,
    /// each filled to its eight inputs, under the widest `max_block_inputs`.
    #[test]
    fn a_maximal_block_fits_the_guests_word_buffer() {
        const GUEST_BLOCK_WORDS: usize = 8192;
        let widest = 21; // `Withdraw`, the longest input
        let close_words = 6 + 3 * MAX_MARKETS as usize;
        let bound = MAX_ACCOUNTS * MAX_ACCOUNT_INPUTS_PER_BLOCK as usize * widest + close_words;
        assert_eq!(bound, 2_532);
        assert!(bound <= GUEST_BLOCK_WORDS);

        let mut l = ledger_with(true);
        l.perps_mut().unwrap().config.max_block_inputs = MAX_BLOCK_INPUTS;
        let keys: Vec<Keypair> = (0..MAX_ACCOUNTS as u8).map(|n| kp(100 + n)).collect();
        for (n, k) in keys.iter().enumerate() {
            dep(&mut l, k, 1000 + 10 * n as u32, RAND).unwrap();
            for nonce in 1..MAX_ACCOUNT_INPUTS_PER_BLOCK as u64 {
                apply(&mut l, &order(k, body(nonce))).unwrap();
            }
            assert_eq!(refusal(&l, &order(k, body(99))), pe(PerpError::AccountBlockFull), "the deposit counted");
        }
        // No sixteenth account can add an input: a new key cannot open one.
        assert_eq!(refusal(&l, &deposit(&l, &kp(200), 5000, RAND)), pe(PerpError::TooManyAccounts));
        close(&mut l, 1);
        let (_, words) = l.take_perp_block_words().unwrap();
        assert_eq!(words.len(), MAX_ACCOUNTS * (11 + 7 * 20) + 6 + 3);
        assert!(words.len() <= bound && words.len() <= GUEST_BLOCK_WORDS, "{} words", words.len());
    }

    /// I2: an account holds one pending withdrawal at a time.
    #[test]
    fn an_account_holds_one_pending_withdrawal() {
        let (mut l, request) = withdrawn(5);
        let k = kp(50);
        let second = bare(signed(CHAIN, &k, withdraw(&k, 2, 3, 1)));
        assert_eq!(refusal(&l, &second), pe(PerpError::WithdrawalPending));
        assert_eq!(still_applies(&l, &second), Err(pe(PerpError::WithdrawalPending)));
        let before = l.clone();
        assert_eq!(
            l.apply_tx(&second, &kp(1).address(), &StubExecutor).map(|_| ()),
            Err(pe(PerpError::WithdrawalPending))
        );
        assert!(l == before);
        // Another account is not held to it.
        let b = kp(51);
        dep(&mut l, &b, 20, RAND).unwrap();
        apply(&mut l, &bare(signed(CHAIN, &b, withdraw(&b, 3, 3, 1)))).unwrap();
        // Paid, the account may ask again.
        l.set_height(3);
        let paid = state_proof(&l, 0, 2, [7; 8], vec![PerpPayout { request, amount: 5 }], 0);
        apply(&mut l, &paid).unwrap();
        apply(&mut l, &second).expect("the first request is settled");
    }

    /// I3: a deposit below the genesis `min_deposit` is refused; 0 is no floor.
    #[test]
    fn a_deposit_below_the_floor_is_refused() {
        let mut l = ledger_with(true);
        let k = kp(50);
        l.perps_mut().unwrap().config.min_deposit = 1_000;
        assert_eq!(refusal(&l, &deposit(&l, &k, 10, 999)), pe(PerpError::DepositTooSmall(999)));
        assert_eq!(still_applies(&l, &deposit(&l, &k, 10, 999)), Err(pe(PerpError::DepositTooSmall(999))));
        dep(&mut l, &k, 20, 1_000).expect("at the floor");
        // `min_deposit` is optional in the genesis JSON: absent is 0.
        let mut json = serde_json::to_value(sample_config()).unwrap();
        json.as_object_mut().unwrap().remove("min_deposit");
        let c: PerpsConfig = serde_json::from_value(json).unwrap();
        assert_eq!(c.min_deposit, 0);
        let mut json = serde_json::to_value(sample_config()).unwrap();
        json.as_object_mut().unwrap().remove("max_block_inputs");
        assert!(serde_json::from_value::<PerpsConfig>(json).is_err(), "max_block_inputs is required");
    }

    /// M1: a payout names a request input inside the window, and a proof settles every request
    /// input in a block it covers, paid or not — one the engine skipped no later window can pay.
    #[test]
    fn a_proof_settles_every_request_it_covers_and_pays_none_outside_it() {
        let (mut l, early) = withdrawn(5);
        // A second request at height 3, after the window 0..=2.
        let b = kp(51);
        l.set_height(3);
        dep(&mut l, &b, 20, RAND).unwrap();
        let tb = bare(signed(CHAIN, &b, withdraw(&b, 2, 4, 3)));
        apply(&mut l, &tb).unwrap();
        close(&mut l, 3);
        let late = word8_from_bytes(tb.hash().as_bytes()).unwrap();
        let outside = proof_tx(0, 2, [7; 8], vec![PerpPayout { request: late, amount: 4 }], 0, b"junk".to_vec());
        assert_eq!(refusal(&l, &outside), pe(PerpError::RequestOutsideWindow { height: 3, from: 0, to: 2 }));
        // A proof of 0..=2 that pays nothing settles the height-1 request anyway, and keeps the
        // height-3 one for the window that covers it.
        l.set_height(4);
        let skipped = state_proof(&l, 0, 2, [7; 8], vec![], 0);
        apply(&mut l, &skipped).unwrap();
        let p = l.perps().unwrap();
        assert!(p.withdrawal(&early).is_none(), "covered and skipped: settled");
        assert!(p.withdrawal(&late).is_some(), "not yet covered");
        assert_eq!(
            refusal(&l, &proof_tx(2, 3, [8; 8], vec![PerpPayout { request: early, amount: 5 }], 0, vec![])),
            pe(PerpError::UnknownRequest)
        );
        let paid = state_proof(&l, 2, 3, [8; 8], vec![PerpPayout { request: late, amount: 4 }], 0);
        apply(&mut l, &paid).unwrap();
        assert!(l.perps().unwrap().withdrawal(&late).is_none());
    }

    /// I5: a perp signature is over the chain's binding domain — one made for `ChainId` is
    /// refused on a chain whose genesis binds its hash, and one made for that genesis verifies.
    #[test]
    fn a_perp_signature_binds_the_binding_domain() {
        use crate::types::BindingDomain;
        let mut l = ledger_with(true);
        let k = kp(50);
        dep(&mut l, &k, 10, RAND).unwrap();
        let unsigned = Action::PerpOrder { account: id(&k), body: body(1), signature: Signature::empty() };
        let v0 = bare(signed_in(&BindingDomain::ChainId, CHAIN, &k, unsigned.clone()));
        assert_eq!(l.validate(&v0, &StubExecutor), Ok(()), "the chain-id domain, as before");
        let g = BindingDomain::Genesis(Hash([0x5a; 32]));
        l.set_binding_domain(g);
        assert_eq!(refusal(&l, &v0), pe(PerpError::BadSignature), "a domain-0 signature on a domain-1 chain");
        let v1 = bare(signed_in(&g, CHAIN, &k, unsigned.clone()));
        assert_eq!(l.validate(&v1, &StubExecutor), Ok(()));
        let other = bare(signed_in(&BindingDomain::Genesis(Hash([0x5b; 32])), CHAIN, &k, unsigned));
        assert_eq!(refusal(&l, &other), pe(PerpError::BadSignature), "another genesis");
        // An oracle's too.
        let o = Action::PerpOracle {
            validator: kp(1).public_key().clone(),
            prices: vec![PerpPrice { market: 0, price: 100 }],
            nonce: 1,
            signature: Signature::empty(),
        };
        assert_eq!(refusal(&l, &bare(signed(CHAIN, &kp(1), o.clone()))), pe(PerpError::BadSignature));
        assert_eq!(l.validate(&bare(signed_in(&g, CHAIN, &kp(1), o)), &StubExecutor), Ok(()));
    }

    /// Audit v10, PERP-6: a request is bounded by the note bound alone (2^63), so a 2^62
    /// withdrawal against a 10^9 deposit is admissible, and a proof paying it is bounded only by
    /// the request — accepted without the gate (the documented v0 hole). Under `bound_payouts`
    /// the proof is refused `PayoutExceedsCollateral` at validate and at apply, nothing written;
    /// a payout of exactly what was deposited passes, and the genesis `initial_collateral`
    /// counts towards what the exchange holds.
    #[test]
    fn a_payout_past_the_counted_collateral_is_refused_under_bound_payouts() {
        let huge = 1u64 << 62;
        let (mut l, request) = withdrawn(huge);
        assert_eq!(l.perps().unwrap().collateral_held(), RAND as u128, "the deposit was counted");
        let tx = state_proof(&l, 0, 2, [7; 8], vec![PerpPayout { request, amount: huge }], 0);
        // Without the gate (chain 21's rule): accepted, a 2^62 note minted from a 10^9 deposit.
        assert_eq!(l.validate(&tx, &StubExecutor), Ok(()), "v0: bounded by the request alone");
        let mut off = l.clone();
        off.set_height(3);
        apply(&mut off, &tx).expect("the documented hole: the payout is the full request");
        assert_eq!(off.perps().unwrap().collateral_out, huge);
        // With the gate: refused by name, permanent, before any proof is looked at.
        l.perps_mut().unwrap().config.bound_payouts = true;
        let refused = pe(PerpError::PayoutExceedsCollateral { want: huge as u128, have: RAND as u128 });
        assert_eq!(refusal(&l, &tx), refused);
        assert_eq!(refusal(&l, &proof_tx(0, 2, [7; 8], vec![PerpPayout { request, amount: huge }], 0, b"junk".to_vec())), refused, "before the STARK");
        l.set_height(3);
        let before = l.clone();
        assert_eq!(l.apply_tx(&tx, &kp(1).address(), &StubExecutor).map(|_| ()), Err(refused));
        assert!(l == before, "nothing written");
        // What was deposited can be paid …
        let (mut l2, request2) = withdrawn(RAND);
        l2.perps_mut().unwrap().config.bound_payouts = true;
        let exact = state_proof(&l2, 0, 2, [7; 8], vec![PerpPayout { request: request2, amount: RAND }], 0);
        l2.set_height(3);
        apply(&mut l2, &exact).expect("exactly the collateral held");
        let p = l2.perps().unwrap();
        assert_eq!((p.collateral_in, p.collateral_out, p.collateral_held()), (RAND, RAND, 0));
        let a = l2.audit();
        assert_eq!((a.perps_collateral_in, a.perps_collateral_out, a.perps_collateral_held), (RAND, RAND, 0));
        assert!(a.invariant_holds(), "{a:?}");
        // … and the genesis engine state's collateral counts too.
        let (mut l3, request3) = withdrawn(RAND);
        {
            let c = &mut l3.perps_mut().unwrap().config;
            c.bound_payouts = true;
            c.initial_collateral = 5;
        }
        assert_eq!(l3.perps().unwrap().collateral_held(), RAND as u128 + 5);
        let over = state_proof(&l3, 0, 2, [7; 8], vec![PerpPayout { request: request3, amount: RAND }], 0);
        assert_eq!(l3.validate(&over, &StubExecutor), Ok(()));
    }

    /// I-1: without `bound_payouts` (chain 21) the collateral counters saturate — a deposit or a
    /// payout that would carry one past `u64::MAX` applies as it did before the counters existed —
    /// while under the flag the same overflow is refused.
    #[test]
    fn the_collateral_counters_saturate_unless_bound_payouts_is_set() {
        let (l, request) = withdrawn(5);
        let payouts = vec![PerpPayout { request, amount: 5 }];
        let tx = state_proof(&l, 0, 2, [7; 8], payouts, 0);
        let mut off = l.clone();
        off.perps_mut().unwrap().collateral_out = u64::MAX - 1;
        off.set_height(3);
        apply(&mut off, &tx).expect("chain 21: applies, the counter saturates");
        assert_eq!(off.perps().unwrap().collateral_out, u64::MAX);
        let mut dep_off = ledger_with(true);
        dep_off.perps_mut().unwrap().collateral_in = u64::MAX;
        dep(&mut dep_off, &kp(50), 10, RAND).expect("chain 21: a deposit past the counter applies");
        assert_eq!(dep_off.perps().unwrap().collateral_in, u64::MAX);
        let mut dep_on = ledger_with(true);
        dep_on.perps_mut().unwrap().config.bound_payouts = true;
        dep_on.perps_mut().unwrap().collateral_in = u64::MAX;
        assert_eq!(dep(&mut dep_on, &kp(50), 10, RAND), Err(pe(PerpError::Overflow)), "under the flag: refused");
    }

    /// PERP-6: the genesis commitment of a section that sets none of the audit-v10 fields is the
    /// pre-v10 bincode, byte for byte; each new field, set, is tagged on after it.
    #[test]
    fn the_sections_commit_bytes_are_the_pre_v10_bincode_until_a_new_field_is_set() {
        let c = sample_config();
        let v0 = PerpsConfigV0 {
            collateral_asset: c.collateral_asset,
            max_tier: c.max_tier,
            max_window_blocks: c.max_window_blocks,
            max_block_inputs: c.max_block_inputs,
            min_deposit: c.min_deposit,
            engine_hc: &c.engine_hc,
            genesis_root: &c.genesis_root,
            markets: &c.markets,
        };
        let legacy = bincode::serialize(&v0).unwrap();
        assert_eq!(c.commit_bytes(), legacy, "defaults add nothing");
        let mut bound = c.clone();
        bound.bound_payouts = true;
        assert_eq!(bound.commit_bytes(), [legacy.clone(), b"bound_payouts".to_vec(), vec![1]].concat());
        let mut seeded = c.clone();
        seeded.initial_collateral = 7;
        assert_eq!(seeded.commit_bytes(), [legacy.clone(), b"initial_collateral".to_vec(), 7u64.to_be_bytes().to_vec()].concat());
        // JSON: absent means default, round-trips, and the bound is checked.
        // A file written for a section at its defaults names none of audit v10's fields, so
        // v0.8.0 (`deny_unknown_fields`) still reads it; each one set is written.
        let json = serde_json::to_value(&c).unwrap();
        let text = serde_json::to_string(&c).unwrap();
        for f in ["bound_payouts", "initial_collateral", "sparse_windows", "max_window_heights", "engine_program_log_height"] {
            assert!(!text.contains(f), "{f} is written only when set");
        }
        assert_eq!(serde_json::from_value::<PerpsConfig>(json).unwrap(), c, "a file without the fields reads as the defaults");
        let mut all = c.clone();
        all.bound_payouts = true;
        all.initial_collateral = 1;
        all.sparse_windows = true;
        all.max_window_heights = 2;
        all.engine_program_log_height = 3;
        let all_text = serde_json::to_string(&all).unwrap();
        for f in ["bound_payouts", "initial_collateral", "sparse_windows", "max_window_heights", "engine_program_log_height"] {
            assert!(all_text.contains(f), "{f} is written when set");
        }
        assert_eq!(serde_json::from_str::<PerpsConfig>(&all_text).unwrap(), all);
        assert_eq!(serde_json::from_str::<PerpsConfig>(&serde_json::to_string(&seeded).unwrap()).unwrap(), seeded);
        let mut big = c.clone();
        big.initial_collateral = MAX_NOTE_VALUE;
        assert!(big.check().unwrap_err().contains("initial_collateral"));
        assert_eq!(c.check(), Ok(()));
    }

    /// I-2: a `META_PERPS` row v0.8.x wrote (bincode of [`PerpsV0`]) decodes with every later
    /// field at its default; this build's row is that same bincode — v0.8.x reads it with plain
    /// `bincode::deserialize`, trailer and all — plus a tagged trailer that carries the counters
    /// and the later fields; and without `bound_payouts` the counters are outside equality, so a
    /// rolled node (counters from 0) and a replay from genesis compare equal.
    #[test]
    fn the_persisted_row_stays_readable_by_v080_and_counters_bind_equality_only_under_the_flag() {
        let (l, _) = withdrawn(5);
        let p = l.perps().unwrap();
        assert_eq!(p.collateral_in, RAND, "the deposit was counted");
        let c = &p.config;
        let legacy = PerpsV0 {
            config: PerpsConfigV0Owned {
                collateral_asset: c.collateral_asset,
                max_tier: c.max_tier,
                max_window_blocks: c.max_window_blocks,
                max_block_inputs: c.max_block_inputs,
                min_deposit: c.min_deposit,
                engine_hc: c.engine_hc,
                genesis_root: c.genesis_root,
                markets: c.markets.clone(),
            },
            accounts: p.accounts.clone(),
            oracle: p.oracle.clone(),
            oracle_nonces: p.oracle_nonces.clone(),
            proved_root: p.proved_root,
            proved_height: p.proved_height,
            digests: p.digests.clone(),
            withdrawals: p.withdrawals.clone(),
            rand_in: p.rand_in,
            rand_out: p.rand_out,
        };
        let old_row = bincode::serialize(&legacy).unwrap();
        // A v0.8.x row: read, counters 0 — and equal to the replayed state on this chain (no flag).
        let decoded = Perps::decode_persisted(&old_row).expect("a v0.8.x row");
        assert_eq!((decoded.collateral_in, decoded.collateral_out), (0, 0));
        assert_eq!(decoded.root(), p.root());
        assert!(&decoded == p, "no bound_payouts: the counters are not compared");
        // This build's row: v0.8.x's bytes first, then the trailer, which v0.8.x skips.
        let row = p.encode_persisted();
        assert_eq!(&row[..old_row.len()], &old_row[..], "the prefix is v0.8.x's row byte for byte");
        assert_eq!(&row[old_row.len()..old_row.len() + 16], PERSISTED_EXT_TAG);
        let as_v080: PerpsV0 = bincode::deserialize(&row).expect("v0.8.x reads this build's row");
        assert_eq!(bincode::serialize(&as_v080).unwrap(), old_row);
        let back = Perps::decode_persisted(&row).unwrap();
        assert_eq!((back.collateral_in, back.collateral_out), (p.collateral_in, p.collateral_out), "counters kept");
        assert_eq!(back.config, p.config);
        // A default extension writes no trailer at all.
        let mut plain = p.clone();
        plain.collateral_in = 0;
        assert_eq!(plain.encode_persisted(), old_row);
        // Later genesis fields ride the trailer too.
        let mut gated = p.clone();
        gated.config.sparse_windows = true;
        gated.config.max_window_heights = 16;
        gated.config.bound_payouts = true;
        gated.config.engine_program_log_height = 14;
        assert_eq!(Perps::decode_persisted(&gated.encode_persisted()).unwrap().config, gated.config);
        // Under the flag the counters are consensus state: compared.
        let mut moved = gated.clone();
        moved.collateral_in += 1;
        assert!(moved != gated);
        // Junk, and a trailer that is not this build's, are errors.
        assert!(Perps::decode_persisted(b"junk").is_err());
        assert!(Perps::decode_persisted(&[old_row.clone(), b"other".to_vec()].concat()).is_err());
    }

    /// PERP-101: [`ledger_with`]'s ledger with `sparse_windows` on, a 16-height reach.
    fn sparse_ledger() -> Ledger {
        let mut l = ledger_with(true);
        let c = &mut l.perps_mut().unwrap().config;
        c.sparse_windows = true;
        c.max_window_heights = 16;
        l
    }

    /// A state proof of `from..=to` the stub accepts on a sparse `l`: the segment over the
    /// recorded digests inside the span, and the engine reporting that many blocks.
    fn sparse_state_proof(l: &Ledger, from: u64, to: u64, payouts: Vec<PerpPayout>) -> Transaction {
        let p = l.perps().unwrap();
        let digests: Vec<Word8> = p.window_heights(from, to).map(|h| p.digest(h).unwrap()).collect();
        let seg = state_proof_segment(from, to, &p.proved_root, &[7; 8], &payouts_digest(&StubExecutor, &payouts), 0, &digests);
        let proof = StubExecutor::make_perp_proof(&ENGINE, 16, outs(digests.len() as u32), &seg);
        proof_tx(from, to, [7; 8], payouts, 0, proof)
    }

    /// PERP-101: under `sparse_windows` a block without perp inputs records no digest and leaves
    /// no words, until `max_window_heights` heights have passed since the last recorded one —
    /// then its `Close` is recorded as a heartbeat. Without the flag (chain 21's rule) every
    /// block records one, the same sequence included.
    #[test]
    fn sparse_windows_elide_input_less_blocks_until_the_heartbeat() {
        let run = |mut l: Ledger| {
            let k = kp(50);
            dep(&mut l, &k, 10, RAND).unwrap();
            close(&mut l, 1);
            assert!(l.take_perp_block_words().is_some(), "an input block leaves its words");
            for h in 2..=17 {
                close(&mut l, h);
                let words = l.take_perp_block_words();
                if l.perps().unwrap().config.sparse_windows {
                    assert_eq!(words.is_some(), h == 17, "height {h}: only the heartbeat leaves words");
                }
            }
            l
        };
        let dense = run(ledger_with(true));
        assert_eq!(dense.perps().unwrap().pending_heights(), (1..=17).collect::<Vec<_>>(), "dense: every height");
        let sparse = run(sparse_ledger());
        let p = sparse.perps().unwrap();
        assert_eq!(p.pending_heights(), vec![1, 17], "the input block and the heartbeat 16 heights on");
        assert_eq!(p.last_recorded_height(), 17);
        assert_eq!(p.window_heights(0, 17).collect::<Vec<_>>(), vec![1, 17]);
        assert_ne!(dense.perps().unwrap().root(), p.root(), "the recorded digests differ, so the roots do");
    }

    /// PERP-101: a sparse window spans at most `max_window_heights`, ends at a recorded height,
    /// runs every recorded digest inside its span (at most `max_window_blocks`), and the engine
    /// must report that count, not the span. Settlement drops the covered digests as before.
    #[test]
    fn a_sparse_window_runs_the_recorded_blocks_inside_its_span() {
        let mut l = sparse_ledger();
        let k = kp(50);
        dep(&mut l, &k, 10, RAND).unwrap();
        close(&mut l, 1);
        for h in 2..=4 {
            close(&mut l, h);
        }
        let w = bare(signed(CHAIN, &k, withdraw(&k, 1, 5, 1)));
        apply(&mut l, &w).unwrap();
        close(&mut l, 5);
        for h in 6..=20 {
            close(&mut l, h);
        }
        assert_eq!(l.perps().unwrap().pending_heights(), vec![1, 5], "the heartbeat is due at 21");
        let request = word8_from_bytes(w.hash().as_bytes()).unwrap();
        let payouts = vec![PerpPayout { request, amount: 5 }];
        // The span's end must be recorded …
        assert_eq!(refusal(&l, &proof_tx(0, 3, [7; 8], vec![], 0, b"junk".to_vec())), pe(PerpError::MissingDigest(3)));
        // … and within reach: 16 heights, where a dense window would be 8 (max_window_blocks).
        assert_eq!(
            refusal(&l, &proof_tx(0, 17, [7; 8], vec![], 0, b"junk".to_vec())),
            pe(PerpError::WindowMismatch { from: 0, to: 17, proved: 0, max: 16 })
        );
        // The engine's count is the recorded blocks (2), not the span (5).
        let p = l.perps().unwrap();
        let digests: Vec<Word8> = p.window_heights(0, 5).map(|h| p.digest(h).unwrap()).collect();
        assert_eq!(digests.len(), 2);
        let seg = state_proof_segment(0, 5, &p.proved_root, &[7; 8], &payouts_digest(&StubExecutor, &payouts), 0, &digests);
        let by_span = proof_tx(0, 5, [7; 8], payouts.clone(), 0, StubExecutor::make_perp_proof(&ENGINE, 16, outs(5), &seg));
        assert_eq!(refusal(&l, &by_span), pe(PerpError::ProofRefused("outputs".into())), "a span-count engine is refused");
        let tx = sparse_state_proof(&l, 0, 5, payouts.clone());
        assert_eq!(l.validate(&tx, &StubExecutor), Ok(()));
        // A window ending at the first recorded height is fine as well (it pays nothing: the
        // request is recorded at 5).
        assert_eq!(l.validate(&sparse_state_proof(&l, 0, 1, vec![]), &StubExecutor), Ok(()));
        l.set_height(21);
        apply(&mut l, &tx).unwrap();
        let p = l.perps().unwrap();
        assert_eq!((p.proved_height, p.pending_heights()), (5, vec![]));
        assert!(p.withdrawal(&request).is_none(), "paid");
        // The heartbeat now counts from the proved height.
        assert_eq!(p.last_recorded_height(), 5);
    }

    /// PERP-101, what `max_window_heights` buys (the owner's input at the chain-22 cut): on a
    /// chain nobody trades on, a sparse chain records one heartbeat per `max_window_heights`
    /// heights and a window spans at most that many, so a prover catching up over `n` idle
    /// heights needs `n / max_window_heights` state proofs, each over one digest — where the
    /// dense chain (chain 21) needs `n / max_window_blocks` proofs, each over a full window of
    /// digests. A withdrawal requested after the idle stretch is paid by the proof that reaches
    /// its height. At the lower bound (`max_window_heights == max_window_blocks`) the proof
    /// count is the dense chain's; only the work in each proof is smaller.
    #[test]
    fn perp101_catching_up_an_idle_sparse_chain_takes_one_small_proof_per_heartbeat() {
        const IDLE: u64 = 512;
        // The proofs a prover needs to bring `l` to its last recorded height, and the most
        // digests any of them ran: each the longest window the rules admit.
        let catch_up = |l: &mut Ledger| {
            let (mut proofs, mut widest) = (0u64, 0usize);
            loop {
                let p = l.perps().unwrap();
                let (from, c) = (p.proved_height, p.config.clone());
                let reach = if c.sparse_windows { c.max_window_heights } else { c.max_window_blocks };
                let pending = p.pending_heights();
                let Some(&to) = pending.iter().filter(|h| **h - from <= reach).take(c.max_window_blocks as usize).last() else { break };
                let tx = if c.sparse_windows {
                    widest = widest.max(p.window_heights(from, to).count());
                    sparse_state_proof(l, from, to, vec![])
                } else {
                    widest = widest.max((to - from) as usize);
                    state_proof(l, from, to, [7; 8], vec![], 0)
                };
                apply(l, &tx).unwrap_or_else(|e| panic!("window {from}..={to}: {e:?}"));
                proofs += 1;
            }
            (proofs, widest)
        };
        let idle = |mut l: Ledger| {
            for h in 1..=IDLE {
                close(&mut l, h);
            }
            l.set_height(IDLE + 1);
            l
        };
        let blocks = sample_config().max_window_blocks;
        // Dense (chain 21's rule): a digest per block, a full window per proof.
        let mut dense = idle(ledger_with(true));
        assert_eq!(dense.perps().unwrap().pending_digests() as u64, IDLE);
        assert_eq!(catch_up(&mut dense), (IDLE / blocks, blocks as usize));
        // Sparse at 16 heights (the fixture's), then at 128: one heartbeat digest per proof.
        for heights in [16u64, 128] {
            let mut l = sparse_ledger();
            l.perps_mut().unwrap().config.max_window_heights = heights;
            let mut l = idle(l);
            assert_eq!(l.perps().unwrap().pending_digests() as u64, IDLE / heights, "one heartbeat per {heights} heights");
            assert_eq!(catch_up(&mut l), (IDLE / heights, 1), "max_window_heights {heights}");
            assert_eq!(l.perps().unwrap().proved_height, IDLE);
        }
        // At the lower bound the count is the dense chain's.
        let mut l = sparse_ledger();
        l.perps_mut().unwrap().config.max_window_heights = blocks;
        assert_eq!(catch_up(&mut idle(l)).0, IDLE / blocks);
    }

    /// PERP-101: more than `max_window_blocks` recorded digests inside one span is refused by
    /// name; the shorter window over the first eight passes.
    #[test]
    fn a_sparse_window_over_too_many_recorded_blocks_is_refused() {
        let mut l = sparse_ledger();
        let k = kp(50);
        for h in 1..=9u64 {
            dep(&mut l, &k, 10 * h as u32, RAND).unwrap();
            close(&mut l, h);
        }
        assert_eq!(l.perps().unwrap().pending_heights(), (1..=9).collect::<Vec<_>>());
        assert_eq!(
            refusal(&l, &sparse_state_proof(&l, 0, 9, vec![])),
            pe(PerpError::WindowTooManyBlocks { blocks: 9, max: 8 })
        );
        assert_eq!(l.validate(&sparse_state_proof(&l, 0, 8, vec![]), &StubExecutor), Ok(()));
    }

    /// PERP-101: the genesis rules for the two fields, and their commitment — bound only when
    /// set, so a file without them (chain 21's) hashes as before.
    #[test]
    fn the_sparse_window_fields_are_checked_and_bound_only_when_set() {
        let c = sample_config();
        assert_eq!(c.check(), Ok(()));
        let base = c.commit_bytes();
        let mut on = c.clone();
        on.sparse_windows = true;
        on.max_window_heights = 4096;
        assert_eq!(on.check(), Ok(()));
        assert_eq!(
            on.commit_bytes(),
            [base.clone(), b"sparse_windows".to_vec(), vec![1], b"max_window_heights".to_vec(), 4096u64.to_be_bytes().to_vec()].concat()
        );
        let refused = |f: &dyn Fn(&mut PerpsConfig)| {
            let mut b = on.clone();
            f(&mut b);
            b.check().unwrap_err()
        };
        assert!(refused(&|b| b.max_window_heights = MAX_WINDOW_HEIGHTS + 1).contains("max_window_heights"));
        assert!(refused(&|b| b.max_window_heights = b.max_window_blocks - 1).contains("max_window_heights"), "below one dense window");
        assert!(refused(&|b| b.max_window_heights = 0).contains("max_window_heights"));
        assert!(refused(&|b| b.sparse_windows = false).contains("without sparse_windows"));
        let json = serde_json::to_value(&c).unwrap();
        let o = json.as_object().unwrap();
        assert!(!o.contains_key("sparse_windows") && !o.contains_key("max_window_heights"), "written only when set");
        assert_eq!(serde_json::from_value::<PerpsConfig>(json).unwrap(), c, "absent means off");
        assert_eq!(serde_json::from_str::<PerpsConfig>(&serde_json::to_string(&on).unwrap()).unwrap(), on);
    }

    /// PERP-5: [`sparse_ledger`]'s ledger with `max_pending_digests` = `cap`.
    fn capped_ledger(cap: u64) -> Ledger {
        let mut l = sparse_ledger();
        l.perps_mut().unwrap().config.max_pending_digests = cap;
        l
    }

    /// PERP-5: the genesis rules for `max_pending_digests` and its commitment — absent, the
    /// section's bytes, JSON and stored row are exactly today's (chain 21's file sets none of
    /// it); set, it is tagged on after the other fields, needs `sparse_windows`, and rides a
    /// second trailer version in the stored row, which still reads the first.
    #[test]
    fn perp5_max_pending_digests_is_checked_and_bound_only_when_set() {
        let c = sample_config();
        assert_eq!(c.max_pending_digests, 0, "off by default");
        let mut sparse = c.clone();
        sparse.sparse_windows = true;
        sparse.max_window_heights = 16;
        let base = sparse.commit_bytes();
        let mut on = sparse.clone();
        on.max_pending_digests = 64;
        assert_eq!(on.check(), Ok(()));
        assert_eq!(on.commit_bytes(), [base, b"max_pending_digests".to_vec(), 64u64.to_be_bytes().to_vec()].concat());
        let refused = |f: &dyn Fn(&mut PerpsConfig)| {
            let mut b = on.clone();
            f(&mut b);
            b.check().unwrap_err()
        };
        assert!(refused(&|b| b.max_pending_digests = b.max_window_blocks - 1).contains("max_pending_digests"), "below one window");
        assert!(refused(&|b| b.max_pending_digests = MAX_PENDING_DIGESTS + 1).contains("max_pending_digests"));
        assert!(refused(&|b| {
            b.sparse_windows = false;
            b.max_window_heights = 0;
        })
        .contains("without sparse_windows"));
        // JSON: absent means off, written only when set.
        let text = serde_json::to_string(&sparse).unwrap();
        assert!(!text.contains("max_pending_digests"));
        assert_eq!(serde_json::from_str::<PerpsConfig>(&text).unwrap(), sparse);
        assert_eq!(serde_json::from_str::<PerpsConfig>(&serde_json::to_string(&on).unwrap()).unwrap(), on);
        // The stored row: unset, the trailer is the first version, byte for byte as before …
        let (l, _) = withdrawn(5);
        let p = l.perps().unwrap().clone();
        let row = p.encode_persisted();
        let v1_at = row.windows(16).position(|w| w == PERSISTED_EXT_TAG).expect("the counters ride the v1 trailer");
        assert_eq!(row.len(), v1_at + 16 + bincode::serialize(&PerpsExt::default()).unwrap().len(), "a v1 trailer, nothing after it");
        // … and set, the second version carries it; both read back.
        let mut capped = p.clone();
        capped.config.sparse_windows = true;
        capped.config.max_window_heights = 16;
        capped.config.max_pending_digests = 64;
        let row2 = capped.encode_persisted();
        assert!(row2.windows(16).any(|w| w == PERSISTED_EXT_TAG_2));
        assert_eq!(Perps::decode_persisted(&row2).unwrap().config, capped.config);
        assert_eq!(Perps::decode_persisted(&row).unwrap().config, p.config);
    }

    /// PERP-5: under `max_pending_digests` a perp input is refused `DigestLogFull` while the log
    /// holds that many digests nobody proved — so with no prover the input-bearing digests stop at
    /// the cap and only the heartbeat (one per `max_window_heights` heights) still records, which
    /// keeps every window reachable. A state proof drains the log and inputs flow again. Two
    /// replays agree on the root at every step; without the field (chain 21's rule) nothing is
    /// refused and the same run records a digest for every input block.
    #[test]
    fn perp5_the_capped_log_takes_no_input_past_the_cap_and_a_proof_drains_it() {
        let k = kp(50);
        let run = |mut l: Ledger| {
            let mut roots = Vec::new();
            let mut refused = 0;
            for h in 1..=40u64 {
                match dep(&mut l, &k, 10 * h as u32, RAND) {
                    Ok(()) => {}
                    Err(e) => {
                        assert!(matches!(e, TxError::Perps(PerpError::DigestLogFull { max: 8, .. })), "height {h}: {e:?}");
                        refused += 1;
                    }
                }
                close(&mut l, h);
                let p = l.perps().unwrap();
                roots.push(p.root());
                if p.config.max_pending_digests != 0 {
                    assert!(p.pending_digests() <= 8 + (h as usize).div_ceil(16), "height {h}: past the cap and the heartbeats");
                }
            }
            (l, roots, refused)
        };
        let (capped, roots, refused) = run(capped_ledger(8));
        let p = capped.perps().unwrap();
        // Heights 1..=8 took a deposit each; 9..=40 were refused; the heartbeats at 24 and 40
        // still recorded, 16 heights apart.
        assert_eq!(refused, 32);
        assert_eq!(p.pending_heights(), vec![1, 2, 3, 4, 5, 6, 7, 8, 24, 40]);
        let (again, roots_again, _) = run(capped_ledger(8));
        assert_eq!(roots, roots_again, "deterministic, block by block");
        assert!(again.perps().unwrap() == p);
        // The refusal is the validator's too, by name, and a state proof drains the log.
        let mut l = capped;
        let probe = deposit(&l, &k, 999, RAND);
        assert_eq!(refusal(&l, &probe), pe(PerpError::DigestLogFull { pending: 10, max: 8 }));
        let proof = sparse_state_proof(&l, 0, 8, vec![]);
        l.set_height(41);
        apply(&mut l, &proof).unwrap();
        assert_eq!(l.perps().unwrap().pending_heights(), vec![24, 40]);
        assert_eq!(l.validate(&probe, &StubExecutor), Ok(()), "room again");
        // Off: the same run refuses nothing and records every input block.
        let (open, _, refused) = run(sparse_ledger());
        assert_eq!(refused, 0);
        assert_eq!(open.perps().unwrap().pending_digests(), 40);
    }

    /// PERP-5, the apply side alone (audit v13: the test above reaches `apply` only through
    /// `Ledger::apply_tx`, whose `validate` refuses first, so it stayed green with the apply
    /// step's own check removed). Here the section's apply step is called directly, as a block's
    /// application reaches it, on a log at its cap: each of the four input kinds is refused
    /// `DigestLogFull` and writes nothing, so a block carrying an input past the cap cannot
    /// apply whatever its proposer validated. An oracle price and a state proof are not inputs
    /// and still apply — the proof is what drains the log. Off (chain 21's rule), the same
    /// direct applies all succeed.
    #[test]
    fn perp5_the_apply_step_itself_refuses_an_input_on_a_full_log() {
        let k = kp(50);
        let direct = |l: &mut Ledger, tx: &Transaction| super::apply(l, tx, &tx.action, &StubExecutor);
        let filled = |cap: u64| {
            let mut l = if cap == 0 { sparse_ledger() } else { capped_ledger(cap) };
            for h in 1..=8u64 {
                dep(&mut l, &k, 10 * h as u32, RAND).unwrap();
                close(&mut l, h);
            }
            l.set_height(9);
            l
        };
        let inputs = |l: &Ledger| {
            vec![
                ("deposit", deposit(l, &k, 999, RAND)),
                ("order", order(&k, body(1))),
                ("cancel", bare(signed(CHAIN, &k, Action::PerpCancel { account: id(&k), nonce: 2, target: 2, signature: Signature::empty() }))),
                ("withdraw", bare(signed(CHAIN, &k, withdraw(&k, 3, 5, 9)))),
            ]
        };
        let full = filled(8);
        assert_eq!(full.perps().unwrap().pending_digests(), 8, "at the cap");
        for (name, tx) in inputs(&full) {
            let mut l = full.clone();
            assert_eq!(direct(&mut l, &tx), Err(pe(PerpError::DigestLogFull { pending: 8, max: 8 })), "{name}");
            assert!(l == full, "{name}: nothing written");
        }
        // Not inputs: an oracle price applies, and a state proof applies and drains the log.
        let mut l = full.clone();
        direct(&mut l, &oracle(&kp(1), &[(0, 2_000_000)], 1)).expect("an oracle price is not an input");
        let proof = sparse_state_proof(&l, 0, 8, vec![]);
        direct(&mut l, &proof).expect("a state proof is not an input");
        assert_eq!(l.perps().unwrap().pending_digests(), 0);
        for (name, tx) in inputs(&l) {
            direct(&mut l.clone(), &tx).unwrap_or_else(|e| panic!("{name}: room again, {e:?}"));
        }
        // Without the field the same log refuses nothing.
        let open = filled(0);
        for (name, tx) in inputs(&open) {
            direct(&mut open.clone(), &tx).unwrap_or_else(|e| panic!("{name}: no cap, {e:?}"));
        }
    }

    /// CON-60: under the genesis `engine_program_log_height` pin a state proof declaring another
    /// program height, or a keccak or sha256 table, is refused from its header — the stub would
    /// verify each of them, so the refusal is the ledger's, before the executor (and its key
    /// build) is reached; a header that does not decode is refused too. Without the pin (chain
    /// 21's rule) the same proofs are verified as before.
    #[test]
    fn under_the_engine_program_height_pin_another_shape_is_refused_from_its_header() {
        use crate::confidential::STUB_PERP_PROGRAM_LOG_HEIGHT as PLH;
        let (mut l, request) = withdrawn(5);
        let payouts = vec![PerpPayout { request, amount: 5 }];
        let seg = segment_on(&l, 0, 2, &[7; 8], &payouts, 0);
        let shaped = |h: [u8; 4]| proof_tx(0, 2, [7; 8], payouts.clone(), 0, StubExecutor::make_perp_proof_shaped(&ENGINE, 16, outs(2), &seg, h));
        let others = [[PLH + 1, 0, 0, 0], [PLH, 0, 5, 0], [PLH, 0, 0, 5]];
        for h in others {
            assert_eq!(l.validate(&shaped(h), &StubExecutor), Ok(()), "unpinned: {h:?} verifies");
        }
        assert_eq!(l.validate(&shaped([0; 4]), &StubExecutor), Ok(()));
        l.perps_mut().unwrap().config.engine_program_log_height = PLH;
        assert_eq!(l.validate(&shaped([0; 4]), &StubExecutor), Ok(()), "the engine's height passes");
        assert_eq!(l.validate(&shaped([PLH, 9, 0, 0]), &StubExecutor), Ok(()), "the input height stays free");
        for h in others {
            match refusal(&l, &shaped(h)) {
                TxError::Perps(PerpError::ProofRefused(why)) => assert!(why.starts_with("declared shape"), "{why}"),
                e => panic!("{h:?}: {e:?}"),
            }
        }
        assert_eq!(
            refusal(&l, &proof_tx(0, 2, [7; 8], payouts.clone(), 0, b"junk".to_vec())),
            pe(PerpError::ProofRefused("the proof's header does not decode".into()))
        );
        // And at apply: nothing is written.
        l.set_height(3);
        let before = l.clone();
        assert!(apply(&mut l, &shaped(others[0])).is_err());
        assert!(l == before);
        // The genesis field: checked, and bound only when set.
        let c = sample_config();
        let mut pinned = c.clone();
        pinned.engine_program_log_height = 14;
        assert_eq!(pinned.check(), Ok(()));
        assert_eq!(pinned.commit_bytes(), [c.commit_bytes(), b"engine_program_log_height".to_vec(), vec![14]].concat());
        pinned.engine_program_log_height = MAX_ENGINE_PROGRAM_LOG_HEIGHT + 1;
        assert!(pinned.check().unwrap_err().contains("engine_program_log_height"));
        let json = serde_json::to_value(&c).unwrap();
        assert!(!json.as_object().unwrap().contains_key("engine_program_log_height"), "written only when set");
        assert_eq!(serde_json::from_value::<PerpsConfig>(json).unwrap(), c, "absent means unpinned");
        pinned.engine_program_log_height = 14;
        assert!(serde_json::to_string(&pinned).unwrap().contains("\"engine_program_log_height\":14"));
    }

    fn pin(shape: &crate::confidential::ProofShape, d: u8) -> StateProofKeyPin {
        StateProofKeyPin {
            tier: shape.tier,
            program_log_height: shape.program_log_height,
            input_log_height: shape.input_log_height,
            public_log_height: shape.public_log_height,
            poseidon2_log_height: shape.poseidon2_log_height,
            sha256: [d; 32],
        }
    }

    /// CON-601: under the genesis' pinned state-proof keys a proof declaring any shape not listed
    /// — another input height, another tier — is refused from its header at validate and at
    /// apply, before the executor is asked (the stub counts the key builds verifying would cost:
    /// none); a pinned shape is verified as before. Without the field (chain 21) the same proofs
    /// verify, as before.
    #[test]
    fn con601_under_pinned_keys_an_unpinned_shape_is_refused_before_any_key() {
        use crate::confidential::{stub_perp_key_builds, STUB_PERP_PROGRAM_LOG_HEIGHT as PLH};
        let (mut l, request) = withdrawn(5);
        let payouts = vec![PerpPayout { request, amount: 5 }];
        let seg = segment_on(&l, 0, 2, &[7; 8], &payouts, 0);
        let at = |tier: u8, h: [u8; 4]| proof_tx(0, 2, [7; 8], payouts.clone(), 0, StubExecutor::make_perp_proof_shaped(&ENGINE, tier, outs(2), &seg, h));
        let pinned_shape = StubExecutor.perp_proof_shape(&StubExecutor::make_perp_proof_shaped(&ENGINE, 16, outs(2), &seg, [PLH, 3, 0, 0])).unwrap();
        l.perps_mut().unwrap().config.engine_program_log_height = PLH;
        let unpinned = [(16, [PLH, 4, 0, 0]), (14, [PLH, 3, 0, 0])];
        for (t, h) in unpinned {
            assert_eq!(l.validate(&at(t, h), &StubExecutor), Ok(()), "no pins: {t} {h:?} verifies");
        }
        l.perps_mut().unwrap().config.state_proof_keys = vec![pin(&pinned_shape, 1)];
        assert_eq!(l.validate(&at(16, [PLH, 3, 0, 0]), &StubExecutor), Ok(()), "the pinned shape verifies");
        let builds = stub_perp_key_builds();
        for (t, h) in unpinned {
            match refusal(&l, &at(t, h)) {
                TxError::Perps(PerpError::ProofRefused(why)) => assert!(why.contains("pinned state-proof key shapes"), "{why}"),
                e => panic!("{t} {h:?}: {e:?}"),
            }
        }
        assert_eq!(stub_perp_key_builds(), builds, "refused before the executor: no key build");
        // And at apply: refused, nothing written.
        l.set_height(3);
        let before = l.clone();
        assert!(apply(&mut l, &at(16, [PLH, 4, 0, 0])).is_err());
        assert!(l == before);
        assert_eq!(stub_perp_key_builds(), builds);
    }

    /// CON-601: the `state_proof_keys` field — checked, written to the file and bound into the
    /// section's commit (so the genesis hash) only when set, round-tripped through JSON and the
    /// node's persisted row; the chain-21 section's bytes do not move.
    #[test]
    fn con601_state_proof_keys_are_checked_and_bound_only_when_set() {
        let mut c = sample_config();
        c.max_tier = 18;
        c.max_window_blocks = 64;
        let base = c.commit_bytes();
        let json = serde_json::to_value(&c).unwrap();
        assert!(!json.as_object().unwrap().contains_key("state_proof_keys"), "written only when set");
        assert_eq!(serde_json::from_value::<PerpsConfig>(json).unwrap(), c, "absent means unpinned");
        let shapes = canonical_state_proof_shapes(18, 14, 64);
        assert_eq!(shapes.iter().map(|s| (s.tier, s.input_log_height, s.public_log_height, s.poseidon2_log_height)).collect::<Vec<_>>(),
                   vec![(18, 16, 7, 20), (18, 16, 8, 20), (18, 16, 9, 20), (18, 16, 10, 20)]);
        let mut pinned = c.clone();
        pinned.state_proof_keys = shapes.iter().enumerate().map(|(i, s)| pin(s, i as u8 + 1)).collect();
        assert!(pinned.check().unwrap_err().contains("without engine_program_log_height"));
        pinned.engine_program_log_height = 14;
        let eplh = pinned.commit_bytes();
        assert_eq!(pinned.check(), Ok(()));
        let mut want = [base.clone(), b"engine_program_log_height".to_vec(), vec![14], b"state_proof_keys".to_vec(), 4u32.to_be_bytes().to_vec()].concat();
        for (i, s) in shapes.iter().enumerate() {
            want.extend_from_slice(&[18, 14, 16, s.public_log_height, 20]);
            want.extend_from_slice(&[i as u8 + 1; 32]);
        }
        assert_eq!(eplh, want);
        // Every byte of a pin moves the commit.
        let mut other = pinned.clone();
        other.state_proof_keys[3].sha256[31] ^= 1;
        assert_ne!(other.commit_bytes(), pinned.commit_bytes());
        // JSON: lowercase hex, round trip; a bad digest does not parse.
        let text = serde_json::to_string(&pinned).unwrap();
        assert!(text.contains(&format!("\"sha256\":\"{}\"", "01".repeat(32))), "{text}");
        assert_eq!(serde_json::from_str::<PerpsConfig>(&text).unwrap(), pinned);
        assert!(serde_json::from_str::<PerpsConfig>(&text.replace(&"01".repeat(32), &"0G".repeat(32))).is_err());
        assert!(serde_json::from_str::<PerpsConfig>(&text.replace(&"01".repeat(32), &"01".repeat(31))).is_err());
        // The rules.
        let bad = |f: &dyn Fn(&mut PerpsConfig)| {
            let mut b = pinned.clone();
            f(&mut b);
            b.check().unwrap_err()
        };
        assert!(bad(&|b| b.state_proof_keys[0].tier = 20).contains("tier 20"));
        assert!(bad(&|b| b.state_proof_keys[0].program_log_height = 15).contains("not the engine's 14"));
        assert!(bad(&|b| b.state_proof_keys[0].public_log_height = 11).contains("public height 11"));
        assert!(bad(&|b| b.state_proof_keys[0].poseidon2_log_height = 19).contains("poseidon2 height 19"));
        assert!(bad(&|b| b.state_proof_keys[0].input_log_height = 17).contains("input height 17"));
        assert!(bad(&|b| b.state_proof_keys.swap(0, 1)).contains("strictly increasing"));
        assert!(bad(&|b| b.state_proof_keys[1] = b.state_proof_keys[0]).contains("strictly increasing"));
        assert!(bad(&|b| {
            let k = b.state_proof_keys[0];
            b.state_proof_keys = (0..9).map(|i| StateProofKeyPin { poseidon2_log_height: 4 + 2 * i, ..k }).collect();
        })
        .contains("more than 8"));
        // The persisted row carries it (ext-3), and a row without it keeps its old trailer.
        let (l, _) = withdrawn(5);
        let mut p = l.perps().unwrap().clone();
        let old_row = p.encode_persisted();
        p.config.engine_program_log_height = 14;
        p.config.state_proof_keys = pinned.state_proof_keys.clone();
        let row = p.encode_persisted();
        assert!(row.windows(16).any(|w| w == PERSISTED_EXT_TAG_3));
        assert_eq!(Perps::decode_persisted(&row).unwrap().config, p.config);
        p.config.max_pending_digests = 64;
        assert_eq!(Perps::decode_persisted(&p.encode_persisted()).unwrap().config, p.config);
        p.config.state_proof_keys.clear();
        assert!(!p.encode_persisted().windows(16).any(|w| w == PERSISTED_EXT_TAG_3));
        assert!(!old_row.windows(16).any(|w| w == PERSISTED_EXT_TAG_3));
    }

    /// CON-60: the canonical shape's formula, and its four public heights over 1..=64 blocks.
    #[test]
    fn the_canonical_shape_is_the_documented_formula() {
        assert_eq!([10, 12, 14, 16, 18, 20].map(canonical_input_log_height), [8, 10, 12, 14, 16, 16]);
        assert_eq!(canonical_witness_words(18), 65_535);
        assert_eq!(canonical_witness_words(16), 16_383);
        let heights: std::collections::BTreeSet<u8> = (1..=64).map(|n| segment_public_log_height(32 + 8 * n)).collect();
        assert_eq!(heights.into_iter().collect::<Vec<_>>(), vec![7, 8, 9, 10]);
        assert_eq!((segment_public_log_height(32 + 8 * 11), segment_public_log_height(32 + 8 * 12)), (7, 8));
        assert_eq!((segment_public_log_height(32 + 8 * 59), segment_public_log_height(32 + 8 * 60)), (9, 10));
    }

    #[test]
    fn eight_payouts_fit_the_per_transaction_leaf_budget() {
        assert!(MAX_PERP_PAYOUTS as u64 <= crate::ledger::MAX_LEAVES_PER_TX);
    }

    // ---- The perps engine-v2 fork (monorepo #103 #104 #105 #107 #110) ----

    mod engine_v2 {
        use super::*;
        use crate::notes::word8_to_hex;

        /// `apply` of the transaction `f` builds on `l` as it stands.
        fn app(l: &mut Ledger, f: impl FnOnce(&Ledger) -> Transaction) -> Result<(), TxError> {
            let tx = f(l);
            apply(l, &tx)
        }

        /// The fork at `height` with this build's V2 pin and heartbeat values.
        fn fork(height: u64) -> EngineV2Fork {
            EngineV2Fork {
                fork_height: height,
                hc: ENGINE_V2_HC,
                program_log_height: ENGINE_V2_PROGRAM_LOG_HEIGHT,
                heartbeat_move_bps: ENGINE_V2_HEARTBEAT_MOVE_BPS,
                heartbeat_min_heights: ENGINE_V2_HEARTBEAT_MIN_HEIGHTS,
            }
        }

        fn forked(height: u64) -> Ledger {
            let mut l = ledger_with(true);
            l.set_perps_engine_v2(Some(fork(height)));
            l
        }

        /// A refundable deposit of `amount` RAND into `k`'s account, its refund to `recipient()`
        /// with blinding `[6; 8]` salted by `salt` and the note time the ledger's height.
        fn refundable(l: &Ledger, k: &Keypair, seed: u32, amount: u64, salt: u32) -> Transaction {
            let mut r = [6u32; 8];
            r[7] = salt;
            let a = Action::PerpDepositRefundable {
                trading_key: k.public_key().clone(),
                recipient: recipient(),
                r,
                time: l.height() as u32,
                envelope: env(),
            };
            let fee = gas::fee_floor(&a);
            StubExecutor::bound(Transaction::shielded(CHAIN, bundle(l, seed, fee, (amount, 0, 0)), a))
        }

        /// A stub state proof of `from..=to` under the engine `hc`.
        fn proof_under(l: &Ledger, hc: &Word8, from: u64, to: u64, payouts: Vec<PerpPayout>) -> Transaction {
            let root = [to as u32; 8];
            let seg = segment_on(l, from, to, &root, &payouts, 0);
            let proof = StubExecutor::make_perp_proof(hc, 16, outs((to - from) as u32), &seg);
            proof_tx(from, to, root, payouts, 0, proof)
        }

        /// Every pending request (withdrawals and refunds) recorded at or below `to`, paid in full.
        fn all_paid(l: &Ledger, to: u64) -> Vec<PerpPayout> {
            let p = l.perps().unwrap();
            p.withdrawals()
                .chain(p.refunds())
                .filter(|(_, w)| w.height <= to)
                .map(|(r, w)| PerpPayout { request: *r, amount: w.amount })
                .collect()
        }

        fn request(tx: &Transaction) -> Word8 {
            word8_from_bytes(tx.hash().as_bytes()).unwrap()
        }

        /// The table (v0.8.10): chain 22's entry is block 1 000 000 with the contract's
        /// parameters (hc `21e4bb09…`, program log height 14, 62 bps, 10 heights), nothing else is
        /// listed, and the height is after the hardening fork's 900 000 and open mint's 140 000.
        #[test]
        fn the_activation_table_sets_chain_22_at_block_1_000_000_and_pins_the_contract_constants() {
            use crate::ledger::staking::{hardening_activation, open_mint_activation};
            assert_eq!(CHAIN_22_ENGINE_V2_HEIGHT, Some(1_000_000));
            assert_eq!(ENGINE_V2_ACTIVATIONS.len(), 1);
            let (chain, genesis, height) = ENGINE_V2_ACTIVATIONS[0];
            assert_eq!((chain, genesis, height), (22, "29d67542941f2eb6f2c1bb68c759926f5d814c9e2c7a934292806a2d98b7e9c0", Some(1_000_000)));
            assert_eq!(
                engine_v2_activation(genesis),
                Some(EngineV2Fork {
                    fork_height: 1_000_000,
                    hc: ENGINE_V2_HC,
                    program_log_height: 14,
                    heartbeat_move_bps: 62,
                    heartbeat_min_heights: 10,
                })
            );
            assert_eq!(hardening_activation(genesis), Some(900_000), "the hardening fork comes first, unchanged");
            assert_eq!(open_mint_activation(genesis), Some(140_000));
            assert_eq!(engine_v2_activation("ca76c2766ed6090ac6ba5dad86b724dd5d2b80c0edfaed287cd8b129e663ca9a"), None, "chain 21");
            assert_eq!(engine_v2_activation(&"00".repeat(32)), None);
            assert_eq!(
                word8_to_hex(&ENGINE_V2_HC),
                "21e4bb09671077167f586b1ab39699b423af3e715d8b50188158ce0448a564a7",
                "the V2 image's hc, in the chain's hex format"
            );
            assert_eq!((ENGINE_V2_PROGRAM_LOG_HEIGHT, ENGINE_V2_HEARTBEAT_MOVE_BPS, ENGINE_V2_HEARTBEAT_MIN_HEIGHTS), (14, 62, 10));
        }

        /// The entry's own rules, and its JSON (a genesis `perps.engine_v2`).
        #[test]
        fn the_fork_entry_is_checked_and_round_trips() {
            let c = sample_config();
            assert_eq!(fork(40).check(&c), Ok(()));
            let bad = |f: &dyn Fn(&mut EngineV2Fork)| {
                let mut e = fork(40);
                f(&mut e);
                e.check(&c).is_err()
            };
            assert!(bad(&|e| e.fork_height = 0));
            assert!(bad(&|e| e.program_log_height = 0));
            assert!(bad(&|e| e.heartbeat_move_bps = 0));
            assert!(bad(&|e| e.heartbeat_move_bps = 10_001));
            assert!(bad(&|e| e.heartbeat_min_heights = 0));
            // Under the CON-60 pin the V2 image must have the pinned program height: the keys
            // are shape-only, so the same four serve it.
            let mut pinned = c.clone();
            pinned.engine_program_log_height = 13;
            pinned.state_proof_keys = canonical_state_proof_shapes(16, 13, 8)
                .into_iter()
                .map(|s| StateProofKeyPin {
                    tier: s.tier,
                    program_log_height: s.program_log_height,
                    input_log_height: s.input_log_height,
                    public_log_height: s.public_log_height,
                    poseidon2_log_height: s.poseidon2_log_height,
                    sha256: [0; 32],
                })
                .collect();
            assert!(fork(40).check(&pinned).is_err(), "14 against a pin of 13");
            let text = serde_json::to_string(&fork(40)).unwrap();
            assert!(text.contains("21e4bb0967107716"), "{text}");
            assert_eq!(serde_json::from_str::<EngineV2Fork>(&text).unwrap(), fork(40));
            // A config without the entry keeps its bytes; with it, they are tagged on.
            let mut on = c.clone();
            on.engine_v2 = Some(fork(40));
            assert!(!serde_json::to_string(&c).unwrap().contains("engine_v2"));
            assert_eq!(on.commit_bytes()[..c.commit_bytes().len()], c.commit_bytes()[..]);
            assert_ne!(on.commit_bytes(), c.commit_bytes());
        }

        /// A fixed-seed random walk of deposits, prices, withdrawal requests and state proofs on
        /// two ledgers, one with the fork scheduled at `F`: below `F` their state roots, perps
        /// roots and stored rows agree byte for byte; at `F` the forked one moves.
        #[test]
        fn below_the_fork_height_a_random_walk_keeps_every_root_and_row_identical() {
            const F: u64 = 60;
            let mut plain = ledger_with(true);
            let mut fk = forked(F);
            let mut seed = 0x9e37_79b9_7f4a_7c15u64;
            let mut rnd = move |n: u64| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed % n
            };
            let mut nonces = [0u64; 8];
            let mut funded = [false; 8];
            let mut oracle_nonce = 0;
            let mut salt = 10u32;
            for h in 1..F + 3 {
                plain.set_height(h);
                fk.set_height(h);
                for _ in 0..3 {
                    let i = rnd(8) as usize;
                    let k = kp(50 + i as u8);
                    let tx = match rnd(4) {
                        0 => {
                            salt += 4;
                            funded[i] = true;
                            deposit(&plain, &k, salt, 1 + rnd(RAND))
                        }
                        1 => {
                            oracle_nonce += 1;
                            oracle(&kp(3), &[(0, 1_000 * (1 + rnd(5_000)))], oracle_nonce)
                        }
                        2 if funded[i] => {
                            nonces[i] += 1;
                            bare(signed(CHAIN, &k, withdraw(&k, nonces[i], 1 + rnd(1_000), h as u32)))
                        }
                        _ => {
                            let p = plain.perps().unwrap();
                            let from = p.proved_height;
                            let to = (h - 1).min(from + 8);
                            if to <= from {
                                continue;
                            }
                            let hc = engine_for_window(&fk, to).unwrap().0;
                            let tx = proof_under(&plain, &hc, from, to, all_paid(&plain, to));
                            if to >= F {
                                // The forked ledger wants the V2 image from F on; the plain one the V1.
                                let a = apply(&mut fk, &tx);
                                let b = app(&mut plain, |plain| proof_under(plain, &ENGINE, from, to, all_paid(plain, to)));
                                assert_eq!(a.is_ok(), b.is_ok(), "height {h}");
                                continue;
                            }
                            tx
                        }
                    };
                    let a = apply(&mut plain, &tx);
                    let b = apply(&mut fk, &tx);
                    if h < F {
                        assert_eq!(a, b, "height {h}: the same verdict below the fork");
                    }
                }
                close(&mut plain, h);
                close(&mut fk, h);
                if h < F {
                    assert_eq!(plain.state_root(), fk.state_root(), "height {h}: the state root");
                    assert_eq!(plain.perps().unwrap().root(), fk.perps().unwrap().root(), "height {h}");
                    assert_eq!(plain.perps().unwrap().encode_persisted(), fk.perps().unwrap().encode_persisted(), "height {h}: the row");
                    assert!(fk.perps().unwrap().engine_v2_state().is_none());
                } else {
                    assert!(fk.perps().unwrap().engine_v2_state().is_some(), "the fork's state from F on");
                    assert_ne!(plain.state_root(), fk.state_root(), "height {h}: the fork is in the root from F");
                }
            }
        }

        /// The drain: below `F` a withdrawal request is taken, from `F` it is refused (not
        /// permanently) while one V1 request is pending; the proof that settles it fixes the
        /// `Upgrade` for the next block, whose words open with `[6, pool_lo, pool_hi]`, the pool
        /// the collateral the chain then holds. Exactly once.
        #[test]
        fn withdrawals_drain_then_the_upgrade_opens_the_next_block_once() {
            const F: u64 = 5;
            let mut l = forked(F);
            let (k, j) = (kp(50), kp(51));
            dep(&mut l, &k, 10, RAND).unwrap();
            dep(&mut l, &j, 20, RAND).unwrap();
            close(&mut l, 1);
            for h in 2..F {
                l.set_height(h);
                close(&mut l, h);
            }
            // Height F-1's pool takes a request; it is applied below F.
            l.set_height(F - 1);
            let w = bare(signed(CHAIN, &k, withdraw(&k, 1, 7, (F - 1) as u32)));
            assert_eq!(l.validate(&w, &StubExecutor), Ok(()));
            apply(&mut l, &w).unwrap();
            close(&mut l, F - 1);
            // From F: a new request is refused, and the refusal is not permanent.
            l.set_height(F);
            let w2 = bare(signed(CHAIN, &j, withdraw(&j, 1, 3, F as u32)));
            assert_eq!(refusal(&l, &w2), pe(PerpError::UpgradePending));
            assert_eq!(still_applies(&l, &w2), Err(pe(PerpError::UpgradePending)), "the pool evicts it");
            // A refundable deposit is not yet taken; a V1 deposit is.
            assert_eq!(refusal(&l, &refundable(&l, &j, 40, 5, 1)), pe(PerpError::RefundableDepositEarly));
            dep(&mut l, &j, 50, 9).unwrap();
            close(&mut l, F);
            let p = l.perps().unwrap();
            assert!(p.engine_v2_state().is_some() && !p.upgraded(), "the request still pends: no upgrade");
            // F+1, F+2: still draining.
            close(&mut l, F + 1);
            l.set_height(F + 2);
            assert_eq!(refusal(&l, &w2), pe(PerpError::UpgradePending));
            // The proof of 0..=F+1 under the V2 image (its window ends past F) pays the request.
            let pay = all_paid(&l, F + 1);
            assert_eq!(pay.len(), 1);
            let v1 = proof_under(&l, &ENGINE, 0, F + 1, pay.clone());
            assert!(matches!(refusal(&l, &v1), TxError::Perps(PerpError::ProofRefused(_))), "the V1 image past F");
            app(&mut l, |l| proof_under(l, &ENGINE_V2_HC, 0, F + 1, pay)).unwrap();
            let held = l.perps().unwrap().collateral_held();
            assert_eq!(held, u128::from(2 * RAND + 9 - 7));
            close(&mut l, F + 2);
            let p = l.perps().unwrap();
            assert_eq!(p.upgraded_height(), Some(F + 3), "fixed at the close that left nothing pending");
            assert!(p.upgraded());
            // The pool of block F+3 takes withdrawals again, and the upgrade block opens with it.
            l.set_height(F + 3);
            assert_eq!(l.validate(&w2, &StubExecutor), Ok(()));
            apply(&mut l, &w2).unwrap();
            close(&mut l, F + 3);
            let (_, words) = l.take_perp_block_words().unwrap();
            assert_eq!(&words[..3], &[6, held as u32, (held >> 32) as u32], "the Upgrade first");
            assert_eq!(words[3], 4, "then the block's own inputs (the withdrawal, tag 4)");
            // Once: the next block does not repeat it.
            close(&mut l, F + 4);
            let (_, words) = l.take_perp_block_words().unwrap();
            assert_ne!(words[0], 6);
            assert_eq!(l.perps().unwrap().upgraded_height(), Some(F + 3));
        }

        /// With no request pending at `F`, the upgrade is fixed at `F`'s close for `F + 1`: block
        /// `F` is always in the drain.
        #[test]
        fn with_nothing_pending_the_upgrade_is_the_block_after_the_fork_height() {
            const F: u64 = 3;
            let mut l = forked(F);
            dep(&mut l, &kp(50), 10, RAND).unwrap();
            for h in 1..F {
                close(&mut l, h);
            }
            l.set_height(F);
            let w = bare(signed(CHAIN, &kp(50), withdraw(&kp(50), 1, 1, F as u32)));
            assert_eq!(refusal(&l, &w), pe(PerpError::UpgradePending), "block F is in the drain");
            close(&mut l, F);
            assert_eq!(l.perps().unwrap().upgraded_height(), Some(F + 1));
        }

        /// The Upgrade counts toward `max_block_inputs`.
        #[test]
        fn the_upgrade_takes_one_of_the_blocks_input_slots() {
            let mut l = forked(2);
            l.set_perps(Some(Perps::from_config(&PerpsConfig { max_block_inputs: 2, ..sample_config() })));
            close(&mut l, 1);
            close(&mut l, 2);
            assert_eq!(l.perps().unwrap().upgraded_height(), Some(3));
            l.set_height(3);
            app(&mut l, |l| refundable(l, &kp(50), 10, RAND, 1)).unwrap();
            assert_eq!(app(&mut l, |l| refundable(l, &kp(51), 20, RAND, 2)), Err(pe(PerpError::BlockFull)), "the Upgrade holds the other");
            close(&mut l, 3);
            l.set_height(4);
            app(&mut l, |l| refundable(l, &kp(51), 20, RAND, 2)).unwrap();
            app(&mut l, |l| refundable(l, &kp(52), 30, RAND, 3)).unwrap();
        }

        /// From the upgrade on: a plain deposit is refused `RefundableDepositRequired`, a
        /// refundable one is recorded as tag 7 with its request, no 15-account cap, and it shares
        /// the cap of 8 pending requests with withdrawals. A refund is paid as a note and the
        /// supply audit holds; a request the proof does not list is settled with nothing paid.
        #[test]
        fn refundable_deposits_replace_deposits_after_the_upgrade_and_are_refunded_as_notes() {
            let mut l = forked(2);
            close(&mut l, 1);
            close(&mut l, 2);
            l.set_height(3);
            assert_eq!(refusal(&l, &deposit(&l, &kp(50), 10, RAND)), pe(PerpError::RefundableDepositRequired));
            let tx = refundable(&l, &kp(50), 10, RAND, 1);
            apply(&mut l, &tx).unwrap();
            close(&mut l, 3);
            let (_, words) = l.take_perp_block_words().unwrap();
            assert_eq!(&words[..3], &[6, 0, 0], "the Upgrade with an empty pool");
            assert_eq!(words[3], 7, "the refundable deposit's tag");
            assert_eq!(&words[4..12], &id(&kp(50)));
            assert_eq!((words[12], words[13]), (RAND as u32, 0));
            assert_eq!(&words[14..22], &request(&tx));
            let p = l.perps().unwrap();
            assert_eq!(p.refunds().count(), 1);
            assert!(p.pending_request(&request(&tx)).is_some());
            // The refund cap of 4 (of the 8 payout slots) refuses the 5th.
            let mut pending = 1;
            for i in 1..20u8 {
                l.set_height(3 + u64::from(i));
                let t = refundable(&l, &kp(50 + i), 100 * u32::from(i), 5, 100 + u32::from(i));
                let r = apply(&mut l, &t);
                if pending < MAX_PENDING_REFUNDS {
                    r.unwrap();
                    pending += 1;
                } else {
                    assert_eq!(r, Err(pe(PerpError::TooManyRefunds)));
                }
                close(&mut l, 3 + u64::from(i));
            }
            // A proof pays the first refund in full and lists none of the others: they are settled.
            let to = l.perps().unwrap().last_recorded_height().min(8);
            let first = PerpPayout { request: request(&tx), amount: RAND };
            let leaves = l.tree.remaining();
            l.set_height(23);
            app(&mut l, |l| proof_under(l, &ENGINE_V2_HC, 0, to, vec![first])).unwrap();
            assert_eq!(leaves - l.tree.remaining(), 1, "one note");
            let cm = StubExecutor.note_commitment(&recipient().pk, &PERP_FROM, RAND, 0, 3, &{
                let mut r = [6u32; 8];
                r[7] = 1;
                r
            });
            assert!(l.has_commitment(&cm), "the refund note, the request's opening");
            let p = l.perps().unwrap();
            assert!(p.refunds().all(|(_, w)| w.height > to), "covered refunds are settled");
            let a = l.audit();
            assert!(a.invariant_holds(), "{a:?}");
            assert_eq!(a.perps_rand_out, RAND);
            // Sixteen accounts can now exist (the cap applies only before the upgrade).
            for i in 30..47u8 {
                l.set_height(u64::from(i));
                if l.perps().unwrap().refunds().count() >= MAX_PENDING_REFUNDS {
                    break;
                }
                app(&mut l, |l| refundable(l, &kp(i + 100), 2000 + 10 * u32::from(i), 5, 500 + u32::from(i))).unwrap();
                close(&mut l, u64::from(i));
            }
        }

        /// A ledger past its upgrade (fork at 2, upgrade block 3, tip 3) with `n` accounts opened
        /// by plain deposits before it, keys `60..60 + n`.
        fn upgraded_with(n: u8) -> Ledger {
            let mut l = forked(2);
            for i in 0..n {
                dep(&mut l, &kp(60 + i), 1_000 + 10 * u32::from(i), RAND).unwrap();
            }
            close(&mut l, 1);
            close(&mut l, 2);
            l.set_height(3);
            assert!(l.perps().unwrap().upgraded());
            l
        }

        /// H1 (a): one key holds at most one pending refundable deposit — a second is refused
        /// `RefundPending` (not permanent) and taken once a proof settles the first.
        #[test]
        fn one_key_holds_at_most_one_pending_refund() {
            let mut l = upgraded_with(0);
            let k = kp(50);
            app(&mut l, |l| refundable(l, &k, 10, RAND, 1)).unwrap();
            let second = refundable(&l, &k, 20, RAND, 2);
            assert_eq!(refusal(&l, &second), pe(PerpError::RefundPending));
            assert_eq!(still_applies(&l, &second), Err(pe(PerpError::RefundPending)));
            assert_eq!(apply(&mut l, &second), Err(pe(PerpError::RefundPending)), "the apply step refuses it too");
            // Another key is not held to it.
            app(&mut l, |l| refundable(l, &kp(51), 30, RAND, 3)).unwrap();
            close(&mut l, 3);
            // A proof settles the first (seated: not listed), and the key may deposit again.
            l.set_height(4);
            app(&mut l, |l| proof_under(l, &ENGINE_V2_HC, 0, 3, vec![])).unwrap();
            assert_eq!(l.perps().unwrap().refunds().count(), 0);
            app(&mut l, |l| refundable(l, &k, 40, RAND, 4)).unwrap();
        }

        /// H1 (b): of the 8 pending slots at most 4 are refunds. With 4 refunds pending a 5th
        /// (another key) is refused `TooManyRefunds` while withdrawals still take the other 4;
        /// with 8 pending in any mix every request is refused `TooManyWithdrawals`.
        #[test]
        fn four_refunds_leave_four_slots_to_withdrawals_and_eight_refuse_everything() {
            let mut l = upgraded_with(6);
            for i in 0..4u8 {
                app(&mut l, |l| refundable(l, &kp(50 + i), 100 + 10 * u32::from(i), 5, 1 + u32::from(i))).unwrap();
            }
            let fifth = refundable(&l, &kp(54), 200, 5, 9);
            assert_eq!(refusal(&l, &fifth), pe(PerpError::TooManyRefunds));
            assert_eq!(still_applies(&l, &fifth), Err(pe(PerpError::TooManyRefunds)));
            // The withdrawals keep their four.
            for i in 0..4u8 {
                let k = kp(60 + i);
                let w = bare(signed(CHAIN, &k, withdraw(&k, 1 + u64::from(i), 1, 3)));
                assert_eq!(l.validate(&w, &StubExecutor), Ok(()), "withdrawal {i} with 4 refunds pending");
                apply(&mut l, &w).unwrap();
            }
            assert_eq!(l.perps().unwrap().pending_requests(), MAX_PERP_PAYOUTS);
            // Eight pending: a withdrawal and a refund are both refused on the shared cap.
            let k = kp(64);
            assert_eq!(refusal(&l, &bare(signed(CHAIN, &k, withdraw(&k, 20, 1, 3)))), pe(PerpError::TooManyWithdrawals));
            assert_eq!(refusal(&l, &fifth), pe(PerpError::TooManyWithdrawals));
            // The other mix: 2 refunds and 6 withdrawals is full too.
            let mut m = upgraded_with(6);
            for i in 0..2u8 {
                app(&mut m, |m| refundable(m, &kp(50 + i), 100 + 10 * u32::from(i), 5, 1 + u32::from(i))).unwrap();
            }
            for i in 0..6u8 {
                let k = kp(60 + i);
                apply(&mut m, &bare(signed(CHAIN, &k, withdraw(&k, 1 + u64::from(i), 1, 3)))).unwrap();
            }
            assert_eq!(refusal(&m, &refundable(&m, &kp(52), 300, 5, 7)), pe(PerpError::TooManyWithdrawals));
            // Below the cap of 4 refunds a withdrawal-only queue of 8 is unchanged from V1:
            // refunds never shrink what withdrawals had.
            let mut w8 = upgraded_with(8);
            for i in 0..8u8 {
                let k = kp(60 + i);
                apply(&mut w8, &bare(signed(CHAIN, &k, withdraw(&k, 1 + u64::from(i), 1, 3)))).unwrap();
            }
            assert_eq!(refusal(&w8, &refundable(&w8, &kp(50), 400, 5, 8)), pe(PerpError::TooManyWithdrawals));
        }

        /// H1 (c): a refundable deposit pays the plain deposit's floor (the bundle base): not
        /// cheaper, and its refund is a payout note like a withdrawal's, which pays nothing.
        #[test]
        fn a_refundable_deposit_pays_the_plain_deposit_floor() {
            let plain = gas::fee_floor(&Action::PerpDeposit { trading_key: kp(50).public_key().clone() });
            let l = upgraded_with(0);
            let t = refundable(&l, &kp(50), 10, RAND, 1);
            assert_eq!(gas::fee_floor(&t.action), plain);
            assert_eq!(plain, gas::BUNDLE_BASE);
            assert_eq!(t.fee(), plain);
            // One unit short is refused like any underpaying bundle.
            let a = t.action.clone();
            let short = StubExecutor::bound(Transaction::shielded(CHAIN, bundle(&l, 30, plain - 1, (RAND, 0, 0)), a));
            assert!(l.validate(&short, &StubExecutor).is_err());
        }

        /// The deficit case (contract §3): an `Upgrade` whose pool is short of the engine's
        /// claims is the engine's to socialise — the ledger cannot observe the claims (it holds
        /// no engine state) and records `pool = collateral_held` either way. What the node pins is
        /// the bound around it: under `bound_payouts` a V2 proof paying more than the chain holds
        /// is refused `PayoutExceedsCollateral`, so no deficit can leave the chain as notes.
        #[test]
        fn after_the_upgrade_a_proof_paying_past_the_pool_is_refused() {
            let mut l = forked(2);
            l.set_perps(Some(Perps::from_config(&PerpsConfig { bound_payouts: true, ..sample_config() })));
            let k = kp(60);
            dep(&mut l, &k, 10, RAND).unwrap();
            close(&mut l, 1);
            close(&mut l, 2);
            l.set_height(3);
            let w = bare(signed(CHAIN, &k, withdraw(&k, 1, 2 * RAND, 3)));
            apply(&mut l, &w).unwrap();
            close(&mut l, 3);
            let (_, words) = l.take_perp_block_words().unwrap();
            assert_eq!(&words[..3], &[6, RAND as u32, 0], "the pool is collateral_held, whatever the engine owes");
            l.set_height(4);
            let request = request(&w);
            let over = proof_under(&l, &ENGINE_V2_HC, 0, 3, vec![PerpPayout { request, amount: 2 * RAND }]);
            assert_eq!(
                refusal(&l, &over),
                pe(PerpError::PayoutExceedsCollateral { want: 2 * RAND as u128, have: RAND as u128 })
            );
            // The engine's answer to a short pool is to pay 0 (the request still settles).
            app(&mut l, |l| proof_under(l, &ENGINE_V2_HC, 0, 3, vec![PerpPayout { request, amount: 0 }])).unwrap();
            assert!(l.audit().invariant_holds());
        }

        /// Before the upgrade the 15-account cap holds; from it, it does not.
        #[test]
        fn the_account_cap_is_dropped_at_the_upgrade() {
            let mut l = forked(100);
            for i in 0..MAX_ACCOUNTS as u8 {
                dep(&mut l, &kp(50 + i), 10 * (u32::from(i) + 1), 5).unwrap();
            }
            assert_eq!(dep(&mut l, &kp(90), 900, 5), Err(pe(PerpError::TooManyAccounts)));
            let mut l = forked(2);
            for i in 0..MAX_ACCOUNTS as u8 {
                dep(&mut l, &kp(50 + i), 10 * (u32::from(i) + 1), 5).unwrap();
            }
            close(&mut l, 1);
            close(&mut l, 2);
            l.set_height(3);
            app(&mut l, |l| refundable(l, &kp(90), 900, 5, 1)).unwrap();
            assert_eq!(l.perps().unwrap().accounts.len(), MAX_ACCOUNTS + 1);
        }

        /// Without the fork (every chain today) a refundable deposit is never taken.
        #[test]
        fn without_the_fork_a_refundable_deposit_is_refused() {
            let l = ledger_with(true);
            assert_eq!(refusal(&l, &refundable(&l, &kp(50), 10, RAND, 1)), pe(PerpError::RefundableDepositEarly));
        }

        /// hc by window end: a window ending below `F` is the genesis image's, one ending at or
        /// past `F` the fork's — on both sides of `F`, each image refused where it is not due.
        #[test]
        fn the_image_is_chosen_by_the_windows_end() {
            const F: u64 = 4;
            let mut l = forked(F);
            dep(&mut l, &kp(50), 10, RAND).unwrap();
            for h in 1..=F + 1 {
                close(&mut l, h);
            }
            l.set_height(F + 2);
            assert_eq!(engine_for_window(&l, F - 1), Some((ENGINE, 0)));
            assert_eq!(engine_for_window(&l, F), Some((ENGINE_V2_HC, 14)));
            let refused = |tx: &Transaction| matches!(refusal(&l, tx), TxError::Perps(PerpError::ProofRefused(_)));
            assert!(refused(&proof_under(&l, &ENGINE_V2_HC, 0, F - 1, vec![])), "V2 below F");
            assert_eq!(l.validate(&proof_under(&l, &ENGINE, 0, F - 1, vec![]), &StubExecutor), Ok(()));
            assert!(refused(&proof_under(&l, &ENGINE, 0, F, vec![])), "V1 at F");
            assert_eq!(l.validate(&proof_under(&l, &ENGINE_V2_HC, 0, F, vec![]), &StubExecutor), Ok(()));
            // Without the fork the V1 image proves every window.
            let mut plain = ledger_with(true);
            dep(&mut plain, &kp(50), 10, RAND).unwrap();
            for h in 1..=F + 1 {
                close(&mut plain, h);
            }
            plain.set_height(F + 2);
            assert_eq!(plain.validate(&proof_under(&plain, &ENGINE, 0, F + 1, vec![]), &StubExecutor), Ok(()));
        }

        /// The heartbeat on move (sparse windows): from the fork on an input-less block is
        /// recorded when the fresh median moves more than 62 bps from the mirrored mark, or a
        /// market becomes priced or unpriced, at most once per 10 heights; the mirror follows the
        /// V1 median before the upgrade and the breaker after it.
        #[test]
        fn a_move_past_the_threshold_records_a_heartbeat_at_most_once_per_ten_heights() {
            let mut l = forked(2);
            let c = PerpsConfig { sparse_windows: true, max_window_heights: 1_000, ..sample_config() };
            l.set_perps(Some(Perps::from_config(&c)));
            let mut n = 0;
            let mut price = |l: &mut Ledger, h: u64, v: u64| {
                l.set_height(h);
                n += 1;
                apply(l, &oracle(&kp(3), &[(0, v)], n)).unwrap();
            };
            let recorded = |l: &mut Ledger, h: u64| {
                close(l, h);
                l.take_perp_block_words().is_some()
            };
            price(&mut l, 1, 1_000_000);
            assert!(!recorded(&mut l, 1), "below the fork: elided as before");
            price(&mut l, 2, 1_000_000);
            assert!(recorded(&mut l, 2), "at F the market turns priced in the mirror: recorded");
            assert_eq!(l.perps().unwrap().engine_v2_state().unwrap().marks[&0], AppliedMark { mark: 1_000_000, priced: true });
            // Block 3 is the upgrade's (always recorded); the breaker applies from it.
            assert_eq!(l.perps().unwrap().upgraded_height(), Some(3));
            price(&mut l, 3, 1_000_000);
            assert!(recorded(&mut l, 3));
            // A move of 62 bps exactly is not past the threshold; 63 is, but the rate limit
            // (last move heartbeat at 2) holds it until height 12.
            price(&mut l, 4, 1_006_200);
            assert!(!recorded(&mut l, 4), "62 bps is not more than 62");
            price(&mut l, 5, 1_006_300);
            assert!(!recorded(&mut l, 5), "rate-limited: 3 heights after the last");
            price(&mut l, 12, 1_006_300);
            assert!(recorded(&mut l, 12), "10 heights after the last: recorded");
            let mark = l.perps().unwrap().engine_v2_state().unwrap().marks[&0].mark;
            assert_eq!(mark, breaker_mark(1_000_000, 1_006_300, 500), "the breaker's step from the last mark");
            price(&mut l, 13, 2_000_000);
            assert!(!recorded(&mut l, 13), "rate-limited again");
            assert_eq!(l.perps().unwrap().engine_v2_state().unwrap().last_move_heartbeat, Some(12));
            // Without the fork the same prices record nothing.
            let mut plain = ledger_with(true);
            plain.set_perps(Some(Perps::from_config(&c)));
            for (h, v) in [(1u64, 1_000_000u64), (2, 1_000_000), (12, 1_006_300), (25, 2_000_000)] {
                plain.set_height(h);
                apply(&mut plain, &oracle(&kp(3), &[(0, v)], h)).unwrap();
                close(&mut plain, h);
                assert!(plain.take_perp_block_words().is_none(), "height {h}");
            }
        }

        /// The breaker: half the maintenance rate per close, at least 1; a market never priced
        /// takes the median as it is.
        #[test]
        fn the_breaker_mark_matches_the_contract() {
            assert_eq!(breaker_mark(0, 777, 250), 777);
            // BTC-PERP: 250 bps, step = floor(floor(last * 250 / 10000) / 2).
            assert_eq!(breaker_mark(100_000, 200_000, 250), 100_000 + 1_250);
            assert_eq!(breaker_mark(100_000, 50_000, 250), 100_000 - 1_250);
            assert_eq!(breaker_mark(100_000, 100_900, 250), 100_900, "inside the step: the median");
            assert_eq!(breaker_mark(10, 1_000, 250), 11, "at least 1");
        }

        /// The stored row: the fork's state rides a fourth trailer, written only once it exists
        /// (so a v0.8.9 node reads every row below the fork), and reads back exactly — a restart
        /// between `F` and the upgrade, and after it, continues to the same roots.
        #[test]
        fn a_restart_in_the_drain_and_after_the_upgrade_continues_to_the_same_roots() {
            const F: u64 = 3;
            let run = |restart: bool| {
                let mut l = forked(F);
                let k = kp(50);
                dep(&mut l, &k, 10, RAND).unwrap();
                close(&mut l, 1);
                l.set_height(2);
                apply(&mut l, &bare(signed(CHAIN, &k, withdraw(&k, 1, 7, 2)))).unwrap();
                close(&mut l, 2);
                let row = l.perps().unwrap().encode_persisted();
                assert!(!row.windows(16).any(|w| w == PERSISTED_EXT_TAG_4), "no fourth trailer below F");
                let mut roots = Vec::new();
                for h in F..F + 8 {
                    l.set_height(h);
                    if h == F + 2 {
                        let pay = all_paid(&l, h - 1);
                        app(&mut l, |l| proof_under(l, &ENGINE_V2_HC, 0, h - 1, pay)).unwrap();
                    }
                    if l.perps().unwrap().upgraded() && h == F + 4 {
                        app(&mut l, |l| refundable(l, &kp(51), 70, 5, 1)).unwrap();
                    }
                    close(&mut l, h);
                    if restart {
                        let row = l.perps().unwrap().encode_persisted();
                        assert!(row.windows(16).any(|w| w == PERSISTED_EXT_TAG_4));
                        let back = Perps::decode_persisted(&row).unwrap();
                        assert_eq!(&back, l.perps().unwrap(), "height {h}: the row reads back");
                        l.set_perps(Some(back));
                    }
                    roots.push(l.state_root());
                }
                (roots, l.perps().unwrap().upgraded_height())
            };
            let (a, ua) = run(false);
            let (b, ub) = run(true);
            assert_eq!(a, b);
            assert_eq!(ua, Some(F + 3));
            assert_eq!(ub, ua);
        }
    }
}
