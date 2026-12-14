//! JSON-RPC 2.0 over HTTP. Reads come straight from storage and the shared
//! status snapshot; transaction submission goes to the node loop.
//!
//! The redacted chain has no balances to report, so the wallet's read surface is the pool's
//! own: a page of commitments (with their envelopes, which only their owner can open), the
//! nullifiers published so far, the anchors a prover may build against, and the Merkle witness
//! of one leaf. A node cannot tell which of those belong to whom, and neither can anyone
//! watching the RPC port.

use crate::mempool::MempoolError;
use crate::network::PeerInfo;
use crate::storage::Storage;
use axum::{extract::State, http::StatusCode, routing::post, Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use randprotocol_core::bridge::asset_id;
use randprotocol_core::ledger::tokens::{Backing, MintAuthority, TokenInfo, TokenRegistry};
use randprotocol_core::confidential::ConfidentialExecutor;
use randprotocol_core::notes::{word8_to_hex, Envelope};
use randprotocol_core::{Action, CallReceipt, Hash, ProgramId, ShieldedAddress, Transaction, TOKEN_DECIMALS, TOKEN_SYMBOL};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};

/// The most rows one paged read may return. A wallet scanning from zero pages through the tree;
/// an unbounded `limit` would let one request pull the whole pool into memory.
const MAX_PAGE: usize = 1000;

/// The most blocks one `rand_getCompactBlocks` call may cover. Half the 256-block anchor
/// window (`ledger::ANCHOR_WINDOW`), so a wallet syncing forward never crosses more than one
/// window per request. A genesis `proof_window_blocks` (issue #118) can only widen the window,
/// never below 256, so this still holds there.
const MAX_COMPACT_BLOCKS: u64 = 128;

/// The most headers one `rand_getBlocks` call may return. A header is ~100 bytes and carries
/// no transaction, so the anchor-window reasoning behind `MAX_COMPACT_BLOCKS` does not apply;
/// what does is the wallet's block walk, which pays a round trip per page — at 128 a 240 000-
/// block chain over a remote RPC was ~1 900 round trips, a quarter of an hour, before a wallet
/// saw its first leaf. A page of 1024 is ~100 KB and ~1024 point reads.
pub const MAX_BLOCK_HEADERS: u64 = 1024;

/// The most request objects one batch may carry. A batch is a request amplifier and
/// `rand_getWitness` rebuilds the whole commitment tree per call, so this is deliberately
/// small: the realistic batch is a head, a tree info and two pages, which is four.
///
/// The *byte* bound is `RpcState::max_body_bytes`, which is sized for one proof-carrying transaction, so
/// a batch of submissions is refused on size at the extractor long before this count is consulted.
const MAX_BATCH: usize = 20;

/// The longest string any RPC parameter may offer as a shielded address (spec ruling 3). See
/// `parse_shielded` for why this is checked before the address is parsed rather than after.
///
/// Issue #217: 2 400, up from 2 000, so the hybrid address fits — 2 236 characters for 32 + 1 601
/// bytes (ML-KEM-1024: 2 192; ML-KEM-768: 1 666).
const MAX_ADDRESS_CHARS: usize = 2400;

/// The most receipts one `rand_getReceipts` page may return; an out-of-range `limit` is clamped
/// to it rather than refused.
pub const MAX_RECEIPTS_PAGE: usize = 256;
/// Most cells one `rand_getProgramCells` page returns (RPL-2). A cell is 64 bytes, so a full
/// page is 128 KB of hex.
pub const MAX_PROGRAM_CELLS_PAGE: usize = 1000;
/// Most accounts one `rand_getPerpAccounts` page returns (RPL-3) — the other pages' cap; the
/// exchange holds at most 15 (`perps::MAX_ACCOUNTS`), so today one page is all of them.
pub const MAX_PERP_ACCOUNTS_PAGE: usize = 1000;

/// The most leaf indices one `rand_getWitnesses` call may fold into a single tree build.
pub const MAX_WITNESSES: usize = 32;

/// The most tree rebuilds (`rand_getWitness`/`rand_getWitnesses`) this process runs at once
/// (audit v3, RPC-1). Each reads every leaf and hashes a full depth-32 tree on the blocking pool,
/// which tokio grows to 512 threads: without a cap a few hundred concurrent calls pin every core
/// of a process that is also a validator. Process-wide, not per connection, because the cost is.
pub const MAX_CONCURRENT_WITNESS_BUILDS: usize = 2;

/// How long a witness request waits for a build slot before it is refused as busy. A wallet
/// retries; a flood waits here as parked futures, not threads.
const WITNESS_SLOT_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

static WITNESS_BUILDS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(MAX_CONCURRENT_WITNESS_BUILDS);

/// A slot for one tree rebuild, held until the rebuild's blocking task has returned.
async fn witness_slot() -> Result<tokio::sync::SemaphorePermit<'static>, RpcError> {
    match tokio::time::timeout(WITNESS_SLOT_WAIT, WITNESS_BUILDS.acquire()).await {
        Ok(Ok(permit)) => Ok(permit),
        Ok(Err(_)) => Err(RpcError::internal("witness semaphore closed")),
        Err(_) => Err(RpcError::rejected("witness builds are busy on this node; retry shortly")),
    }
}

/// The most blocking-pool tasks RPC runs at once, process-wide (security scan 2026-09-26,
/// RPC-1). Every range read (`rand_getBlocks`, `rand_getCompactBlocks`, `rand_getNullifiers`,
/// `rand_getReceipts`, the viewing scans, …) runs on tokio's blocking pool, the same pool the
/// node loop awaits its history-pruning pass on; tokio caps that pool at 512 threads, so without
/// a cap a flood of reads queues the prune pass behind it and freezes the loop that commits
/// blocks. With it, RPC holds at most this many threads and the rest stay the node's.
pub const MAX_CONCURRENT_RPC_BLOCKING: usize = 16;

/// How long an RPC read waits for a blocking slot before it is refused busy. Short on purpose:
/// a waiting request is a parked future, not a thread, but a client should hear "retry" soon.
const BLOCKING_SLOT_WAIT: std::time::Duration = std::time::Duration::from_secs(2);


/// The most of those slots the public listener's callers hold at once (audit v6, RPC-2/RPC-3):
/// half. Without a share of its own the public path could take all sixteen and the operator's
/// own listener — the explorer's scans, the relayer, `rand-node status` — waited behind it.
pub const MAX_PUBLIC_RPC_BLOCKING: usize = MAX_CONCURRENT_RPC_BLOCKING / 2;

/// The blocking-read slots of one node: every listener's state holds the same `Arc`, so the cap
/// is the process's, as it has to be (the cost is) — and each test's state holds its own, so a
/// hundred RPC tests running at once no longer queue on one static and answer each other "busy"
/// (the recorded load flake of `a_token_transfer_reveals…` and `a_pruned_height_answers_32010…`).
pub struct ReadSlots {
    all: Arc<tokio::sync::Semaphore>,
    public: Arc<tokio::sync::Semaphore>,
}

impl Default for ReadSlots {
    fn default() -> ReadSlots {
        ReadSlots {
            all: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_RPC_BLOCKING)),
            public: Arc::new(tokio::sync::Semaphore::new(MAX_PUBLIC_RPC_BLOCKING)),
        }
    }
}

/// How long one blocking read may keep its caller waiting (audit v6, RPC-3: no call had a
/// timeout). The caller is answered "busy"; the read itself cannot be cancelled and keeps its
/// slot until it returns, so the concurrency cap still counts it — which is why the range reads
/// are also bounded in bytes ([`MAX_RANGE_READ_BYTES`]) rather than left to this alone.
const RPC_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// The most block bytes one header range read (`rand_getBlocks`) loads before it ends its page
/// (audit v6, RPC-3). The page was bounded by count alone — 1,024 heights — and rendering a
/// header reads the whole block, up to 20 MiB each on chain 18: twenty gigabytes of reads for
/// one unauthenticated call. A short page is already something every caller handles (the head
/// ends one), and the walk resumes from the last header it got.
pub const MAX_RANGE_READ_BYTES: usize = 64 << 20;

/// The most serialised JSON one `rand_getBlocks` page may come to before it ends (audit v7,
/// RPC-5, issue #121). [`MAX_RANGE_READ_BYTES`] bounds what a page *reads*, not what it
/// *answers*: since headers carry `public_notes`, a page of bridge deposits — each carried whole,
/// its ~2.9 MB of proofs doubled by hex — passed the command-line wallet's 64 MiB reply cap at
/// about a dozen, and the wallet asked for the same page every time. A quarter of that cap,
/// so a reply plus its JSON-RPC framing stays far below every client this repository ships, and
/// a page of ordinary headers (~150 bytes each, 1,024 of them) is nowhere near it. The page ends
/// before the header that would cross it, never before its first, so a walk always advances.
pub const MAX_HEADER_REPLY_BYTES: usize = 16 << 20;

/// The slot, or slots, one RPC read holds until its blocking task has returned: one of the
/// process-wide sixteen, and for a caller on the public listener one of that listener's eight.
struct BlockingSlot {
    _all: tokio::sync::OwnedSemaphorePermit,
    _public: Option<tokio::sync::OwnedSemaphorePermit>,
}

async fn acquire(sem: &Arc<tokio::sync::Semaphore>) -> Result<tokio::sync::OwnedSemaphorePermit, RpcError> {
    match tokio::time::timeout(BLOCKING_SLOT_WAIT, sem.clone().acquire_owned()).await {
        Ok(Ok(permit)) => Ok(permit),
        Ok(Err(_)) => Err(RpcError::internal("rpc blocking semaphore closed")),
        Err(_) => Err(RpcError::rejected("this node's RPC is busy; retry shortly")),
    }
}

/// A blocking-pool slot for one RPC read, held until its blocking task has returned.
async fn blocking_slot(st: &RpcState) -> Result<BlockingSlot, RpcError> {
    // The public share first, so a public flood queues on its own eight and never holds one of
    // the sixteen while it waits.
    let public = match st.public || caller().is_some_and(|c| c.public) {
        true => Some(acquire(&st.read_slots.public).await?),
        false => None,
    };
    Ok(BlockingSlot { _all: acquire(&st.read_slots.all).await?, _public: public })
}

/// Run one blocking read for an RPC caller: on the blocking pool, under a slot that the read
/// itself carries (so a read its caller stopped waiting for still counts against the cap until it
/// really ends), and answered "busy" if it has not returned within [`RPC_READ_TIMEOUT`].
async fn run_blocking<R, F>(st: &RpcState, f: F) -> Result<R, RpcError>
where
    R: Send + 'static,
    F: FnOnce() -> R + Send + 'static,
{
    run_blocking_within(st, RPC_READ_TIMEOUT, f).await
}

async fn run_blocking_within<R, F>(st: &RpcState, limit: std::time::Duration, f: F) -> Result<R, RpcError>
where
    R: Send + 'static,
    F: FnOnce() -> R + Send + 'static,
{
    let slot = blocking_slot(st).await?;
    let task = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        f()
    });
    match tokio::time::timeout(limit, task).await {
        Ok(Ok(r)) => Ok(r),
        Ok(Err(e)) => Err(RpcError::internal(format!("storage task failed: {e}"))),
        Err(_) => Err(RpcError::rejected(format!(
            "this read took longer than {} s on this node; retry with a smaller range",
            limit.as_secs()
        ))),
    }
}

/// Snapshot the node loop keeps up to date for RPC readers.
#[derive(Clone, Debug, Default, Serialize)]
pub struct NodeStatus {
    pub height: u64,
    pub head_hash: String,
    pub view: u64,
    pub high_qc_view: u64,
    pub syncing: bool,
    pub sync_target: u64,
    /// How long the outstanding sync request has been waiting, if one is outstanding.
    ///
    /// `syncing: true` with a rising `sync_target` says only that this node knows it is behind. An
    /// age that keeps climbing past a few seconds says the request it is waiting on is not coming
    /// back — the shape of the chain-8 catch-up stall, which showed nothing else at all.
    pub sync_inflight_age_ms: Option<u64>,
    /// Sync batch requests that failed since start: a wire or codec error, a give-up past the wire
    /// timeout, or a batch that could not be applied. Rising while `height` does not is the
    /// signature of a node that cannot catch up.
    pub sync_failures: u64,
    /// Batches applied after their request had been given up on. Progress rather than failure, but
    /// a rising count means the give-up is firing on requests that were still alive.
    pub sync_late_batches: u64,
    /// Transaction bodies fetched by hash for compact proposals and placed (spec 2026-10-08
    /// §5.3): what this node's mempool and recent cache did not already hold when a proposal
    /// named it. Near zero on a well-connected validator; a steady climb says its transaction
    /// gossip is not arriving.
    pub compact_fetched: u64,
    /// Free bytes on the data directory's filesystem, measured at startup and every status tick
    /// (audit v4 OPS-3).
    pub disk_free_bytes: u64,
    /// Free space is under four times the startup minimum (`--min-free-disk-mb`): the node still
    /// runs, and `rand_getHealth` says `disk_low` ahead of everything else.
    pub disk_low: bool,
    /// Free space is under `disk::DISK_WARN_FACTOR` times the startup minimum (audit v12,
    /// OPS-601): the early warning, reported beside `rand_getHealth`'s status word.
    pub disk_warn: bool,
    /// Free space lost per day over the last hour-long window (OPS-601); `None` before one.
    pub disk_bytes_per_day: Option<u64>,
    /// Days until `disk_low` at that rate; `None` without a rate or while free space is not
    /// shrinking.
    pub disk_days_left: Option<f64>,
    /// The lowest height this node still serves besides genesis (history pruning spec §4); 0
    /// on an archive.
    pub prune_floor: u64,
    /// The configured retention window in seconds, `null` when this node keeps everything.
    pub prune_history_secs: Option<u64>,
    /// Every peer this node knows of, including those seen only as the author of relayed gossip.
    pub peer_count: usize,
    /// Peers this node holds an open connection to — the ones sync can actually ask for blocks. A
    /// `peer_count` far above this says most of what we know about the network is hearsay.
    pub connected_peers: usize,
    /// Peers admitted past the inbound connection cap (audit v6, NET-1): the bootstraps, the
    /// operator's `--reserved-peer` list and every validator identity learned from a signed
    /// peer binding, each counted once.
    pub reserved_peers: usize,
    /// WebSocket clients currently connected, against `ws::MAX_WS_CONNECTIONS`. At the cap the
    /// next upgrade is refused with a 503, which an operator would otherwise only see as clients
    /// that cannot connect for no visible reason.
    pub ws_clients: usize,
    /// Transaction hashes this node refuses for free, because it has already verified them and the
    /// refusal was about their bytes (`admission::REFUSED_CACHE_ENTRIES` is the cap). Rising fast
    /// means someone is re-sending known-bad proofs — which now cost a hash lookup, not 20 ms.
    pub refused_cache: usize,
    /// Transactions waiting for a proof verification slot, against `admission::VerifyLimits::queue`.
    /// Normally 0: a queue that sits near the cap means this node is shedding gossiped
    /// transactions, and it is unrelated to the sync counters above.
    pub verify_queue: usize,
    /// Issue #157: bytes charged against the admission budget right now — request bodies being
    /// served plus transactions waiting for or under verification — and the budget itself
    /// (`--admission-budget-mb`). Near the budget, `rand_sendTransaction` answers `-32005` and
    /// gossiped transactions are shed with `Ignore`.
    pub admission_bytes: usize,
    pub admission_budget_bytes: usize,
    pub mempool_size: usize,
    /// Viewing keys this node holds for node-side scanning (`rand_importViewingKey`), against
    /// `viewing::MAX_VIEWING_KEYS`. In memory only, so it reads zero after every restart. Nonzero
    /// changes what compromising this process would disclose: the notes those keys open — which
    /// their holders can already see, and never spend authority.
    pub viewing_keys: usize,
    /// This node holds a validator key and is running as one (`--validator`).
    pub is_validator: bool,
    /// That key is in the validator set of the epoch the next block belongs to (spec §8). A
    /// validator that has bonded in but whose epoch has not arrived — or one that has unbonded
    /// below the minimum — is `is_validator` without being `active_validator`.
    pub active_validator: bool,
    /// #153: this node can serve `rand_mint` — the genesis turns the faucet on, this node runs as a
    /// validator, and its key is one of the chain's faucet minters (`admission::faucet_refusal`).
    /// Before v0.8.3 it was the genesis flag alone, `true` on validators whose every mint failed.
    pub faucet: bool,
    pub confidential: bool,
    /// Audit v6, STAKE-2: the genesis says `testnet: true` — the marker that lets a faucet sit
    /// beside a bridge. What a wallet or an explorer shows as "testnet"; `false` on every chain
    /// through 18, whose files predate the marker.
    #[serde(default)]
    pub testnet: bool,
    pub fri_profile: String,
    pub programs: u64,
    /// Leaves in the commitment tree — every note the chain has ever created.
    pub notes: u64,
    /// Nullifiers published — every note the chain has ever spent.
    pub nullifiers: u64,
    /// The current tree root, as a wallet would anchor against.
    pub tree_root: String,
    /// The bundle guest this chain's proofs are against.
    pub hc_bundle: String,
    /// The auth guest (split authorisation) the genesis pins as `hc_auth`, `null` on a chain
    /// without it. Set, every bundle carries an auth proof against it and `hc_bundle` is v3.
    pub hc_auth: Option<String>,
    /// The multisig auth guest the genesis pins as `hc_auth_multisig`, `null` where the chain
    /// has none. Set, the chain admits a multisig spend.
    pub hc_auth_multisig: Option<String>,
    /// BIND-1 (audit v6): the genesis `binding_domain` — `0` where transaction bindings and
    /// signed action messages bind the chain id alone (chains 14 to 19), `1` where they carry the
    /// genesis hash. Informational: a wallet decides by chain id and its own store's genesis
    /// hash, never by this field alone (`randprotocol_client::CHAIN_ID_BINDING_CHAIN_IDS`).
    #[serde(default)]
    pub binding_domain: u32,
    pub address: Option<String>,
    pub peer_id: String,
    /// The aggregation section (spec §8): the register's size, the coverable bundles the
    /// daemon's work list would return right now, and the verification queue's depth. Absent
    /// (zeroed) on a chain without the section.
    #[serde(default)]
    pub aggregation: AggregationStatus,
    /// Spec 2026-09-28 §7.1, §8: the tip ledger's live gas prices (`Ledger::gas_prices`),
    /// `null` on a chain without a `gas` section. Refreshed every commit by `publish_status`, the
    /// same way as every other field here — this is what `rand_getLimits` reads to serve a
    /// `dynamic` chain's *current* prices rather than its genesis snapshot (`ChainLimits::of` is
    /// computed once, at startup).
    #[serde(default)]
    pub gas_prices: Option<GasPricesStatus>,
    /// Where this node's multisig auth verifier key came from (plan Task 2b): `"loaded"` from the
    /// pinned blob, `"built"` here under `--build-msauth-key`, `"absent"` on a chain without
    /// `hc_auth_multisig`. A multisig chain never runs without the key: a node that could not
    /// load it refused to start.
    pub msauth_key: crate::msauth_key::MsauthKeySource,
    /// CON-601: this node's pinned perps state-proof keys — `{"source": "loaded", "keys": 4}` on
    /// a chain whose genesis pins them (a node that could not load every one refused to start),
    /// `{"source": "absent", "keys": 0}` elsewhere.
    pub perps_keys: crate::perps_key::PerpsKeyStatus,
}

/// [`NodeStatus::gas_prices`]'s two amounts, decimal strings like every other RAND amount on the
/// wire — unlike `randprotocol_core::gas::GasPrices`, which is ledger-internal state and not
/// itself RPC-facing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct GasPricesStatus {
    #[serde(serialize_with = "u64_as_decimal_string")]
    pub gas_price: u64,
    #[serde(serialize_with = "u64_as_decimal_string")]
    pub byte_price: u64,
}

impl From<randprotocol_core::gas::GasPrices> for GasPricesStatus {
    fn from(p: randprotocol_core::gas::GasPrices) -> GasPricesStatus {
        GasPricesStatus { gas_price: p.gas_price, byte_price: p.byte_price }
    }
}

/// Serialize a `u64` amount as a decimal string, the one rule this RPC follows for every amount
/// it serves (node I3 / N-3) — used where the field is a plain `u64` internally (so `Default`
/// still zeroes it) but must render like every other amount.
fn u64_as_decimal_string<S: serde::Serializer>(v: &u64, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&v.to_string())
}

/// [`u64_as_decimal_string`] for an optional amount: `null` when absent.
fn opt_u64_as_decimal_string<S: serde::Serializer>(v: &Option<u64>, s: S) -> Result<S::Ok, S::Error> {
    match v {
        Some(v) => s.serialize_str(&v.to_string()),
        None => s.serialize_none(),
    }
}

/// `rand_status`'s `aggregation` object (spec §8).
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct AggregationStatus {
    /// Aggregators in the register right now.
    pub registered: usize,
    /// Bundles an aggregator may still cover: committed, in-window, unsealed.
    pub unsealed: usize,
    /// Transactions waiting for a verification slot — the top-level `verify_queue`, repeated
    /// here because an aggregator watches it as its own backpressure signal.
    pub verify_queue: usize,
    // The chain parameters an aggregate daemon needs to compute the payment it seals (spec
    // §5.4) — zeroed on a chain without the section.
    /// The most bundles one aggregate may cover (genesis `max_covers`).
    pub max_covers: u32,
    /// The cover and pruning window, in blocks (genesis `window`).
    pub window: u64,
    /// `subsidy(0)` in units (genesis `subsidy_base`), serialized as a decimal string like every
    /// other amount this RPC serves (node N-3, 2026-09-20) — it was the one amount left a JSON
    /// number. Stored as `u64` so `#[derive(Default)]` still zeroes it on a chain without the
    /// section.
    #[serde(serialize_with = "u64_as_decimal_string")]
    pub subsidy_base: u64,
    /// The halving interval of the subsidy schedule, in sealed blocks.
    pub halving_blocks: u64,
    /// Sealed blocks so far — the schedule index `n` the next aggregate mints at.
    pub sealed_blocks: u64,
    /// The genesis `aggregation_tree` section (absent on a chain without one): the leaf size,
    /// `max_depth`, the leaf heights and `vk_leaf`, and the per-level step list (heights, program
    /// digest, key), every digest as 64 lowercase hex characters ([`TreeStatus`]). What
    /// `rand-node aggregate --layout tree` rebuilds its tree shapes from, and the ops check of a
    /// tree chain (docs/deploy.md).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tree: Option<TreeStatus>,
}

/// A four-limb rVM digest (`[u64; 4]`, each a canonical Goldilocks element) as 64 lowercase hex
/// characters, 16 a limb in order — circuits docs/08's spelling, and a string like every other
/// digest this RPC serves (a JSON number loses a limb past 2^53 in a JavaScript client).
pub fn limbs_hex(d: &[u64; 4]) -> String {
    d.iter().map(|l| format!("{l:016x}")).collect()
}

/// [`limbs_hex`]'s inverse; anything but exactly 64 hex characters is refused.
pub fn limbs_from_hex(s: &str) -> Result<[u64; 4], String> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("a tree digest is 64 hex characters, got {s:?}"));
    }
    let mut out = [0u64; 4];
    for (k, limb) in out.iter_mut().enumerate() {
        *limb = u64::from_str_radix(&s[16 * k..16 * (k + 1)], 16).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

/// One level of [`TreeStatus`]: its pinned heights, the step program digest and the key, hex.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TreeStepStatus {
    pub heights: randprotocol_core::ledger::aggregation::RvmHeights,
    pub program_digest: String,
    pub key: String,
}

/// `rand_status.aggregation.tree`: the genesis `aggregation_tree` section with its digests as
/// hex strings (review m8). [`TreeStatus::to_config`] reads it back exactly.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TreeStatus {
    pub shape: randprotocol_core::types::DeclaredShape,
    pub leaf_size: u8,
    pub max_depth: u8,
    pub leaf: randprotocol_core::ledger::aggregation::RvmHeights,
    pub vk_leaf: String,
    pub steps: Vec<TreeStepStatus>,
}

impl TreeStatus {
    pub fn of(t: &randprotocol_core::ledger::aggregation::TreeConfig) -> TreeStatus {
        TreeStatus {
            shape: t.shape,
            leaf_size: t.leaf_size,
            max_depth: t.max_depth,
            leaf: t.leaf,
            vk_leaf: limbs_hex(&t.vk_leaf),
            steps: t
                .steps
                .iter()
                .map(|s| TreeStepStatus { heights: s.heights, program_digest: limbs_hex(&s.program_digest), key: limbs_hex(&s.key) })
                .collect(),
        }
    }

    pub fn to_config(&self) -> Result<randprotocol_core::ledger::aggregation::TreeConfig, String> {
        Ok(randprotocol_core::ledger::aggregation::TreeConfig {
            shape: self.shape,
            leaf_size: self.leaf_size,
            max_depth: self.max_depth,
            leaf: self.leaf,
            vk_leaf: limbs_from_hex(&self.vk_leaf)?,
            steps: self
                .steps
                .iter()
                .map(|s| {
                    Ok(randprotocol_core::ledger::aggregation::TreeStepPin {
                        heights: s.heights,
                        program_digest: limbs_from_hex(&s.program_digest)?,
                        key: limbs_from_hex(&s.key)?,
                    })
                })
                .collect::<Result<_, String>>()?,
        })
    }
}

#[allow(clippy::large_enum_variant)] // moved once, never stored in bulk: boxing buys nothing
pub enum NodeCommand {
    SubmitTx { tx: Transaction, reply: oneshot::Sender<Result<Hash, MempoolError>> },
    Peers { reply: oneshot::Sender<Vec<PeerInfo>> },
    /// Testnet faucet: mint `amount` units into a note owned by `to`, signed by this node.
    /// Only a validator can serve it, so the reply carries a message rather than a
    /// `MempoolError` — "this node is an observer" is not a mempool outcome.
    Mint { to: ShieldedAddress, amount: u64, reply: oneshot::Sender<Result<Hash, String>> },
    /// Where the chain is in its epoch schedule, and which validators run this epoch and the
    /// next. It comes from the node loop rather than from storage because the *next* epoch's set
    /// is derived from the tip's register, which only the replica holds — and deriving it on
    /// every pass of the loop, to keep a snapshot fresh, would cost a set clone per message.
    Epoch { reply: oneshot::Sender<EpochInfo> },
    /// The pool's occupancy — count, combined encoded size, oldest entry's age — for
    /// `rand_getMempoolInfo`. Answered by the node loop rather than read from a shared snapshot
    /// because the pool itself lives there.
    MempoolInfo { reply: oneshot::Sender<crate::mempool::MempoolInfo> },
    /// What the mempool and the refusal cache know about each hash, for `rand_getTransactionStatus`
    /// — pooled, refused (with the admission reason), or neither. Storage's half of the answer
    /// (committed, at a height and index) is read by the dispatcher itself; this only covers what
    /// the node loop holds.
    TxStatus { hashes: Vec<Hash>, reply: oneshot::Sender<Vec<PoolStatus>> },
    /// Where `hash` sits in this replica's consensus state, for `rand_getFinality`. The
    /// dispatcher answers a committed block from storage itself; this covers the tree — certified
    /// (a QC names it) or merely proposed — and the "never heard of it" case.
    Finality { hash: Hash, reply: oneshot::Sender<Finality> },
    /// The leader of each view in `views`, under the current validator set, for
    /// `rand_getProposer`. `epoch` is the tip's epoch, the same for every view in the answer.
    Proposer { views: Vec<u64>, reply: oneshot::Sender<(u64, Vec<randprotocol_core::Address>)> },
    /// Issue #214: the legacy keys holding level-3 roles at the tip (`rand_getPqLegacyKeys`).
    PqLegacyKeys { reply: oneshot::Sender<randprotocol_core::pq_policy::LegacyKeyReport> },
}

/// The most hashes one `rand_getTransactionStatus` call may ask about.
pub const MAX_STATUS_HASHES: usize = 64;

/// The most views one `rand_getProposer` range may cover.
pub const MAX_PROPOSER_VIEWS: usize = 64;

/// The answer to [`NodeCommand::Finality`] and `rand_getFinality`'s hash-lookup branch: where a
/// block hash sits in this replica's consensus state.
#[derive(Clone, Debug, PartialEq)]
pub enum Finality {
    /// Part of the committed chain.
    Committed { height: u64, hash: Hash },
    /// In the tree, not yet committed, but a quorum certificate names it.
    Certified { height: u64, hash: Hash, qc_view: u64 },
    /// In the tree, proposed but not yet certified.
    Proposed { height: u64, hash: Hash },
    /// Not a block this replica has ever held.
    Unknown,
}

/// What the node loop knows about a hash that storage does not: pooled, refused, or neither.
#[derive(Clone, Debug, PartialEq)]
pub enum PoolStatus {
    Pending,
    Rejected(String),
    Unknown,
}

/// The answer to [`NodeCommand::Epoch`]: the current epoch, its length, and the sets of this
/// epoch and the next, as addresses.
#[derive(Clone, Debug, Default)]
pub struct EpochInfo {
    pub epoch: u64,
    pub epoch_blocks: u64,
    /// The set the next block is proposed and voted by.
    pub current: Vec<randprotocol_core::Address>,
    /// What the next epoch's set would be if this epoch ended now (spec §8). It is a projection,
    /// not a commitment: every bond and unbond before the boundary still moves it.
    pub next: Vec<randprotocol_core::Address>,
}

/// Slots in the head broadcast channel. A 100-block sync batch fits with slack, and at 3 s blocks
/// 256 heads is thirteen minutes: a subscriber that falls further behind than that is not going to
/// catch up, and is closed rather than buffered.
pub const HEAD_CHANNEL: usize = 256;

/// The commit this binary was built from (`build.rs`), for `rand_getVersion`.
pub const GIT_SHA: &str = env!("RAND_GIT_SHA");

/// `rand_getHealth`: one word a load balancer can read, and the lag an operator can.
pub fn health_json(s: &NodeStatus) -> Value {
    // Disk first (audit v4 OPS-3): a node about to run out of space is the one thing an operator
    // must hear about before whether it is caught up.
    if s.disk_low {
        return json!({ "status": "disk_low", "free_bytes": s.disk_free_bytes.to_string() });
    }
    let behind = s.sync_target.saturating_sub(s.height);
    let mut v = if s.sync_inflight_age_ms.is_some() {
        json!({ "status": "syncing", "behind": behind })
    } else if behind > 2 {
        json!({ "status": "behind", "behind": behind })
    } else {
        json!({ "status": "ok" })
    };
    // OPS-601: the early disk warning rides beside the status word and never replaces it — a
    // roll waits on `ok` — so a monitor reading `disk_warn` has days where `disk_low` gives hours.
    if s.disk_warn {
        v["disk_warn"] = json!(true);
        v["free_bytes"] = json!(s.disk_free_bytes.to_string());
        if let Some(r) = s.disk_bytes_per_day {
            v["disk_bytes_per_day"] = json!(r.to_string());
        }
        if let Some(d) = s.disk_days_left {
            v["disk_days_left"] = json!(d);
        }
    }
    v
}

/// One committed head, as `rand_getHead` reports it. What a `newHeads` notification carries.
#[derive(Clone, Debug, Serialize)]
pub struct HeadSummary {
    pub height: u64,
    pub hash: String,
    pub view: u64,
}

/// One committed block, as the WebSocket's `receipts` and `transaction` topics read it: the
/// transaction hashes in block order, so a `transaction` subscriber hears its index, and the
/// block's call receipts, which a `receipts` subscriber is sent through [`receipt_json`] — the
/// same object `rand_getReceipt` answers with.
#[derive(Clone, Debug)]
pub struct CommitSummary {
    pub height: u64,
    pub hash: Hash,
    pub tx_hashes: Vec<Hash>,
    pub receipts: Vec<CallReceipt>,
}

/// The head as `rand_getHead` reports it — one function, so the RPC and the subscription can
/// never drift apart.
pub fn head_summary(storage: &Storage, status: &RwLock<NodeStatus>) -> crate::storage::Result<HeadSummary> {
    let head = storage.head()?;
    let view = status.read().unwrap_or_else(|e| e.into_inner()).view;
    Ok(HeadSummary { height: head.height, hash: head.hash.to_hex(), view })
}

/// The fewest pending heights `rand_getPerps` lists when more wait (`pending_heights_more`).
const MIN_PENDING_HEIGHTS_SHOWN: usize = 4096;

#[derive(Clone)]
pub struct RpcState {
    pub storage: Arc<Storage>,
    pub status: Arc<RwLock<NodeStatus>>,
    pub node: mpsc::Sender<NodeCommand>,
    pub chain_id: u64,
    /// The chain's five call limits and its envelope size, from its genesis ledger
    /// ([`ChainLimits::of`]): what
    /// `rand_getLimits` reports, what `rand_estimateFee` refuses a deploy estimate past (so it
    /// agrees with admission), and the block cap `rand_sendTransaction` pre-checks against.
    pub limits: ChainLimits,
    /// The largest request body the RPC accepts, computed at startup from `limits`
    /// ([`ChainLimits::rpc_max_body_bytes`]; [`RPC_MAX_BODY_BYTES`] on a default chain).
    pub max_body_bytes: usize,
    /// Needed by `rand_getWitness`, which rebuilds the tree to fold a path.
    pub executor: Arc<dyn ConfidentialExecutor>,
    /// Committed heads, one per block, fanned out to WebSocket subscribers. Bounded: a subscriber
    /// that falls more than [`HEAD_CHANNEL`] behind is closed, not buffered.
    pub heads: tokio::sync::broadcast::Sender<HeadSummary>,
    /// Committed blocks, one per head and sent right after it, for the `receipts` and
    /// `transaction` topics. [`HEAD_CHANNEL`] slots, closed-not-buffered like `heads`.
    pub commits: tokio::sync::broadcast::Sender<CommitSummary>,
    /// Transactions this node refused for a reason about their bytes — exactly the set
    /// `rand_getTransactionStatus` reports as `rejected` — with that reason, for the `transaction`
    /// topic. [`HEAD_CHANNEL`] slots.
    pub refusals: tokio::sync::broadcast::Sender<(Hash, String)>,
    /// Live WebSocket connections, against [`crate::ws::MAX_WS_CONNECTIONS`].
    pub ws_conns: Arc<std::sync::atomic::AtomicUsize>,
    /// Viewing keys imported for node-side scanning (`rand_importViewingKey`), in memory only:
    /// a restart clears them. Nothing else in the process reads it — the scan is lazy, driven by
    /// `rand_getViewingNotes` calls.
    pub viewing: Arc<RwLock<crate::viewing::Registry>>,
    /// Whether the viewing-key methods answer a caller that is not on loopback. False by default
    /// (`--rpc-viewing-open` turns it on): the facility exists for this node's own explorer, and
    /// nothing in the RPC authenticates anyone, so an open port otherwise lets a stranger fill all
    /// [`crate::viewing::MAX_VIEWING_KEYS`] slots and lock the operator out until a restart, or
    /// keep scans running against the node (audit v3, VK-3).
    pub viewing_open: bool,
    /// Per-client-address metering for this port (audit v3, RPC-2 / D13).
    pub limiter: Arc<RpcLimiter>,
    /// Whether this state serves the **public listener** (`--public-rpc`, audit v6 VK-2 / RPC-4)
    /// rather than the operator's. The public listener answers a fixed method set
    /// ([`PUBLIC_METHODS`]), takes no batch and no WebSocket, never counts a caller as loopback,
    /// and is metered as one client ([`PublicMeter`]) — because behind a reverse proxy or an SSH
    /// forward every caller *is* one address, and that address is loopback.
    pub public: bool,
    /// The public listener's one meter, shared by every state that serves it.
    pub public_meter: Arc<PublicMeter>,
    /// This node's blocking-read slots ([`ReadSlots`]), shared by both listeners.
    pub read_slots: Arc<ReadSlots>,
    /// A bearer token the viewing-key methods require when set (`--rpc-viewing-token-file`):
    /// with it, being on loopback is no longer enough — any process on the host can be on
    /// loopback — and a caller anywhere that presents it is served.
    pub viewing_token: Option<Arc<str>>,
    /// Issue #157: the node's admission byte budget, shared by both listeners and the verify
    /// queue. Every POST body is charged against it before it is read ([`charge_body`]).
    pub admission: crate::admission::AdmissionBudget,
    /// Whether `rand_getScanLeaves` is served (audit v12, RPC-201). `rand` v0.8.3+ never calls
    /// it; a wallet before v0.8.3 scanning with it tells the node which leaves it owns. On by
    /// default so those wallets keep working; `--disable-scan-leaves` turns it off, and the plan
    /// is to flip the default at the next minor (`docs/rpc.md`, `rand_getScanLeaves`).
    pub scan_leaves: bool,
    /// The perps engine-v2 fork this chain runs (`perps::ENGINE_V2_ACTIVATIONS` or the genesis
    /// section's), for `rand_getPerps.engine_v2`; `None` on every chain without one.
    pub perps_engine_v2: Option<randprotocol_core::ledger::perps::EngineV2Fork>,
    /// The second hardening fork's height on this chain (`staking::HARDENING2_ACTIVATIONS`;
    /// v0.8.11), `None` while unscheduled: what `rand_getBridgeState.pq_cosign_genesis_bound_from`
    /// serves, so a guardian knows from which height a mint's co-signature is over the
    /// genesis-bound message (monorepo #97).
    pub hardening2_from: Option<u64>,
}

impl RpcState {
    /// Whether the caller this task is serving is on loopback. An in-process caller — no address
    /// set — counts as loopback; a caller on the public listener never does, whatever its address.
    fn peer_is_loopback(&self) -> bool {
        caller().is_none_or(|c| !c.public && c.addr.ip().is_loopback())
    }

    /// This state, serving the public listener.
    pub fn for_public_listener(&self) -> RpcState {
        RpcState { public: true, ..self.clone() }
    }
}

/// The methods the public listener answers (audit v6, VK-2 / RPC-4) — what a wallet, an explorer
/// or a page needs, and nothing that hands this node a key, mints, or describes its peers. An
/// allow-list, so a method added to `dispatch` later is not public until it is named here.
///
/// Left out on purpose: `rand_importViewingKey`, `rand_getViewingNotes` and
/// `rand_removeViewingKey` (they hand a viewing key to a node the caller does not run, and fill
/// its 64 slots), `rand_mint` (the faucet) and `rand_getPeers`.
///
/// Until this list the only thing between the Internet and those five was another repository's
/// allow-list in front of the node: the node itself trusted loopback, and the public path —
/// Cloudflare, a web host, a proxy, an SSH forward — arrives on loopback.
pub const PUBLIC_METHODS: &[&str] = &[
    "rand_chainId", "rand_status", "rand_syncStatus", "rand_getVersion", "rand_getGenesisHash", "rand_getHealth",
    "rand_getLimits", "rand_getHead", "rand_getFinality", "rand_getProposer", "rand_getMempoolInfo", "rand_tokenInfo",
    "rand_getTreeInfo", "rand_getCommitments", "rand_getScanLeaves", "rand_getNullifiers", "rand_getCompactBlocks", "rand_getAnchor",
    "rand_getWitness", "rand_getWitnesses", "rand_estimateFee",
    "rand_checkTransaction", "rand_sendTransaction", "rand_getTransaction", "rand_getTransactionStatus", "rand_getRawTransaction",
    "rand_getReceipt", "rand_getReceipts", "rand_getCallEnvelope",
    "rand_getProgram", "rand_getProgramCode", "rand_getProgramPublic",
    "rand_getProgramCell", "rand_getProgramCells", "rand_getProgramVault",
    "rand_getBlockByHeight", "rand_getBlockByHash", "rand_getBlocks",
    "rand_getValidators", "rand_getAdmitted", "rand_getEpoch", "rand_getSupply", "rand_getEmission",
    "rand_getTokens", "rand_getToken", "rand_getTokenSupply",
    "rand_getBridgeState", "rand_getAssets", "rand_getBridgeBurn", "rand_bridgeAssetId",
    "rand_getAggregate", "rand_getAggregators", "rand_getUnsealed",
    "rand_getVesting", "rand_getVestingSchedule", "rand_getVestingSummary",
    "rand_getPerps", "rand_getPerpAccount", "rand_getPerpAccounts", "rand_getPerpInputs",
    "rand_getMultisig", "rand_getRandPrice", "rand_getBlockContext", "rand_getBeacon",
];

/// The public listener's burst and refill, for **every caller together**: there is one address
/// behind a proxy hop, so there is one bucket. Five times one operator-side client's allowance;
/// the per-visitor limits belong to the proxy that can see the visitors.
pub const PUBLIC_RPC_BURST: u32 = 600;
pub const PUBLIC_RPC_REFILL_PER_SEC: f64 = 150.0;

/// One token bucket for the whole public listener (audit v6, RPC-2). Nothing is exempt: the
/// loopback exemption of the operator's listener is exactly what made the public path unmetered.
pub struct PublicMeter {
    limiter: crate::admission::PeerLimiter,
    bucket: std::sync::Mutex<crate::admission::TokenBucket>,
}

impl Default for PublicMeter {
    fn default() -> PublicMeter {
        PublicMeter {
            limiter: crate::admission::PeerLimiter::new(PUBLIC_RPC_BURST, PUBLIC_RPC_REFILL_PER_SEC),
            bucket: std::sync::Mutex::new(crate::admission::TokenBucket::default()),
        }
    }
}

impl PublicMeter {
    pub fn allow_at(&self, now: Instant) -> bool {
        self.limiter.allow(&mut self.bucket.lock().unwrap_or_else(|e| e.into_inner()), now)
    }
}

#[derive(Deserialize)]
struct Request {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    method: String,
    #[serde(default)]
    params: Value,
    /// A request object's `id`. `None` is a *missing* `id` member — a JSON-RPC notification, which
    /// this node refuses (see `docs/rpc.md`); `Some(Value::Null)` is an explicit null id and is a
    /// normal request, as it has always been here.
    ///
    /// `Option<Value>` alone cannot say that: serde reads an explicit `null` as `None`, collapsing
    /// the two. `id_member` is only ever called for a member that is *present*, so it is what keeps
    /// `"id": null` a request; `default` covers the missing one.
    #[serde(default, deserialize_with = "id_member")]
    id: Option<Value>,
}

/// A present `id` member, null included. See [`Request::id`].
fn id_member<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(d).map(Some)
}

/// JSON-RPC `-32005`, "busy, retry" (issue #157): the code the sale proxy already used for "slow
/// down", which the wallet retries with back-off (`randprotocol_client::is_rate_limited`).
pub const BUSY_CODE: i64 = -32005;

#[derive(Debug)]
struct RpcError {
    code: i64,
    message: String,
    /// JSON-RPC `error.data`; today only the pruned error carries one (history pruning spec §4).
    data: Option<Value>,
}

impl RpcError {
    fn invalid_params(m: impl Into<String>) -> RpcError {
        RpcError { code: -32602, message: m.into(), data: None }
    }
    /// A request we could not read as a request at all — an oversized or malformed body.
    fn invalid_request(m: impl Into<String>) -> RpcError {
        RpcError { code: -32600, message: m.into(), data: None }
    }
    fn not_found(m: impl Into<String>) -> RpcError {
        RpcError { code: -32001, message: m.into(), data: None }
    }
    fn rejected(m: impl Into<String>) -> RpcError {
        RpcError { code: -32000, message: m.into(), data: None }
    }
    fn internal(m: impl std::fmt::Display) -> RpcError {
        RpcError { code: -32603, message: m.to_string(), data: None }
    }
    /// Code `-32005`: busy, retry (issue #157) — the admission byte budget cannot take this
    /// request now. Nothing was queued; the same request may succeed in a moment. `data` carries
    /// the numbers.
    fn busy(b: crate::admission::AdmissionBusy) -> RpcError {
        RpcError {
            code: BUSY_CODE,
            message: b.to_string(),
            data: Some(json!({ "wanted": b.wanted, "available": b.available, "limit": b.limit })),
        }
    }
    /// Code `-32010`: the height is below this node's retention floor (history pruning spec §4).
    fn pruned(h: u64, floor: u64) -> RpcError {
        RpcError {
            code: -32010,
            message: format!("pruned: height {h} is below this node's retention floor {floor}"),
            data: Some(json!({ "floor": floor })),
        }
    }
}

/// A chain's call limits (spec §3), read once off its genesis ledger. What `rand_getLimits`
/// returns, field for field, so wallets derive their caps instead of hard-coding them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ChainLimits {
    pub max_program_words: usize,
    pub max_proof_bytes: usize,
    pub max_block_bytes: usize,
    pub max_call_envelope_bytes: usize,
    pub max_program_public_words: usize,
    /// Spec 2026-09-26 §2.4: the exact note-envelope size the genesis sets, `null` where it
    /// keeps today's at-most rule.
    pub envelope_bytes: Option<usize>,
    /// Whether the genesis sets `hardening_v6` (the v0.6 switch). What a wallet reads to prove a
    /// call over its program's public input followed by `Transaction::call_binding` (INT-4, issue
    /// #55) instead of the public input alone: a chain with
    /// the flag refuses the old proof, a chain without it the new one.
    pub hardening_v6: bool,
    /// The genesis `hc_auth` (split authorisation), hex, `null` where the chain has none. What a
    /// wallet reads to build a v3 transaction — `nk` and a salt to the bundle guest, the spend
    /// key to its own auth proof — instead of a v1/v2 one.
    pub hc_auth: Option<String>,
    /// The genesis `hc_auth_multisig` (private multisig), hex, `null` where the chain has none.
    /// What a wallet reads to know whether this chain admits a multisig spend at all.
    pub hc_auth_multisig: Option<String>,
    /// Spec 2026-09-28 §8: this node's gas policy (Phase 0), or the chain's own `gas` section
    /// (Phase 1, §7.1) when its genesis carries one — a chain's section always wins, and
    /// [`ChainLimits::with_gas_policy`] never overrides it. `null` when neither applies. Node
    /// policy is not a chain limit (two nodes on one chain may answer differently), but a
    /// chain's own section is consensus state, the same on every node.
    ///
    /// Under a `gas` section these are the tip's *current* prices (§7.1), not necessarily this
    /// snapshot's genesis ones — `dispatch`'s `rand_getLimits` arm overrides them from the
    /// published [`NodeStatus::gas_prices`] when [`ChainLimits::adjust_bps`] says the chain runs
    /// the dynamic controller.
    ///
    /// The two prices are RAND amounts, so decimal strings like every other u64 amount on the
    /// wire (docs/rpc.md's conventions).
    #[serde(serialize_with = "opt_u64_as_decimal_string")]
    pub gas_price: Option<u64>,
    #[serde(serialize_with = "opt_u64_as_decimal_string")]
    pub byte_price: Option<u64>,
    /// `"header"` while a node policy prices `gas_max` of the proof header (Phase 0); `"circuit"`
    /// on a chain whose genesis carries a `gas` section (Phase 1); `null` with neither.
    pub gas_metering: Option<&'static str>,
    /// The bundle guest's flat declared gas (genesis `gas.bundle_gas_limit`), `null` without a
    /// section.
    pub bundle_gas_limit: Option<u64>,
    /// The dynamic controller's step size in basis points (genesis `gas.dynamic.adjust_bps`),
    /// `null` on a chain without `dynamic` — including one with a `gas` section whose prices
    /// never move.
    pub adjust_bps: Option<u32>,
    /// Audit v6, POOL-2: the ceilings the controller never lifts a price over (genesis
    /// `gas.dynamic.max_gas_price` / `max_byte_price`, decimal strings), `null` where the file
    /// sets none — chain 18 — or the chain has no `dynamic`.
    #[serde(serialize_with = "opt_u64_as_decimal_string")]
    pub max_gas_price: Option<u64>,
    #[serde(serialize_with = "opt_u64_as_decimal_string")]
    pub max_byte_price: Option<u64>,
    /// Which bytes move `byte_price` (genesis `gas.dynamic.byte_load`): `"paying"` when only a
    /// call's proof and input envelope do, `null` when every transaction's bytes do (chain 18)
    /// or the chain has no `dynamic`.
    pub byte_load: Option<&'static str>,
    /// Audit v6, STAKE-2: whether the genesis sets `staking.admission_by_vote`. What a wallet
    /// reads before it bonds a new validator key: on such a chain the registration is refused
    /// (`NotAdmitted`) until the validator set has voted the key in — `rand_getAdmitted` lists
    /// the keys that may register. `false` on every chain without the flag.
    pub admission_by_vote: bool,
    /// Audit v6, STAKE-2: the genesis `testnet` marker — `true` only where the file says so.
    pub testnet: bool,
    /// Audit v6, STAKE-1: the genesis `staking.slashing` section — what a leader equivocation
    /// costs (`equivocation_bps` of the stake, `jail_epochs` out of the set; 0 = for good) —
    /// `null` on a chain without it, where nothing is at stake.
    pub slashing: Option<randprotocol_core::ledger::SlashingConfig>,
    /// BIND-1 (audit v6): the genesis `binding_domain`, `0` or `1` — whether this chain's
    /// transaction bindings and signed action messages carry the genesis hash
    /// (`randprotocol_core::BindingDomain`). A node's unauthenticated word, like every field
    /// here: a wallet uses it only to refuse early, with a reason, a chain it could not transact
    /// on; which binding it proves is decided by the transaction's own chain id
    /// (`randprotocol_client::CHAIN_ID_BINDING_CHAIN_IDS`).
    pub binding_domain: u32,
    /// Issue #118: the genesis `proof_window_blocks` — how old, in blocks, a bundle's anchor and
    /// its `time` may be — `null` on a chain without it, where both windows are 256
    /// (`ledger::ANCHOR_WINDOW`, `ledger::TIME_WINDOW`). The wallet reads it for its own
    /// bookkeeping only (when a `--no-wait` spend can no longer commit).
    pub proof_window_blocks: Option<u64>,
    /// RPL-2: the genesis `program_state` section and the `Invoke` limits that come with it,
    /// `null` on a chain without the section (where every invoke is refused).
    pub program_state: Option<ProgramStateLimits>,
    /// Fee feedback (`docs/fees.md` §1.3): the genesis `fees` section's three rules, `null` on a
    /// chain without one — and on one whose section sets no flag `true`, which is the section's
    /// absence in every respect (it hashes as absent too). The three flags leave wallet fees
    /// alone (the floors are the same numbers, only where the base, or under `burn_floor` the
    /// whole floor, goes differs); `prove_base` raises every floor, and `rand_estimateFee` adds it.
    pub fee_rules: Option<FeeRules>,
    /// RPL-3: the genesis `perps` section's limits a prover and a wallet size by, `null` on a
    /// chain without the section (where every perp action is refused).
    pub perps: Option<PerpsLimits>,
    /// Multisig accounts: the genesis `multisig` section's `create_fee` and the two bounds a
    /// wallet sizes a create and a pay by, `null` on a chain without the section (where every
    /// multisig action is refused).
    pub multisig: Option<MultisigLimits>,
}

/// `rand_getLimits`' `fee_rules` object: every flag, each `true` only where the genesis says so.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FeeRules {
    pub burn_base: bool,
    pub subsidy_net_of_fees: bool,
    /// Issue #135: under `burn_base`, the bundle's whole settled floor burns, not its base alone.
    pub burn_floor: bool,
    /// The proposer/aggregator split of the base (`docs/compute-optimization.md` §6.2): the
    /// proposer's part in basis points, the rest bucketed as proving share; `null` when unset.
    pub proposer_share_bps: Option<u32>,
    /// The proving-share floor (§6.3), RAND units added to every bundle's floor — a decimal
    /// string like every amount, `null` when unset. `rand_estimateFee` already includes it.
    #[serde(serialize_with = "opt_u64_as_decimal_string")]
    pub prove_base: Option<u64>,
    /// The dollar-indexed sealing subsidy (`docs/fees.md` §1.3): its three numbers, `null` when
    /// unset. The live price it converts at is `rand_getRandPrice`.
    pub usd_subsidy: Option<UsdSubsidyRules>,
}

/// `fee_rules.usd_subsidy`: the dollar target of a sealed block and the RAND cap (decimal strings,
/// like every amount) and how many blocks a voted price stays usable. The genesis price is not
/// served here — `rand_getRandPrice` serves the live one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UsdSubsidyRules {
    #[serde(serialize_with = "u64_as_decimal_string")]
    pub usd_micros_per_sealed_block: u64,
    #[serde(serialize_with = "u64_as_decimal_string")]
    pub max_subsidy_per_block: u64,
    pub price_max_age_blocks: u64,
}

/// `rand_getLimits`' `perps` object: the collateral asset (0 is RAND), the highest proof tier
/// and the most blocks one state proof may cover, and the most withdrawals one proof pays; the
/// most perp inputs one block records and the smallest deposit (a decimal string, 0 no floor).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PerpsLimits {
    pub collateral_asset: u32,
    pub max_tier: u8,
    pub max_window_blocks: u64,
    pub max_payouts: usize,
    pub max_block_inputs: u32,
    #[serde(serialize_with = "u64_as_decimal_string")]
    pub min_deposit: u64,
}

/// `rand_getLimits`' `program_state` object: what a wallet needs to size and price an `Invoke`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProgramStateLimits {
    /// RAND units added to an invoke's fee floor per cell it creates (genesis). A decimal
    /// string, like every amount.
    #[serde(serialize_with = "u64_as_decimal_string")]
    pub cell_fee: u64,
    /// The most cells a transition may read, write, and the most notes it may pay out (pays and
    /// mints together). The segment rule is usually the tighter bound (`docs/rpc.md`).
    pub max_reads: usize,
    pub max_writes: usize,
    pub max_payouts: usize,
    /// Issue #168: genesis `program_state.reference_block_window` — how many closed blocks an
    /// `InvokeAt` may name (`rand_getBlockContext`). Absent on a chain without it, so chain
    /// 21's object is unchanged.
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub reference_block_window: u64,
    /// The randomness beacon: genesis `beacon.commit_delay_blocks` (`rand_getBeacon`). Absent on
    /// a chain without the `beacon` section, so chain 21's object is unchanged.
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub beacon_commit_delay_blocks: u64,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// `rand_getLimits`' `multisig` object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MultisigLimits {
    /// RAND units a `CreateMultisig` pays on top of the bundle base (its fee floor is
    /// `BUNDLE_BASE + create_fee`). A decimal string, like every amount.
    #[serde(serialize_with = "u64_as_decimal_string")]
    pub create_fee: u64,
    /// The most signers an account lists, and the most payouts one `MultisigPay` carries.
    pub max_signers: usize,
    pub max_payouts: usize,
    /// Genesis `multisig.max_accounts` (audit v10, MSA-4): the most accounts the register ever
    /// holds, a `CreateMultisig` past it refused. Absent on a chain without the field (unbounded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_accounts: Option<u64>,
}

impl ChainLimits {
    pub fn of(ledger: &randprotocol_core::Ledger) -> ChainLimits {
        let mut limits = ChainLimits {
            max_program_words: ledger.max_program_words(),
            max_proof_bytes: ledger.max_proof_bytes(),
            max_block_bytes: ledger.max_block_bytes(),
            max_call_envelope_bytes: ledger.max_call_envelope_bytes(),
            max_program_public_words: ledger.max_program_public_words(),
            envelope_bytes: ledger.envelope_bytes(),
            hardening_v6: ledger.hardening_v6(),
            hc_auth: ledger.hc_auth().map(|h| word8_to_hex(&h)),
            hc_auth_multisig: ledger.hc_auth_multisig().map(|h| word8_to_hex(&h)),
            gas_price: None,
            byte_price: None,
            gas_metering: None,
            bundle_gas_limit: None,
            adjust_bps: None,
            max_gas_price: None,
            max_byte_price: None,
            byte_load: None,
            admission_by_vote: ledger.staking().is_some_and(|s| s.admission_by_vote()),
            testnet: ledger.testnet(),
            slashing: ledger.staking().and_then(|s| s.slashing),
            binding_domain: ledger.binding_domain().version(),
            proof_window_blocks: ledger.proof_window_blocks(),
            program_state: ledger.program_state().map(|p| {
                use randprotocol_core::ledger::program_state::{MAX_PAYOUTS, MAX_READS, MAX_WRITES};
                ProgramStateLimits {
                    cell_fee: p.cell_fee,
                    max_reads: MAX_READS,
                    max_writes: MAX_WRITES,
                    max_payouts: MAX_PAYOUTS,
                    reference_block_window: ledger.reference_block_window(),
                    beacon_commit_delay_blocks: ledger.beacon().map_or(0, |b| b.commit_delay_blocks),
                }
            }),
            multisig: ledger.multisig().map(|m| {
                use randprotocol_core::ledger::multisig::{MAX_PAYOUTS, MAX_SIGNERS};
                MultisigLimits { create_fee: m.create_fee, max_signers: MAX_SIGNERS, max_payouts: MAX_PAYOUTS, max_accounts: m.max_accounts }
            }),
            fee_rules: Some(ledger.fees()).filter(|f| f.any()).map(|f| FeeRules {
                burn_base: f.burn_base(),
                subsidy_net_of_fees: f.subsidy_net_of_fees(),
                burn_floor: f.burn_floor(),
                proposer_share_bps: f.proposer_share_bps(),
                prove_base: f.prove_base,
                usd_subsidy: f.usd_subsidy().map(|u| UsdSubsidyRules {
                    usd_micros_per_sealed_block: u.usd_micros_per_sealed_block,
                    max_subsidy_per_block: u.max_subsidy_per_block,
                    price_max_age_blocks: u.price_max_age_blocks,
                }),
            }),
            perps: ledger.perps().map(|p| PerpsLimits {
                collateral_asset: p.config.collateral_asset,
                max_tier: p.config.max_tier,
                max_window_blocks: p.config.max_window_blocks,
                max_payouts: randprotocol_core::ledger::perps::MAX_PERP_PAYOUTS,
                max_block_inputs: p.config.max_block_inputs,
                min_deposit: p.config.min_deposit,
            }),
        };
        if let Some(g) = ledger.gas() {
            let prices = ledger.gas_prices();
            limits.gas_price = Some(prices.gas_price);
            limits.byte_price = Some(prices.byte_price);
            limits.gas_metering = Some("circuit");
            limits.bundle_gas_limit = Some(g.bundle_gas_limit);
            limits.adjust_bps = g.dynamic.as_ref().map(|d| d.adjust_bps);
            if let Some(d) = &g.dynamic {
                limits.max_gas_price = d.max_gas_price;
                limits.max_byte_price = d.max_byte_price;
                limits.byte_load = d.byte_load.map(|_| "paying");
            }
        }
        limits
    }

    /// The same limits announcing a node's `policy` (`None` clears them) — a no-op when the
    /// chain's own genesis already carries a `gas` section (`gas_metering == Some("circuit")`):
    /// that is consensus state, not a node's to override, and the caller (`node.rs`) is the one
    /// that warns about it.
    pub fn with_gas_policy(mut self, policy: Option<randprotocol_core::gas::GasPolicy>) -> ChainLimits {
        if self.gas_metering == Some("circuit") {
            return self;
        }
        self.gas_price = policy.map(|p| p.gas_price);
        self.byte_price = policy.map(|p| p.byte_price);
        self.gas_metering = policy.map(|_| "header");
        self
    }

    /// The request-body limit for this chain: [`RPC_MAX_BODY_BYTES`]'s formula over the chain's
    /// own proof and call-envelope caps (spec §8).
    pub const fn rpc_max_body_bytes(&self) -> usize {
        rpc_max_body_bytes(self.max_proof_bytes, self.max_call_envelope_bytes, self.hc_auth_multisig.is_some())
    }
}

/// The chain's current gas prices under a `gas` section (spec §7.1, §8): the tip's live prices
/// when `dynamic` is set (`NodeStatus::gas_prices`, published every commit by `publish_status`),
/// else the section's own fixed prices in `st.limits` — a non-`dynamic` section's prices never
/// move, so the startup snapshot is always current. Falls back to the snapshot too if `dynamic`
/// is set but the status has not published a price yet (a database this test harness builds by
/// hand, never a running node past its first loop pass).
///
/// Only meaningful on a chain with a `gas` section (`st.limits.gas_metering == Some("circuit")`);
/// every caller checks that first.
fn tip_gas_prices(st: &RpcState) -> (u64, u64) {
    if st.limits.adjust_bps.is_some() {
        if let Some(p) = st.status.read().unwrap_or_else(|e| e.into_inner()).gas_prices {
            return (p.gas_price, p.byte_price);
        }
    }
    (st.limits.gas_price.unwrap_or(0), st.limits.byte_price.unwrap_or(0))
}

/// The largest request body the RPC accepts on a chain whose proofs are capped at
/// `max_proof_bytes` and call-input envelopes at `max_call_envelope_bytes`, derived from the
/// largest transaction the chain can admit rather than guessed.
///
/// `rand_sendTransaction` carries `hex(bincode(tx))` inside a JSON envelope, so every byte of the
/// transaction costs two here. The terms, all per single transaction:
///
/// - `2 * max_proof_bytes` — a `Call` carries **two** proofs at the cap, the bundle's and the
///   call's own (since the hidden-asset bundle no other action carries more than one). Under split
///   authorisation (genesis `hc_auth`) it carries **three** — bundle, auth, call — and the genesis
///   block cap is sized for three (`gas::min_block_bytes`); this node-policy body cap still counts
///   two at the cap there, which covers every honest v3 `Call`, because the single-key auth proof
///   is one fixed, small shape (~1.36 MB at production FRI) and a real bundle proof sits far under
///   the cap. On a genesis with `hc_auth_multisig` (`three_proofs`) it counts **three** at the cap:
///   the multisig auth proof is ~3.6 MB, not the single-key guest's fixed ~1.36 MB. This
///   is the term the retired limit missed: it
///   allowed `2 * MAX_PROOF_BYTES + 256 KiB` *in total*, which is one hex-encoded proof, so a
///   constraint-set-5 `Call` — measured at 1 321 773 bytes for the fee bundle's proof plus ~1.2 MB
///   for the call's — was refused after about a hundred seconds of proving.
/// - `BUNDLE_SLOTS * MAX_ENVELOPE_BYTES` — the bundle's four output envelopes.
/// - `max_call_envelope_bytes` — the call's input envelope.
/// - `MAX_ATTESTATION_BYTES` — a `BridgeAttest`'s attestation.
/// - 64 KiB for the rest: public keys, signatures, hashes, nullifiers and bincode framing.
///
/// Then doubled for the hex encoding, plus 256 KiB for the JSON envelope and headers.
pub const fn rpc_max_body_bytes(max_proof_bytes: usize, max_call_envelope_bytes: usize, three_proofs: bool) -> usize {
    2 * ((2 + three_proofs as usize) * max_proof_bytes
        + randprotocol_core::notes::BUNDLE_SLOTS * randprotocol_core::notes::MAX_ENVELOPE_BYTES
        + max_call_envelope_bytes
        + randprotocol_core::gas::MAX_ATTESTATION_BYTES
        + 64 * 1024)
        + 256 * 1024
}

/// [`rpc_max_body_bytes`] on a default chain (no call-limit fields in its genesis). A running
/// node uses `RpcState::max_body_bytes`, computed from its own genesis.
pub const RPC_MAX_BODY_BYTES: usize = rpc_max_body_bytes(
    randprotocol_core::gas::MAX_PROOF_BYTES,
    randprotocol_core::types::actions::MAX_CALL_ENVELOPE_BYTES,
    false,
);

pub async fn serve(addr: SocketAddr, state: RpcState) -> anyhow::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let max_body_bytes = state.max_body_bytes;
    let app = match state.public {
        // Same port, two protocols: `POST /` is the JSON-RPC this file serves, `GET /` and
        // `GET /ws` are the WebSocket upgrade. A client that knows only the POST sees no change.
        false => Router::new().route("/", post(handle_http).get(crate::ws::upgrade)).route("/ws", axum::routing::get(crate::ws::upgrade)),
        // The public listener is the POST alone (audit v6): no WebSocket — an upgrade is
        // unmetered and holds one of 64 node-wide connections for as long as it likes.
        true => Router::new().route("/", post(handle_http)),
    };
    let app = app
        // `RpcState::max_body_bytes`, from the genesis limits — it bounds the POST. A WebSocket
        // upgrade is a GET with no body, so the layer costs it nothing; frames are bounded by
        // `ws::WS_MAX_FRAME_BYTES` instead.
        .layer(axum::extract::DefaultBodyLimit::max(max_body_bytes))
        // Issue #157: every POST body charged against the admission budget before it is read.
        .layer(axum::middleware::from_fn_with_state(state.clone(), charge_body))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let bound = listener.local_addr()?;
    let task = tokio::spawn(async move {
        // `into_make_service_with_connect_info` is what makes the caller's address available to
        // the handler, which the viewing-key methods' loopback rule needs (audit v3, VK-3).
        let app = app.into_make_service_with_connect_info::<SocketAddr>();
        if let Err(e) = axum::serve(listener, app).await {
            tracing::error!("rpc server exited: {e}");
        }
    });
    Ok((bound, task))
}

/// Issue #157: charge a POST's body against the admission budget before axum reads it, and hold
/// the charge until the response is built — for `rand_sendTransaction`, until the verdict, so a
/// burst of large submissions is bounded while it waits rather than buffered without limit. The
/// declared `Content-Length` (capped at the body limit, which refuses anything longer; the whole
/// limit for a body without one) is charged at [`crate::admission::body_charge`] — three times
/// over, the heap a body is measured to hold while it is handled (audit v12, OPS-602). A charge that does not fit is answered
/// at once with `-32005` and HTTP 503 + `Retry-After: 1`. A GET (the WebSocket upgrade) has no
/// body and is not charged.
async fn charge_body(
    State(st): State<RpcState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if req.method() != axum::http::Method::POST {
        return next.run(req).await;
    }
    let declared = req
        .headers()
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
        .map_or(st.max_body_bytes, |n| n.min(st.max_body_bytes));
    // Charged at what the body is held as, not its length once (OPS-602).
    match st.admission.try_charge(crate::admission::body_charge(declared)) {
        Ok(charge) => {
            let response = next.run(req).await;
            drop(charge);
            response
        }
        Err(busy) => {
            // The body is read and dropped a chunk at a time — never buffered — before the answer
            // goes out: a server that answers without reading leaves hyper to close the connection
            // under a client still writing, which then sees a reset instead of this `-32005`. At
            // most the body limit is drained; past it the connection closes as it would at the
            // limit anyway.
            use futures::StreamExt;
            let mut body = req.into_body().into_data_stream();
            let mut drained = 0usize;
            while drained <= st.max_body_bytes {
                match body.next().await {
                    Some(Ok(chunk)) => drained += chunk.len(),
                    _ => break,
                }
            }
            (
                StatusCode::SERVICE_UNAVAILABLE,
                [(axum::http::header::RETRY_AFTER, "1")],
                Json(error_value(Value::Null, RpcError::busy(busy))),
            )
                .into_response()
        }
    }
}

/// One error response object. Built from an `RpcError` so every `-32600` in this file comes from
/// `RpcError::invalid_request` — including the oversized-body one `rejection_error` already makes.
/// The most requests one client address may make in a burst, and the rate it refills at
/// (audit v3, RPC-2 / decision D13). Sized for a busy wallet or explorer — a scan pages
/// `rand_getCommitments` as fast as it can — while still bounding what one address can queue in
/// front of the node's other work. The expensive reads have their own bound on top: witness tree
/// rebuilds are capped process-wide by [`MAX_CONCURRENT_WITNESS_BUILDS`].
pub const RPC_BURST: u32 = 120;
pub const RPC_REFILL_PER_SEC: f64 = 30.0;

/// The most client addresses metered at once. Past this the table keeps the addresses seen most
/// recently: a limiter that grows without bound is itself the amplifier it exists to stop.
pub const MAX_RPC_CLIENTS: usize = 4096;

/// How long an untouched client's bucket is kept. A bucket refills on elapsed time, so an entry
/// dropped after this is indistinguishable from a full one.
const RPC_CLIENT_IDLE: Duration = Duration::from_secs(120);

/// Per-client-address metering for the JSON-RPC port, the audit's D13 answer to RPC-2.
///
/// A batch spends one token per request object it carries: a batch is a request amplifier, and
/// `MAX_BATCH` bounds one batch, not the rate. Loopback is exempt — the node's own explorer and
/// operator tooling share the host, and the facility is not an authentication boundary.
pub struct RpcLimiter {
    limiter: crate::admission::PeerLimiter,
    clients: std::sync::Mutex<HashMap<std::net::IpAddr, (crate::admission::TokenBucket, Instant)>>,
}

impl Default for RpcLimiter {
    fn default() -> RpcLimiter {
        RpcLimiter {
            limiter: crate::admission::PeerLimiter::new(RPC_BURST, RPC_REFILL_PER_SEC),
            clients: std::sync::Mutex::new(HashMap::new()),
        }
    }
}

impl RpcLimiter {
    /// Spend `cost` tokens for `ip`. `false` means this client is over its allowance right now.
    pub fn allow_at(&self, ip: std::net::IpAddr, cost: usize, now: Instant) -> bool {
        if ip.is_loopback() {
            return true;
        }
        let mut clients = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        if clients.len() >= MAX_RPC_CLIENTS && !clients.contains_key(&ip) {
            clients.retain(|_, (_, seen)| now.saturating_duration_since(*seen) < RPC_CLIENT_IDLE);
            // Still full of live clients: this one is not metered rather than evicting someone
            // else's allowance, which is the safer direction — the witness cap and the body limit
            // still apply, and a table this size is already an operational problem to report.
            if clients.len() >= MAX_RPC_CLIENTS {
                tracing::warn!(clients = clients.len(), "rpc client table full; {ip} is not metered");
                return true;
            }
        }
        let entry = clients.entry(ip).or_insert_with(|| (crate::admission::TokenBucket::default(), now));
        entry.1 = now;
        // One token per request object: a batch of twenty costs twenty.
        (0..cost.max(1)).all(|_| self.limiter.allow(&mut entry.0, now))
    }

    /// [`allow_at`](Self::allow_at) at this instant.
    pub fn allow(&self, ip: std::net::IpAddr, cost: usize) -> bool {
        self.allow_at(ip, cost, Instant::now())
    }
}

/// Who a request came from, as the arms that care can read it.
#[derive(Clone, Copy, Debug)]
struct Caller {
    addr: SocketAddr,
    /// It arrived on the public listener.
    public: bool,
    /// It presented the node's viewing token (`Authorization: Bearer …`).
    viewing_token: bool,
    /// The request carried a header a proxy adds when it relays someone else's request
    /// ([`RELAY_HEADERS`]): the address above is then the proxy's, not the asker's.
    relayed: bool,
}

/// The headers a reverse proxy, a CDN or a tunnel daemon adds to a request it relays. A request
/// carrying one did not start at the address it arrived from, so the arms that answer the node's
/// own host only ([`require_direct_loopback`]) refuse it even from loopback. A direct client —
/// `rand`, `curl`, the deploy scripts, through an SSH forward or not — sends none of them.
pub const RELAY_HEADERS: &[&str] =
    &["forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-real-ip", "via", "cf-connecting-ip", "true-client-ip"];

tokio::task_local! {
    /// The caller whose request this task is serving. Set by the HTTP handler and by the
    /// WebSocket upgrade; unset means an in-process caller (the tests, and anything this binary
    /// dispatches to itself), which counts as a loopback caller on the operator's listener.
    static CALLER: Caller;
}

fn caller() -> Option<Caller> {
    CALLER.try_with(|c| *c).ok()
}

/// Run `f` as the request from `peer` on the operator's listener, so
/// [`RpcState::peer_is_loopback`] can see who is asking without threading an address through
/// every arm of `dispatch`.
pub async fn with_peer<F: std::future::Future>(peer: SocketAddr, f: F) -> F::Output {
    CALLER.scope(Caller { addr: peer, public: false, viewing_token: false, relayed: false }, f).await
}

/// The faucet's gate (monorepo #100, item 4). `rand_mint` signs with this node's validator key,
/// so it answers the node's own host and nobody else, and the handler holds that rule itself
/// rather than leaving it to which port a caller reached:
///
/// - never on the public listener (the allow-list already refuses it there; said again here so
///   the rule does not rest on the list);
/// - only a caller on loopback — the operator's listener bound to another interface, or a
///   container's port mapping, does not open the faucet;
/// - not a request a proxy relayed ([`RELAY_HEADERS`]): a proxy pointed at the operator's
///   listener by mistake arrives on loopback, and its callers are not this host.
///
/// An in-process caller is the node itself. An operator on another machine mints through an SSH
/// forward to the node's loopback port, which is a direct loopback caller.
fn require_direct_loopback(st: &RpcState, method: &str) -> Result<(), RpcError> {
    let who = caller();
    if st.public || who.is_some_and(|c| c.public) {
        return Err(RpcError::rejected(format!("{method} is not served on this node's public listener")));
    }
    match who {
        None => Ok(()),
        Some(c) if !c.addr.ip().to_canonical().is_loopback() => Err(RpcError::rejected(format!(
            "{method} answers direct loopback callers only on this node: ask from the node's own host (an SSH forward to its loopback port counts)"
        ))),
        Some(c) if c.relayed => Err(RpcError::rejected(format!(
            "{method} answers direct loopback callers only on this node: this request was relayed by a proxy (it carries a forwarding header)"
        ))),
        Some(_) => Ok(()),
    }
}

/// The viewing-key methods' gate (audit v3, VK-3 — decision D5: the facility is for this node's
/// own explorer; audit v6, VK-2):
///
/// - never on the public listener, whatever else is configured;
/// - with a viewing token configured, only for a caller that presented it — loopback alone is no
///   longer enough, because every process on the host is on loopback;
/// - otherwise loopback callers only, unless the operator opened them (`--rpc-viewing-open`).
fn require_loopback(st: &RpcState, method: &str) -> Result<(), RpcError> {
    let who = caller();
    if st.public || who.is_some_and(|c| c.public) {
        return Err(RpcError::rejected(format!("{method} is not served on this node's public listener")));
    }
    if st.viewing_token.is_some() {
        return match who {
            // An in-process caller is the node itself.
            None => Ok(()),
            Some(c) if c.viewing_token => Ok(()),
            Some(_) => Err(RpcError::rejected(format!("{method} needs this node's viewing token (Authorization: Bearer …)"))),
        };
    }
    if st.viewing_open || st.peer_is_loopback() {
        return Ok(());
    }
    Err(RpcError::rejected(format!(
        "{method} answers loopback callers only on this node; start it with --rpc-viewing-open to change that"
    )))
}

fn error_value(id: Value, e: RpcError) -> Value {
    let mut err = json!({ "code": e.code, "message": e.message });
    if let Some(d) = &e.data {
        err["data"] = d.clone();
    }
    json!({ "jsonrpc": "2.0", "id": id, "error": err })
}

/// One request object in, one response object out. Every failure mode — an object that does not
/// deserialize, a notification, an unknown method — is a response, so a batch's replies always
/// line up one-for-one with its requests.
async fn dispatch_one(st: &RpcState, v: Value) -> Value {
    // Echo whatever id the object carried even if nothing else about it parses.
    let raw_id = v.get("id").cloned();
    let req: Request = match serde_json::from_value(v) {
        Ok(r) => r,
        Err(e) => {
            return error_value(
                raw_id.unwrap_or(Value::Null),
                RpcError::invalid_request(format!("invalid request: {e}")),
            )
        }
    };
    let Some(id) = req.id.clone() else {
        return error_value(
            Value::Null,
            RpcError::invalid_request("this node does not accept notifications; every request must carry an id"),
        );
    };
    // The public listener's fixed method set (audit v6, VK-2 / RPC-4), before anything is parsed
    // for a method it does not serve.
    if st.public && !PUBLIC_METHODS.contains(&req.method.as_str()) {
        return error_value(id, RpcError::rejected(format!("{} is not served on this node's public listener", req.method)));
    }
    let mut req = req;
    let out = match dispatch(st, &req).await {
        Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        Err(e) => error_value(id, e),
    };
    // A viewing method's params are a viewing key in hex (audit v6, VK-1): wipe the request's
    // copy before it is freed. (The HTTP body's bytes were the transport's and are gone already.)
    if matches!(req.method.as_str(), "rand_importViewingKey" | "rand_getViewingNotes" | "rand_removeViewingKey") {
        wipe_strings(&mut req.params);
    }
    out
}

/// The headers of `from..=to`, bounded in bytes as well as in count (audit v6, RPC-3): a header
/// costs a read of its whole block. The page ends after the block that crosses `max_read_bytes`,
/// so it always carries at least one header and a caller's walk always advances.
///
/// It is bounded in what it answers too (audit v7, RPC-5): it ends before the header whose
/// serialised JSON would take the reply past `max_reply_bytes` — again never before the first.
fn block_headers_page(
    storage: &Storage,
    from: u64,
    to: u64,
    max_read_bytes: usize,
    max_reply_bytes: usize,
) -> crate::storage::Result<Vec<Value>> {
    let mut out = Vec::new();
    let mut read = 0usize;
    // `[` and `]`, then each header and the comma before every one but the first.
    let mut reply = 2usize;
    let fees = storage.bridge_fees()?;
    for h in from..=to {
        if let Some(b) = storage.block_by_height(h)? {
            read = read.saturating_add(b.transactions.iter().map(|t| t.encoded_len()).sum::<usize>());
            let sealed = storage.block_sealed(&b.hash())?;
            let header = header_json(&b, sealed, fees.as_ref());
            let size = json_len(&header) + usize::from(!out.is_empty());
            if !out.is_empty() && reply.saturating_add(size) > max_reply_bytes {
                break;
            }
            reply = reply.saturating_add(size);
            out.push(header);
            if read > max_read_bytes {
                break;
            }
        }
    }
    Ok(out)
}

/// The length of `v` serialised as compact JSON (what the reply carries), counted without
/// building the string.
fn json_len(v: &Value) -> usize {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut c = Count(0);
    // Writing a `Value` to an infallible writer cannot fail.
    let _ = serde_json::to_writer(&mut c, v);
    c.0
}

/// Overwrite every string inside `v` with zeros, in place.
fn wipe_strings(v: &mut Value) {
    use zeroize::Zeroize;
    match v {
        Value::String(s) => s.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(wipe_strings),
        Value::Object(map) => map.values_mut().for_each(wipe_strings),
        _ => {}
    }
}

/// The HTTP entry: [`handle`], with whether the request carried this node's viewing token.
async fn handle_http(
    State(st): State<RpcState>,
    peer: axum::extract::ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    req: Result<Json<Value>, axum::extract::rejection::JsonRejection>,
) -> (StatusCode, Json<Value>) {
    let presented = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    let authorized = match (&st.viewing_token, presented) {
        (Some(want), Some(got)) => constant_time_eq(want.as_bytes(), got.as_bytes()),
        _ => false,
    };
    let relayed = RELAY_HEADERS.iter().any(|h| headers.contains_key(*h));
    handle_as(st, peer.0, authorized, relayed, req).await
}

/// Byte equality that does not stop at the first difference: the viewing token is a secret
/// compared against caller-chosen bytes.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
async fn handle(
    State(st): State<RpcState>,
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<SocketAddr>,
    req: Result<Json<Value>, axum::extract::rejection::JsonRejection>,
) -> (StatusCode, Json<Value>) {
    handle_as(st, peer, false, false, req).await
}

async fn handle_as(
    st: RpcState,
    peer: SocketAddr,
    viewing_token: bool,
    relayed: bool,
    // `Result<Json<_>, _>` rather than `Json<_>`: a body axum refuses — over the limit, or not
    // JSON at all — otherwise comes back as a *plain-text* 413 or 400, which no JSON-RPC client can
    // read. `rand send` reported a body over the limit as
    // "expected value at line 1 column 1" after a hundred seconds of proving, naming neither the
    // size nor the limit.
    //
    // `Value` rather than `Request` because the body may also be an *array* of request objects, and
    // because a single object that does not deserialize should answer with the id it carried rather
    // than with axum's rejection.
    req: Result<Json<Value>, axum::extract::rejection::JsonRejection>,
) -> (StatusCode, Json<Value>) {
    let body = match req {
        Ok(Json(body)) => body,
        Err(rejection) => {
            // The HTTP status stays what axum decided (413 for an oversized body); only the body
            // becomes something a client can parse. The id is `null`: we never saw the request.
            return (rejection.status(), Json(error_value(Value::Null, rejection_error(&rejection, st.max_body_bytes))));
        }
    };
    // Metered per client address, one token per request object (audit v3, RPC-2 / D13). The
    // refusal is a 429 whose body is a JSON-RPC error, so a client that speaks only JSON-RPC can
    // read it; loopback is exempt, so the node's own explorer and tooling are unaffected.
    let cost = match &body {
        Value::Array(items) => items.len(),
        _ => 1,
    };
    if st.public {
        // No batch on the public listener (audit v6): a batch is a request amplifier, and the
        // proxies in front of this port refuse them too.
        if body.is_array() {
            return (
                StatusCode::OK,
                Json(error_value(Value::Null, RpcError::invalid_request("batch requests are not accepted on this node's public listener"))),
            );
        }
        // One bucket for the whole listener, loopback included.
        if !st.public_meter.allow_at(Instant::now()) {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(error_value(
                    Value::Null,
                    RpcError::rejected(format!(
                        "rate limited: this node's public listener serves {PUBLIC_RPC_BURST} requests in a burst and {PUBLIC_RPC_REFILL_PER_SEC} a second, all callers together"
                    )),
                )),
            );
        }
    } else if !st.limiter.allow(peer.ip(), cost) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(error_value(
                Value::Null,
                RpcError::rejected(format!(
                    "rate limited: this node serves {RPC_BURST} requests in a burst and {RPC_REFILL_PER_SEC} a second per client"
                )),
            )),
        );
    }
    // Everything past here parsed, so the HTTP status is 200 and the errors are in the body.
    // Served inside `with_peer`, so the arms that care who is asking — the viewing-key methods —
    // can tell a loopback caller from a stranger (audit v3, VK-3).
    let who = Caller { addr: peer, public: st.public, viewing_token, relayed };
    let out = CALLER.scope(who, async move {
    match body {
        Value::Array(items) if items.is_empty() => {
            error_value(Value::Null, RpcError::invalid_request("invalid request: empty batch"))
        }
        Value::Array(items) if items.len() > MAX_BATCH => error_value(
            Value::Null,
            RpcError::invalid_request(format!("batch of {} requests exceeds the limit of {MAX_BATCH}", items.len())),
        ),
        // Sequential on purpose: a batch must not multiply this node's concurrency, and the
        // expensive reads inside already hand themselves to the blocking pool one at a time.
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for it in items {
                out.push(dispatch_one(&st, it).await);
            }
            Value::Array(out)
        }
        obj @ Value::Object(_) => dispatch_one(&st, obj).await,
        _ => error_value(Value::Null, RpcError::invalid_request("invalid request: expected an object or an array")),
    }
    })
    .await;
    (StatusCode::OK, Json(out))
}

/// Turn a body axum would not give us into a JSON-RPC error, naming the limit when that is why.
fn rejection_error(rejection: &axum::extract::rejection::JsonRejection, max_body_bytes: usize) -> RpcError {
    if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
        return RpcError::invalid_request(format!(
            "request body is larger than the {max_body_bytes}-byte limit; \
             a transaction is sent as hex, so it may be at most half of that"
        ));
    }
    RpcError::invalid_request(rejection.body_text())
}

/// The store's retention floor, for the pruned answer (history pruning spec §4).
fn floor_of(st: &RpcState) -> Result<u64, RpcError> {
    st.storage.prune_floor().map_err(RpcError::internal)
}

/// `Err(pruned)` when `h` is below the floor and not genesis.
fn refuse_pruned(st: &RpcState, h: u64) -> Result<(), RpcError> {
    let floor = floor_of(st)?;
    if h != 0 && h < floor {
        return Err(RpcError::pruned(h, floor));
    }
    Ok(())
}

/// Run a storage read that is not O(1) on the blocking pool, so it cannot stall the tokio
/// workers the node loop shares, under one of [`MAX_CONCURRENT_RPC_BLOCKING`] slots (refused
/// busy after [`BLOCKING_SLOT_WAIT`]) so RPC can never own that pool. The closure takes owned handles (`Arc` clones) because it
/// outlives this call's borrow of the state.
async fn blocking<T, F>(st: &RpcState, f: F) -> Result<T, RpcError>
where
    T: Send + 'static,
    F: FnOnce() -> crate::storage::Result<T> + Send + 'static,
{
    run_blocking(st, f).await?.map_err(RpcError::internal)
}

/// The viewing-key surface's own failure set. Storage errors ride the same channel so the arms
/// can use `?` for both.
enum ViewingError {
    Full,
    NotImported,
    Storage(crate::storage::StorageError),
}

impl From<crate::storage::StorageError> for ViewingError {
    fn from(e: crate::storage::StorageError) -> ViewingError {
        ViewingError::Storage(e)
    }
}

impl From<crate::viewing::RegistryFull> for ViewingError {
    fn from(_: crate::viewing::RegistryFull) -> ViewingError {
        ViewingError::Full
    }
}

/// `blocking` for the viewing-key arms: same spawn-blocking discipline (a scan trial-decrypts up
/// to `viewing::MAX_SCAN_ROWS` envelopes per call), a different error channel — the import cap
/// is a refusal and an unimported key is not-found, and neither is an internal error.
async fn blocking_viewing<T, F>(st: &RpcState, f: F) -> Result<T, RpcError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, ViewingError> + Send + 'static,
{
    match run_blocking(st, f).await? {
        Ok(t) => Ok(t),
        Err(ViewingError::Full) => Err(RpcError::rejected(crate::viewing::RegistryFull.to_string())),
        Err(ViewingError::NotImported) => Err(RpcError::not_found("that viewing key is not imported on this node")),
        Err(ViewingError::Storage(e)) => Err(RpcError::internal(e)),
    }
}

fn param<T: serde::de::DeserializeOwned>(params: &Value, idx: usize, name: &str) -> Result<T, RpcError> {
    let v = params.get(idx).ok_or_else(|| RpcError::invalid_params(format!("missing param {name}")))?;
    serde_json::from_value(v.clone()).map_err(|e| RpcError::invalid_params(format!("bad param {name}: {e}")))
}

fn parse_hash(params: &Value, idx: usize) -> Result<Hash, RpcError> {
    let s: String = param(params, idx, "hash")?;
    Hash::from_hex(&s).map_err(|e| RpcError::invalid_params(format!("hash: {e}")))
}

/// A `rand1…` shielded address.
///
/// The length is checked *before* parsing: `ShieldedAddress::parse` base58-decodes the whole
/// string before it ever looks at the decoded length, and base58 decoding is quadratic in the
/// input. This runs on a tokio worker shared with the node loop, so an unbounded parameter would
/// let one request stall consensus. A real address is `rand1` plus ~1663 base58 characters
/// (32-byte `pk` + a 1184-byte ML-KEM-768 encapsulation key), and 2 236 for the largest KEM
/// scheme's (issue #217), so 2 400 is enough. Every KEM scheme's address parses
/// (`ShieldedAddress::parse_any`); whether the chain admits it yet is the ledger's rule.
fn parse_shielded(params: &Value, idx: usize) -> Result<ShieldedAddress, RpcError> {
    let s: String = param(params, idx, "address")?;
    if s.len() > MAX_ADDRESS_CHARS {
        return Err(RpcError::invalid_params(format!(
            "address is {} characters, at most {MAX_ADDRESS_CHARS} allowed",
            s.len()
        )));
    }
    ShieldedAddress::parse_any(&s).map_err(|e| RpcError::invalid_params(format!("address: {e}")))
}

/// #152: a hex body, with or without `0x` — `rand_sendTransaction`'s transaction, 5.8 MB of hex for a
/// bundle transaction — decoded by `faster-hex` (SIMD-checked, table-decoded) instead of `hex`,
/// which took 18 ms of a 92 ms admission. The same verdicts as `hex::decode`: either case, and
/// `None` for an odd length or any non-hex character.
pub fn decode_hex_body(s: &str) -> Option<Vec<u8>> {
    let src = s.strip_prefix("0x").unwrap_or(s).as_bytes();
    if !src.len().is_multiple_of(2) {
        return None;
    }
    let mut out = vec![0u8; src.len() / 2];
    faster_hex::hex_decode(src, &mut out).ok()?;
    Some(out)
}

/// A 32-byte value as hex, with or without `0x`: a bridge token address or emitter.
fn parse_bytes32(params: &Value, idx: usize, name: &str) -> Result<[u8; 32], RpcError> {
    let s: String = param(params, idx, name)?;
    let bytes = hex::decode(s.strip_prefix("0x").unwrap_or(&s))
        .map_err(|_| RpcError::invalid_params(format!("{name} must be hex")))?;
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| RpcError::invalid_params(format!("{name} must be 32 bytes, got {}", v.len())))
}

/// A viewing key's `nk` from `params[idx]` — 64 hex characters, with or without `0x` — with the hex
/// string and the parsed words each wiped when dropped (issue #65): the three viewing-key methods
/// then leave no copy of the key behind on their own account. What remains outside this function
/// is the request's own `serde_json::Value` (the hex text, freed with the request, not wiped), the
/// by-value copy handed to `Registry::import` (moved into the zeroised `Import`), and whatever
/// copies the vendored `ViewingKey` (a `Copy` type) makes while it trial-decrypts.
fn parse_viewing_key(params: &Value, idx: usize) -> Result<zeroize::Zeroizing<randprotocol_core::Word8>, RpcError> {
    // Read in place (audit v6, VK-1): `param` would clone the JSON value — a second copy of the
    // key in hex, freed unwiped. The request's own copy is wiped by `dispatch_one`.
    let s = params
        .get(idx)
        .ok_or_else(|| RpcError::invalid_params("missing param viewing_key"))?
        .as_str()
        .ok_or_else(|| RpcError::invalid_params("bad param viewing_key: expected a string"))?;
    randprotocol_core::notes::word8_from_hex(s.strip_prefix("0x").unwrap_or(s))
        .map(zeroize::Zeroizing::new)
        .ok_or_else(|| RpcError::invalid_params("viewing_key must be 64 hex characters"))
}

/// A note as the viewing-key methods report it. The amount is a **string**, like every amount
/// this RPC serves as chain state (`getValidators`, `getSupply`): a note's amount is a u64 a
/// JSON number cannot hold past 2^53, and these rows exist to be summed.
///
/// `memo` is the sender's note (spec 2026-09-26 §2.4): `null` on the legacy envelope shape and
/// whenever no memo was written, a string otherwise — never anything the disclosure did not
/// itself authenticate (it is read off the same opening that produced `n`, never re-derived).
fn note_json(n: &randprotocol_zkvm::notes::Note, memo: Option<&str>) -> Value {
    json!({
        "pk": word8_to_hex(&n.pk),
        "from": word8_to_hex(&n.from),
        "amount": n.amount.to_string(),
        "asset": n.asset,
        "time": n.time,
        "memo": memo,
    })
}

/// A page size, clamped to `MAX_PAGE`. A missing or null `limit` asks for the maximum.
fn parse_limit(params: &Value, idx: usize) -> Result<usize, RpcError> {
    match params.get(idx) {
        None | Some(Value::Null) => Ok(MAX_PAGE),
        Some(_) => {
            let n: u64 = param(params, idx, "limit")?;
            Ok((n as usize).min(MAX_PAGE))
        }
    }
}

/// RPC-201: `rand_getScanLeaves` calls this process has served (not the refused ones). Logged at
/// powers of two, so an operator can tell from the journal whether any wallet before v0.8.3
/// still scans through the node before turning the method off.
pub(crate) static SCAN_LEAVES_SERVED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// An envelope's scan head as `rand_getScanLeaves` serves it: `kem_ct ‖ to_receiver ‖ to_sender`,
/// standard base64 with padding. Whatever lengths the parts have — a wallet reads a head of any
/// other length than 1 208 bytes in full rather than guessing at its split.
fn scan_head_b64(e: &Envelope) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode([&e.kem_ct[..], &e.to_receiver, &e.to_sender].concat())
}

fn envelope_json(e: &Envelope) -> Value {
    json!({
        "kem_ct": hex::encode(&e.kem_ct),
        "to_receiver": hex::encode(&e.to_receiver),
        "to_sender": hex::encode(&e.to_sender),
        "body": hex::encode(&e.body),
    })
}

/// What a `BridgeAttest` deposits, as far as it is public: the note's asset index and the
/// amount. `None` for a rotation, for an attestation this node cannot decode, and for a token
/// this chain has not listed — the last of which only a transaction that is not committed yet
/// can be.
fn attest_deposit(attestation: &[u8], tokens: Option<&TokenRegistry>) -> Option<(u32, u64)> {
    let (chain, token, amount) = randprotocol_core::ledger::bridge_notes::attested_transfer(attestation)?;
    Some((tokens?.bridged(chain, &token)?.index, amount))
}

/// One *backing* as the asset registry serves it: the note's `asset` word, the wire identity
/// guardians sign about (this coin's chain and token address), that coin's own **source**
/// decimals, and how much of it its source contract is holding for this chain.
///
/// The row shape is the one `rand_getAssets` has always had, plus `locked` and `decimals`.
/// `asset_id` stays the **per-backing** id `rand_bridgeAssetId` computes — one row, one coin, one
/// id — even though a bridged token's own registry id is now over its registration fields: a
/// relayer matches a row by the id it derives from the two wire fields, and that is the id that
/// answers.
///
/// `decimals` is the source token's, never the bridged token's eight: it is what a burn's release
/// unit (`10^(8-decimals)`) is derived from, and the wallet's pre-check reads it here so it can
/// refuse an unreleasable amount before buying two bundle proofs (bridge-06/audit O-5).
///
/// Bridge hardening B1 adds the daily cap: `mint_cap_per_day` (the registry's, which binds every
/// backing alike), and this coin's `minted_today` on `day`, the UTC day of the head block's
/// timestamp — `Backing::minted_on(day)`, the figure the cap is checked against, never the raw
/// counter: a counter left from an earlier day reads zero, as the ledger reads it, rather than as
/// a stale figure a relayer would take for today's headroom. `mint_day` is the day that figure is
/// for (the counter's own day never runs ahead of the head's: block timestamps are monotonic).
///
/// `locked`, `mint_cap_per_day` and `minted_today` are decimal **strings** since chain 14 — the
/// one rule this RPC now follows everywhere (node I3): every u64 *amount* is a string, while
/// indices, heights, nonces, counts, lengths, decimals and days stay numbers. A 9-decimal token
/// with a 10 M supply is 1e16, past `Number.MAX_SAFE_INTEGER`, and zUSD passes it at ~90 M
/// locked; a JS client reading these as numbers got a silently wrong integer. `mint_day`,
/// `decimals`, `chain` and `index` are not amounts and stay numbers.
fn asset_json(index: u32, b: &Backing, mint: &MintClock) -> Value {
    let f = mint.backing(index, b);
    json!({
        "index": index,
        "chain": b.chain,
        "token": hex::encode(b.token),
        "asset_id": randprotocol_core::bridge::asset_id(b.chain, &b.token).to_hex(),
        "decimals": b.decimals,
        "locked": b.locked.to_string(),
        "mint_cap_per_day": mint.tokens.mint_cap_per_day().to_string(),
        "minted_today": f.minted.to_string(),
        "mint_day": f.mint_day,
        "minted_in_window": f.in_window.map(|m| m.to_string()),
        "mint_window_secs": mint.window_secs(),
        "mint_headroom": f.headroom.to_string(),
    })
}

/// The mint-cap figures of one backing at the committed head, as the ledger's `check_lock` would
/// read them for the next deposit (audit v6, BRG-19).
struct BackingMintFigures {
    /// What the per-backing cap is checked against: under bridge rules v2 the backing's rolling
    /// window at the head's block time, else the UTC-day counter (`Backing::minted_on`, never the
    /// raw counter — one left from an earlier day reads zero). Served as `minted_today`, the
    /// name the field has always had, because it is the figure readers took it for.
    minted: u64,
    /// The UTC day the head's block time falls in (the counter's own day never runs ahead of it).
    mint_day: u32,
    /// The rolling-window figure under rules v2, `None` on a day-counter chain.
    in_window: Option<u64>,
    /// The largest deposit to this backing the caps would admit now: the per-backing cap less
    /// `minted`, and under rules v2 no more than what the registry-wide window has left.
    headroom: u64,
}

/// The head's block time and the registry, which together are every mint-cap figure the RPC
/// serves. One place, so `rand_getAssets`, `rand_getBridgeState` and the token reads cannot
/// disagree about the day boundary or the window.
///
/// Before audit v6 (BRG-19) the rows carried the UTC-day counter on every chain. Under bridge
/// rules v2 (chains 15–18) the ledger never reads it: a deposit is judged against a rolling
/// window per backing and one for all backings together, so across midnight the RPC showed a
/// full cap of headroom the ledger did not grant, and a lock made on that word could not mint.
struct MintClock<'a> {
    tokens: &'a TokenRegistry,
    /// Unix seconds of the committed head's block.
    now: u64,
}

impl MintClock<'_> {
    fn day(&self) -> u32 {
        randprotocol_core::bridge::mint_day(self.now)
    }

    fn window_secs(&self) -> Option<u32> {
        self.tokens.ext().windows.as_ref().map(|w| w.window_secs)
    }

    /// `(minted, headroom)` of the registry-wide window; `None` on a day-counter chain.
    fn global(&self) -> Option<(u64, u64)> {
        let w = self.tokens.ext().windows.as_ref()?;
        let minted = w.global_minted(self.now);
        Some((minted, w.global_cap.saturating_sub(minted)))
    }

    fn backing(&self, index: u32, b: &Backing) -> BackingMintFigures {
        let day = self.day();
        let in_window = self.tokens.ext().windows.as_ref().map(|w| w.backing_minted(index, b.chain, &b.token, self.now));
        let minted = in_window.unwrap_or_else(|| b.minted_on(day));
        let own = self.tokens.mint_cap_per_day().saturating_sub(minted);
        let headroom = self.global().map_or(own, |(_, left)| own.min(left));
        BackingMintFigures { minted, mint_day: day.max(b.mint_day), in_window, headroom }
    }
}

/// The committed head's block time in unix seconds: the `now` the ledger's `check_lock` would
/// count the next deposit against were it applied on the head's state — its UTC day
/// (`randprotocol_core::bridge::mint_day`) for the day counter, the end of the rolling windows
/// under bridge rules v2.
fn head_mint_now(storage: &Storage) -> Result<u64, RpcError> {
    let head = storage.head_block().map_err(RpcError::internal)?;
    Ok(head.header.timestamp_ms / 1000)
}

/// The bridged half of the token registry as `rand_getAssets` serves it: one row **per backing**,
/// ascending by index — which is listing order — and within an index in the order the token lists
/// its coins. One zUSD backed by seven coins is seven rows all carrying `index` 1 (spec §12). A
/// native RPL token is not a bridged asset and is not here (Task 7's `rand_getTokens` is the
/// whole registry).
fn assets_json(tokens: &TokenRegistry, now: u64) -> Vec<Value> {
    let mint = MintClock { tokens, now };
    tokens
        .iter()
        .flat_map(|info| match &info.authority {
            MintAuthority::Bridge { backings } => {
                backings.iter().map(|b| asset_json(info.index, b, &mint)).collect::<Vec<_>>()
            }
            _ => Vec::new(),
        })
        .collect()
}

/// The kind of a mint authority, as `tx_json` names it: `"none"` (fixed supply, or renounced),
/// `"key"`, `"bridge"` or `"program"`. The key itself is not rendered here — a registration's
/// full row, the asset id included, is `rand_getToken`'s (Task 7).
fn authority_kind(a: &MintAuthority) -> &'static str {
    match a {
        MintAuthority::None => "none",
        MintAuthority::Key(_) => "key",
        MintAuthority::Bridge { .. } => "bridge",
        MintAuthority::Program(_) => "program",
    }
}

/// Most rows one `rand_getTokens` page returns — the page the wallet's `resolve_asset` asks for,
/// and it pages on only while a page comes back this full.
const MAX_TOKEN_PAGE: usize = 1000;
/// Longest token key `rand_getToken` parses: an `rpl1…` string is 62 characters, 64 hex 66 with
/// `0x`. Anything longer is refused before it is decoded.
const MAX_TOKEN_KEY_CHARS: usize = 100;

/// One source-chain coin behind a bridged token, as the token RPC serves it: its chain, its
/// source token address, its **source** decimals and the amount its contract holds locked for
/// this chain — a decimal string, like every amount this RPC serves. Bridge hardening B1's
/// per-backing daily mint cap joins this row: `mint_cap_per_day` (the registry's, shared by every
/// backing), `minted_today` (same reasoning as `locked`) and `mint_day`, from the same
/// `backing_mint_figures` `asset_json` uses for `rand_getAssets`/`rand_getBridgeState` — one
/// computation, and since chain 14 one encoding too (node I3: every u64 amount is a decimal
/// string on both, `mint_day` and `decimals` numbers on both).
fn backing_json(index: u32, b: &Backing, mint: &MintClock) -> Value {
    let f = mint.backing(index, b);
    json!({
        "chain": b.chain,
        "token": hex::encode(b.token),
        "decimals": b.decimals,
        "locked": b.locked.to_string(),
        "mint_cap_per_day": mint.tokens.mint_cap_per_day().to_string(),
        "minted_today": f.minted.to_string(),
        "mint_day": f.mint_day,
        "minted_in_window": f.in_window.map(|m| m.to_string()),
        "mint_window_secs": mint.window_secs(),
        "mint_headroom": f.headroom.to_string(),
    })
}

/// A mint authority in full: `{"kind":"none"}`, `{"kind":"key","key":hex,"address":base58}`,
/// `{"kind":"bridge","backings":[…]}` or `{"kind":"program","program":hex}`.
fn authority_json(index: u32, a: &MintAuthority, mint: &MintClock) -> Value {
    match a {
        MintAuthority::None => json!({ "kind": "none" }),
        MintAuthority::Key(pk) => json!({ "kind": "key", "key": pk.to_hex(), "address": pk.address().to_base58() }),
        MintAuthority::Bridge { backings } => {
            json!({
                "kind": "bridge",
                "backings": backings.iter().map(|b| backing_json(index, b, mint)).collect::<Vec<_>>(),
            })
        }
        MintAuthority::Program(id) => json!({ "kind": "program", "program": id.to_hex() }),
    }
}

/// One registry row, as `rand_getTokens` lists it and `rand_getToken` returns it. Everything here
/// is public registry state (RPL spec §4); nothing says which notes hold the token.
fn token_json(info: &TokenInfo, mint: &MintClock) -> Value {
    json!({
        "index": info.index,
        "id": info.id.to_hex(),
        "id_text": randprotocol_core::token_id::encode(&info.id),
        "name": info.name,
        "symbol": info.symbol,
        "decimals": info.decimals,
        "authority": authority_json(info.index, &info.authority, mint),
        "mint_nonce": info.mint_nonce,
        "total_supply": info.total_supply.to_string(),
        "registered_at": info.registered_at,
    })
}

/// A token's public supply and, for a bridged token, each backing's locked amount (and B1's mint
/// cap figures) — what `rand-bridge-audit` reconciles against custody on the source chains.
/// `backings` is empty for a native token.
fn supply_json(info: &TokenInfo, mint: &MintClock) -> Value {
    let backings = match &info.authority {
        MintAuthority::Bridge { backings } => {
            backings.iter().map(|b| backing_json(info.index, b, mint)).collect::<Vec<_>>()
        }
        _ => Vec::new(),
    };
    json!({ "total_supply": info.total_supply.to_string(), "backings": backings })
}

/// A token named by a caller: its registry index (a JSON number or a decimal string), its 64-hex
/// id (with or without `0x`, any case) or its `rpl1…` text form. A malformed id is an error, so a
/// typo is never answered with some other token (or with a silent `null`).
fn parse_token_key(params: &Value, idx: usize) -> Result<Result<u64, randprotocol_core::bridge::AssetId>, RpcError> {
    let v = params.get(idx).ok_or_else(|| RpcError::invalid_params("token: missing (an index, 64 hex or rpl1…)"))?;
    if let Some(n) = v.as_u64() {
        return Ok(Ok(n));
    }
    let s = v.as_str().ok_or_else(|| RpcError::invalid_params("token: an index, 64 hex or rpl1…"))?.trim();
    if s.len() > MAX_TOKEN_KEY_CHARS {
        return Err(RpcError::invalid_params(format!("token is {} characters, at most {MAX_TOKEN_KEY_CHARS}", s.len())));
    }
    if !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()) {
        return s.parse::<u64>().map(Ok).map_err(|_| RpcError::invalid_params("token: index out of range"));
    }
    // `get`, not `[..4]`: a multi-byte character straddling byte 4 would panic a slice.
    if s.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("rpl1")) {
        return randprotocol_core::token_id::decode(s)
            .map(Err)
            .map_err(|e| RpcError::invalid_params(format!("token: {e}")));
    }
    let h = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    Hash::from_hex(&h.to_ascii_lowercase())
        .map(Err)
        .map_err(|_| RpcError::invalid_params("token: an index, 64 hex or rpl1…"))
}

/// The token a [`parse_token_key`] result names, if the registry holds it.
fn find_token<'a>(tokens: &'a TokenRegistry, key: &Result<u64, randprotocol_core::bridge::AssetId>) -> Option<&'a TokenInfo> {
    match key {
        Ok(index) => u32::try_from(*index).ok().and_then(|i| tokens.get(i)),
        Err(id) => tokens.get_by_id(id),
    }
}

/// The notes the *chain* computes for `tx` and an envelope of the action opens — a
/// `BridgeAttest`'s deposit, a `TokenMint`'s minted note, a `RegisterToken`'s initial mint, and
/// the notes an RPL-2 `Invoke` pays out (one per payout, pays then mints) — in the order
/// `storage::created_notes` appended them. Empty for every other action, for a rotation, for a
/// registration without an initial mint, and for an attestation whose asset the registry does
/// not hold. `rand_checkTransaction` opens the action's envelopes against them.
#[cfg(test)]
fn derived_note_cms(
    tx: &Transaction,
    tokens: Option<&TokenRegistry>,
    executor: &dyn ConfidentialExecutor,
) -> Vec<randprotocol_core::Word8> {
    derived_note_cms_with(tx, tokens, None, executor)
}

/// [`derived_note_cms`] on a chain with `bridge.fees` (v0.6.8): an attest's deposit is the net
/// amount. The fee note is not listed — no envelope of the action is sealed for it, and these are
/// the notes an envelope opens.
fn derived_note_cms_with(
    tx: &Transaction,
    tokens: Option<&TokenRegistry>,
    fees: Option<&randprotocol_core::bridge::BridgeFees>,
    executor: &dyn ConfidentialExecutor,
) -> Vec<randprotocol_core::Word8> {
    use randprotocol_core::ledger::{bridge_notes, program_state::payout_commitment, tokens::mint_commitment};
    match (&tx.action, &tx.bundle) {
        (Action::BridgeAttest { attestation, recipient, r, time, .. }, _) => tokens
            .and_then(|t| bridge_notes::attest_split(fees, t, attestation, *time))
            .map(|split| bridge_notes::deposit_commitment(recipient, split.net, split.index, *time, r, executor))
            .into_iter()
            .collect(),
        (Action::TokenMint { asset, amount, recipient, r, time, .. }, _) => {
            vec![mint_commitment(recipient, *amount, *asset, *time, r, executor)]
        }
        (Action::RegisterToken { initial: Some(m), index, .. }, _) => {
            vec![mint_commitment(&m.recipient, m.amount, *index, m.time, &m.r, executor)]
        }
        // Stamped with the bundle's `time`, as the ledger stamps them.
        (Action::Invoke { transition, .. } | Action::InvokeAt { transition, .. }, Some(b)) => {
            transition.payouts().map(|p| payout_commitment(p, b.time, executor)).collect()
        }
        // Multisig: a pay's notes, stamped with the action's own `time` (it rides no bundle).
        (Action::MultisigPay { pays, time, .. }, None) => pays.iter().map(|p| payout_commitment(p, *time, executor)).collect(),
        _ => Vec::new(),
    }
}

/// One note an `Invoke` pays out, as `tx_json` renders it inside `transition.pays` / `.mints`.
/// Every word of the note is here — the recipient, the amount, the asset index, the blinding
/// `r` and `time` (the *bundle's*, which is what the chain stamps a payout note with; the `from`
/// word is the chain's `PROGRAM_FROM`) — under the field names a `token_mint` uses, so one
/// rebuild reads both; `cm` is the leaf the chain appended for it.
fn payout_json(p: &randprotocol_core::ledger::program_state::Payout, time: u32, executor: &dyn ConfidentialExecutor) -> Value {
    json!({
        "asset": p.asset,
        "amount": p.amount.to_string(),
        "recipient": p.recipient.to_string(),
        "time": time,
        "r": word8_to_hex(&p.r),
        "cm": word8_to_hex(&randprotocol_core::ledger::program_state::payout_commitment(p, time, executor)),
    })
}

/// A cell as the RPC serves it: key and value, 64 hex each.
fn cell_json(c: &randprotocol_core::ledger::program_state::Cell) -> Value {
    json!({ "key": word8_to_hex(&c.key), "value": word8_to_hex(&c.value) })
}

/// One perps trading account as `rand_getPerpAccount(s)` serve it: the id and trading key
/// (hex), the nonce window (`nonce_high`, and the `used` bitmap as a decimal string), and the
/// account's pending withdrawals in request order.
fn perp_account_json(
    perps: &randprotocol_core::ledger::perps::Perps,
    id: &randprotocol_core::Word8,
    a: &randprotocol_core::ledger::perps::PerpAccount,
) -> Value {
    json!({
        "account": word8_to_hex(id),
        "trading_key": a.trading_key.to_hex(),
        "nonce_high": a.nonce_high,
        "used": a.used.to_string(),
        "withdrawals": perps
            .withdrawals()
            .filter(|(_, w)| w.account == *id)
            .map(|(request, w)| json!({ "request": word8_to_hex(request), "amount": w.amount.to_string(), "height": w.height }))
            .collect::<Vec<_>>(),
    })
}

/// A cell key from a JSON string: 64 hex characters, with or without `0x`.
fn parse_cell_key(v: &Value, name: &str) -> Result<randprotocol_core::Word8, RpcError> {
    let s = v.as_str().ok_or_else(|| RpcError::invalid_params(format!("{name} must be 64 hex characters")))?;
    randprotocol_core::notes::word8_from_hex(s.strip_prefix("0x").unwrap_or(s))
        .ok_or_else(|| RpcError::invalid_params(format!("{name} must be 64 hex characters")))
}

/// One block as a light wallet reads it: the header fields it chains on, and per transaction
/// the notes it created (leaf index, commitment, envelope) and the nullifiers it spent. No
/// proof, no action, no receipt — those are `rand_getBlockByHeight`'s job.
///
/// `notes` is this block's slice of the tree in append order. Each transaction owns
/// `commitments().len() + derived_note_count()` of it, in the order `Storage::commit` appended
/// them; anything left over goes into the block-level `commitments`, which is where genesis
/// deposits live and where a future note the attribution does not know about would still surface
/// rather than disappear.
///
/// `fee_ctx` is the chain's `bridge.fees` and registry (v0.6.8), under which a bridge action owns
/// its fee note too ([`crate::storage::derived_note_count_with`]); `None` on every other chain.
fn compact_block_json(
    b: &randprotocol_core::Block,
    notes: &[(u64, crate::storage::NoteRow)],
    fee_ctx: Option<(&randprotocol_core::bridge::BridgeFees, &TokenRegistry)>,
) -> Value {
    let row = |(index, r): &(u64, crate::storage::NoteRow)| {
        json!({ "index": index, "cm": word8_to_hex(&r.cm), "envelope": envelope_json(&r.envelope) })
    };
    let mut at = 0usize;
    let mut txs = Vec::with_capacity(b.transactions.len());
    for tx in &b.transactions {
        let want = tx.commitments().len() + crate::storage::derived_note_count_with(tx, fee_ctx);
        let end = (at + want).min(notes.len());
        txs.push(json!({
            "hash": tx.hash().to_hex(),
            "commitments": notes[at..end].iter().map(row).collect::<Vec<_>>(),
            "nullifiers": tx.nullifiers().iter().map(word8_to_hex).collect::<Vec<_>>(),
        }));
        at = end;
    }
    json!({
        "height": b.height(),
        "hash": b.hash().to_hex(),
        "timestamp_ms": b.header.timestamp_ms,
        "commitments": notes[at.min(notes.len())..].iter().map(row).collect::<Vec<_>>(),
        "transactions": txs,
    })
}

/// The object `rand_getReceipt` returns: a call's public outcome, without the sealed transcript
/// (`rand_getCallEnvelope`'s job). Shared with `rand_getReceipts`' rows and the WebSocket's
/// `receipts` topic, which pushes a program's receipts as they land.
pub(crate) fn receipt_json(r: &CallReceipt) -> Value {
    json!({
        "tx": r.tx.to_hex(), "program": r.program.to_hex(), "tier": r.tier, "outputs": r.outputs,
        "height": r.height, "index": r.index,
        // The proof's public commitment to the call's private inputs. Public like every other
        // receipt field, and the associated data a call-input envelope is sealed against:
        // without it `rand_getCallEnvelope`'s bytes could not be opened by anyone (spec §6.1).
        "h_in": word8_to_hex(&r.h_in),
        // The digest of the program's deploy-time public input the proof was checked against
        // (call limits spec §5). `null` for a program deployed without one: its proofs were checked
        // against the empty input's digest, `public_digest(&[])`, which is not repeated here.
        "h_pub": r.h_pub.as_ref().map(word8_to_hex),
    })
}

/// A block's header fields alone — everything `block_json` reports except `transactions`, and
/// what `rand_getBlocks` pages over instead of the full block.
///
/// v0.6.8: on a chain with `bridge.fees` (`fees`), a `BridgeBurn` is carried too — the one other
/// action whose chain-made note (the treasury's fee note) is public in full — **with its two
/// proofs emptied** (they are megabytes, and nothing in a note's rebuild reads them), under its
/// real `hash`: a stripped copy hashes differently, and the fee note's blinding is over the real
/// one. A wallet that trusts a lying `hash` only fails to find the note: it is matched against
/// the leaf, never believed.
///
/// Since audit v7 (RPC-5) every carried transaction is stripped that way
/// ([`public_rebuild_copy`]) and marked `proofs_stripped`, the deposit, mint and registration
/// included: their proofs were what took a page past a wallet's reply cap.
fn header_json(b: &randprotocol_core::Block, sealed: bool, fees: Option<&randprotocol_core::bridge::BridgeFees>) -> Value {
    // The three actions that append a note whose every word is on the wire — a bridge deposit, a
    // token mint, a registration's initial mint — carried raw beside the header (issue #117). A
    // wallet's first sync used to read the header page and then fetch, one call each, every
    // block with a transaction in it, only to find these three kinds: 537 of 645 requests on a
    // 99 000-block chain, and the public endpoint's per-address budget refused it. Rendering a
    // header already reads the whole block, so this costs the node nothing more; the
    // transactions are rare (none on an idle chain) and small.
    let public_notes: Vec<Value> = b
        .transactions
        .iter()
        .filter(|t| {
            // An invoke's payouts and mints are public notes too (RPL-2): without it here a
            // wallet reading this page — and fetching no block — found them only through the
            // envelope the invoker sealed. A multisig pay's notes likewise: every word of each is
            // in the action, stamped with its own `time`.
            matches!(
                t.action,
                Action::BridgeAttest { .. } | Action::TokenMint { .. } | Action::RegisterToken { .. } | Action::Invoke { .. } | Action::InvokeAt { .. } | Action::MultisigPay { .. }
            )
                || (fees.is_some() && matches!(t.action, Action::BridgeBurn { .. }))
        })
        // Every kind is carried stripped (audit v7, RPC-5; burns and invokes already were): the
        // deposit, mint and registration used to come whole, ~2.9 MB of proofs each doubled by
        // hex, and a dozen of them took a page past the wallet's reply cap.
        .map(|t| json!({ "hash": t.hash().to_hex(), "raw": hex::encode(public_rebuild_copy(t).encode()), "proofs_stripped": true }))
        .collect();
    json!({
        "hash": b.hash().to_hex(), "height": b.height(), "view": b.view(), "parent": b.parent().to_hex(),
        "proposer": b.proposer().to_base58(), "timestamp_ms": b.header.timestamp_ms,
        "tx_root": b.header.tx_root.to_hex(), "state_root": b.header.state_root.to_hex(),
        "justify_view": b.header.justify.view, "sealed": sealed, "tx_count": b.transactions.len(),
        "public_notes": public_notes,
    })
}

/// What a header carries of a public-note transaction (audit v7, RPC-5): the transaction with
/// every byte a wallet's public rebuild (`wallet::rebuilt_notes_with`) never reads emptied —
/// the bundle's proof and auth proof, an invoke's call proof, and a deposit's Dilithium2
/// co-signatures (`pq_signatures`: the rebuild takes the amount and `mu` from the attestation's
/// body, which is kept whole, ECDSA signatures and all). Every field a note is rebuilt from —
/// recipient, amount, asset, `time`, `r`, the bundle's `time`, the transition — stays, and so
/// do the envelopes. The copy hashes differently; the entry names the real id beside it.
fn public_rebuild_copy(t: &Transaction) -> Transaction {
    let mut s = t.clone();
    if let Some(bundle) = s.bundle.as_mut() {
        bundle.proof = Vec::new();
        bundle.auth_proof = Vec::new();
    }
    match &mut s.action {
        Action::Invoke { proof, .. } | Action::InvokeAt { proof, .. } => *proof = Vec::new(),
        Action::BridgeAttest { pq_signatures, .. } => *pq_signatures = Vec::new(),
        // A multisig pay carries no proof and no bundle: the copy is the transaction itself
        // (its hash is its real id), signatures and all.
        _ => {}
    }
    s
}

/// `rand_getFinality`'s response body, from either the storage-side committed answer or a
/// [`Finality`] the node loop sent back.
fn finality_json(f: &Finality) -> Value {
    match f {
        Finality::Committed { height, hash } => json!({ "status": "committed", "height": height, "hash": hash.to_hex() }),
        Finality::Certified { height, hash, qc_view } => {
            json!({ "status": "certified", "height": height, "hash": hash.to_hex(), "qc_view": qc_view })
        }
        Finality::Proposed { height, hash } => json!({ "status": "proposed", "height": height, "hash": hash.to_hex() }),
        Finality::Unknown => json!({ "status": "unknown" }),
    }
}

fn block_json(b: &randprotocol_core::Block, tokens: Option<&TokenRegistry>, executor: &dyn ConfidentialExecutor, storage: &crate::storage::Storage) -> Value {
    let sealed = storage.block_sealed(&b.hash()).unwrap_or(false);
    let fees = storage.bridge_fees().unwrap_or(None);
    let txs: Vec<Value> = b
        .transactions
        .iter()
        .map(|t| {
            let mut j = tx_json_with(t, tokens, fees.as_ref(), executor);
            // Per-bundle `sealed_by` (spec §8): the aggregate that covered it, `null` while it
            // is coverable — and for a bundle-less transaction, `null` by construction.
            let sealed_by = match &t.bundle {
                Some(_) => match storage.sealed_by(&t.hash()) {
                    Ok(Some((agg, _))) => Value::String(agg.to_hex()),
                    _ => Value::Null,
                },
                None => Value::Null,
            };
            j["sealed_by"] = sealed_by;
            j
        })
        .collect();
    let mut j = header_json(b, sealed, fees.as_ref());
    j["transactions"] = Value::Array(txs);
    j
}

/// The bundles an aggregator may still cover (spec §3.2, R8's view): committed
/// bundle-carrying transactions inside the window with no seal, paginated by block height as
/// `(rows, next_from)` — each row the hash, its block height and its excess over the floor
/// (what an aggregate would earn for covering it).
///
/// The excess is the ledger's own bucket entry (`bucket`, the head's `unsealed_fees`), never
/// recomputed from the fee here (the interface review's IFACE-7): under
/// `tokens.burn_registration_fee` the ledger buckets a token registration's
/// `fee − registration_fee − BUNDLE_BASE`, and an aggregator paying itself `fee − BUNDLE_BASE`
/// derived a payout note the ledger's commitment never opens to. A bundle with no bucket entry
/// is not coverable in the ledger's eyes (swept, or covered), so it is not work either.
pub(crate) fn unsealed_bundles(
    storage: &crate::storage::Storage,
    bucket: &std::collections::BTreeMap<Hash, (u64, randprotocol_core::Address, u64)>,
    head: u64,
    window: u64,
    from: u64,
    limit: usize,
) -> (Vec<Value>, Option<u64>) {
    let mut out = Vec::new();
    let mut next_from = None;
    'blocks: for h in from..=head {
        // The window (spec §3.3): coverable means newer than `head - window`.
        if h + window <= head {
            continue;
        }
        let Ok(Some(block)) = storage.block_by_height(h) else { continue };
        for tx in &block.transactions {
            let Some(b) = &tx.bundle else { continue };
            // The bundle's identity is its *raw* hash — the hash marks and covers name; a
            // marker-form record (this node synced the block in sealed form) resolves through
            // the proof-hash index.
            let raw_hash = match randprotocol_core::notes::pruned_proof_hash(&b.proof) {
                Some(ph) => match storage.tx_hash_by_proof_hash(&ph) {
                    Ok(Some(raw)) => raw,
                    _ => continue,
                },
                None => tx.hash(),
            };
            if matches!(storage.sealed_by(&raw_hash), Ok(Some(_))) {
                continue;
            }
            let Some((excess, _, _)) = bucket.get(&raw_hash) else { continue };
            out.push(json!({
                "hash": raw_hash.to_hex(),
                "height": h,
                "excess": excess.to_string(),
            }));
            if out.len() >= limit {
                next_from = Some(h + 1);
                break 'blocks;
            }
        }
    }
    (out, next_from)
}

/// What a block explorer can say about a transaction — which is, deliberately, almost nothing:
/// the bundle's public fields (none of which name a party) and the shape of its action. Envelope
/// and proof are reported by length only; anyone who wants the bytes can fetch the block, and a
/// call's public input commitment `H_IN` — the one thing a holder needs to open its input
/// envelope — is served on the receipt (`rand_getReceipt`, `rand_getCallEnvelope`).
/// A bundle's public fields — none of which names a party, and none of which names the asset a
/// transfer moved (the hidden-asset bundle, spec §4): its four nullifiers and commitments, the
/// RAND fee, the three burn fields and the time.
fn bundle_json(b: &randprotocol_core::Bundle) -> Value {
    json!({
        "anchor": word8_to_hex(&b.anchor),
        "nullifiers": b.nullifiers.iter().map(word8_to_hex).collect::<Vec<_>>(),
        "commitments": b.commitments.iter().map(word8_to_hex).collect::<Vec<_>>(),
        "fee": b.fee.to_string(),
        "burn_a": b.burn_a.to_string(),
        "burn_r": b.burn_r.to_string(),
        // Not an amount: the registry index `burn_a` names (0 for RAND).
        "burn_asset": b.burn_asset,
        "time": b.time,
        "proof_len": b.proof.len(),
        "envelope_len": b.envelopes.iter().map(|e| e.len()).collect::<Vec<_>>(),
        // Split authorisation (genesis `hc_auth`): the public `c = H(AUTH, nk, salt)` both proofs
        // publish, and the auth proof's length. A pre-v3 bundle carries neither: zeros and 0.
        "auth_commit": word8_to_hex(&b.auth_commit),
        "auth_proof_bytes": b.auth_proof.len(),
    })
}

/// `tokens` is the asset registry, which a `BridgeAttest` needs and nothing else does: the
/// deposit's asset index is state, not a field of the transaction. `executor` is what computes
/// that deposit's commitment, the one note commitment the wire does not carry.
/// One vesting entry as `rand_getVesting` serves it (genesis vesting): its genesis terms, what
/// happened to it, and what the schedule says at `t_ms` in `epoch` — amounts as decimal strings.
/// The keys are served as their addresses (a Dilithium2 key is 1 312 bytes); nothing names the
/// holder. A revocable entry also serves its revokers, its threshold and its treasury.
fn vesting_entry_json(e: &randprotocol_core::ledger::vesting::Entry, t_ms: u64, epoch: u64) -> Value {
    use randprotocol_core::ledger::vesting::{claimable, locked, unvested, vested};
    json!({
        "id": hex::encode(e.id),
        "class": e.class.as_str(),
        "beneficiary": e.beneficiary.address().to_base58(),
        "revocable": e.is_revocable(),
        // Audit v6, STAKE-3: who may revoke (addresses, in the order a revoke's signer indices
        // count them), how many of them it takes, and the one address a revoke pays.
        "revokers": e.revokers.iter().map(|k| k.address().to_base58()).collect::<Vec<_>>(),
        "threshold": e.threshold,
        "treasury": e.treasury.as_ref().map(|t| t.to_string()),
        "amount": e.amount.to_string(),
        "start_ms": e.start_ms,
        "cliff_ms": e.cliff_ms,
        "linear_ms": e.linear_ms,
        "step_ms": e.step_ms,
        "claimed": e.claimed.to_string(),
        "revoked_out": e.revoked_out.to_string(),
        "revoked_at": e.revoked_at,
        "bonded": e.bonded.to_string(),
        "bonded_to": e.bonded_to.map(|v| v.to_base58()),
        "unbonding": e.unbonding
            .iter()
            .map(|(release_epoch, amount)| json!({ "release_epoch": release_epoch, "amount": amount.to_string() }))
            .collect::<Vec<_>>(),
        "nonce": e.nonce,
        // The revokers' own counter (audit v6, STAKE-4): what a `revoke_vesting` signs over.
        "revoke_nonce": e.revoke_nonce,
        "vested_now": vested(e, t_ms).to_string(),
        "claimable_now": claimable(e, t_ms, epoch).to_string(),
        // Before a revoke, what one could take; after, what is still the treasury's to sweep.
        "unvested_now": unvested(e, t_ms).to_string(),
        "locked_now": locked(e, t_ms).to_string(),
    })
}

/// What of `reg` is still locked for its holders at `t_ms`: every unrevoked entry's part not
/// yet vested (`vesting::locked` — a revoked entry's rest is the treasury's, not locked for
/// anyone). The public lockup figure (SAFT Schedule 2 §3) — owners never enter.
fn vesting_locked(reg: &randprotocol_core::ledger::vesting::VestingRegister, t_ms: u64) -> u64 {
    use randprotocol_core::ledger::vesting::locked;
    reg.entries.iter().fold(0u64, |a, e| a.saturating_add(locked(e, t_ms)))
}

/// The most points `rand_getVestingSchedule` answers in one call.
pub const MAX_VESTING_SCHEDULE_POINTS: u64 = 1_000;

#[cfg(test)]
fn tx_json(t: &Transaction, tokens: Option<&TokenRegistry>, executor: &dyn ConfidentialExecutor) -> Value {
    tx_json_with(t, tokens, None, executor)
}

/// One fee note (v0.6.8, `bridge.fees`) as `tx_json` renders it: every word but the owner's —
/// the treasury, `rand_getBridgeState.fees.recipient` — and the leaf the chain appended for it.
fn fee_note_json(
    n: &randprotocol_core::ledger::bridge_notes::BridgeFeeNote,
    fees: &randprotocol_core::bridge::BridgeFees,
    executor: &dyn ConfidentialExecutor,
) -> Value {
    json!({
        "amount": n.amount.to_string(),
        "asset": n.asset,
        "time": n.time,
        "r": word8_to_hex(&n.r),
        "commitment": word8_to_hex(&n.commitment(&fees.recipient, executor)),
    })
}

/// [`tx_json`] with the chain's `bridge.fees` (v0.6.8): a `bridge_attest` gains `deposit_amount`
/// (the depositor's note, the gross `amount` less the fee) and `fee_note`; a `bridge_burn` gains
/// `release_amount` and `fee_note`. `fees` `None` renders `deposit_amount == amount`,
/// `release_amount == amount` and `fee_note: null` — the chain's own rule then.
fn tx_json_with(
    t: &Transaction,
    tokens: Option<&TokenRegistry>,
    fees: Option<&randprotocol_core::bridge::BridgeFees>,
    executor: &dyn ConfidentialExecutor,
) -> Value {
    let bundle = t.bundle.as_ref().map(bundle_json);
    let action = match &t.action {
        Action::None => json!({ "kind": "none" }),
        Action::Mint { cm, amount, minter, .. } => json!({
            "kind": "mint", "cm": word8_to_hex(cm), "amount": amount.to_string(), "minter": minter.address().to_base58()
        }),
        Action::Deploy { base_pc, words, public } => json!({
            "kind": "deploy", "program": randprotocol_core::program::program_id_with_public(*base_pc, words, public).to_hex(), "words": words.len(),
            // The deploy-time public input's length (0 without one); the words themselves are
            // `rand_getProgramPublic`'s, once the deploy has committed.
            "public_words_len": public.len()
        }),
        Action::Call { program, proof, input_envelope } => json!({
            "kind": "call", "program": program.to_hex(), "proof_len": proof.len(),
            // Length only, like every other envelope: the transcript is for the caller's
            // viewing key and an auditor, not for whoever is reading the explorer.
            "input_envelope_len": input_envelope.as_ref().map(|e| e.len() as u64),
        }),
        // The staking actions are the one place this chain has public amounts by design
        // (spec §8): the register is public, so its inputs are too.
        Action::Bond { validator, amount, registration } => json!({
            "kind": "bond", "validator": validator.to_base58(), "amount": amount.to_string(),
            "registered": registration.is_some(),
        }),
        Action::Unbond { validator, amount, nonce, .. } => json!({
            "kind": "unbond", "validator": validator.to_base58(), "amount": amount.to_string(), "nonce": nonce
        }),
        // `time` is the note's time word, which the withdrawing node chose: public like the
        // amount, and the one field an explorer needs to say which note this paid.
        Action::Withdraw { validator, amount, nonce, time, .. } => json!({
            "kind": "withdraw", "validator": validator.to_base58(), "amount": amount.to_string(), "nonce": nonce,
            "time": time
        }),
        // The amount and the asset are inside the attestation, so they are decoded out of it
        // rather than read off a field; the index is the one the token registry lists that asset
        // under. Both are `null` for a guardian-set rotation, which deposits nothing, and for a
        // token this chain has not listed — which no committed attestation can be. The recipient
        // is public in this transaction only — the note's later spend is not.
        Action::BridgeAttest { attestation, recipient, r, time, asset, pq_signatures, .. } => {
            let deposit = attest_deposit(attestation, tokens);
            // v0.6.8: what the deposit split into under `bridge.fees` — the depositor's note is
            // `split.net`, the treasury's `split.fee`. Without the group `net` is the gross.
            let split = tokens.and_then(|tk| randprotocol_core::ledger::bridge_notes::attest_split(fees, tk, attestation, *time));
            // Which source chain's lock this is and its sequence there, read off the signed body
            // (monorepo #97). `null` for bytes that do not decode. A chain cut reads the highest
            // committed `sequence` per `emitter_chain` to hold the next chain's replay floor
            // (`bridge.min_inbound_sequence`) above every lock this chain minted.
            let source = randprotocol_core::bridge::Attestation::decode(attestation).ok().map(|a| (a.body.emitter_chain, a.body.sequence));
            json!({
                "kind": "bridge_attest",
                "attestation_len": attestation.len(),
                "emitter_chain": source.map(|(chain, _)| chain),
                "sequence": source.map(|(_, sequence)| sequence),
                "recipient": recipient.to_string(),
                // The index the action itself names — what the recipient's envelope was sealed
                // for — beside the one the registry resolves. Admission refuses a transaction
                // where they differ, so on a committed attest they agree; `asset_index` is still
                // the one to read, because it is `null` exactly when there is no deposit.
                "asset": asset,
                "asset_index": deposit.map(|(index, _)| index),
                "amount": deposit.map(|(_, amount)| amount.to_string()),
                // v0.6.8: the depositor's note — `amount` (the gross the guardians signed) less
                // the chain's fee under `bridge.fees`; equal to `amount` on a chain without it.
                // This, not `amount`, is the note's value word.
                "deposit_amount": split.map(|sp| sp.net.to_string()),
                // v0.6.8: the treasury's fee note, every word but its owner (the genesis
                // `bridge.fees.recipient`); `null` without the group or when the fee rounds to 0.
                "fee_note": split.and_then(|sp| sp.fee).zip(fees).map(|(n, f)| fee_note_json(&n, f, executor)),
                // The deposit note's own `time` word, which is what a recipient rebuilding that
                // note needs and the window rule this action was admitted under.
                "time": time,
                // The note's blinding. Not a secret: it is a field of the action, signed over by
                // the transaction and in every replica's block store — and with it, the four
                // above and the recipient, *every* word of the deposit note is here. That is the
                // recipient's recovery path when a hostile submitter publishes a garbage envelope
                // (`docs/bridge.md` §8): the note is rebuilt from these fields and checked
                // against `commitment`, with nothing decrypted.
                "r": word8_to_hex(r),
                // The leaf the chain appended for this deposit — the one note commitment the wire
                // does not carry, since the chain computes it rather than the submitter. `null`
                // for a rotation, which deposits nothing.
                "commitment": split.map(|sp| {
                    let cm = randprotocol_core::ledger::bridge_notes::deposit_commitment(
                        recipient, sp.net, sp.index, *time, r, executor,
                    );
                    word8_to_hex(&cm)
                }),
                // B3: the PQ guardians who co-signed, by index (the signatures themselves are
                // 2 420 bytes each and verified at admission; the indices are what an explorer
                // shows beside the ECDSA quorum).
                "pq_signers": pq_signatures.iter().map(|s| s.index).collect::<Vec<_>>(),
            })
        }
        Action::BridgeBurn { asset, amount, relayer_fee, to_chain, token, to } => {
            // v0.6.8: the treasury's share under `bridge.fees`, rebuilt from this transaction.
            let fee_note = tokens.and_then(|tk| {
                randprotocol_core::ledger::bridge_notes::burn_fee_note_with(fees, t, &t.hash(), |c, tok| {
                    tk.backing(*asset, c, tok).map(|b| b.release_unit())
                })
            });
            json!({
                "kind": "bridge_burn", "asset": asset, "amount": amount.to_string(), "relayer_fee": relayer_fee.to_string(),
                // The coin being redeemed, which is a field of the action since one bridged token has
                // many backings (spec §12) — the outbound message names this pair.
                "to_chain": to_chain, "token": hex::encode(token), "to": hex::encode(to),
                // v0.6.8: what the source contract releases — `amount` less the chain's fee under
                // `bridge.fees`, `amount` itself on a chain without it.
                "release_amount": (*amount - fee_note.map_or(0, |n| n.amount)).to_string(),
                "fee_note": fee_note.zip(fees).map(|(n, f)| fee_note_json(&n, f, executor)),
            })
        }
        // Block aggregation: the register is public by design (spec §2), so its inputs are too —
        // the staking actions' rule, one register over. The aggregate itself reports the cover
        // count and the proof size; the covered bundles are named by hash anyway.
        Action::RegisterAggregator { registration } => json!({
            "kind": "register_aggregator", "aggregator": registration.public_key.address().to_base58()
        }),
        Action::UnbondAggregator { aggregator, nonce, .. } => json!({
            "kind": "unbond_aggregator", "aggregator": aggregator.to_base58(), "nonce": nonce
        }),
        Action::WithdrawAggregator { aggregator, nonce, time, .. } => json!({
            "kind": "withdraw_aggregator", "aggregator": aggregator.to_base58(), "nonce": nonce,
            "time": time
        }),
        Action::SlashAggregator { a, b } => json!({
            "kind": "slash_aggregator", "aggregator": a.aggregator.to_base58(), "nonce": a.nonce,
            "headers": [a.proof_hash.to_hex(), b.proof_hash.to_hex()]
        }),
        // `layout` (tree aggregation): `"flat"` or `"tree"`, so an explorer tells them apart.
        Action::Aggregate { covers, proof, aggregator, nonce, time, payout_total, layout, .. } => json!({
            "kind": "aggregate", "covers": covers.len(), "proof_len": proof.len(),
            "aggregator": aggregator.to_base58(), "nonce": nonce, "time": time,
            "payout_total": payout_total.to_string(),
            "layout": match layout {
                randprotocol_core::types::AggregateLayout::Flat => "flat",
                randprotocol_core::types::AggregateLayout::Tree => "tree",
            },
        }),
        // RPL (spec §4). A token's whole registration is public by design — that is what makes
        // its supply auditable — as is every mint's amount and recipient; only the later
        // *transfers* of a token's notes are shielded. These three render the public fields and
        // nothing derived: the asset id, the index a registration was given, and the minted
        // note's commitment are the registry's to report, and Task 7 adds them here with
        // `rand_getToken`.
        //
        // The minted note's every word is public — recipient, amount, asset index, `time` and the
        // blinding `r` (the `from` word is the chain's `MINT_FROM`) — so a recipient rebuilds it
        // from these fields with nothing decrypted, whatever envelope the minter published
        // (`docs/bridge.md` §8's argument, one action over). The wallet's public-note scan keys
        // on the kind strings `register_token` and `token_mint`: do not rename them.
        Action::RegisterToken { name, symbol, decimals, authority, initial, index, .. } => json!({
            "kind": "register_token", "name": name, "symbol": symbol, "decimals": decimals,
            "authority": authority_kind(authority),
            "index": index,
            "initial_amount": initial.as_ref().map(|m| m.amount.to_string()),
            // `null` for a registration without an initial mint.
            "initial": initial.as_ref().map(|m| json!({
                "amount": m.amount.to_string(), "recipient": m.recipient.to_string(), "time": m.time, "r": word8_to_hex(&m.r),
            })),
        }),
        Action::TokenMint { asset, amount, recipient, r, time, nonce, .. } => json!({
            "kind": "token_mint", "asset": asset, "amount": amount.to_string(),
            "recipient": recipient.to_string(), "time": time, "r": word8_to_hex(r), "nonce": nonce
        }),
        Action::SetAuthority { asset, new, nonce, .. } => json!({
            "kind": "set_authority", "asset": asset, "nonce": nonce,
            // `null` is a renunciation: the token can never be minted again.
            "new_authority": new.as_ref().map(|pk| pk.address().to_base58()),
        }),
        // A holder burn reveals its asset and amount, which is the point: it is what makes
        // `total_supply` auditable. (A transfer of a token is a plain `none` bundle: its asset is
        // private.)
        Action::TokenBurn { asset, amount } => json!({
            "kind": "token_burn", "asset": asset, "amount": amount.to_string(),
        }),
        // Bridge hardening B1: the pause and its lifting. The nonce is the bridge's
        // `pause_nonce` they spent; an unpause names its PQ signers (indices only, like an
        // attest's `pq_signers`).
        Action::PauseMints { nonce, .. } => json!({ "kind": "pause_mints", "nonce": nonce }),
        Action::UnpauseMints { nonce, pq_signatures } => json!({
            "kind": "unpause_mints", "nonce": nonce,
            "pq_signers": pq_signatures.iter().map(|s| s.index).collect::<Vec<_>>(),
        }),
        // Bridge hardening B4: listing after genesis. Everything the quorum signed is public;
        // `decimals` is the backing's source decimals (the token itself is eight on Rand), and
        // the index a registration was given is the registry's to report (`rand_getAssets`).
        Action::RegisterBridgedToken { name, symbol, salt, chain, token, decimals, nonce, pq_signatures } => json!({
            "kind": "register_bridged_token", "name": name, "symbol": symbol, "salt": hex::encode(salt),
            "chain": chain, "token": hex::encode(token), "decimals": decimals, "nonce": nonce,
            "asset_id": randprotocol_core::ledger::tokens::bridged_asset_id(name, symbol, salt).to_hex(),
            "pq_signers": pq_signatures.iter().map(|s| s.index).collect::<Vec<_>>(),
        }),
        Action::ListBacking { token_index, chain, token, decimals, nonce, pq_signatures } => json!({
            "kind": "list_backing", "token_index": token_index, "chain": chain, "token": hex::encode(token),
            "decimals": decimals, "nonce": nonce,
            "pq_signers": pq_signatures.iter().map(|s| s.index).collect::<Vec<_>>(),
        }),
        // Bridge rules v2 (audit v4): the two rotations. The new keys are public (hex, 1 312
        // bytes each); the nonce is the bridge's `rotation_nonce` they spent; the signers are
        // indices into the PQ set *before* the rotation.
        Action::RotatePqGuardians { new_pq_guardians, nonce, pq_signatures } => json!({
            "kind": "rotate_pq_guardians",
            "new_pq_guardians": new_pq_guardians.iter().map(|k| k.to_hex()).collect::<Vec<_>>(),
            "nonce": nonce,
            "pq_signers": pq_signatures.iter().map(|s| s.index).collect::<Vec<_>>(),
        }),
        Action::RotatePauseKey { new_pause_key, nonce, pq_signatures } => json!({
            "kind": "rotate_pause_key", "new_pause_key": new_pause_key.to_hex(), "nonce": nonce,
            "pq_signers": pq_signatures.iter().map(|s| s.index).collect::<Vec<_>>(),
        }),
        // Audit v6, BRG-14: the possession-carrying rotations render as their v1 twins plus how
        // many holders signed; a cancel names its kind. The signatures themselves are not shown.
        Action::RotatePqGuardiansV2 { new_pq_guardians, possession, nonce, pq_signatures } => json!({
            "kind": "rotate_pq_guardians_v2",
            "new_pq_guardians": new_pq_guardians.iter().map(|k| k.to_hex()).collect::<Vec<_>>(),
            "possession_signatures": possession.len(),
            "nonce": nonce,
            "pq_signers": pq_signatures.iter().map(|s| s.index).collect::<Vec<_>>(),
        }),
        Action::RotatePauseKeyV2 { new_pause_key, nonce, pq_signatures, .. } => json!({
            "kind": "rotate_pause_key_v2", "new_pause_key": new_pause_key.to_hex(), "nonce": nonce,
            "pq_signers": pq_signatures.iter().map(|s| s.index).collect::<Vec<_>>(),
        }),
        Action::CancelRotation { kind, nonce, .. } => json!({
            "kind": "cancel_rotation",
            "rotation_kind": match kind { 0 => "pq_guardians", 1 => "pause_key", _ => "unknown" },
            "nonce": nonce,
        }),
        // RPL-3. Public by design, like the register's actions: the exchange's inputs are what
        // its prover replays. A deposit names its trading key and the account it opens or tops
        // up (the key's id); the amount is the bundle's `burn_r` / `burn_a` above.
        Action::PerpDeposit { trading_key } => json!({
            "kind": "perp_deposit", "trading_key": trading_key.to_hex(),
            "account": word8_to_hex(&randprotocol_core::ledger::perps::account_id(trading_key)),
        }),
        // Engine v2 fork: the deposit, and where its refund would be paid (a withdrawal's fields).
        Action::PerpDepositRefundable { trading_key, recipient, time, .. } => json!({
            "kind": "perp_deposit_refundable", "trading_key": trading_key.to_hex(),
            "account": word8_to_hex(&randprotocol_core::ledger::perps::account_id(trading_key)),
            "recipient": recipient.to_string(), "time": time,
        }),
        // The order as signed, nested under `body`: its own `kind` (0 limit, 1 market) would
        // collide with the action's. Price and size are u64 amounts, so decimal strings.
        Action::PerpOrder { account, body, .. } => json!({
            "kind": "perp_order", "account": word8_to_hex(account),
            "body": {
                "nonce": body.nonce, "market": body.market, "side": body.side, "kind": body.kind, "tif": body.tif,
                "reduce_only": body.reduce_only, "price": body.price.to_string(), "size": body.size.to_string(),
            },
        }),
        Action::PerpCancel { account, nonce, target, .. } => json!({
            "kind": "perp_cancel", "account": word8_to_hex(account), "nonce": nonce, "target": target
        }),
        // The recipient, amount and the note's `time` are public — the payout is the chain's to
        // compute — but the envelope is the recipient's, and is not rendered.
        Action::PerpWithdraw { account, nonce, amount, recipient, time, .. } => json!({
            "kind": "perp_withdraw", "account": word8_to_hex(account), "nonce": nonce, "amount": amount.to_string(),
            "recipient": recipient.to_string(), "time": time
        }),
        Action::PerpOracle { validator, prices, nonce, .. } => json!({
            "kind": "perp_oracle", "validator": validator.address().to_base58(),
            "prices": prices.iter().map(|p| json!({ "market": p.market, "price": p.price.to_string() })).collect::<Vec<_>>(),
            "nonce": nonce
        }),
        // The window, the engine's claims and the proof's length (the bytes are on the raw
        // transaction); each payout by request id and amount.
        Action::PerpStateProof { from_height, to_height, new_root, payouts, fees, proof } => json!({
            "kind": "perp_state_proof", "from_height": from_height, "to_height": to_height,
            "new_root": word8_to_hex(new_root),
            "payouts": payouts
                .iter()
                .map(|p| json!({ "request": word8_to_hex(&p.request), "amount": p.amount.to_string() }))
                .collect::<Vec<_>>(),
            "fees": fees.to_string(), "proof_bytes": proof.len()
        }),
        // Genesis vesting: the entry and the amounts are public register facts, like a
        // `Withdraw`'s; the note a claim or a revoke pays is rendered no further.
        Action::ClaimVested { entry, amount, nonce, time, .. } => json!({
            "kind": "claim_vested", "entry": hex::encode(entry), "amount": amount.to_string(), "nonce": nonce, "time": time
        }),
        // The signers are named by their position in the entry's `revokers` (`rand_getVesting`);
        // the recipient is the entry's treasury by rule, so it is not repeated here.
        Action::RevokeVesting { entry, unvested, nonce, time, signatures, .. } => json!({
            "kind": "revoke_vesting", "entry": hex::encode(entry), "unvested": unvested.to_string(), "nonce": nonce, "time": time,
            "signers": signatures.iter().map(|s| s.index).collect::<Vec<_>>()
        }),
        Action::BondVested { entry, validator, amount, registration, nonce, .. } => json!({
            "kind": "bond_vested", "entry": hex::encode(entry), "validator": validator.to_base58(),
            "amount": amount.to_string(), "registers": registration.is_some(), "nonce": nonce
        }),
        Action::UnbondVested { entry, amount, nonce, .. } => json!({
            "kind": "unbond_vested", "entry": hex::encode(entry), "amount": amount.to_string(), "nonce": nonce
        }),
        // Audit v6, STAKE-2: the validator set's vote to admit a key to the register. The
        // candidate as the address a registration will carry and as the key itself (hex), and
        // the voters by address, in the order the action lists them.
        Action::AdmitValidator { candidate, signatures } => json!({
            "kind": "admit_validator",
            "candidate": candidate.address().to_base58(),
            "candidate_key": candidate.to_hex(),
            "voters": signatures.iter().map(|(key, _)| key.address().to_base58()).collect::<Vec<_>>(),
        }),
        // Audit v6, STAKE-1: the evidence of a leader equivocation — the offender, the view, and
        // the two headers by hash and height. The headers themselves (each a certificate of
        // Dilithium2 votes) are on the raw transaction for whoever wants to re-verify them.
        Action::SlashEquivocation { first, second } => json!({
            "kind": "slash_equivocation",
            "offender": first.header.proposer.address().to_base58(),
            "view": first.header.view,
            "first": { "hash": first.hash().to_hex(), "height": first.header.height },
            "second": { "hash": second.hash().to_hex(), "height": second.header.height },
        }),
        // RPL-2. A call's fields, then the transition the proof vouches for and the ledger
        // applied — all of it public by design (spec §2, §9): the cells read and written, what
        // the bundle's burn fields were to the program (`inflow`; the amounts are the bundle's
        // `burn_r` / `burn_a` / `burn_asset` above), and every note paid out or minted. The
        // wallet's public-note scan keys on the kind string `invoke`: do not rename it.
        //
        // Issue #168: an `InvokeAt` is rendered the same way under the kind `invoke_at`, with
        // the reference block it names (`ref_height`); an `invoke`'s object is unchanged.
        Action::Invoke { program, proof, input_envelope, transition }
        | Action::InvokeAt { program, proof, input_envelope, transition, .. } => {
            use randprotocol_core::ledger::program_state::Inflow;
            let ref_height = t.action.invoke().and_then(|i| i.ref_height);
            // A payout note's `time` is the bundle's. An invoke always rides one; without it
            // (no committed transaction is) the notes are not computable and 0 is rendered.
            let time = t.bundle.as_ref().map_or(0, |b| b.time);
            let payouts = |ps: &[randprotocol_core::ledger::program_state::Payout]| {
                ps.iter().map(|p| payout_json(p, time, executor)).collect::<Vec<_>>()
            };
            let mut v = json!({
                "kind": if ref_height.is_some() { "invoke_at" } else { "invoke" }, "program": program.to_hex(), "proof_len": proof.len(),
                "input_envelope_len": input_envelope.as_ref().map(|e| e.len() as u64),
                "transition": {
                    "reads": transition.reads.iter().map(cell_json).collect::<Vec<_>>(),
                    "writes": transition.writes.iter().map(cell_json).collect::<Vec<_>>(),
                    "inflow": match transition.inflow {
                        Inflow::None => "none",
                        Inflow::Deposit => "deposit",
                        Inflow::Burn => "burn",
                    },
                    "pays": payouts(&transition.pays),
                    "mints": payouts(&transition.mints),
                },
            });
            if let Some(h) = ref_height {
                v["ref_height"] = json!(h);
            }
            v
        }
        // Multisig accounts. A create names its salt, threshold and how many signers (the keys
        // are on the raw transaction, and `rand_getMultisig` lists them once the account exists);
        // its funding and a deposit's are the bundle's `burn_r` / `burn_a` / `burn_asset` above.
        Action::CreateMultisig { salt, signers, threshold } => json!({
            "kind": "create_multisig", "salt": hex::encode(salt), "threshold": threshold, "signer_count": signers.len()
        }),
        Action::MultisigDeposit { account } => json!({ "kind": "multisig_deposit", "account": hex::encode(account) }),
        // A pay's notes are public as an invoke's are: each payout with every word of its note
        // and the leaf the chain appended, stamped with the action's own `time`. The signers by
        // their position in the account's list.
        Action::MultisigPay { account, nonce, time, pays, signatures } => json!({
            "kind": "multisig_pay", "account": hex::encode(account), "nonce": nonce, "time": time,
            "pays": pays.iter().map(|p| payout_json(p, *time, executor)).collect::<Vec<_>>(),
            "signers": signatures.iter().map(|s| s.index).collect::<Vec<_>>(),
        }),
        // A rotate: the new set by count (`signer_count`, so `signers` always means indices, as
        // in a pay), and which of the old set signed it, by position.
        Action::MultisigRotate { account, nonce, signers, threshold, signatures } => json!({
            "kind": "multisig_rotate", "account": hex::encode(account), "nonce": nonce, "threshold": threshold,
            "signer_count": signers.len(), "signed_by": signatures.iter().map(|s| s.index).collect::<Vec<_>>(),
        }),
        // The validator set's vote on the RAND/USD price (`fees.usd_subsidy`): the price as a
        // decimal string of micro-dollars per RAND, the nonce, and the voters by address in the
        // order the action lists them — `AdmitValidator`'s rendering.
        Action::SetRandPrice { price_micros_per_rand, nonce, votes } => json!({
            "kind": "set_rand_price",
            "price_micros_per_rand": price_micros_per_rand.to_string(),
            "nonce": nonce,
            "voters": votes.iter().map(|(key, _)| key.address().to_base58()).collect::<Vec<_>>(),
        }),
        // The randomness beacon (genesis `beacon`): a block's first transaction, the proposer's
        // reveal; and a validator's new commitment with its nonce.
        Action::BeaconReveal { reveal } => json!({ "kind": "beacon_reveal", "reveal": hex::encode(reveal) }),
        Action::BeaconCommit { validator, commitment, nonce, .. } => json!({
            "kind": "beacon_commit",
            "validator": validator.to_base58(),
            "commitment": hex::encode(commitment),
            "nonce": nonce,
        }),
        // The second hardening fork (v0.8.11): the set's ceiling vote — `AdmitValidator`'s
        // rendering, the ceiling as a decimal string like every amount — and the PQ quorum's
        // cancel, `CancelRotation`'s with the quorum's signer indices.
        Action::AdmitStake { validator, ceiling, signatures } => json!({
            "kind": "admit_stake",
            "validator": validator.to_base58(),
            "ceiling": ceiling.to_string(),
            "voters": signatures.iter().map(|(key, _)| key.address().to_base58()).collect::<Vec<_>>(),
        }),
        Action::CancelRotationQuorum { kind, nonce, pq_signatures } => json!({
            "kind": "cancel_rotation_quorum",
            "rotation_kind": match kind { 0 => "pq_guardians", 1 => "pause_key", _ => "unknown" },
            "nonce": nonce,
            "pq_signers": pq_signatures.iter().map(|s| s.index).collect::<Vec<_>>(),
        }),
    };
    json!({
        "hash": t.hash().to_hex(),
        "chain_id": t.chain_id,
        "bundle": bundle,
        "action": action,
    })
}

/// Ask the node loop where the chain is in its epoch schedule.
async fn epoch_info(st: &RpcState) -> Result<EpochInfo, RpcError> {
    let (reply, rx) = oneshot::channel();
    st.node.send(NodeCommand::Epoch { reply }).await.map_err(|_| RpcError::internal("node loop closed"))?;
    rx.await.map_err(|_| RpcError::internal("node loop dropped reply"))
}

async fn dispatch(st: &RpcState, req: &Request) -> Result<Value, RpcError> {
    let p = &req.params;
    match req.method.as_str() {
        "rand_chainId" => Ok(json!(st.chain_id)),
        "rand_tokenInfo" => Ok(json!({ "symbol": TOKEN_SYMBOL, "decimals": TOKEN_DECIMALS })),
        "rand_getVersion" => {
            let s = st.status.read().unwrap_or_else(|e| e.into_inner());
            Ok(json!({
                "version": env!("CARGO_PKG_VERSION"), "git_sha": GIT_SHA, "chain_id": st.chain_id,
                "hc_bundle": s.hc_bundle, "hc_auth": s.hc_auth, "fri_profile": s.fri_profile,
            }))
        }
        "rand_getGenesisHash" => Ok(json!(st.storage.genesis_hash().map_err(RpcError::internal)?.to_hex())),
        "rand_getHealth" => {
            let s = st.status.read().unwrap_or_else(|e| e.into_inner()).clone();
            Ok(health_json(&s))
        }
        "rand_sendTransaction" => {
            let raw: String = param(p, 0, "tx")?;
            let bytes = decode_hex_body(&raw).ok_or_else(|| RpcError::invalid_params("tx must be hex"))?;
            let tx = Transaction::decode(&bytes).map_err(|e| RpcError::invalid_params(format!("tx decode: {e}")))?;
            // The body limit admits more than a block can carry — two `max_proof_bytes` proofs
            // are a legal `Call` by the per-part caps and can still be over `max_block_bytes` — so
            // refuse one here rather than handing the node loop a transaction no block could ever
            // include. Admission refuses it too (`TxError::TransactionTooLarge`); this keeps it off
            // the loop. The chain's own block cap, from its genesis.
            let encoded_len = tx.encoded_len();
            let max_block_bytes = st.limits.max_block_bytes;
            if encoded_len > max_block_bytes {
                return Err(RpcError::rejected(format!(
                    "transaction of {encoded_len} bytes exceeds the {max_block_bytes} byte block limit"
                )));
            }
            let (reply, rx) = oneshot::channel();
            st.node
                .send(NodeCommand::SubmitTx { tx, reply })
                .await
                .map_err(|_| RpcError::internal("node loop closed"))?;
            // Issue #157: the hash comes back only from `Node::on_verdict`, after the transaction
            // verified and was stemmed or broadcast (`docs/rpc.md`, "What a hash means").
            match rx.await.map_err(|_| RpcError::internal("node loop dropped reply"))? {
                Ok(h) => Ok(json!(h.to_hex())),
                Err(MempoolError::AdmissionBusy(b)) => Err(RpcError::busy(b)),
                Err(e) => Err(RpcError::rejected(e.to_string())),
            }
        }
        "rand_mint" => {
            // Before any parameter is read: who is asking (monorepo #100, item 4).
            require_direct_loopback(st, "rand_mint")?;
            let to = parse_shielded(p, 0)?;
            let amount: u64 = match p.get(1) {
                None | Some(Value::Null) => randprotocol_core::FAUCET_MAX_UNITS,
                Some(v) => {
                    let s: String = serde_json::from_value(v.clone())
                        .map_err(|_| RpcError::invalid_params("amount must be a string of units"))?;
                    s.parse().map_err(|_| RpcError::invalid_params("amount must be a string of units"))?
                }
            };
            let (reply, rx) = oneshot::channel();
            st.node
                .send(NodeCommand::Mint { to, amount, reply })
                .await
                .map_err(|_| RpcError::internal("node loop closed"))?;
            match rx.await.map_err(|_| RpcError::internal("node loop dropped reply"))? {
                Ok(h) => Ok(json!(h.to_hex())),
                Err(e) => Err(RpcError::rejected(e)),
            }
        }
        // ---- the shielded pool ----
        "rand_getCommitments" => {
            let from: u64 = param(p, 0, "from_index")?;
            let limit = parse_limit(p, 1)?;
            let rows = st.storage.notes_from(from, limit).map_err(RpcError::internal)?;
            Ok(json!(rows
                .into_iter()
                .map(|(index, r)| json!({
                    "index": index,
                    "cm": word8_to_hex(&r.cm),
                    "envelope": envelope_json(&r.envelope),
                    "height": r.height,
                }))
                .collect::<Vec<_>>()))
        }
        // `rand_getCommitments` less each envelope's body: what a scan needs to tell its own leaves
        // from everyone else's (`scan` is `kem_ct ‖ to_receiver ‖ to_sender`, base64, 1 208 bytes
        // for every envelope a wallet seals). A wallet trial-opens the heads and asks
        // `rand_getCommitments` only for the leaves one of its keys opens — about a third of the
        // bytes of a full page for the same answer.
        "rand_getScanLeaves" => {
            if !st.scan_leaves {
                return Err(RpcError {
                    code: -32601,
                    message: "rand_getScanLeaves is disabled on this node (--disable-scan-leaves, audit v12 RPC-201): \
                              a scan that reads heads and then fetches its own leaves tells the node which leaves it owns. \
                              Upgrade the wallet to rand v0.8.3 or later, which scans with rand_getCommitments"
                        .into(),
                    data: None,
                });
            }
            // RPC-201: who still calls it decides when it can go. No caller is recorded, only
            // the count, at 1, 2, 4, 8, … served calls since the node started.
            let served = SCAN_LEAVES_SERVED.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            if served.is_power_of_two() {
                tracing::warn!(
                    served,
                    "rand_getScanLeaves served {served} time(s) since start: a wallet before v0.8.3 is scanning through this node, \
                     which shows it the leaves that wallet owns (RPC-201; --disable-scan-leaves refuses the method)"
                );
            }
            let from: u64 = param(p, 0, "from_index")?;
            let limit = parse_limit(p, 1)?;
            let rows = st.storage.notes_from(from, limit).map_err(RpcError::internal)?;
            Ok(json!(rows
                .into_iter()
                .map(|(index, r)| json!({
                    "index": index,
                    "cm": word8_to_hex(&r.cm),
                    "scan": scan_head_b64(&r.envelope),
                    "height": r.height,
                }))
                .collect::<Vec<_>>()))
        }
        "rand_getNullifiers" => {
            let from: u64 = param(p, 0, "from_height")?;
            let limit = parse_limit(p, 1)?;
            // Scans and sorts the whole family (the rows are keyed by nullifier, not height), so
            // it grows with the chain and does not belong on a runtime worker.
            let storage = st.storage.clone();
            let rows = blocking(st, move || storage.nullifiers_from(from, limit)).await?;
            Ok(json!(rows
                .into_iter()
                .map(|(height, nf)| json!({ "height": height, "nullifier": word8_to_hex(&nf) }))
                .collect::<Vec<_>>()))
        }
        // A range of blocks with everything a light wallet needs and nothing it does not: the
        // commitments each transaction created with their leaf indices and envelopes, and the
        // nullifiers it spent. Zcash's `CompactBlock` by another name (`docs/rpc-comparison.md` §4),
        // and the reason a sync is one round-trip per page instead of two per block.
        "rand_getCompactBlocks" => {
            let from: u64 = param(p, 0, "from_height")?;
            let to: u64 = param(p, 1, "to_height")?;
            if to < from {
                return Err(RpcError::invalid_params(format!("to_height {to} is below from_height {from}")));
            }
            let first = from.max(1);
            if to >= first {
                refuse_pruned(st, first)?;
            }
            let to = to.min(from.saturating_add(MAX_COMPACT_BLOCKS - 1));
            let storage = st.storage.clone();
            // Reads every block in the range and scans a slice of the notes family: linear in the
            // range, so it goes on the blocking pool like the other unbounded reads here.
            let out = blocking(st, move || {
                let head = storage.head()?.height;
                let to = to.min(head);
                let mut rows: Vec<Value> = Vec::new();
                let mut emitted = 0usize;
                // v0.6.8: a fee note belongs to the bridge action that made it.
                let (fees, tokens) = (storage.bridge_fees()?, storage.tokens()?);
                let fee_ctx = fees.as_ref().zip(tokens.as_ref());
                for h in from..=to {
                    let Some(b) = storage.block_by_height(h)? else { break };
                    // Always emit the first block whole, however many notes it holds, so a client
                    // is never stuck behind one fat block; after that the page cap ends the reply.
                    if !rows.is_empty() && emitted >= MAX_PAGE {
                        break;
                    }
                    let notes = storage.notes_in_heights(h, h, usize::MAX)?;
                    emitted += notes.len();
                    rows.push(compact_block_json(&b, &notes, fee_ctx));
                }
                Ok(rows)
            })
            .await?;
            Ok(json!(out))
        }
        // A node that caught up in one sync batch longer than the anchor window only stores
        // rows for the heights that batch covered, so `getAnchor` can answer "no anchor at
        // height h" for a height the chain really did pass through; ask for the head instead,
        // which is the only anchor a prover should build against anyway.
        "rand_getAnchor" => {
            let (height, root) = match p.get(0) {
                None | Some(Value::Null) => {
                    st.storage.latest_anchor().map_err(RpcError::internal)?.ok_or_else(|| RpcError::not_found("no anchor"))?
                }
                Some(_) => {
                    let h: u64 = param(p, 0, "height")?;
                    let root = st
                        .storage
                        .anchor(h)
                        .map_err(RpcError::internal)?
                        .ok_or_else(|| RpcError::not_found(format!("no anchor at height {h}")))?;
                    (h, root)
                }
            };
            Ok(json!({ "height": height, "root": word8_to_hex(&root) }))
        }
        "rand_getWitness" => {
            let index: u64 = param(p, 0, "index")?;
            // Reads every leaf and rebuilds a full depth-32 tree to fold one path: the most
            // expensive read this node serves, and unbounded in the chain's size.
            let (storage, executor) = (st.storage.clone(), st.executor.clone());
            let _slot = witness_slot().await?;
            match blocking(st, move || storage.witness(index, executor.as_ref())).await? {
                None => Ok(Value::Null),
                Some((root, path)) => Ok(json!({
                    "index": index,
                    "root": word8_to_hex(&root),
                    "path": path.iter().map(word8_to_hex).collect::<Vec<_>>(),
                })),
            }
        }
        // `rand_getWitness`, folded over many leaves in one tree build: a wallet proving several
        // notes at once pays for the rebuild once instead of once per note.
        "rand_getWitnesses" => {
            let indices: Vec<u64> = param(p, 0, "indices")?;
            if indices.is_empty() || indices.len() > MAX_WITNESSES {
                return Err(RpcError::invalid_params(format!("indices must hold 1 to {MAX_WITNESSES} leaf indices")));
            }
            let (storage, executor) = (st.storage.clone(), st.executor.clone());
            let idx = indices.clone();
            let _slot = witness_slot().await?;
            let (root, paths) = blocking(st, move || storage.witnesses(&idx, executor.as_ref())).await?;
            let witnesses: Vec<Value> = indices
                .iter()
                .zip(paths)
                .map(|(i, p)| json!({
                    "index": i,
                    "path": p.map(|p| p.iter().map(word8_to_hex).collect::<Vec<_>>()),
                }))
                .collect();
            Ok(json!({ "root": word8_to_hex(&root), "witnesses": witnesses }))
        }
        "rand_getTreeInfo" => {
            let next_index = st.storage.notes_count().map_err(RpcError::internal)?;
            let root = st.storage.tree().map_err(RpcError::internal)?.root();
            let nullifiers = st.storage.nullifiers_count().map_err(RpcError::internal)?;
            Ok(json!({ "next_index": next_index, "root": word8_to_hex(&root), "nullifiers": nullifiers }))
        }
        // ---- node-side viewing keys (`docs/rpc-comparison.md` §4) ----
        // The Zcash `z_importviewingkey` analogue, and the one deliberate exception to "the node
        // never holds a key": an operator hands this node a viewing key and the node scans for
        // that key's notes on the holder's behalf — what a block explorer runs a node *for*. The
        // RPC layer has no type for a *spend* key, so nothing here can move value. Imports are
        // in memory only; a restart clears them.
        "rand_importViewingKey" => {
            require_loopback(st, "rand_importViewingKey")?;
            let nk = parse_viewing_key(p, 0)?;
            let rescan_from_height: u64 = match p.get(1) {
                None | Some(Value::Null) => 0,
                Some(_) => param(p, 1, "rescan_from_height")?,
            };
            let (viewing, storage) = (st.viewing.clone(), st.storage.clone());
            blocking_viewing(st, move || {
                // The cursor starts at the first leaf of that height (one binary search), so the
                // scan never reads — let alone trial-decrypts — anything earlier.
                let start = storage.first_note_at_or_after(rescan_from_height)?;
                let mut reg = viewing.write().unwrap_or_else(|e| e.into_inner());
                let imported = reg.import(*nk, rescan_from_height, start)?;
                Ok(json!({ "imported": imported, "rescan_from_height": rescan_from_height, "viewing_keys": reg.len() }))
            })
            .await
        }
        // The scan is lazy and lives here: import only records the key, and each call advances
        // the cursor by at most `viewing::MAX_SCAN_ROWS` leaves (the rescan-range cap), so one
        // request can never make the node re-walk unbounded history.
        "rand_getViewingNotes" => {
            require_loopback(st, "rand_getViewingNotes")?;
            let nk = parse_viewing_key(p, 0)?;
            let from_index: u64 = match p.get(1) {
                None | Some(Value::Null) => 0,
                Some(_) => param(p, 1, "from_index")?,
            };
            let limit = parse_limit(p, 2)?;
            let (viewing, storage) = (st.viewing.clone(), st.storage.clone());
            blocking_viewing(st, move || {
                // The registry's lock is held for the lookup alone; the scan below runs under this
                // key's own lock (audit v3, VK-1). Holding the registry across the scan blocked
                // every other viewing call *and* the node loop's `publish_status`, so one scan
                // stalled consensus for as long as it ran.
                let handle = {
                    let reg = viewing.read().unwrap_or_else(|e| e.into_inner());
                    reg.handle(&nk).ok_or(ViewingError::NotImported)?
                };
                let mut guard = handle.lock().unwrap_or_else(|e| e.into_inner());
                let import = &mut *guard;
                crate::viewing::advance(&storage, import, crate::viewing::MAX_SCAN_ROWS)?;
                let next_index = storage.notes_count()?;
                let mut notes = Vec::new();
                for n in import.notes.iter().filter(|n| n.index >= from_index).take(limit) {
                    // A received note's nullifier is a function of this key, so its spent state is
                    // a point lookup served fresh on every call; a sent note belongs to someone
                    // else and has neither.
                    let (nullifier, spent) = match n.role {
                        crate::viewing::Role::Received => {
                            let nf = import.vk.nullifier(&n.cm);
                            (Some(word8_to_hex(&nf)), Some(storage.nullifier_height(&nf)?.is_some()))
                        }
                        crate::viewing::Role::Sent | crate::viewing::Role::SentUnverified => (None, None),
                    };
                    notes.push(json!({
                        "index": n.index, "cm": word8_to_hex(&n.cm), "height": n.height,
                        "role": n.role.as_str(), "note": note_json(&n.note, n.memo.as_deref()),
                        "nullifier": nullifier, "spent": spent,
                    }));
                }
                Ok(json!({
                    "scanned_index": import.scanned_index,
                    "next_index": next_index,
                    "complete": import.scanned_index >= next_index,
                    "notes": notes,
                }))
            })
            .await
        }
        // The other half of holding a key: giving it back. Without this an operator could not stop
        // a scan or free a slot short of restarting the node, and the key stayed in memory for the
        // process's life (audit v3, VK-2).
        "rand_removeViewingKey" => {
            require_loopback(st, "rand_removeViewingKey")?;
            let nk = parse_viewing_key(p, 0)?;
            let mut reg = st.viewing.write().unwrap_or_else(|e| e.into_inner());
            let removed = reg.remove(&nk);
            Ok(json!({ "removed": removed, "viewing_keys": reg.len() }))
        }
        // ---- confidential computation ----
        "rand_getProgram" => {
            let id = parse_hash(p, 0)?;
            match st.storage.program(&id).map_err(RpcError::internal)? {
                None => Ok(Value::Null),
                Some(r) => Ok(json!({
                    "id": r.id.to_hex(), "base_pc": r.base_pc, "words_len": r.words.len(),
                    "code_hash": hex::encode(&r.code_hash), "deployed_at": r.deployed_at,
                    // The deploy-time public input (spec §5): its length, and the digest every
                    // call's proof is checked against — `null` for a program without one.
                    "public_words_len": r.public_len,
                    "public_digest": r.public_digest.as_ref().map(word8_to_hex),
                })),
            }
        }
        // A program's deploy-time public words, as hex of their little-endian bytes (8 hex digits
        // a word, the encoding `word8_to_hex` uses for a digest); `""` for a program without a
        // public input and `null` for an id no program has.
        "rand_getProgramPublic" => {
            let id = parse_hash(p, 0)?;
            if st.storage.program(&id).map_err(RpcError::internal)?.is_none() {
                return Ok(Value::Null);
            }
            let words = st.storage.program_public(&id).map_err(RpcError::internal)?.unwrap_or_default();
            Ok(json!(hex::encode(words.iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<u8>>())))
        }
        // ---- program state (RPL-2) ----
        // Public state by design (spec §2): a program's cells and its vault. All three answer
        // `{"enabled": false}` on a chain without the `program_state` section, and none checks
        // that the program exists — a program that was never deployed has no cell and no vault
        // row, which is what it is told. Read on the blocking pool: the state is one blob.
        //
        // One cell: `[program, key]` → `{"key", "value"}`; an absent cell reads as 64 zeros,
        // which is also what writing zeros leaves (the one encoding of "absent").
        "rand_getProgramCell" => {
            let program: ProgramId = parse_hash(p, 0)?;
            let key = parse_cell_key(p.get(1).ok_or_else(|| RpcError::invalid_params("missing param key"))?, "key")?;
            let storage = st.storage.clone();
            let Some(state) = blocking(st, move || storage.program_state()).await? else {
                return Ok(json!({ "enabled": false }));
            };
            Ok(cell_json(&randprotocol_core::ledger::program_state::Cell { key, value: state.cell(&program, &key) }))
        }
        // A program's cells in key order: `[program, {"after": key | null, "limit": n}]`, both
        // optional, at most `MAX_PROGRAM_CELLS_PAGE` a page. `next` is the last key served when
        // more follow — pass it back as `after` — and `null` on the last page.
        "rand_getProgramCells" => {
            let program: ProgramId = parse_hash(p, 0)?;
            let (after, limit) = match p.get(1) {
                None | Some(Value::Null) => (None, MAX_PROGRAM_CELLS_PAGE),
                Some(Value::Object(o)) => {
                    let after = match o.get("after") {
                        None | Some(Value::Null) => None,
                        Some(k) => Some(parse_cell_key(k, "after")?),
                    };
                    let limit = match o.get("limit") {
                        None | Some(Value::Null) => MAX_PROGRAM_CELLS_PAGE,
                        Some(n) => n
                            .as_u64()
                            .map(|n| (n.min(MAX_PROGRAM_CELLS_PAGE as u64) as usize).max(1))
                            .ok_or_else(|| RpcError::invalid_params("limit must be a non-negative integer"))?,
                    };
                    (after, limit)
                }
                Some(_) => return Err(RpcError::invalid_params("the second param is an object: {\"after\": key | null, \"limit\": n}")),
            };
            let storage = st.storage.clone();
            let Some(state) = blocking(st, move || storage.program_state()).await? else {
                return Ok(json!({ "enabled": false }));
            };
            // One past the page, to know whether anything follows it.
            let mut cells = state.cells_of(&program, after.as_ref(), limit + 1);
            let more = cells.len() > limit;
            cells.truncate(limit);
            let next = if more { cells.last().map(|c| word8_to_hex(&c.key)) } else { None };
            Ok(json!({ "cells": cells.iter().map(cell_json).collect::<Vec<_>>(), "next": next }))
        }
        // A program's vault: `[program]` → `[{"asset", "amount"}]`, ascending by asset index
        // (0 is RAND), amounts as decimal strings. A row at zero does not exist, so an empty
        // vault is `[]`.
        "rand_getProgramVault" => {
            let program: ProgramId = parse_hash(p, 0)?;
            let storage = st.storage.clone();
            let Some(state) = blocking(st, move || storage.program_state()).await? else {
                return Ok(json!({ "enabled": false }));
            };
            Ok(json!(state
                .vault_of(&program)
                .into_iter()
                .map(|(asset, amount)| json!({ "asset": asset, "amount": amount.to_string() }))
                .collect::<Vec<_>>()))
        }
        // Issue #168 (`docs/evm-block-context.md`): what the chain defines about a recent closed
        // block for a proof that names it as its reference block — the values, and the exact
        // words a version-2 invoke context carries for it (context words 11..28), which a
        // prover feeds its guest and the ledger rebuilds at admission. `[]` or `[null]` is the
        // newest closed block. `{"enabled": false}` on a chain without genesis
        // `program_state.reference_block_window`; a height outside the window is -32602 with
        // the ledger's own wording. Served from the stored ring, as of the committed head.
        // The randomness beacon (genesis `beacon`; `docs/evm-block-context.md` §11) as of the
        // committed head: the value, the commit delay, and every validator's commitment, commit
        // nonce and pending commitment — or one validator's, by address. `{"enabled": false}`
        // on a chain without the section.
        "rand_getBeacon" => {
            use randprotocol_core::Address;
            let delay = st.limits.program_state.as_ref().map_or(0, |p| p.beacon_commit_delay_blocks);
            if delay == 0 {
                return Ok(json!({ "enabled": false }));
            }
            let only: Option<Address> = match p.get(0) {
                None | Some(Value::Null) => None,
                Some(v) => {
                    let s = v.as_str().ok_or_else(|| RpcError::invalid_params("validator: an address"))?;
                    Some(Address::from_base58(s).map_err(|e| RpcError::invalid_params(format!("validator: {e}")))?)
                }
            };
            let storage = st.storage.clone();
            let (height, state) = blocking(st, move || Ok((storage.head_height()?.unwrap_or(0), storage.beacon()?))).await?;
            let state = state.ok_or_else(|| RpcError::internal("the chain has a beacon and the store holds no beacon state"))?;
            let row = |v: &Address, e: &randprotocol_core::ledger::beacon::BeaconEntry| {
                json!({
                    "validator": v.to_base58(),
                    "commitment": e.commitment.map(hex::encode),
                    "nonce": e.nonce,
                    "pending": e.pending.map(|(at, c)| json!({ "activates_at": at, "commitment": hex::encode(c) })),
                    // The commitment the validator's next block (at `height + 1` or later) opens.
                    "due": e.due_commitment(height.saturating_add(1)).map(hex::encode),
                })
            };
            let validators: Vec<Value> = match only {
                Some(v) => state.entries.get(&v).map(|e| row(&v, e)).into_iter().collect(),
                None => state.entries.iter().map(|(v, e)| row(v, e)).collect(),
            };
            Ok(json!({
                "enabled": true,
                "height": height,
                "value": hex::encode(state.value),
                "commit_delay_blocks": delay,
                "validators": validators,
            }))
        }
        "rand_getBlockContext" => {
            use randprotocol_core::ledger::program_state as ps;
            let window = st.limits.program_state.as_ref().map_or(0, |p| p.reference_block_window);
            if window == 0 {
                return Ok(json!({ "enabled": false }));
            }
            let asked: Option<u64> = match p.get(0) {
                None | Some(Value::Null) => None,
                Some(_) => Some(param(p, 0, "height")?),
            };
            let storage = st.storage.clone();
            let facts = blocking(st, move || storage.newest_block_facts(window as usize)).await?;
            let (Some(oldest), Some(newest)) = (facts.first().map(|f| f.height), facts.last().map(|f| f.height)) else {
                return Err(RpcError::not_found("no block has closed yet: block 0 is not a reference block"));
            };
            let height = asked.unwrap_or(newest);
            let Some(f) = facts.iter().find(|f| f.height == height) else {
                let e = if height > newest {
                    ps::ProgramStateError::FutureReferenceBlock { ref_height: height, newest: Some(newest) }
                } else {
                    ps::ProgramStateError::StaleReferenceBlock { ref_height: height, oldest, window }
                };
                return Err(RpcError::invalid_params(e.to_string()));
            };
            let words = f.context_words(st.chain_id);
            let randomness: [u32; 8] = words[ps::CTX_RANDOMNESS - ps::CONTEXT_HEADER_WORDS..][..8].try_into().expect("eight words");
            Ok(json!({
                "enabled": true,
                "height": f.height,
                "timestamp": f.timestamp_secs(),
                "timestamp_ms": f.timestamp_ms,
                "chain_id": st.chain_id,
                "basefee": f.basefee.to_string(),
                "has_randomness": words[ps::CTX_HAS_RANDOMNESS - ps::CONTEXT_HEADER_WORDS] != 0,
                "randomness": word8_to_hex(&randomness),
                "window": window,
                "oldest": oldest,
                "newest": newest,
                "context_version": ps::CONTEXT_VERSION_BLOCK,
                "offset": ps::CONTEXT_HEADER_WORDS,
                "words": words.to_vec(),
            }))
        }
        // ---- perps (RPL-3) ----
        // The exchange's public state, read from the head's stored section; `{"enabled": false}`
        // on a chain without it. What a prover (`perp-prover`) and the web page poll: the
        // genesis section, the proved root and height, the heights a next proof must cover,
        // each market's median and the two counts. Hex64 roots, decimal-string prices.
        "rand_getPerps" => {
            let storage = st.storage.clone();
            let (perps, head) =
                blocking(st, move || crate::storage::Result::Ok((storage.perps_head()?, storage.head()?.height))).await?;
            let Some(p) = perps else {
                return Ok(json!({ "enabled": false }));
            };
            // The lowest heights, which are what a state proof covers next: a chain nobody proves
            // on has a pending height per block, too many to walk and serve on a public call.
            let shown = (p.config.max_window_blocks as usize).max(MIN_PENDING_HEIGHTS_SHOWN);
            let storage = st.storage.clone();
            let (pending_heights, pending_more) = blocking(st, move || storage.perp_pending_heights(shown)).await?;
            let c = &p.config;
            let fork = st.perps_engine_v2;
            let mut out = json!({
                "enabled": true,
                "collateral_asset": c.collateral_asset,
                "max_tier": c.max_tier,
                "max_window_blocks": c.max_window_blocks,
                // PERP-101: whether blocks without perp inputs are elided from windows, and the
                // most heights one window spans then (0 without).
                "sparse_windows": c.sparse_windows,
                "max_window_heights": c.max_window_heights,
                // CON-60: the genesis engine program-height pin, 0 when unset (chain 21); a
                // prover proves at the canonical shape by default only when it is set.
                "engine_program_log_height": c.engine_program_log_height,
                // CON-601: the genesis' pinned state-proof keys (shape and file SHA-256 each),
                // empty when unset (chain 21); a state proof of any other shape is refused.
                "state_proof_keys": c.state_proof_keys,
                // PERP-5: the genesis cap on unproved digests, 0 when unset (chain 21).
                "max_pending_digests": c.max_pending_digests,
                "max_block_inputs": c.max_block_inputs,
                "min_deposit": c.min_deposit.to_string(),
                "engine_hc": word8_to_hex(&c.engine_hc),
                "genesis_root": word8_to_hex(&c.genesis_root),
                "markets": c.markets,
                "proved_root": word8_to_hex(&p.proved_root),
                "proved_height": p.proved_height,
                "head_height": head,
                "pending_heights": pending_heights,
                "pending_heights_more": pending_more,
                "medians": c
                    .markets
                    .iter()
                    .map(|m| json!({ "market": m.id, "price": p.median(m.id).to_string() }))
                    .collect::<Vec<_>>(),
                "accounts": p.account_count(),
                "pending_withdrawals": p.withdrawals().count(),
                // Audit v10, PERP-6: the gate and the collateral counters it reads.
                "bound_payouts": c.bound_payouts,
                "initial_collateral": c.initial_collateral.to_string(),
                "collateral_in": p.collateral_in.to_string(),
                "collateral_out": p.collateral_out.to_string(),
                "collateral_held": p.collateral_held().to_string(),
            });
            // Engine v2 fork (durian.market engine-v2 contract §9), only on a chain that runs one
            // — every other chain's answer is unchanged: the V2 pin and its height (a window with
            // `to_height` at or above it is proved by the V2 image), the block that records the
            // `Upgrade` (from the close of the block before it; null during the drain), whether
            // the next block takes withdrawal requests, the engine's applied mark per market as
            // the ledger mirrors it, and the refundable deposits waiting on a proof.
            if let (Some(f), Value::Object(o)) = (fork, &mut out) {
                o.insert(
                    "engine_v2".into(),
                    json!({
                        "hc": word8_to_hex(&f.hc),
                        "fork_height": f.fork_height,
                        "program_log_height": f.program_log_height,
                        "heartbeat_move_bps": f.heartbeat_move_bps,
                        "heartbeat_min_heights": f.heartbeat_min_heights,
                    }),
                );
                o.insert("upgraded_height".into(), json!(p.upgraded_height()));
                o.insert("withdrawals_paused".into(), json!(head.saturating_add(1) >= f.fork_height && !p.upgraded()));
                let marks: Vec<Value> = c
                    .markets
                    .iter()
                    .map(|m| {
                        let a = p.engine_v2_state().and_then(|v| v.marks.get(&m.id)).copied().unwrap_or_default();
                        json!({ "market": m.id, "mark": a.mark.to_string(), "priced": a.priced })
                    })
                    .collect();
                o.insert("marks".into(), json!(marks));
                o.insert("pending_refunds".into(), json!(p.refunds().count()));
            }
            Ok(out)
        }
        // One trading account by id (`[hex64]`): its key, its nonce window and the withdrawals
        // it has pending; `null` for an id the exchange does not hold — and on a chain without
        // the section, which holds none.
        "rand_getPerpAccount" => {
            let id =
                parse_cell_key(p.get(0).ok_or_else(|| RpcError::invalid_params("missing param account"))?, "account")?;
            let storage = st.storage.clone();
            let Some(perps) = blocking(st, move || storage.perps_head()).await? else {
                return Ok(Value::Null);
            };
            Ok(perps.account(&id).map(|a| perp_account_json(&perps, &id, a)).unwrap_or(Value::Null))
        }
        // The accounts in id order: `[{"after": hex64 | null, "limit": n}]`, both optional, at
        // most `MAX_PERP_ACCOUNTS_PAGE` a page; `next` is the last id served when more follow.
        // A chain without the section has no account: an empty last page.
        "rand_getPerpAccounts" => {
            let (after, limit) = match p.get(0) {
                None | Some(Value::Null) => (None, MAX_PERP_ACCOUNTS_PAGE),
                Some(Value::Object(o)) => {
                    let after = match o.get("after") {
                        None | Some(Value::Null) => None,
                        Some(k) => Some(parse_cell_key(k, "after")?),
                    };
                    let limit = match o.get("limit") {
                        None | Some(Value::Null) => MAX_PERP_ACCOUNTS_PAGE,
                        Some(n) => n
                            .as_u64()
                            .map(|n| (n.min(MAX_PERP_ACCOUNTS_PAGE as u64) as usize).max(1))
                            .ok_or_else(|| RpcError::invalid_params("limit must be a non-negative integer"))?,
                    };
                    (after, limit)
                }
                Some(_) => {
                    return Err(RpcError::invalid_params(
                        "the param is an object: {\"after\": account | null, \"limit\": n}",
                    ))
                }
            };
            let storage = st.storage.clone();
            let Some(perps) = blocking(st, move || storage.perps_head()).await? else {
                return Ok(json!({ "accounts": [], "next": null }));
            };
            // One past the page, to know whether anything follows it.
            let mut page = perps.accounts(after.as_ref(), limit + 1);
            let more = page.len() > limit;
            page.truncate(limit);
            let next = if more { page.last().map(|(id, _)| word8_to_hex(id)) } else { None };
            Ok(json!({
                "accounts": page.iter().map(|(id, a)| perp_account_json(&perps, id, a)).collect::<Vec<_>>(),
                "next": next,
            }))
        }
        // A closed block's perp input words (`[height]`), what a prover runs the engine over:
        // `{"height", "digest", "words"}` — the digest the ledger recorded while the height is
        // pending, else recomputed over the stored words (the same `perp_digest`, domain 21).
        // `null` for a height this node holds no row for: a proof covered it, it is above the
        // head, or the chain has no `perps` section.
        "rand_getPerpInputs" => {
            let height: u64 = param(p, 0, "height")?;
            let storage = st.storage.clone();
            let (words, recorded) =
                blocking(st, move || crate::storage::Result::Ok((storage.perp_inputs(height)?, storage.perp_digest(height)?)))
                    .await?;
            let Some(words) = words else {
                return Ok(Value::Null);
            };
            let digest = recorded.unwrap_or_else(|| {
                use randprotocol_core::ledger::perps::{domain, perp_digest};
                perp_digest(st.executor.as_ref(), domain::BLOCK, &words)
            });
            Ok(json!({ "height": height, "digest": word8_to_hex(&digest), "words": words }))
        }
        // A multisig account: `[id]` (64 hex) → its signers (hex public keys, in list order — a
        // signature names its signer by position), threshold, nonce and vault (ascending by
        // asset, amounts as decimal strings), `null` for an id the register does not hold,
        // `{"enabled": false}` on a chain without the `multisig` section.
        "rand_getMultisig" => {
            let id: [u8; 32] = parse_hash(p, 0)?.0;
            let storage = st.storage.clone();
            // One row read (MSA-4), not the register: an account's row by id.
            let Some(account) = blocking(st, move || storage.multisig_enabled()?.then(|| storage.multisig_account(&id)).transpose()).await? else {
                return Ok(json!({ "enabled": false }));
            };
            Ok(account.map_or(Value::Null, |a| {
                json!({
                    "enabled": true, "id": hex::encode(id),
                    "signers": a.signers.iter().map(|k| k.to_hex()).collect::<Vec<_>>(),
                    "threshold": a.threshold, "nonce": a.nonce,
                    "vault": a.vault.iter().map(|(asset, amount)| json!({ "asset": asset, "amount": amount.to_string() })).collect::<Vec<_>>(),
                })
            }))
        }
        "rand_getLimits" => {
            let mut limits = st.limits.clone();
            // Spec §7.1, §8: under a `gas` section the prices reported are the tip's current
            // ones, not this process's genesis snapshot — `tip_gas_prices` tracks `dynamic`'s
            // moves through the published status; a non-`dynamic` section's own fixed prices are
            // already correct in `limits` and this is then a no-op.
            if limits.gas_metering == Some("circuit") {
                let (gas_price, byte_price) = tip_gas_prices(st);
                limits.gas_price = Some(gas_price);
                limits.byte_price = Some(byte_price);
            }
            Ok(json!(limits))
        }
        "rand_getProgramCode" => {
            let id = parse_hash(p, 0)?;
            Ok(st
                .storage
                .program(&id)
                .map_err(RpcError::internal)?
                .map(|r| json!({ "base_pc": r.base_pc, "words": r.words }))
                .unwrap_or(Value::Null))
        }
        "rand_getReceipt" => {
            let h = parse_hash(p, 0)?;
            Ok(st.storage.receipt(&h).map_err(RpcError::internal)?.map(|r| receipt_json(&r)).unwrap_or(Value::Null))
        }
        // A program's receipts, height then index, the index Task 2 built for it. `limit` is
        // clamped rather than refused, like `rand_getCompactBlocks`'s page, but it is a soft
        // floor: a page never splits a height, so it may exceed `limit` by the rest of its last
        // height's calls, bounded by however many calls one block can hold. `next_height` is the
        // first height this page did not serve, `null` once the range is exhausted.
        "rand_getReceipts" => {
            let program: ProgramId = parse_hash(p, 0)?;
            let from: u64 = param(p, 1, "from_height")?;
            let to: u64 = param(p, 2, "to_height")?;
            if to < from {
                return Err(RpcError::invalid_params(format!("to_height {to} is below from_height {from}")));
            }
            let first = from.max(1);
            if to >= first {
                refuse_pruned(st, first)?;
            }
            let limit = match p.get(3) {
                Some(Value::Null) | None => MAX_RECEIPTS_PAGE,
                Some(_) => param::<usize>(p, 3, "limit")?.clamp(1, MAX_RECEIPTS_PAGE),
            };
            let storage = st.storage.clone();
            let (rows, next) = blocking(st, move || storage.receipts_for_program(&program, from, to, limit)).await?;
            Ok(json!({ "receipts": rows.iter().map(receipt_json).collect::<Vec<_>>(), "next_height": next }))
        }
        // The sealed transcript of a call's private inputs (spec §6.1), verbatim, in hex. The
        // node holds no key that opens it and never looks inside: it is served so that the
        // caller's viewing key, a per-call key, or the auditor named when it was sealed can
        // (`randprotocol_zkvm::call_envelope`). `null` for a call that published none, for a
        // transaction that is not a call, and for a hash this node has no receipt for.
        "rand_getCallEnvelope" => {
            let h = parse_hash(p, 0)?;
            Ok(st
                .storage
                .receipt(&h)
                .map_err(RpcError::internal)?
                .and_then(|r| r.input_envelope.map(|e| (r.tx, r.h_in, e)))
                .map(|(tx, h_in, e)| {
                    json!({
                        "tx": tx.to_hex(),
                        // Repeated from the receipt so one request is enough to open the
                        // envelope: it is the AEAD associated data every part below is bound to.
                        "h_in": word8_to_hex(&h_in),
                        "kem_ct": hex::encode(&e.kem_ct),
                        "to_sender": hex::encode(&e.to_sender),
                        "to_auditor": hex::encode(&e.to_auditor),
                        "body": hex::encode(&e.body),
                    })
                })
                .unwrap_or(Value::Null))
        }
        "rand_estimateFee" => {
            let spec: Value = param(p, 0, "spec")?;
            let kind = spec.get("kind").and_then(|k| k.as_str()).unwrap_or_default();
            let fee = match kind {
                // Every transaction that carries a bundle pays the base; `Action::None` is the
                // plain shielded transfer, so its floor is the base alone.
                "bundle" => randprotocol_core::gas::BUNDLE_BASE,
                "deploy" => {
                    let words = spec.get("words").and_then(|w| w.as_u64()).unwrap_or(0) as usize;
                    if words > st.limits.max_program_words {
                        return Err(RpcError::invalid_params(format!(
                            "words must be at most {} (this chain's program cap)",
                            st.limits.max_program_words
                        )));
                    }
                    // The deploy-time public input (spec §5), paid for per word like code. Parsed
                    // strictly, as a call's `bytes` is: absent or null is 0, anything but a
                    // non-negative integer is refused rather than silently priced as 0.
                    let public = match spec.get("public_words") {
                        None | Some(Value::Null) => 0,
                        Some(w) => w
                            .as_u64()
                            .and_then(|w| usize::try_from(w).ok())
                            .ok_or_else(|| RpcError::invalid_params("public_words must be a non-negative integer"))?,
                    };
                    if public > st.limits.max_program_public_words {
                        return Err(RpcError::invalid_params(format!(
                            "public_words must be at most {} (this chain's public input cap)",
                            st.limits.max_program_public_words
                        )));
                    }
                    // `fee_floor(&Action::Deploy { words: vec![0; words], .. })` would compute the
                    // same number, but only after allocating a throwaway `words`-long `Vec<u32>`
                    // (up to `max_program_words`, i.e. up to 256 KiB) on every estimate call —
                    // `deploy_fee` is the pure per-word term `fee_floor` itself adds to
                    // `BUNDLE_BASE` for a deploy, so call it directly instead.
                    randprotocol_core::gas::BUNDLE_BASE + randprotocol_core::gas::deploy_fee(words + public)
                }
                // RPL-2: an invoke carries a call proof and is priced as a call, plus the
                // chain's `cell_fee` for each cell it creates (`created_cells`, optional, 0
                // without it — the caller counts them: a write of a non-zero value to a cell
                // that reads as zeros). Refused on a chain without the `program_state` section.
                "call" | "invoke" => {
                    let cells = match (kind, &st.limits.program_state) {
                        ("invoke", None) => {
                            return Err(RpcError::invalid_params("this chain has no program_state section: no invoke is admitted"));
                        }
                        ("invoke", Some(ps)) => {
                            let created = match spec.get("created_cells") {
                                None | Some(Value::Null) => 0,
                                Some(c) => c
                                    .as_u64()
                                    .filter(|c| *c <= ps.max_writes as u64)
                                    .ok_or_else(|| RpcError::invalid_params(format!("created_cells must be an integer in 0..={}", ps.max_writes)))?,
                            };
                            ps.cell_fee.saturating_mul(created)
                        }
                        _ => 0,
                    };
                    let Some(n) = spec.get("tier").and_then(|t| t.as_u64()) else {
                        return Err(RpcError::invalid_params(format!("{kind} needs a tier")));
                    };
                    // Tiers are the even log2 heights 10..=20; `n as u8` alone would silently
                    // truncate (256 became tier 0).
                    let Ok(tier) = u8::try_from(n) else {
                        return Err(RpcError::invalid_params("tier must be one of 10, 12, 14, 16, 18, 20"));
                    };
                    if !(randprotocol_core::gas::MIN_TIER..=randprotocol_core::gas::MAX_TIER).contains(&tier) || tier % 2 != 0 {
                        return Err(RpcError::invalid_params("tier must be one of 10, 12, 14, 16, 18, 20"));
                    }
                    // The call's proof plus input-envelope bytes (`gas::call_bytes`), for the byte
                    // term (spec §7). Optional: without it this is the fee of a call under the free
                    // allowance, which is every call a default chain admits, and what this method
                    // answered before it took `bytes`.
                    let bytes = match spec.get("bytes") {
                        None | Some(Value::Null) => 0,
                        Some(b) => b
                            .as_u64()
                            .and_then(|b| usize::try_from(b).ok())
                            .ok_or_else(|| RpcError::invalid_params("bytes must be a non-negative integer"))?,
                    };
                    // Spec 2026-09-28 §8: the two hash-table heights of the header, optional,
                    // `0` = no table; a `u8` in range, else -32602.
                    let height = |name: &str| -> Result<u8, RpcError> {
                        match spec.get(name) {
                            None | Some(Value::Null) => Ok(0),
                            Some(v) => v
                                .as_u64()
                                .and_then(|h| u8::try_from(h).ok())
                                .filter(|h| *h <= 40)
                                .ok_or_else(|| RpcError::invalid_params(format!("{name} must be an integer in 0..=40"))),
                        }
                    };
                    let (klh, slh) = (height("keccak_log_height")?, height("sha256_log_height")?);
                    // Spec §3.3, §7.1, §8: under a chain's own `gas` section the floor is the
                    // *declared* limit's, not the decoded header's `gas_max` ceiling (Phase 0's
                    // node-policy rule below) — so the request must carry `gas`, and the answer is
                    // priced at the tip's current prices (`tip_gas_prices`, dynamic-aware).
                    if st.limits.gas_metering == Some("circuit") {
                        let gas_limit = match spec.get("gas") {
                            None | Some(Value::Null) => {
                                return Err(RpcError::invalid_params("under the gas section a call estimate needs its gas"));
                            }
                            Some(g) => g
                                .as_u64()
                                .ok_or_else(|| RpcError::invalid_params("gas must be a non-negative integer"))?,
                        };
                        let (gas_price, byte_price) = tip_gas_prices(st);
                        randprotocol_core::gas::circuit_call_floor(gas_price, byte_price, gas_limit, bytes).saturating_add(cells)
                    } else {
                        match (st.limits.gas_price, st.limits.byte_price) {
                            (Some(g), Some(b)) => randprotocol_core::gas::GasPolicy { gas_price: g, byte_price: b }.call_floor(tier, klh, slh, bytes),
                            _ => randprotocol_core::gas::BUNDLE_BASE + randprotocol_core::gas::call_fee(tier, bytes),
                        }
                        .saturating_add(cells)
                    }
                }
                _ => return Err(RpcError::invalid_params("kind must be bundle, deploy, call or invoke")),
            };
            // `fees.prove_base` (`docs/compute-optimization.md` §6.3) raises every bundle's floor
            // on an aggregating chain, every kind alike; 0 elsewhere.
            let prove_base = st.limits.fee_rules.as_ref().and_then(|f| f.prove_base).unwrap_or(0);
            Ok(json!(fee.saturating_add(prove_base).to_string()))
        }
        "rand_getTransaction" => {
            let h = parse_hash(p, 0)?;
            let tokens = st.storage.tokens().map_err(RpcError::internal)?;
            match st.storage.tx_location(&h).map_err(RpcError::internal)? {
                None => Ok(Value::Null),
                Some((height, index)) => {
                    let b = st.storage.block_by_height(height).map_err(RpcError::internal)?.ok_or_else(|| {
                        match floor_of(st) {
                            Ok(floor) if height < floor => RpcError::pruned(height, floor),
                            _ => RpcError::not_found("block missing"),
                        }
                    })?;
                    let tx = b.transactions.get(index as usize).ok_or_else(|| RpcError::not_found("tx index"))?;
                    Ok(json!({
                        "height": height,
                        "index": index,
                        "block_hash": b.hash().to_hex(),
                        "tx": tx_json_with(tx, tokens.as_ref(), st.storage.bridge_fees().map_err(RpcError::internal)?.as_ref(), st.executor.as_ref()),
                    }))
                }
            }
        }
        // Monero's `check_tx_proof` shape (`docs/rpc-comparison.md` §4): given a committed
        // transaction's hash and a per-transaction `TxKey`, report what that key discloses about
        // the transaction. Stateless — the key opens this one call's envelopes and is dropped;
        // nothing is registered, and a key that sealed nothing gets an empty list, not an error.
        "rand_checkTransaction" => {
            // Cheap before expensive: both byte parameters are parsed before any storage read.
            let h = parse_hash(p, 0)?;
            let key = parse_bytes32(p, 1, "key")?;
            let Some((height, index)) = st.storage.tx_location(&h).map_err(RpcError::internal)? else {
                return Ok(Value::Null);
            };
            let b = st.storage.block_by_height(height).map_err(RpcError::internal)?.ok_or_else(|| match floor_of(st) {
                Ok(floor) if height < floor => RpcError::pruned(height, floor),
                _ => RpcError::not_found("block missing"),
            })?;
            let tx = b.transactions.get(index as usize).ok_or_else(|| RpcError::not_found("tx index"))?;
            // The action's chain-computed notes — a deposit, a token mint, a registration's
            // initial mint or an invoke's payouts, the commitments the wire does not carry — as
            // the notes index appended them. Only an attestation needs the registry.
            let tokens = match &tx.action {
                Action::BridgeAttest { .. } => st.storage.tokens().map_err(RpcError::internal)?,
                _ => None,
            };
            let fees = match &tx.action {
                Action::BridgeAttest { .. } => st.storage.bridge_fees().map_err(RpcError::internal)?,
                _ => None,
            };
            let derived = derived_note_cms_with(tx, tokens.as_ref(), fees.as_ref(), st.executor.as_ref());
            let opened = crate::viewing::disclosed(tx, &derived, &randprotocol_zkvm::viewing::TxKey(key));
            if opened.is_empty() {
                return Ok(json!({ "tx": h.to_hex(), "height": height, "disclosed": [] }));
            }
            // Each opened note's leaf index, by matching its commitment against the block's own
            // slice of the tree — unique, because the ledger refuses duplicate commitments.
            let rows = st.storage.notes_in_heights(height, height, usize::MAX).map_err(RpcError::internal)?;
            let mut out = Vec::with_capacity(opened.len());
            for o in opened {
                let leaf = rows
                    .iter()
                    .find(|(_, r)| r.cm == o.cm)
                    .map(|(i, _)| *i)
                    .ok_or_else(|| RpcError::internal("the disclosed note's commitment is not a leaf of its block"))?;
                out.push(json!({
                    "output": match o.output {
                        // The action's one derived note: no slot to number.
                        single @ ("deposit" | "token_mint" | "initial_mint") => single.to_string(),
                        // `bundle:0..3`, `mint:0`, and an invoke's `payout:0..3` — the slot is
                        // the payout's place in the transition, pays then mints.
                        other => format!("{other}:{}", o.slot),
                    },
                    "cm": word8_to_hex(&o.cm),
                    "index": leaf,
                    "note": note_json(&o.note, o.memo.as_deref()),
                }));
            }
            Ok(json!({ "tx": h.to_hex(), "height": height, "disclosed": out }))
        }
        "rand_getBlockByHeight" => {
            let h: u64 = param(p, 0, "height")?;
            refuse_pruned(st, h)?;
            let tokens = st.storage.tokens().map_err(RpcError::internal)?;
            let block = st.storage.block_by_height(h).map_err(RpcError::internal)?;
            Ok(block.map(|b| block_json(&b, tokens.as_ref(), st.executor.as_ref(), &st.storage)).unwrap_or(Value::Null))
        }
        "rand_getBlockByHash" => {
            let h = parse_hash(p, 0)?;
            let tokens = st.storage.tokens().map_err(RpcError::internal)?;
            let block = st.storage.block_by_hash(&h).map_err(RpcError::internal)?;
            Ok(block.map(|b| block_json(&b, tokens.as_ref(), st.executor.as_ref(), &st.storage)).unwrap_or(Value::Null))
        }
        // Headers over a range, capped at `MAX_BLOCK_HEADERS`: the block list a client pages
        // through without paying for every transaction in it.
        "rand_getBlocks" => {
            let from: u64 = param(p, 0, "from_height")?;
            let to: u64 = param(p, 1, "to_height")?;
            if to < from {
                return Err(RpcError::invalid_params(format!("to_height {to} is below from_height {from}")));
            }
            let first = from.max(1);
            if to >= first {
                refuse_pruned(st, first)?;
            }
            let head = st.storage.head().map_err(RpcError::internal)?.height;
            let to = to.min(head).min(from.saturating_add(MAX_BLOCK_HEADERS - 1));
            let storage = st.storage.clone();
            let headers =
                blocking(st, move || block_headers_page(&storage, from, to, MAX_RANGE_READ_BYTES, MAX_HEADER_REPLY_BYTES)).await?;
            Ok(Value::Array(headers))
        }
        // ---- block aggregation (spec §8) ----
        // The register is public by design (spec §2), so its rows and the sealing facts are too.
        "rand_getAggregate" => {
            let h = parse_hash(p, 0)?;
            let Some(tx) = st.storage.tx_by_hash(&h).map_err(RpcError::internal)? else {
                return Ok(Value::Null);
            };
            let randprotocol_core::types::Action::Aggregate { covers, aggregator, .. } = &tx.action else {
                return Ok(Value::Null);
            };
            let (height, _) = st.storage.tx_location(&h).map_err(RpcError::internal)?.unwrap_or((0, 0));
            let (subsidy, shares, n) = st.storage.aggregate_payment(&h).map_err(RpcError::internal)?.unwrap_or((0, 0, 0));
            Ok(json!({
                "hash": h.to_hex(),
                "height": height,
                "covers": covers.iter().map(|c| c.to_hex()).collect::<Vec<_>>(),
                "aggregator": aggregator.to_base58(),
                "subsidy": subsidy.to_string(),
                "proving_share": shares.to_string(),
                "n": n,
            }))
        }
        "rand_getAggregators" => {
            let rows = st.storage.aggregators().map_err(RpcError::internal)?;
            Ok(json!(rows
                .iter()
                .map(|(addr, e)| json!({
                    "address": addr.to_base58(),
                    "bond": e.bond.to_string(),
                    "payout": e.payout.to_string(),
                    "nonce": e.nonce,
                    "unbonding": e.unbonding,
                }))
                .collect::<Vec<_>>()))
        }
        "rand_getUnsealed" => {
            let from: u64 = param(p, 0, "from")?;
            let limit = parse_limit(p, 1)?;
            let head = st.storage.head().map_err(RpcError::internal)?.height;
            let ledger = st.storage.load_ledger(st.executor.as_ref()).map_err(RpcError::internal)?;
            let Some(cfg) = ledger.aggregation() else {
                return Ok(json!({ "bundles": [], "next_from": Value::Null }));
            };
            let (bundles, next_from) = unsealed_bundles(&st.storage, ledger.unsealed_fees(), head, cfg.window, from, limit);
            Ok(json!({ "bundles": bundles, "next_from": next_from }))
        }
        // The raw bytes a prover needs (the aggregate daemon's fetch): the full transaction,
        // bincode then hex — what `tx_json` deliberately does not render.
        "rand_getRawTransaction" => {
            let h = parse_hash(p, 0)?;
            let Some(tx) = st.storage.tx_by_hash(&h).map_err(RpcError::internal)? else {
                return Ok(Value::Null);
            };
            Ok(json!(hex::encode(tx.encode())))
        }
        "rand_getHead" => {
            let head = head_summary(&st.storage, &st.status).map_err(RpcError::internal)?;
            Ok(serde_json::to_value(head).map_err(RpcError::internal)?)
        }
        "rand_syncStatus" | "rand_status" => {
            let s = st.status.read().unwrap_or_else(|e| e.into_inner()).clone();
            Ok(serde_json::to_value(s).map_err(RpcError::internal)?)
        }
        "rand_getPeers" => {
            let (reply, rx) = oneshot::channel();
            st.node.send(NodeCommand::Peers { reply }).await.map_err(|_| RpcError::internal("node loop closed"))?;
            let peers = rx.await.map_err(|_| RpcError::internal("node loop dropped reply"))?;
            Ok(serde_json::to_value(peers).map_err(RpcError::internal)?)
        }
        // ---- the bridge ----
        // Public by design (spec §10): the bridge's own state names no pool participant. What
        // it does name — guardians, source emitters, the asset registry, how many messages have
        // gone out — is what a relayer and a guardian both have to read to work.
        "rand_getBridgeState" => {
            let Some(bridge) = st.storage.bridge_meta().map_err(RpcError::internal)? else {
                return Ok(json!({ "enabled": false }));
            };
            // The asset registry is the token registry now, so the `assets` array is read from
            // there; a bridged chain always has one (`GenesisError::BridgeNeedsTokens`), and a
            // store that somehow lacks it serves an empty registry rather than failing the call.
            let tokens = st.storage.tokens().map_err(RpcError::internal)?;
            let v2 = st.storage.bridge_meta_v2().map_err(RpcError::internal)?;
            let floor = st.storage.bridge_replay_floor().map_err(RpcError::internal)?;
            let rotation = st.storage.bridge_rotation_meta().map_err(RpcError::internal)?;
            let now = head_mint_now(&st.storage)?;
            let guardians = bridge
                .guardian_sets
                .get(&bridge.current_set)
                .map(|s| s.keys.iter().map(hex::encode).collect::<Vec<_>>())
                .unwrap_or_default();
            Ok(json!({
                "enabled": true,
                "emitter": hex::encode(bridge.emitter),
                "emitters": bridge
                    .emitters
                    .iter()
                    .map(|(c, a)| (c.to_string(), json!(hex::encode(a))))
                    .collect::<serde_json::Map<String, Value>>(),
                "guardian_set_index": bridge.current_set,
                "guardians": guardians,
                // B3: the genesis PQ guardian set, index-aligned with guardian set 0, whose
                // Dilithium2 quorum every `BridgeAttest` carries. A relayer reads it to verify
                // and order the co-signatures it collects; a payload-2 rotation never moves it.
                "pq_guardians": bridge.pq_guardians.iter().map(|k| k.to_hex()).collect::<Vec<_>>(),
                // Monorepo #97 (v0.8.11's second hardening fork): this chain's genesis hash, and the
                // height from which a `BridgeAttest`'s co-signatures must be over the genesis-bound
                // message `rand-bridge-pq-cosign-3` ‖ genesis ‖ chain id ‖ mu — before it, over the
                // `-1` message, and only that one. `null` while the fork is unscheduled. A guardian
                // reads both to sign the format the block its signature lands in will verify.
                "genesis_hash": st.storage.genesis_hash().map_err(RpcError::internal)?.to_hex(),
                "pq_cosign_genesis_bound_from": st.hardening2_from,
                // B1: the brake. `pause_nonce` is what the next `M_pause`/`M_unpause` must carry,
                // `list_nonce` (B4) what the next `M_list`/`M_register` must; a signer reads them
                // here before it signs, and the wallet refuses a file signed for another.
                "mint_paused": bridge.mint_paused,
                "pause_nonce": bridge.pause_nonce,
                "list_nonce": bridge.list_nonce,
                "pause_key": bridge.pause_key.as_ref().map(|k| k.to_hex()),
                // B4: what a `RegisterBridgedToken`'s fee bundle owes on top of the bundle base —
                // the registry's registration fee, read here so the wallet can pay it exactly.
                "registration_fee": tokens.as_ref().map(|t| t.registration_fee.to_string()),
                "burn_sequence": bridge.burn_sequence,
                // Bridge rules v2 (audit v4): what the next `M_rotate_pq`/`M_rotate_pause` must
                // carry, and the two cap parameters (`null` on a chain without the section —
                // chain 14 — where the nonce reads 0 and nothing can move it).
                "rotation_nonce": v2.as_ref().map_or(0, |m| m.rotation_nonce),
                // Audit v6, BRG-19: with what the registry-wide window holds at the head's block
                // time and what it has left — the figures `check_lock` judges a deposit on.
                "rules_v2": v2.as_ref().map(|m| {
                    let global = tokens.as_ref().and_then(|t| MintClock { tokens: t, now }.global());
                    json!({
                        "global_mint_cap_per_window": m.rules.global_mint_cap_per_window.to_string(),
                        "cap_window_secs": m.rules.cap_window_secs,
                        "global_minted_in_window": global.map(|(minted, _)| minted.to_string()),
                        "global_mint_headroom": global.map(|(_, left)| left.to_string()),
                    })
                }),
                // C15-1: the genesis replay floor, per source chain the lowest sequence a transfer
                // may carry (`null` on a chain without one — chain 15 and every earlier chain). A
                // relayer reads it to drop a lock the chain this one was cut from already minted.
                "min_inbound_sequence": (!floor.is_empty()).then(|| floor
                    .iter()
                    .map(|(c, f)| (c.to_string(), json!(f)))
                    .collect::<serde_json::Map<String, Value>>()),
                // Audit v6, BRG-14: the genesis `bridge.rotation` rules (`null` on a chain without
                // the group — chain 18) and, under a delay, the rotations accepted and not yet in
                // effect: a signer reads `rotation_nonce` above before it signs, and whoever holds
                // the pause key reads these to decide whether to cancel one in time.
                "rotation_rules": rotation.as_ref().map(|r| json!({
                    "delay_secs": r.rules.delay_secs,
                    "needs_possession": r.rules.needs_possession,
                })),
                "pending_rotations": rotation.as_ref().map(|r| {
                    let mut pending = Vec::new();
                    if let Some(p) = &r.pending_pq {
                        pending.push(json!({
                            "kind": "pq_guardians",
                            "new_pq_guardians": p.keys.iter().map(|k| k.to_hex()).collect::<Vec<_>>(),
                            "effective_at_secs": p.effective_at_secs,
                        }));
                    }
                    if let Some(p) = &r.pending_pause {
                        pending.push(json!({ "kind": "pause_key", "new_pause_key": p.key.to_hex(), "effective_at_secs": p.effective_at_secs }));
                    }
                    pending
                }),
                // `next_index` is gone with the bridge's own registry: there is no index to
                // predict any more, because a bridged token is listed before it can be deposited
                // and its index is a fact a wallet reads off `assets` (`rand_getAssets`).
                "assets": tokens.as_ref().map(|t| assets_json(t, now)).unwrap_or_default(),
                // v0.6.8: the genesis `bridge.fees` (`null` on a chain without the group — chains
                // 14 to 19): the share of every deposit (`mint_bps`) and every burn (`burn_bps`)
                // the chain mints to `recipient` in the bridged token. A wallet reads it to value
                // its own deposit note (the gross less the fee), the treasury to find its fee
                // notes, and a burner to see what will be released.
                "fees": st.storage.bridge_fees().map_err(RpcError::internal)?.map(|f| json!({
                    "mint_bps": f.mint_bps,
                    "burn_bps": f.burn_bps,
                    "recipient": f.recipient.to_string(),
                })),
            }))
        }
        // ---- the token registry (RPL spec §6) ----
        // The whole registry, paged by index: `[from_index, limit ≤ 1000]`. Public registry
        // state. This listing is what a wallet resolves a token id through (`wallet::
        // resolve_asset`): reading every row costs the same whichever token is meant, so the
        // request says nothing about which one a hidden-asset transfer is about to move.
        "rand_getTokens" => {
            let Some(tokens) = st.storage.tokens().map_err(RpcError::internal)? else {
                return Ok(json!({ "enabled": false, "tokens": [] }));
            };
            let from: u64 = match p.get(0) {
                None | Some(Value::Null) => 0,
                Some(_) => param(p, 0, "from_index")?,
            };
            let limit = match p.get(1) {
                None | Some(Value::Null) => MAX_TOKEN_PAGE,
                Some(_) => (param::<u64>(p, 1, "limit")? as usize).min(MAX_TOKEN_PAGE),
            };
            let mint = MintClock { tokens: &tokens, now: head_mint_now(&st.storage)? };
            // By range from `from`, never a scan of the rows below it (audit v4 TOK-1).
            let rows: Vec<Value> = randprotocol_core::ledger::tokens::page_tokens(&tokens, from, limit)
                .into_iter()
                .map(|info| token_json(info, &mint))
                .collect();
            Ok(json!({
                "enabled": true,
                "registration_fee": tokens.registration_fee.to_string(),
                "next_index": tokens.next_index(),
                // TOK-1: the genesis cap on the registry, `null` without one (chain 14).
                "max_tokens": tokens.ext().max_tokens,
                // TOK-2 (audit v5): whether a registration's fee is burned rather than paid to
                // the proposer; `false` on chain 14.
                "burn_registration_fee": tokens.ext().burn_registration_fee,
                // Deep scan 2026-09-24: whether a mint or deposit is held below 2^63 as a
                // validity rule (`docs/tokens.md` §16); `false` on chain 14.
                "bound_note_value": tokens.ext().bound_note_value,
                // Audit v6 TOK-1 (issue #86): whether the registry commits incrementally
                // (`docs/tokens.md` §17); `false` on every chain through 20.
                "incremental_root": tokens.incremental_root(),
                "tokens": rows,
            }))
        }
        // One token, by index, 64 hex or `rpl1…`; `null` when there is none. PRIVACY: a
        // per-token lookup tells this node which token the caller cares about — a wallet about
        // to send uses `rand_getTokens` instead, and this is for explorers and one-off reads.
        "rand_getToken" => {
            let key = parse_token_key(p, 0)?;
            let tokens = st.storage.tokens().map_err(RpcError::internal)?;
            let now = head_mint_now(&st.storage)?;
            Ok(tokens
                .as_ref()
                .and_then(|t| find_token(t, &key).map(|info| token_json(info, &MintClock { tokens: t, now })))
                .unwrap_or(Value::Null))
        }
        // A token's supply and each backing's locked amount (decimal strings) — the numbers
        // `rand-bridge-audit` reconciles against custody. Same key forms and privacy note as
        // `rand_getToken`; `null` when there is no such token.
        "rand_getTokenSupply" => {
            let key = parse_token_key(p, 0)?;
            let tokens = st.storage.tokens().map_err(RpcError::internal)?;
            let now = head_mint_now(&st.storage)?;
            Ok(tokens
                .as_ref()
                .and_then(|t| find_token(t, &key).map(|info| supply_json(info, &MintClock { tokens: t, now })))
                .unwrap_or(Value::Null))
        }
        // The registry alone, which is what a wallet needs to read a note's `asset` word: the
        // bridged (`Bridge`-authority) rows of the token registry. Empty on a chain without a
        // bridge, like every other bridge read here.
        "rand_getAssets" => {
            let tokens = st.storage.tokens().map_err(RpcError::internal)?;
            let bridged = st.storage.bridge_meta().map_err(RpcError::internal)?.is_some();
            let now = head_mint_now(&st.storage)?;
            Ok(json!(tokens.as_ref().filter(|_| bridged).map(|t| assets_json(t, now)).unwrap_or_default()))
        }
        // The outbound message with this sequence, verbatim, for guardians to sign.
        "rand_getBridgeBurn" => {
            let sequence: u64 = param(p, 0, "sequence")?;
            Ok(st
                .storage
                .bridge_burn(sequence)
                .map_err(RpcError::internal)?
                .map(|r| {
                    // v0.6.8: what the message releases, read off the signed body itself — the
                    // figure guardians sign and the source contract pays out — beside what the
                    // bundle burned and the chain's fee (`bridge.fees`). On a chain without the
                    // group the record carries no split: `fee` is "0" and `amount` equals
                    // `release_amount`. Every burn of a chain with the group carries one.
                    let release = randprotocol_core::bridge::Body::decode(&r.body).ok().and_then(|b| {
                        match randprotocol_core::bridge::Payload::decode(&b.payload) {
                            Ok(randprotocol_core::bridge::Payload::Transfer(t)) => t.amount_u128().and_then(|a| u64::try_from(a).ok()),
                            _ => None,
                        }
                    });
                    let fee = r.fee.map_or(0, |f| f.fee);
                    json!({
                        "sequence": r.sequence, "body_hex": hex::encode(&r.body), "digest": hex::encode(r.digest),
                        "tx": r.tx.to_hex(), "height": r.height,
                        "release_amount": release.map(|a| a.to_string()),
                        "fee": fee.to_string(),
                        "amount": r.fee.map(|f| f.amount).or(release).map(|a| a.to_string()),
                    })
                })
                .unwrap_or(Value::Null))
        }
        // Pure arithmetic on the two wire fields, so it answers on any chain: the asset id is
        // what the registry is keyed by, and a caller that has a token address needs it to
        // find that token's note index.
        "rand_bridgeAssetId" => {
            let token_chain: u16 = param(p, 0, "token_chain")?;
            let token_address = parse_bytes32(p, 1, "token_address")?;
            Ok(json!(asset_id(token_chain, &token_address).to_hex()))
        }
        // Since phase S2 this is the *register* (spec §8), not the genesis set: every address
        // that has ever bonded, whether or not it is in an epoch's set today. `active` is what
        // says which of them are running the current epoch.
        "rand_getValidators" => {
            let register = st.storage.register().map_err(RpcError::internal)?;
            // Audit v6, STAKE-1: the jail as of the head, `null` for a key that is not in it.
            let jailed = st.storage.jailed().map_err(RpcError::internal)?;
            let active = epoch_info(st).await?.current;
            let out: Vec<Value> = register
                .iter()
                .map(|(addr, e)| {
                    json!({
                        "address": addr.to_base58(),
                        // Amounts go out as decimal strings: JSON numbers are not safe integers
                        // past 2^53, and a stake is 10^9 units per RAND.
                        "stake": e.stake.to_string(),
                        "pending": e.pending
                            .iter()
                            .map(|(release_epoch, amount)| json!({ "release_epoch": release_epoch, "amount": amount.to_string() }))
                            .collect::<Vec<_>>(),
                        "rewards": e.rewards.to_string(),
                        "payout": e.payout.to_string(),
                        "nonce": e.nonce,
                        "active": active.contains(addr),
                        // The first epoch a slashed key may be in a set again (`u64::MAX`: for
                        // good); `null` when it is not jailed.
                        "jailed_until": jailed.get(addr),
                    })
                })
                .collect();
            Ok(json!(out))
        }
        // Audit v6, STAKE-2: the admitted set — the keys the validator set has voted in
        // (`AdmitValidator`) that have not registered yet, by address, in address order — with
        // whether this chain asks for the vote at all and how many the set holds at most. On a
        // chain without `staking.admission_by_vote` the list is always empty and a registration
        // needs no vote.
        "rand_getAdmitted" => {
            let admitted = st.storage.admitted().map_err(RpcError::internal)?;
            Ok(json!({
                "admission_by_vote": st.limits.admission_by_vote,
                "max": randprotocol_core::ledger::staking::MAX_ADMITTED,
                "admitted": admitted.iter().map(|a| a.to_base58()).collect::<Vec<_>>(),
            }))
        }
        // The voted RAND/USD price (`fees.usd_subsidy`, `docs/fees.md` §1.3): `null` on a chain
        // without the section and before its first price. `fresh` is judged for the **next**
        // block — the earliest an aggregate submitted now can land, and the height whose schedule
        // it is paid at — so an aggregator seals the amount the ledger will derive. The head
        // height is read before the price: a commit landing between the two can only make the
        // price newer than the height, never older (age saturates at 0).
        "rand_getRandPrice" => {
            let Some(usd) = st.limits.fee_rules.as_ref().and_then(|f| f.usd_subsidy.clone()) else {
                return Ok(Value::Null);
            };
            let storage = st.storage.clone();
            let (height, price) = blocking(st, move || Ok((storage.head_height()?.unwrap_or(0), storage.rand_price()?))).await?;
            Ok(price.map_or(Value::Null, |p| {
                json!({
                    "price_micros_per_rand": p.price_micros_per_rand.to_string(),
                    "set_at_height": p.set_at_height,
                    "nonce": p.nonce,
                    "fresh": p.fresh_at(height.saturating_add(1), usd.price_max_age_blocks),
                    "max_age_blocks": usd.price_max_age_blocks,
                })
            }))
        }
        "rand_getEpoch" => {
            let info = epoch_info(st).await?;
            Ok(json!({
                "epoch": info.epoch,
                "epoch_blocks": info.epoch_blocks,
                "next_set": info.next.iter().map(|a| a.to_base58()).collect::<Vec<_>>(),
            }))
        }
        "rand_getMempoolInfo" => {
            let (reply, rx) = oneshot::channel();
            st.node.send(NodeCommand::MempoolInfo { reply }).await.map_err(|_| RpcError::internal("node loop closed"))?;
            let info = rx.await.map_err(|_| RpcError::internal("node loop dropped reply"))?;
            Ok(serde_json::to_value(info).map_err(RpcError::internal)?)
        }
        // Committed comes straight from storage; pending, rejected (with the admission reason)
        // and unknown come from the node loop, which alone holds the mempool and the refused
        // cache. That cache holds only refusals about the transaction's own bytes
        // (`admission::is_permanent`); a state-dependent one (a spent nullifier, an expired
        // anchor) is never remembered and reads `unknown` once the transaction is out of the pool.
        // Nor is a rejection kept forever — the cache can evict — but a client polling
        // `wait_for_transaction` sees it before that happens, which is the point.
        "rand_getTransactionStatus" => {
            let raw: Vec<String> = param(p, 0, "hashes")?;
            if raw.is_empty() || raw.len() > MAX_STATUS_HASHES {
                return Err(RpcError::invalid_params(format!(
                    "hashes must hold 1 to {MAX_STATUS_HASHES} entries"
                )));
            }
            let hashes = raw
                .iter()
                .map(|s| Hash::from_hex(s).map_err(|e| RpcError::invalid_params(format!("hash: {e}"))))
                .collect::<Result<Vec<_>, _>>()?;
            let (reply, rx) = oneshot::channel();
            st.node
                .send(NodeCommand::TxStatus { hashes: hashes.clone(), reply })
                .await
                .map_err(|_| RpcError::internal("node loop closed"))?;
            let pool = rx.await.map_err(|_| RpcError::internal("node loop dropped reply"))?;
            // Up to 64 RocksDB reads: one blocking task for all of them, not one per hash.
            let storage = st.storage.clone();
            let located = blocking(st, move || {
                hashes.into_iter().map(|h| Ok((h, storage.tx_location(&h)?))).collect::<crate::storage::Result<Vec<_>>>()
            })
            .await?;
            let floor = floor_of(st)?;
            let mut out = Vec::with_capacity(located.len());
            for ((h, loc), ps) in located.into_iter().zip(pool) {
                let h = h.to_hex();
                let entry = match loc {
                    Some((height, index)) => {
                        json!({ "hash": h, "status": "committed", "height": height, "index": index })
                    }
                    None => match ps {
                        PoolStatus::Pending => json!({ "hash": h, "status": "pending" }),
                        PoolStatus::Rejected(reason) => {
                            json!({ "hash": h, "status": "rejected", "reason": reason })
                        }
                        PoolStatus::Unknown if floor > 0 => {
                            json!({ "hash": h, "status": "unknown", "floor": floor })
                        }
                        PoolStatus::Unknown => json!({ "hash": h, "status": "unknown" }),
                    },
                };
                out.push(entry);
            }
            Ok(Value::Array(out))
        }
        // `p[0]` is a height or a hash. A height only ever names a committed block (or none),
        // which storage answers alone; a hash might be committed (storage again), or it might be
        // a block only the replica's tree still holds — certified, merely proposed, or unknown to
        // it altogether — which only the node loop can say.
        "rand_getFinality" => {
            let v = p.get(0).ok_or_else(|| RpcError::invalid_params("missing param 0"))?;
            if let Some(h) = v.as_u64() {
                refuse_pruned(st, h)?;
                return Ok(match st.storage.block_by_height(h).map_err(RpcError::internal)? {
                    Some(b) => json!({ "status": "committed", "height": h, "hash": b.hash().to_hex() }),
                    None => json!({ "status": "unknown" }),
                });
            }
            let Some(s) = v.as_str() else {
                return Err(RpcError::invalid_params("param 0 must be a height or a block hash"));
            };
            let hash = Hash::from_hex(s).map_err(|e| RpcError::invalid_params(format!("hash: {e}")))?;
            if let Some(b) = st.storage.block_by_hash(&hash).map_err(RpcError::internal)? {
                return Ok(json!({ "status": "committed", "height": b.height(), "hash": hash.to_hex() }));
            }
            let (reply, rx) = oneshot::channel();
            st.node.send(NodeCommand::Finality { hash, reply }).await.map_err(|_| RpcError::internal("node loop closed"))?;
            let f = rx.await.map_err(|_| RpcError::internal("node loop dropped reply"))?;
            // The block may have committed between the storage miss above and the node loop's
            // answer — and a committed block below the head is pruned from the tree, so the loop
            // no longer knows it. One more storage look turns that race's `unknown` into the
            // `committed` it really is; a hash neither side has is still `unknown`.
            if f == Finality::Unknown {
                if let Some(b) = st.storage.block_by_hash(&hash).map_err(RpcError::internal)? {
                    return Ok(json!({ "status": "committed", "height": b.height(), "hash": hash.to_hex() }));
                }
            }
            Ok(finality_json(&f))
        }
        // `[view]` or `[from, to]` (inclusive): the leader of each view under the current
        // validator set, which only the node loop's replica derives.
        // Issue #214 (`docs/pq-schemes.md`): the keys still holding a validator, PQ guardian,
        // pause-key or custody-signer role with a scheme below level 3 (Dilithium2, ML-DSA-44), at
        // the tip, beside the policy's heights. All of it is public state already (the register,
        // the bridge state, the multisig rows); operator-side, like the rest of the node's own
        // reports.
        "rand_getPqLegacyKeys" => {
            let (reply, rx) = oneshot::channel();
            st.node.send(NodeCommand::PqLegacyKeys { reply }).await.map_err(|_| RpcError::internal("node loop closed"))?;
            let report = rx.await.map_err(|_| RpcError::internal("node loop dropped reply"))?;
            Ok(serde_json::to_value(report).map_err(RpcError::internal)?)
        }
        "rand_getProposer" => {
            let from: u64 = param(p, 0, "view")?;
            let to: u64 = match p.get(1) {
                Some(v) if !v.is_null() => {
                    serde_json::from_value(v.clone()).map_err(|e| RpcError::invalid_params(format!("bad param to: {e}")))?
                }
                _ => from,
            };
            if to < from {
                return Err(RpcError::invalid_params("to must be >= from"));
            }
            // Overflow-safe count check, and checked *before* any allocation: `to - from + 1`
            // overflows at `[u64::MAX - 1, u64::MAX]`, and collecting `from..=to` first would let
            // `[0, u64::MAX]` try to allocate 2^64 entries before this ever ran.
            if to - from >= MAX_PROPOSER_VIEWS as u64 {
                return Err(RpcError::invalid_params(format!("views must hold at most {MAX_PROPOSER_VIEWS} entries")));
            }
            let views: Vec<u64> = (from..=to).collect();
            let (reply, rx) = oneshot::channel();
            st.node
                .send(NodeCommand::Proposer { views: views.clone(), reply })
                .await
                .map_err(|_| RpcError::internal("node loop closed"))?;
            let (epoch, proposers) = rx.await.map_err(|_| RpcError::internal("node loop dropped reply"))?;
            if proposers.len() != views.len() {
                return Err(RpcError::internal("proposer reply length mismatch"));
            }
            Ok(json!({
                "epoch": epoch,
                "proposers": views.iter().zip(proposers.iter())
                    .map(|(v, a)| json!({ "view": v, "proposer": a.to_base58() }))
                    .collect::<Vec<_>>(),
            }))
        }
        // The supply audit (`ledger::supply`). Note values are hidden, but every crossing of the
        // pool's boundary is public, so this is exact rather than an estimate — and
        // `--verify-chain` recomputes every counter in it by replaying the chain.
        // Genesis vesting (`docs/vesting.md`): one entry by its 64-hex id, `null` for an id the
        // register does not hold, `{"enabled": false}` on a chain without the section. "Now" is
        // the head block's timestamp — what the next block's rules would start from — unless an
        // optional `at_ms` asks for the schedule at another time (a revoker signing ahead of the
        // block that will apply it).
        "rand_getVesting" => {
            let id: String = param(p, 0, "id")?;
            let id: [u8; 32] = hex::decode(id.strip_prefix("0x").unwrap_or(&id))
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| RpcError::invalid_params("id: 64 hex characters"))?;
            let Some(reg) = st.storage.vesting().map_err(RpcError::internal)? else {
                return Ok(json!({ "enabled": false }));
            };
            let at: Option<u64> = match p.get(1) {
                Some(v) if !v.is_null() => Some(param(p, 1, "at_ms")?),
                _ => None,
            };
            let t = match at {
                Some(t) => t,
                None => st.storage.head_block().map_err(RpcError::internal)?.header.timestamp_ms,
            };
            let epoch = epoch_info(st).await?.epoch;
            Ok(reg.get(&id).map_or(Value::Null, |e| {
                let mut v = vesting_entry_json(e, t, epoch);
                v["as_of_ms"] = json!(t);
                v
            }))
        }
        // Per-class totals — how much team / investor / partner RAND is still locked — and the
        // whole register's. No entry, key or owner in the answer.
        "rand_getVestingSummary" => {
            use randprotocol_core::ledger::vesting::{locked, vested, Class};
            let Some(reg) = st.storage.vesting().map_err(RpcError::internal)? else {
                return Ok(json!({ "enabled": false }));
            };
            let head = st.storage.head_block().map_err(RpcError::internal)?;
            let t = head.header.timestamp_ms;
            let classes: Vec<Value> = [Class::Team, Class::Investor, Class::Partner, Class::Other]
                .iter()
                .filter_map(|c| {
                    let rows: Vec<_> = reg.entries.iter().filter(|e| e.class == *c).collect();
                    if rows.is_empty() {
                        return None;
                    }
                    let sum = |f: &dyn Fn(&randprotocol_core::ledger::vesting::Entry) -> u64| {
                        rows.iter().fold(0u64, |a, e| a.saturating_add(f(e))).to_string()
                    };
                    Some(json!({
                        "class": c.as_str(),
                        "entries": rows.len(),
                        "amount": sum(&|e| e.amount),
                        "vested": sum(&|e| vested(e, t)),
                        "claimed": sum(&|e| e.claimed),
                        "revoked_out": sum(&|e| e.revoked_out),
                        "bonded": sum(&|e| e.bonded),
                        "locked": sum(&|e| locked(e, t)),
                    }))
                })
                .collect();
            Ok(json!({
                "enabled": true,
                "height": head.height(),
                "as_of_ms": t,
                "entries": reg.entries.len(),
                "issued": reg.issued().to_string(),
                "released": reg.released.to_string(),
                "locked": vesting_locked(&reg, t).to_string(),
                "classes": classes,
            }))
        }
        // The aggregate lockup table (SAFT Schedule 2 §3): the register's locked total at each of
        // `from_ms, from_ms + step_ms, …, ≤ to_ms`, at most `MAX_VESTING_SCHEDULE_POINTS` points —
        // computable by anyone from the genesis file, served so nobody has to. Revokes already
        // applied are counted; future ones cannot be.
        "rand_getVestingSchedule" => {
            let from: u64 = param(p, 0, "from_ms")?;
            let to: u64 = param(p, 1, "to_ms")?;
            let step: u64 = param(p, 2, "step_ms")?;
            if step == 0 || to < from || (to - from) / step >= MAX_VESTING_SCHEDULE_POINTS {
                return Err(RpcError::invalid_params(format!(
                    "need step_ms > 0, to_ms >= from_ms and at most {MAX_VESTING_SCHEDULE_POINTS} points"
                )));
            }
            let Some(reg) = st.storage.vesting().map_err(RpcError::internal)? else {
                return Ok(json!({ "enabled": false }));
            };
            let points: Vec<Value> = (0..=(to - from) / step)
                .map(|i| {
                    let t = from + i * step;
                    json!({ "t_ms": t, "locked": vesting_locked(&reg, t).to_string() })
                })
                .collect();
            Ok(json!({ "enabled": true, "issued": reg.issued().to_string(), "points": points }))
        }
        "rand_getSupply" => {
            let height = st.storage.head().map_err(RpcError::internal)?.height;
            let supply = st.storage.supply().map_err(RpcError::internal)?;
            let (faucet_epoch, faucet_minted_in_epoch) = st.storage.faucet_epoch_counters().map_err(RpcError::internal)?;
            let registration_fees_burned = st.storage.registration_fees_burned().map_err(RpcError::internal)?;
            let base_fees_burned = st.storage.base_fees_burned().map_err(RpcError::internal)?;
            let register = st.storage.register().map_err(RpcError::internal)?;
            let aggregators = st.storage.aggregators().map_err(RpcError::internal)?;
            // The register's two halves, exactly `Ledger::audit`'s: the aggregator register's
            // outstanding bonds are register-side value, and without them the invariant would
            // read false on any chain with a live registration.
            let register_total = randprotocol_core::ledger::register_total(&register)
                .saturating_add(randprotocol_core::ledger::supply::aggregators_total(&aggregators));
            let audit = randprotocol_core::ledger::Audit::new(supply, register_total, registration_fees_burned)
                .with_base_fees_burned(base_fees_burned);
            // Genesis vesting: the register is the identity's third half (`Ledger::audit`).
            let vesting = st.storage.vesting().map_err(RpcError::internal)?;
            let audit = match &vesting {
                Some(v) => audit.with_vesting(v.issued(), v.released, v.in_register()),
                None => audit,
            };
            let vesting_locked = match &vesting {
                Some(v) => vesting_locked(v, st.storage.head_block().map_err(RpcError::internal)?.header.timestamp_ms),
                None => 0,
            };
            // RPL-2: the program vaults' RAND is the identity's fourth term (`Ledger::audit`).
            let audit = match st.storage.program_state().map_err(RpcError::internal)? {
                Some(p) => audit.with_program_vaults(p.rand_in, p.rand_out),
                None => audit,
            };
            // RPL-3: the exchange's RAND is the identity's fifth term (`Ledger::audit`): a RAND
            // deposit's `burn_r` is inside `burned`, and what proofs paid back out is in the pool.
            let audit = match st.storage.perps_head().map_err(RpcError::internal)? {
                Some(p) => audit
                    .with_perps(p.rand_in, p.rand_out)
                    .with_perps_collateral(p.config.initial_collateral, p.collateral_in, p.collateral_out),
                None => audit,
            };
            // Multisig: the register's RAND, chained last as `Ledger::audit` chains it.
            let multisig = st.storage.multisig().map_err(RpcError::internal)?;
            let (multisig_rand_in, multisig_base_out) = multisig.as_ref().map_or((0, 0), |m| (m.rand_in, m.base_out));
            let audit = match &multisig {
                Some(m) => audit.with_multisig(m.issued, m.rand_in, m.rand_out, m.base_out),
                None => audit,
            };
            Ok(json!({
                "height": height,
                // RPL-2: RAND that invokes have paid out of program vaults as notes (inside
                // `pool_value`), and what the vaults still hold (register-side, inside
                // `total_supply`; it entered through a bundle's `burn_r`, so it is inside
                // `burned` too). Both "0" without the `program_state` section.
                "program_rand_out": audit.program_rand_out.to_string(),
                "program_rand_held": audit.program_rand_held.to_string(),
                // RPL-3: RAND that state proofs have paid out of the exchange as notes (inside
                // `pool_value`), and what it still holds (deposited through `burn_r`, so inside
                // `burned`). Both "0" without the `perps` section or on a token-collateral one.
                "perps_rand_out": audit.perps_rand_out.to_string(),
                "perps_rand_held": audit.perps_rand_held.to_string(),
                // Audit v10, PERP-6: the exchange's collateral in its own asset — every deposit,
                // every payout a proof listed, and what it holds (genesis `initial_collateral`
                // + in − out) — the counters `bound_payouts` holds a proof to. Token collateral
                // included; all "0" without the section.
                "perps_collateral_in": audit.perps_collateral_in.to_string(),
                "perps_collateral_out": audit.perps_collateral_out.to_string(),
                "perps_collateral_held": audit.perps_collateral_held.to_string(),
                // Multisig accounts: what genesis seeded the vaults with (issuance), every
                // `burn_r` a create or deposit put in (already inside `burned`), the RAND payout
                // notes (inside `pool_value`), the bases pays paid to proposers' `rewards`, and
                // what the vaults hold (inside `total_supply`). All "0" without the section.
                "multisig_issued": audit.multisig_issued.to_string(),
                "multisig_rand_in": multisig_rand_in.to_string(),
                "multisig_rand_out": audit.multisig_rand_out.to_string(),
                "multisig_base_out": multisig_base_out.to_string(),
                "multisig_rand_held": audit.multisig_rand_held.to_string(),
                // Genesis vesting: what genesis issued into the register, what claims and revokes
                // released into the pool, what the register still holds (bonded RAND is in
                // `register_total`), and what of it has not unlocked yet. All "0" without the
                // section.
                "vesting_issued": audit.vesting_issued.to_string(),
                "vesting_released": audit.vesting_released.to_string(),
                "vesting_in_register": audit.vesting_in_register.to_string(),
                "vesting_locked": vesting_locked.to_string(),
                "genesis_deposited": supply.genesis_deposited.to_string(),
                "genesis_staked": supply.genesis_staked.to_string(),
                "faucet_minted": supply.faucet_minted.to_string(),
                // Audit v4, STAKE-2: the faucet's per-epoch pair — the epoch the counter is for
                // and what the faucet minted in it. `(0, 0)` on a chain without a `staking`
                // section, where no budget applies. Decimal strings like the rest of this object.
                "faucet_epoch": faucet_epoch.to_string(),
                "faucet_minted_in_epoch": faucet_minted_in_epoch.to_string(),
                "withdraw_deposited": supply.withdraw_deposited.to_string(),
                "fees_paid": supply.fees_paid.to_string(),
                "burned": supply.burned.to_string(),
                // Block aggregation (spec §5.3): the subsidy and its schedule index, and the
                // aggregator register's two bond counters — reported separately from
                // `faucet_minted`, so an auditor checks the schedule against `sealed_blocks`
                // directly.
                "subsidised": supply.subsidised.to_string(),
                "sealed_blocks": supply.sealed_blocks.to_string(),
                "aggregator_bonds": supply.aggregator_bonds.to_string(),
                "slashed": supply.slashed.to_string(),
                // Audit v5 (TOK-2): the registration fees burned under the genesis gate — inside
                // `burned`, in no register entry, so on the right of the identity like `slashed`.
                // `"0"` on chain 14.
                "registration_fees_burned": registration_fees_burned.to_string(),
                // Fee feedback (`fees.burn_base`, `docs/fees.md` §1.3): the bundle bases burned —
                // inside `burned`, in no register entry, on the right of the identity beside
                // `registration_fees_burned`. `"0"` on every chain without the flag.
                "base_fees_burned": base_fees_burned.to_string(),
                "pool_value": audit.pool_value.to_string(),
                "register_total": audit.register_total.to_string(),
                "total_supply": audit.total_supply().to_string(),
                "invariant_holds": audit.invariant_holds(),
            }))
        }
        // Emission (spec §5.1): inflation is a fixed zero — nothing here ever mints outside a
        // genesis allocation, the testnet faucet, or the bounded aggregation subsidy below — so
        // the field is constant rather than computed. `subsidy` is `null` without an aggregation
        // section (there is then no schedule to report), otherwise the current per-block amount
        // and the halving math `sealed_blocks` indexes into. `current` is the schedule: under the
        // genesis `fees.subsidy_net_of_fees` (`docs/fees.md` §1.3) it is a ceiling on what an
        // aggregate mints, not the mint itself (`rand_getAggregate`'s `subsidy` is). Under the
        // genesis `fees.usd_subsidy` it is the dollar target at a price fresh for the next block,
        // capped, or the RAND schedule without one (`aggregation::schedule_subsidy`). Meta reads,
        // never a `load_ledger` (spec §1: no second way to trigger a commitment-tree rebuild):
        // the config and the fee rules are genesis truth and never change after `init_genesis`,
        // so a commit landing between the reads can only move `sealed_blocks` and the price, and
        // the answer is then as of that commit.
        "rand_getEmission" => {
            let faucet = st.status.read().unwrap_or_else(|e| e.into_inner()).faucet;
            let storage = st.storage.clone();
            let (cfg, sealed, fees, price, height) = blocking(st, move || {
                // The height before the price, as `rand_getRandPrice` reads them.
                let height = storage.head_height()?.unwrap_or(0);
                Ok((storage.aggregation_config()?, storage.supply()?.sealed_blocks, storage.fees_config()?, storage.rand_price()?, height))
            })
            .await?;
            let subsidy = cfg.map(|cfg| {
                // The schedule an aggregate landing in the next block is paid at — one function
                // with the ledger's (`aggregation::schedule_subsidy`): under `fees.usd_subsidy`
                // with a price fresh for that block, the dollar target converted and capped;
                // otherwise the RAND schedule.
                let fresh = fees.usd_subsidy().and_then(|u| {
                    price.filter(|p| p.fresh_at(height.saturating_add(1), u.price_max_age_blocks)).map(|p| p.price_micros_per_rand)
                });
                let current = randprotocol_core::ledger::aggregation::schedule_subsidy(sealed, &cfg, fees.usd_subsidy(), fresh);
                // Saturating: past the last representable halving the multiply would overflow
                // (a debug-build panic on the RPC thread); `u64::MAX` reads as "never". Genesis
                // validation refuses a zero `halving_blocks`, which `subsidy` divides by too.
                let next_halving_at =
                    (sealed / cfg.halving_blocks).saturating_add(1).saturating_mul(cfg.halving_blocks);
                json!({
                    "current": current.to_string(),
                    "base": cfg.subsidy_base.to_string(),
                    "halving_blocks": cfg.halving_blocks,
                    "sealed_blocks": sealed,
                    "next_halving_at": next_halving_at,
                })
            });
            Ok(json!({ "inflation": "0", "subsidy": subsidy, "faucet": faucet }))
        }
        other => Err(RpcError { code: -32601, message: format!("unknown method {other}"), data: None }),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::storage::fixtures::{self, alloc_note, bundle_fee, bundle_tx, genesis_with, key, make_block, make_block_unchecked};
    use std::collections::BTreeMap;
    use randprotocol_core::confidential::StubExecutor;
    use randprotocol_core::genesis::GenesisState;
    use randprotocol_core::notes::DEPTH;
    use randprotocol_core::Word8;

    /// An `RpcState` over a fresh database holding `gs`.
    ///
    /// Most methods answer straight from storage, but the register and epoch views ask the node
    /// loop where the chain is in its epoch schedule — so a stand-in loop answers that one
    /// command from the genesis state and ignores the rest. It outlives the test by holding the
    /// receiver; without it those methods would only ever report "node loop closed".
    fn state_for(gs: &GenesisState) -> (tempfile::TempDir, RpcState) {
        let dir = tempfile::tempdir().unwrap();
        let storage = Arc::new(crate::storage::Storage::open(dir.path()).unwrap());
        storage.init_genesis(gs).unwrap();
        (dir, state_over(storage, gs))
    }

    /// `rand_status.aggregation.tree` (tree Task 3b): absent without the section, the section
    /// verbatim with it — what `rand-node aggregate --layout tree` parses back.
    #[test]
    fn the_status_carries_the_tree_section_only_when_set() {
        use randprotocol_core::ledger::aggregation::{RvmHeights, TreeConfig, TreeStepPin};
        let mut a = AggregationStatus::default();
        assert!(serde_json::to_value(&a).unwrap().get("tree").is_none(), "absent without a section");
        let h = RvmHeights { tier: 19, reg_log_height: 20, ram_log_height: 20, poseidon2_log_height: 15, reduce_log_height: 16 };
        let t = TreeConfig {
            shape: randprotocol_core::types::DeclaredShape {
                profile: randprotocol_core::types::FriProfile::Test,
                tier: 14,
                program_log_height: 13,
                input_log_height: 12,
                keccak_log_height: 0,
                sha256_log_height: 0,
                public_log_height: 7,
                mem_log_height: 18,
            },
            leaf_size: 1,
            max_depth: 2,
            leaf: h,
            vk_leaf: [1; 4],
            steps: vec![TreeStepPin { heights: h, program_digest: [2; 4], key: [3; 4] }],
        };
        a.tree = Some(TreeStatus::of(&t));
        let v = serde_json::to_value(&a).unwrap();
        assert_eq!(v["tree"]["leaf_size"], 1);
        assert_eq!(v["tree"]["max_depth"], 2);
        assert_eq!(v["tree"]["steps"][0]["heights"]["reduce_log_height"], 16);
        // Digests are hex strings (review m8), 16 characters a limb, never JSON numbers.
        assert_eq!(v["tree"]["vk_leaf"], json!("0000000000000001".repeat(4)));
        assert_eq!(v["tree"]["steps"][0]["program_digest"], json!("0000000000000002".repeat(4)));
        assert_eq!(v["tree"]["steps"][0]["key"], json!("0000000000000003".repeat(4)));
        let back: TreeStatus = serde_json::from_value(v["tree"].clone()).unwrap();
        assert_eq!(back.to_config().unwrap(), t);
        // A limb past 2^53 survives exactly, and a malformed digest is refused.
        let big = [u64::MAX, 0xFFFF_FFFF_0000_0000, 1 << 60, 7];
        assert_eq!(limbs_from_hex(&limbs_hex(&big)).unwrap(), big);
        assert!(limbs_from_hex("00").is_err());
        assert!(limbs_from_hex(&"zz".repeat(32)).is_err());
    }

    /// The same state over a database a storage fixture already opened and initialised. Shared
    /// with the node and storage tests that read a fixture chain over the RPC.
    pub(crate) fn state_over(storage: Arc<crate::storage::Storage>, gs: &GenesisState) -> RpcState {
        let limits = ChainLimits::of(&gs.ledger);
        let pq_report = gs.ledger.pq_legacy_keys();
        let (tx, mut rx) = mpsc::channel(4);
        let info = EpochInfo {
            epoch: 0,
            epoch_blocks: gs.epoch_blocks,
            current: gs.validators.iter().map(|v| v.address()).collect(),
            next: gs.ledger.derive_next_set(1).iter().map(|v| v.address()).collect(),
        };
        tokio::spawn(async move {
            while let Some(cmd) = rx.recv().await {
                match cmd {
                    NodeCommand::Epoch { reply } => {
                        let _ = reply.send(info.clone());
                    }
                    NodeCommand::MempoolInfo { reply } => {
                        let _ = reply.send(crate::mempool::MempoolInfo {
                            count: 2,
                            bytes: 100,
                            oldest_ms: Some(5),
                            max_count: 10_000,
                        });
                    }
                    NodeCommand::TxStatus { hashes, reply } => {
                        let out = hashes
                            .iter()
                            .map(|h| {
                                if *h == Hash([0xAA; 32]) {
                                    PoolStatus::Pending
                                } else if *h == Hash([0xBB; 32]) {
                                    PoolStatus::Rejected("bad mint signature".into())
                                } else {
                                    PoolStatus::Unknown
                                }
                            })
                            .collect();
                        let _ = reply.send(out);
                    }
                    NodeCommand::Finality { hash, reply } => {
                        let f = if hash == Hash([0xAA; 32]) {
                            Finality::Certified { height: 9, hash, qc_view: 12 }
                        } else if hash == Hash([0xBB; 32]) {
                            Finality::Proposed { height: 9, hash }
                        } else {
                            Finality::Unknown
                        };
                        let _ = reply.send(f);
                    }
                    NodeCommand::Proposer { views, reply } => {
                        let _ = reply.send((3, views.iter().map(|v| randprotocol_core::Address([*v as u8; 32])).collect()));
                    }
                    NodeCommand::PqLegacyKeys { reply } => {
                        let _ = reply.send(pq_report.clone());
                    }
                    _ => {}
                }
            }
        });
        RpcState {
            viewing_open: false,
            public: false,
            public_meter: Arc::new(PublicMeter::default()),
            read_slots: Arc::new(ReadSlots::default()),
            viewing_token: None,
            limiter: Arc::new(RpcLimiter::default()),
            storage,
            status: Arc::new(RwLock::new(NodeStatus::default())),
            node: tx,
            chain_id: gs.chain_id,
            max_body_bytes: limits.rpc_max_body_bytes(),
            limits,
            executor: Arc::new(StubExecutor),
            heads: tokio::sync::broadcast::channel(HEAD_CHANNEL).0,
            commits: tokio::sync::broadcast::channel(HEAD_CHANNEL).0,
            refusals: tokio::sync::broadcast::channel(HEAD_CHANNEL).0,
            ws_conns: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            viewing: Arc::new(RwLock::new(crate::viewing::Registry::default())),
            admission: crate::admission::AdmissionBudget::new(crate::admission::AdmissionBudget::DEFAULT_MAX),
            scan_leaves: true,
            perps_engine_v2: gs.ledger.perps_engine_v2().copied(),
            hardening2_from: gs.ledger.hardening2_from(),
        }
    }

    async fn call(st: &RpcState, method: &str, params: Value) -> Result<Value, RpcError> {
        dispatch(st, &Request { jsonrpc: None, method: method.into(), params, id: Some(Value::Null) }).await
    }

    pub(crate) async fn ok(st: &RpcState, method: &str, params: Value) -> Value {
        call(st, method, params).await.unwrap_or_else(|e| panic!("{method}: {}", e.message))
    }

    /// One parameterless RPC read of a fixture store from a synchronous test (the node and
    /// storage suites): a current-thread runtime, an [`RpcState`] over `storage` ([`state_over`]),
    /// and `method` answered exactly as the node's dispatch answers it.
    pub(crate) fn served_now(storage: Arc<crate::storage::Storage>, gs: &GenesisState, method: &str) -> Value {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("a test runtime");
        rt.block_on(async {
            let st = state_over(storage, gs);
            ok(&st, method, json!([])).await
        })
    }

    /// The handler's own answer when a client is over its allowance: HTTP 429, and a body a
    /// JSON-RPC client can read rather than a plain-text page.
    #[tokio::test]
    async fn a_client_over_its_allowance_gets_a_readable_429() {
        let (_d, st, _gs) = chain();
        let stranger = axum::extract::ConnectInfo("203.0.113.44:5000".parse().unwrap());
        let req = || Ok(Json(json!({ "jsonrpc": "2.0", "id": 1, "method": "rand_chainId", "params": [] })));
        for i in 0..RPC_BURST {
            let (code, _) = handle(State(st.clone()), stranger, req()).await;
            assert_eq!(code, StatusCode::OK, "request {i} of the burst");
        }
        let (code, Json(v)) = handle(State(st.clone()), stranger, req()).await;
        assert_eq!(code, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(v["error"]["code"], json!(-32000));
        assert!(v["error"]["message"].as_str().unwrap().contains("rate limited"), "{v}");
        // The same node still serves its own explorer.
        let (code, _) = handle(
            State(st.clone()),
            axum::extract::ConnectInfo("127.0.0.1:5000".parse().unwrap()),
            req(),
        )
        .await;
        assert_eq!(code, StatusCode::OK);
    }

    /// Audit v3, RPC-2 / D13: one client address gets a burst and a refill rate, and a batch
    /// costs what it carries. Nothing in this RPC authenticates anyone, so without this a single
    /// address can queue work in front of everything else the node does.
    #[test]
    fn a_client_gets_a_burst_then_waits() {
        let l = RpcLimiter::default();
        let ip: std::net::IpAddr = "203.0.113.7".parse().unwrap();
        let t0 = Instant::now();
        for i in 0..RPC_BURST {
            assert!(l.allow_at(ip, 1, t0), "request {i} of the burst was refused");
        }
        assert!(!l.allow_at(ip, 1, t0), "the burst is not a limit if it never ends");
        // Another address has its own allowance.
        assert!(l.allow_at("203.0.113.8".parse().unwrap(), 1, t0));
        // And the bucket refills on elapsed time, with no timer anywhere.
        let later = t0 + Duration::from_secs(1);
        for i in 0..RPC_REFILL_PER_SEC as u32 {
            assert!(l.allow_at(ip, 1, later), "refilled request {i} was refused");
        }
        assert!(!l.allow_at(ip, 1, later));
    }

    /// A batch is a request amplifier: `MAX_BATCH` bounds one batch, not the rate.
    #[test]
    fn a_batch_costs_what_it_carries() {
        let l = RpcLimiter::default();
        let ip: std::net::IpAddr = "203.0.113.9".parse().unwrap();
        let t0 = Instant::now();
        let batches = RPC_BURST as usize / MAX_BATCH;
        for i in 0..batches {
            assert!(l.allow_at(ip, MAX_BATCH, t0), "batch {i} was refused");
        }
        assert!(!l.allow_at(ip, MAX_BATCH, t0), "batches did not spend their contents");
    }

    /// Loopback is exempt: the node's own explorer and the operator's tooling share the host, and
    /// this is a meter, not an authentication boundary.
    #[test]
    fn loopback_is_not_metered() {
        let l = RpcLimiter::default();
        let t0 = Instant::now();
        for _ in 0..RPC_BURST * 3 {
            assert!(l.allow_at("127.0.0.1".parse().unwrap(), 1, t0));
        }
    }

    /// The table that meters clients must not itself grow without bound.
    #[test]
    fn the_client_table_is_bounded() {
        let l = RpcLimiter::default();
        let t0 = Instant::now();
        for i in 0..MAX_RPC_CLIENTS as u32 + 500 {
            let ip = std::net::IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + i));
            l.allow_at(ip, 1, t0);
        }
        assert!(l.clients.lock().unwrap().len() <= MAX_RPC_CLIENTS, "the client table grew past its cap");
    }

    /// Audit v6, VK-2 / RPC-4 / RPC-2. The node trusted loopback for the viewing-key gate and for
    /// the rate limiter, and the public path — a CDN, a web host, a proxy, an SSH forward —
    /// arrives on loopback: every public caller was unmetered and allowed the viewing methods,
    /// and the only thing in the way was another repository's allow-list. The public listener is
    /// the node's own: a fixed method set, no batch, one meter, and no caller counted as loopback.
    #[tokio::test]
    async fn the_public_listener_serves_a_fixed_method_set_to_everyone_as_one_metered_client() {
        let (_d, st, _gs) = chain();
        let public = st.for_public_listener();
        let from_loopback = || axum::extract::ConnectInfo("127.0.0.1:40000".parse().unwrap());
        let post = |st: RpcState, body: Value| async move { handle(State(st), from_loopback(), Ok(Json(body))).await };
        let req = |method: &str, params: Value| json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
        let nk = word8_to_hex(&[5; 8]);

        // The five that must never be public, each refused on the listener — from loopback, which
        // is where a proxy's requests come from — before any parameter is read.
        for method in ["rand_importViewingKey", "rand_getViewingNotes", "rand_removeViewingKey", "rand_mint", "rand_getPeers"] {
            let (code, Json(out)) = post(public.clone(), req(method, json!([nk]))).await;
            assert_eq!(code, StatusCode::OK);
            assert_eq!(out["error"]["code"], -32000, "{method}: {out}");
            assert!(out["error"]["message"].as_str().unwrap().contains("public listener"), "{method}: {out}");
            assert!(!PUBLIC_METHODS.contains(&method));
        }
        // Opening the viewing methods on the operator's side does not open them here.
        let opened = RpcState { viewing_open: true, ..public.clone() };
        let (_, Json(out)) = post(opened, req("rand_importViewingKey", json!([nk]))).await;
        assert!(out["error"]["message"].as_str().unwrap().contains("public listener"), "{out}");
        assert_eq!(st.viewing.read().unwrap().len(), 0, "nothing was imported");
        // A method nobody listed is not public either: the set is an allow-list.
        let (_, Json(out)) = post(public.clone(), req("rand_aMethodAddedNextYear", json!([]))).await;
        assert!(out["error"]["message"].as_str().unwrap().contains("public listener"), "{out}");
        // What a wallet needs is served, and every listed method is one `dispatch` knows.
        let (_, Json(out)) = post(public.clone(), req("rand_chainId", json!([]))).await;
        assert_eq!(out["result"], json!(st.chain_id));
        for method in PUBLIC_METHODS {
            let (_, Json(out)) = post(RpcState { public_meter: Arc::new(PublicMeter::default()), ..public.clone() }, req(method, json!([]))).await;
            assert_ne!(out["error"]["code"], -32601, "{method} is listed as public but is not a method of this node");
        }
        // No batch.
        let (code, Json(out)) = post(public.clone(), json!([req("rand_chainId", json!([])), req("rand_getHead", json!([]))])).await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(out["error"]["code"], -32600, "{out}");
        assert!(out["error"]["message"].as_str().unwrap().contains("batch"), "{out}");

        // One meter for the whole listener, and loopback is not exempt from it.
        let metered = RpcState { public_meter: Arc::new(PublicMeter::default()), ..public.clone() };
        let mut served = 0u32;
        let mut refused = None;
        for i in 0..PUBLIC_RPC_BURST + 50 {
            // Two "clients": behind a proxy they are one address anyway.
            let peer = axum::extract::ConnectInfo(format!("127.0.0.{}:4000", 1 + i % 2).parse().unwrap());
            let (code, Json(out)) = handle(State(metered.clone()), peer, Ok(Json(req("rand_chainId", json!([]))))).await;
            match code {
                StatusCode::OK => served += 1,
                other => {
                    refused = Some((other, out));
                    break;
                }
            }
        }
        let (code, out) = refused.expect("the listener's bucket empties");
        assert_eq!(code, StatusCode::TOO_MANY_REQUESTS);
        assert!(out["error"]["message"].as_str().unwrap().contains("all callers together"), "{out}");
        assert!((PUBLIC_RPC_BURST..PUBLIC_RPC_BURST + 50).contains(&served), "{served} served against a burst of {PUBLIC_RPC_BURST}");
        // The operator's listener is as it was: loopback unmetered, the viewing methods served.
        for _ in 0..PUBLIC_RPC_BURST + 50 {
            let (code, _) = post(st.clone(), req("rand_chainId", json!([]))).await;
            assert_eq!(code, StatusCode::OK);
        }
        let (_, Json(out)) = post(st.clone(), req("rand_importViewingKey", json!([nk]))).await;
        assert!(out.get("error").is_none(), "{out}");
    }

    /// Audit v6, VK-2 (defence in depth): with a viewing token configured, loopback alone no
    /// longer opens the viewing methods — every process on the host is on loopback — and the
    /// token does, from anywhere.
    #[tokio::test]
    async fn a_viewing_token_replaces_the_loopback_rule() {
        let (_d, st, _gs) = chain();
        let st = RpcState { viewing_token: Some(Arc::from("a-token-of-at-least-thirty-two-chars")), ..st };
        let nk = word8_to_hex(&[5; 8]);
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "rand_importViewingKey", "params": [nk] });
        let ask = |peer: &str, authorized: bool| handle_as(st.clone(), peer.parse().unwrap(), authorized, false, Ok(Json(body.clone())));
        let (_, Json(out)) = ask("127.0.0.1:4000", false).await;
        assert!(out["error"]["message"].as_str().unwrap().contains("viewing token"), "loopback without the token: {out}");
        let (_, Json(out)) = ask("203.0.113.9:4000", true).await;
        assert!(out.get("error").is_none(), "the token, from anywhere: {out}");
        assert!(constant_time_eq(b"abc", b"abc") && !constant_time_eq(b"abc", b"abd") && !constant_time_eq(b"abc", b"abcd"));
        // The request's copy of the key is wiped once the method has run (VK-1).
        let mut params = json!(["00ff", { "k": "secret" }, 7]);
        wipe_strings(&mut params);
        assert_eq!(params, json!(["", { "k": "" }, 7]), "zeroised strings are emptied (the bytes overwritten first)");
    }

    /// Audit v6, RPC-3: a header page is bounded by the block bytes it reads, not only by 1,024
    /// heights, and a blocking read that overruns its time answers "busy" while still holding
    /// its slot until it really ends.
    #[tokio::test]
    async fn a_header_page_is_bounded_in_bytes_and_a_slow_read_is_answered_busy() {
        let (_d, st, _gs, _) = bridged_chain();
        let head = st.storage.head().unwrap().height;
        assert!(head >= 2);
        let all = block_headers_page(&st.storage, 1, head, usize::MAX, usize::MAX).unwrap();
        assert_eq!(all.len() as u64, head);
        // A budget the first block already crosses: one header, so the walk still advances.
        let one = block_headers_page(&st.storage, 1, head, 0, usize::MAX).unwrap();
        assert_eq!(one.len(), 1);
        assert_eq!(one[0], all[0]);
        assert_eq!(ok(&st, "rand_getBlocks", json!([1, head])).await.as_array().unwrap().len() as u64, head);

        let started = Instant::now();
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let slow = run_blocking_within(&st, Duration::from_millis(50), move || {
            // Ends only when the test says so: the read outlives its caller's patience.
            let _ = rx.recv_timeout(Duration::from_secs(20));
            7
        })
        .await;
        let e = slow.expect_err("a read past its limit is answered, not awaited for ever");
        assert_eq!(e.code, -32000);
        assert!(e.message.contains("took longer"), "{}", e.message);
        assert!(started.elapsed() < Duration::from_secs(5), "the caller was released at the limit");
        assert_eq!(st.read_slots.all.available_permits(), MAX_CONCURRENT_RPC_BLOCKING - 1, "the overrun read still holds its slot");
        drop(tx);
        assert_eq!(run_blocking_within(&st, Duration::from_secs(20), || 7).await.ok(), Some(7), "a read inside its limit is served");
        for _ in 0..200 {
            if st.read_slots.all.available_permits() == MAX_CONCURRENT_RPC_BLOCKING {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(st.read_slots.all.available_permits(), MAX_CONCURRENT_RPC_BLOCKING, "and gives it back when it really ends");
        // A public caller takes one of the listener's eight as well as one of the sixteen.
        let public = st.for_public_listener();
        let (tx2, rx2) = std::sync::mpsc::channel::<()>();
        let _ = run_blocking_within(&public, Duration::from_millis(20), move || {
            let _ = rx2.recv_timeout(Duration::from_secs(20));
        })
        .await;
        assert_eq!(public.read_slots.public.available_permits(), MAX_PUBLIC_RPC_BLOCKING - 1);
        drop(tx2);
    }

    /// The public listener on a real socket (audit v6): the POST is served, a WebSocket upgrade
    /// finds no route, and the viewing token arrives as an `Authorization` header.
    #[tokio::test]
    async fn the_public_listener_has_no_websocket_and_the_token_is_read_from_the_header() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (_d, st, _gs) = chain();
        let st = RpcState { viewing_token: Some(Arc::from("a-token-of-at-least-thirty-two-chars")), ..st };
        let (operator, _t1) = serve("127.0.0.1:0".parse().unwrap(), st.clone()).await.unwrap();
        let (public, _t2) = serve("127.0.0.1:0".parse().unwrap(), st.for_public_listener()).await.unwrap();
        async fn http(addr: SocketAddr, request: String) -> String {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(request.as_bytes()).await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = tokio::time::timeout(Duration::from_secs(10), s.read(&mut buf)).await.unwrap().unwrap();
            String::from_utf8_lossy(&buf[..n]).into_owned()
        }
        let upgrade = |path: &str| {
            format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
        };
        let post = |method: &str, params: Value, auth: Option<&str>| {
            let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string();
            let auth = auth.map_or(String::new(), |t| format!("Authorization: Bearer {t}\r\n"));
            format!("POST / HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n{auth}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
        };
        assert!(http(operator, upgrade("/ws")).await.starts_with("HTTP/1.1 101"), "the operator's listener upgrades");
        for path in ["/ws", "/"] {
            let answer = http(public, upgrade(path)).await;
            assert!(!answer.starts_with("HTTP/1.1 101"), "the public listener upgraded {path}: {answer}");
        }
        assert!(http(public, post("rand_chainId", json!([]), None)).await.contains("\"result\""));
        assert!(http(public, post("rand_getPeers", json!([]), None)).await.contains("public listener"));
        let nk = word8_to_hex(&[5; 8]);
        let refused = http(operator, post("rand_importViewingKey", json!([nk]), None)).await;
        assert!(refused.contains("viewing token"), "{refused}");
        let wrong = http(operator, post("rand_importViewingKey", json!([nk]), Some("not-the-token-but-thirty-two-chars-xx"))).await;
        assert!(wrong.contains("viewing token"), "{wrong}");
        let served = http(operator, post("rand_importViewingKey", json!([nk]), Some("a-token-of-at-least-thirty-two-chars"))).await;
        assert!(served.contains("\"result\""), "{served}");
        // And the token does not open them on the public listener.
        let public_with_token = http(public, post("rand_importViewingKey", json!([nk]), Some("a-token-of-at-least-thirty-two-chars"))).await;
        assert!(public_with_token.contains("public listener"), "{public_with_token}");
    }

    /// `call`, as a request from `peer` — what the viewing-key methods' loopback rule reads.
    async fn call_from(st: &RpcState, peer: &str, method: &str, params: Value) -> Result<Value, RpcError> {
        with_peer(peer.parse().unwrap(), call(st, method, params)).await
    }

    fn nf(n: u8) -> Word8 {
        [n as u32 + 1000; 8]
    }

    fn cm(n: u8) -> Word8 {
        [n as u32 + 2000; 8]
    }

    /// Genesis with two deposit notes, plus one committed block spending two notes and creating
    /// two more: four leaves, two nullifiers, an anchor at height 1.
    /// A gated chain with a committed aggregate (block aggregation, spec §8's fixture): block 1
    /// carries the covered bundle (a real fixture proof, excess 60 over the floor) and the
    /// aggregator's registration; block 2 carries the aggregate covering it. Built exactly as
    /// the seal tests' chain — the applied sets use the stub twins where the stored bytes are a
    /// real proof.
    fn gated_chain() -> (tempfile::TempDir, RpcState, GenesisState, Transaction, Transaction) {
        gated_chain_with(randprotocol_core::ledger::fees::FeesConfig::default())
    }

    /// [`gated_chain`] on a chain with the given genesis `fees` section.
    fn gated_chain_with(
        fees: randprotocol_core::ledger::fees::FeesConfig,
    ) -> (tempfile::TempDir, RpcState, GenesisState, Transaction, Transaction) {
        let (dir, st, gs, covered_tx, aggregate, _, _) = gated_chain_blocks(fees);
        (dir, st, gs, covered_tx, aggregate)
    }

    /// [`gated_chain_with`], also handing back its two blocks and the ledger after the second,
    /// for a test that commits them again elsewhere.
    #[allow(clippy::type_complexity)]
    fn gated_chain_blocks(
        fees: randprotocol_core::ledger::fees::FeesConfig,
    ) -> (tempfile::TempDir, RpcState, GenesisState, Transaction, Transaction, Vec<randprotocol_core::consensus::CommittedBlock>, randprotocol_core::ledger::Ledger) {
        use randprotocol_core::ledger::aggregation::{AdmittedShape, AggregationConfig};
        use randprotocol_core::types::actions::{aggregate_signing_hash, aggregator_register_message, AggregatorRegistration};
        use randprotocol_core::types::{CoveredBundle, DeclaredShape, FriProfile};

        let proof = crate::agg_executor::fixture_proof(0);
        let shape = DeclaredShape {
            profile: FriProfile::Test,
            tier: proof.tier.0 as u8,
            program_log_height: proof.program_log_height,
            input_log_height: proof.input_log_height,
            keccak_log_height: proof.keccak_log_height,
            sha256_log_height: proof.sha256_log_height,
            public_log_height: proof.public_log_height,
            mem_log_height: proof.mem_log_height,
        };
        let hc_words: [u32; 8] = std::array::from_fn(|k| {
            u32::try_from(proof.public_values[randprotocol_core::types::pv::HC0 + k]).unwrap()
        });
        let hc = Hash(randprotocol_core::notes::word8_to_bytes(&hc_words));
        let bond = 100 * randprotocol_core::UNITS_PER_RAND;
        let mut gs = genesis_with(7, vec![alloc_note(20, 200 * randprotocol_core::UNITS_PER_RAND)]);
        gs.ledger.set_aggregation(Some(AggregationConfig {
            bond,
            max_covers: 3,
            subsidy_base: 100 * randprotocol_core::UNITS_PER_RAND,
            halving_blocks: 210_000,
            window: 256,
            admitted_shapes: vec![AdmittedShape { shape, hc, aggregate_program_digest: StubExecutor.aggregate_program_digest(&shape).unwrap() }],
        }));
        gs.ledger.set_fees(fees);
        let (dir, st) = state_for(&gs);

        let fee = bundle_fee() + 60;
        let mut covered_tx = bundle_tx(&gs.ledger, [nf(1), nf(2)], [cm(1), cm(2)], fee);
        covered_tx.bundle.as_mut().unwrap().proof = proof.to_bytes();
        let stub_twin = bundle_tx(&gs.ledger, [nf(1), nf(2)], [cm(1), cm(2)], fee);
        let kp = key(7);
        let payout = ShieldedAddress { pk: [7; 8], kem_ek: vec![8; randprotocol_core::notes::KEM_EK_BYTES] };
        let registration = AggregatorRegistration {
            public_key: kp.public_key().clone(),
            payout: payout.clone(),
            signature: kp.sign(aggregator_register_message(7, &payout).as_bytes()),
        };
        let mut b = randprotocol_core::notes::Bundle {
            anchor: gs.ledger.root(),
            nullifiers: crate::storage::fixtures::pad4([nf(3), nf(4)]),
            commitments: crate::storage::fixtures::pad4([cm(3), cm(4)]),
            fee: bundle_fee(),
            burn_a: 0,
            burn_r: bond,
            burn_asset: 0,
            time: 1,
            envelopes: [fixtures::env(1), fixtures::env(2), fixtures::env(1), fixtures::env(2)],
            proof: vec![],
            auth_commit: [0; 8],
            auth_proof: Vec::new(),
        };
        let d = StubExecutor.bundle_digest(&b.digest_input());
        b.proof = StubExecutor::make_bundle_proof(&fixtures::HC, &d, &[0; 8]);
        let register = randprotocol_core::confidential::StubExecutor::bound(Transaction::shielded(7, b, Action::RegisterAggregator { registration }));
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
        st.storage.commit(std::slice::from_ref(&b1), &l1, &[], &StubExecutor).unwrap();

        let r = [9u32; 8];
        let covers = vec![covered_tx.hash()];
        let proof_bytes = b"ok".to_vec();
        let payout_total = l1.payout_total_for(&covers).unwrap();
        let signature = kp.sign(
            aggregate_signing_hash(7, 0, 2, &r, &covers, &Hash::digest(&proof_bytes), &randprotocol_core::types::actions::envelope_digest(&fixtures::env(9)), payout_total)
                .as_bytes(),
        );
        let aggregate = Transaction {
            chain_id: 7,
            bundle: None,
            action: Action::Aggregate {
                covers,
                proof: proof_bytes,
                aggregator: kp.public_key().address(),
                nonce: 0,
                time: 2,
                r,
                envelope: fixtures::env(9),
                signature,
                payout_total,
                layout: randprotocol_core::types::AggregateLayout::Flat,
            },
        };
        let record = st.storage.covered_record(&covered_tx.hash(), FriProfile::Test).unwrap().unwrap();
        let sidecar: BTreeMap<usize, Vec<CoveredBundle>> = [(0usize, vec![record])].into_iter().collect();
        let mut l2 = l1.clone();
        l2.set_height(2);
        l2.set_timestamp_ms(2);
        l2.apply_transactions_with_covered(std::slice::from_ref(&aggregate), &key(1).address(), &sidecar, &StubExecutor).unwrap();
        l2.record_anchor(2);
        let b2 = make_block_unchecked(&b1, &l2, vec![aggregate.clone()], &key(1));
        st.storage.commit(std::slice::from_ref(&b2), &l2, &[], &StubExecutor).unwrap();
        (dir, st, gs, covered_tx, aggregate, vec![b1, b2], l2)
    }

    fn chain() -> (tempfile::TempDir, RpcState, GenesisState) {
        let gs = genesis_with(1, vec![alloc_note(20, 1_000), alloc_note(21, 2_000)]);
        let (dir, st) = state_for(&gs);
        let mut ledger = gs.ledger.clone();
        let tx = bundle_tx(&ledger, [nf(1), nf(2)], [cm(1), cm(2)], bundle_fee());
        let b1 = make_block(&gs.block, &mut ledger, vec![tx], &key(1));
        st.storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        (dir, st, gs)
    }

    /// Fee feedback, `fees.subsidy_net_of_fees` (`docs/fees.md` §1.3): `rand_getAggregate`'s
    /// `subsidy` is what the aggregate minted — the schedule's shortfall over the proving share —
    /// so `subsidy + proving_share` is still the payout note's amount, `max(schedule, shares)`.
    #[tokio::test]
    async fn get_aggregate_reports_the_minted_subsidy_under_subsidy_net_of_fees() {
        let fees = randprotocol_core::ledger::fees::FeesConfig { burn_base: None, subsidy_net_of_fees: Some(true), burn_floor: None, proposer_share_bps: None, prove_base: None, usd_subsidy: None };
        let (_d, st, _gs, _covered_tx, aggregate) = gated_chain_with(fees);
        let v = ok(&st, "rand_getAggregate", json!([aggregate.hash().to_hex()])).await;
        assert_eq!(v["subsidy"], (100 * randprotocol_core::UNITS_PER_RAND - 60).to_string(), "only the shortfall");
        assert_eq!(v["proving_share"], "60");
        assert_eq!(v["n"], 0);
        // The record and the supply counter agree: the one aggregate on this chain is everything
        // `subsidised` has counted.
        let supply = ok(&st, "rand_getSupply", json!([])).await;
        assert_eq!(supply["subsidised"], v["subsidy"], "rand_getSupply.subsidised is the minted part too");
    }

    /// The sealed-aggregate record follows the ledger's payment, not a recomputation from the
    /// database: a sync commits a prefix of several blocks in one write batch, and a cover
    /// committed earlier in that batch is not yet readable — the recomputation then counted its
    /// share as 0 and, under `subsidy_net_of_fees`, stored the full schedule as the subsidy, so
    /// a synced node and a live one disagreed. Here the bundle (block 1) and the aggregate
    /// covering it (block 2) land in one commit on a fresh database, and the record matches the
    /// one committed block by block.
    #[tokio::test]
    async fn the_aggregate_record_is_the_ledgers_payment_when_cover_and_aggregate_commit_together() {
        let fees = randprotocol_core::ledger::fees::FeesConfig { burn_base: None, subsidy_net_of_fees: Some(true), burn_floor: None, proposer_share_bps: None, prove_base: None, usd_subsidy: None };
        let (_d, live, gs, _covered_tx, aggregate, blocks, l2) = gated_chain_blocks(fees);
        let (_d2, synced) = state_for(&gs);
        synced.storage.commit(&blocks, &l2, &[], &StubExecutor).unwrap();
        let schedule = 100 * randprotocol_core::UNITS_PER_RAND;
        assert_eq!(
            synced.storage.aggregate_payment(&aggregate.hash()).unwrap(),
            Some((schedule - 60, 60, 0)),
            "the share of a cover in the same batch, and only the shortfall minted"
        );
        let want = ok(&live, "rand_getAggregate", json!([aggregate.hash().to_hex()])).await;
        assert_eq!(ok(&synced, "rand_getAggregate", json!([aggregate.hash().to_hex()])).await, want, "synced and live agree");
    }

    /// A block's aggregates must carry their paid records (#133): `rand_getAggregate`'s
    /// `subsidy`, `proving_share` and `n` are written only from `CommittedBlock::aggregates`, so a
    /// block carrying an `Aggregate` it was never executed against (an empty list) would commit
    /// with no record at all, silently. Storage refuses it by name — the height and the
    /// aggregate's hash — and refuses a stale record (one naming no aggregate in the block) the
    /// same way; nothing of the refused block lands, and the block with its record still commits.
    #[tokio::test]
    async fn a_block_whose_aggregate_has_no_paid_record_is_refused_by_name() {
        let (_d, _live, gs, covered_tx, aggregate, blocks, l2) = gated_chain_blocks(Default::default());
        // The two blocks commit as one batch, as a sync would — `l2` describes exactly them.
        let (_d2, st) = state_for(&gs);
        let good = blocks[1].clone();
        assert_eq!(good.aggregates.len(), 1, "the fixture's block 2 carries its record");
        let commit = |b2: randprotocol_core::consensus::CommittedBlock| {
            st.storage.commit(&[blocks[0].clone(), b2], &l2, &[], &StubExecutor)
        };

        let missing = randprotocol_core::consensus::CommittedBlock { aggregates: Vec::new(), ..good.clone() };
        let err = commit(missing).unwrap_err().to_string();
        assert!(err.contains("block 2") && err.contains(&aggregate.hash().to_string()), "refused by name: {err}");

        let mut stale = good.clone();
        stale.aggregates[0].tx = covered_tx.hash();
        let err = commit(stale).unwrap_err().to_string();
        assert!(err.contains("block 2") && err.contains(&covered_tx.hash().to_string()), "a stale record is refused by name: {err}");

        let mut doubled = good.clone();
        doubled.aggregates.push(doubled.aggregates[0]);
        let err = commit(doubled).unwrap_err().to_string();
        assert!(err.contains("block 2"), "a duplicated record is refused: {err}");

        assert_eq!(st.storage.head().unwrap().height, 0, "nothing of a refused batch lands");
        assert_eq!(st.storage.aggregate_payment(&aggregate.hash()).unwrap(), None);
        commit(good).unwrap();
        assert_eq!(
            st.storage.aggregate_payment(&aggregate.hash()).unwrap(),
            Some((100 * randprotocol_core::UNITS_PER_RAND, 60, 0)),
            "the block with its record commits as before"
        );
    }

    /// The aggregation surface (spec §8): the block's `sealed` flag and the per-bundle
    /// `sealed_by`, `rand_getAggregate`'s public fields, the register, the work list, and the
    /// status section — all against a committed aggregate.
    #[tokio::test]
    async fn the_aggregation_rpc_surface_reports_seals_payments_the_register_and_the_work_list() {
        let (_d, st, _gs, covered_tx, aggregate) = gated_chain();
        let (h_seal, _) = st.storage.tx_location(&aggregate.hash()).unwrap().unwrap();

        // Blocks: the sealed flag and the per-bundle mark.
        let b1 = ok(&st, "rand_getBlockByHeight", json!([1])).await;
        assert_eq!(b1["sealed"], false, "block 1's covered bundle is the only one sealed yet");
        let txs = b1["transactions"].as_array().unwrap();
        assert_eq!(txs[0]["sealed_by"], aggregate.hash().to_hex(), "the covered bundle names its aggregate");
        assert_eq!(txs[1]["sealed_by"], Value::Null, "the register's bundle is uncovered");
        let b2 = ok(&st, "rand_getBlockByHeight", json!([2])).await;
        assert_eq!(b2["transactions"].as_array().unwrap()[0]["action"]["kind"], "aggregate");
        assert_eq!(b2["transactions"].as_array().unwrap()[0]["action"]["layout"], "flat", "tree aggregation: the layout is public");

        // `rand_getAggregate`: the public fields of the sealing aggregate (spec §8).
        let v = ok(&st, "rand_getAggregate", json!([aggregate.hash().to_hex()])).await;
        assert_eq!(v["covers"], json!([covered_tx.hash().to_hex()]));
        assert_eq!(v["aggregator"], aggregate_agg_addr(&st));
        assert_eq!(v["subsidy"], "100000000000");
        assert_eq!(v["proving_share"], "60", "the covered bundle's excess over the floor");
        assert_eq!(v["n"], 0, "the first sealed block of the schedule");
        assert_eq!(v["height"], h_seal);
        // A transaction that is not an aggregate, and one that does not exist.
        assert_eq!(ok(&st, "rand_getAggregate", json!([covered_tx.hash().to_hex()])).await, Value::Null);
        assert_eq!(ok(&st, "rand_getAggregate", json!([Hash::ZERO.to_hex()])).await, Value::Null);

        // The register, public by design (spec §2): one row, the fields an operator watches.
        let v = ok(&st, "rand_getAggregators", json!([])).await;
        let rows = v.as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["address"], rows[0]["address"].as_str().unwrap().to_string());
        assert_eq!(rows[0]["bond"], "100000000000");
        assert_eq!(rows[0]["nonce"], 1, "the aggregate moved it");
        assert_eq!(rows[0]["unbonding"], Value::Null);

        // The work list (R8): after the seal the covered bundle is gone from it, and nothing
        // bundle-less ever appears.
        let v = ok(&st, "rand_getUnsealed", json!([0, 10])).await;
        let bundles = v["bundles"].as_array().unwrap();
        assert!(bundles.iter().all(|b| b["hash"] != covered_tx.hash().to_hex()), "a sealed bundle is not work");
        assert!(bundles.iter().all(|b| b["hash"] != aggregate.hash().to_hex()), "an aggregate is not a bundle");
        // But before the seal it was exactly the work an aggregator wanted: hash, height, excess.
        let register_tx = &st.storage.block_by_height(1).unwrap().unwrap().transactions[1];
        assert!(
            bundles.iter().any(|b| b["hash"] == register_tx.hash().to_hex() && b["height"] == 1 && b["excess"] == "0"),
            "the register's bundle (no excess) is still coverable: {v}"
        );

        // The status section: registered aggregators, the unsealed count, the verify queue.
        // `publish_status` writes these per commit on the loop, which this harness does not
        // run — set them the way the loop would (the shape is what is asserted here).
        {
            let mut s = st.status.write().unwrap();
            s.aggregation.registered = st.storage.aggregators().unwrap().len();
            let bucket = st.storage.load_ledger(&StubExecutor).unwrap().unsealed_fees().clone();
            s.aggregation.unsealed = crate::rpc::unsealed_bundles(&st.storage, &bucket, 2, 256, 0, usize::MAX).0.len();
            s.aggregation.verify_queue = 0;
        }
        let v = ok(&st, "rand_status", json!([])).await;
        assert_eq!(v["aggregation"]["registered"], 1);
        assert!(v["aggregation"]["unsealed"].as_u64().unwrap() >= 1, "{v}");
        assert_eq!(v["aggregation"]["verify_queue"], 0);
    }

    fn aggregate_agg_addr(_st: &RpcState) -> String {
        key(7).public_key().address().to_base58()
    }

    /// `tx_json`'s five renderings (spec §8): every aggregation action is named with its public
    /// fields, nothing more.
    #[test]
    fn tx_json_renders_the_five_aggregation_actions() {
        use randprotocol_core::types::actions::{AggregatorRegistration, SignedAggregateHeader};
        let kp = key(7);
        let addr = kp.public_key().address();
        let payout = ShieldedAddress { pk: [7; 8], kem_ek: vec![8; 32] };
        let sig = randprotocol_core::Signature::empty();
        let envelope = Envelope { kem_ct: vec![1; 8], to_receiver: vec![], to_sender: vec![], body: vec![2; 8] };
        let tx = |action| Transaction {
            chain_id: 7,
            bundle: None,
            action,
        };
        let registration = AggregatorRegistration { public_key: kp.public_key().clone(), payout: payout.clone(), signature: sig.clone() };
        let header = |covers: Vec<Hash>| SignedAggregateHeader {
            aggregator: addr,
            nonce: 3,
            time: 9,
            r: [1; 8],
            covers,
            proof_hash: Hash::digest(b"p"),
            signature: sig.clone(),
        };
        let cases: Vec<(Transaction, &str, Value)> = vec![
            (
                tx(Action::RegisterAggregator { registration }),
                "register_aggregator",
                json!({ "aggregator": addr.to_base58() }),
            ),
            (
                tx(Action::UnbondAggregator { aggregator: addr, nonce: 1, signature: sig.clone() }),
                "unbond_aggregator",
                json!({ "aggregator": addr.to_base58(), "nonce": 1 }),
            ),
            (
                tx(Action::WithdrawAggregator {
                    aggregator: addr,
                    nonce: 2,
                    time: 9,
                    r: [3; 8],
                    envelope: envelope.clone(),
                    signature: sig.clone(),
                }),
                "withdraw_aggregator",
                json!({ "aggregator": addr.to_base58(), "nonce": 2, "time": 9 }),
            ),
            (
                tx(Action::SlashAggregator {
                    a: Box::new(header(vec![Hash::digest(b"x")])),
                    b: Box::new(header(vec![Hash::digest(b"y")])),
                }),
                "slash_aggregator",
                json!({ "aggregator": addr.to_base58(), "nonce": 3, "headers": [Hash::digest(b"p").to_hex(), Hash::digest(b"p").to_hex()] }),
            ),
            (
                tx(Action::Aggregate {
                    covers: vec![Hash::digest(b"one"), Hash::digest(b"two")],
                    proof: vec![9; 64],
                    aggregator: addr,
                    nonce: 3,
                    time: 9,
                    r: [4; 8],
                    envelope,
                    signature: sig,
                    payout_total: 1_000,
                    layout: randprotocol_core::types::AggregateLayout::Flat,
                }),
                "aggregate",
                json!({
                    "covers": 2,
                    "aggregator": addr.to_base58(),
                    "nonce": 3,
                    "time": 9,
                    "payout_total": "1000",
                    "proof_len": 64,
                }),
            ),
        ];
        for (t, kind, want) in cases {
            let j = tx_json(&t, None, &StubExecutor);
            assert_eq!(j["action"]["kind"], kind, "{t:?}");
            for (k, v) in want.as_object().unwrap() {
                assert_eq!(&j["action"][k], v, "{kind}.{k}: {j}");
            }
        }
    }

    /// Audit v12, RPC-201: `--disable-scan-leaves` turns `rand_getScanLeaves` off on both
    /// listeners — a wallet before v0.8.3 scanning with it tells the node which leaves it owns —
    /// with an error naming the flag and the upgrade, while `rand_getCommitments` (what v0.8.3+
    /// scans with) still answers. On by default until the next minor.
    #[tokio::test]
    async fn scan_leaves_can_be_disabled_and_commitments_still_serve() {
        let (_d, st, _gs) = chain();
        assert!(st.scan_leaves, "served by default for now (wallets before v0.8.3 use it)");
        let off = RpcState { scan_leaves: false, ..st.clone() };
        // Only served calls are counted (the counter is the process's, so other tests move it
        // too: it never goes down, and a refusal alone does not move it past a served call).
        let before = SCAN_LEAVES_SERVED.load(std::sync::atomic::Ordering::Relaxed);
        ok(&st, "rand_getScanLeaves", json!([0, 1])).await;
        assert!(SCAN_LEAVES_SERVED.load(std::sync::atomic::Ordering::Relaxed) > before, "a served call is counted");
        for state in [off.clone(), off.for_public_listener()] {
            let e = call(&state, "rand_getScanLeaves", json!([0, 100])).await.unwrap_err();
            assert_eq!(e.code, -32601, "{}", e.message);
            assert!(e.message.contains("--disable-scan-leaves") && e.message.contains("v0.8.3"), "{}", e.message);
            assert!(!call(&state, "rand_getCommitments", json!([0, 100])).await.unwrap().as_array().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn get_scan_leaves_is_get_commitments_less_the_bodies() {
        use base64::Engine as _;
        let (_d, st, _gs) = chain();
        let full = ok(&st, "rand_getCommitments", json!([0, 100])).await;
        let heads = ok(&st, "rand_getScanLeaves", json!([0, 100])).await;
        let (full, heads) = (full.as_array().unwrap(), heads.as_array().unwrap());
        assert_eq!(heads.len(), full.len(), "one head per leaf");
        for (f, h) in full.iter().zip(heads) {
            assert_eq!(h["index"], f["index"]);
            assert_eq!(h["cm"], f["cm"]);
            assert_eq!(h["height"], f["height"]);
            assert!(h.get("envelope").is_none(), "no body on the wire");
            let want = [&f["envelope"]["kem_ct"], &f["envelope"]["to_receiver"], &f["envelope"]["to_sender"]]
                .iter()
                .flat_map(|x| hex::decode(x.as_str().unwrap()).unwrap())
                .collect::<Vec<u8>>();
            let got = base64::engine::general_purpose::STANDARD.decode(h["scan"].as_str().unwrap()).unwrap();
            assert_eq!(got, want, "leaf {}: the head is the envelope's first three parts, in order", f["index"]);
        }
        // Paged and capped exactly as `rand_getCommitments` is.
        assert_eq!(ok(&st, "rand_getScanLeaves", json!([2, 100])).await.as_array().unwrap(), &heads[2..]);
        assert_eq!(ok(&st, "rand_getScanLeaves", json!([0, 2])).await.as_array().unwrap().len(), 2);
        assert_eq!(ok(&st, "rand_getScanLeaves", json!([9, 100])).await, json!([]));
        assert_eq!(ok(&st, "rand_getScanLeaves", json!([0, 10_000])).await.as_array().unwrap().len(), 6);
        assert!(PUBLIC_METHODS.contains(&"rand_getScanLeaves"), "a read a wallet needs is on the public listener");
    }

    #[tokio::test]
    async fn get_commitments_pages_in_order() {
        let (_d, st, _gs) = chain();
        let all = ok(&st, "rand_getCommitments", json!([0, 100])).await;
        let all = all.as_array().unwrap();
        assert_eq!(all.len(), 6, "two genesis notes and the bundle's four slots");
        // Indexes are dense and ascending; the genesis notes are at height 0 and the bundle's
        // outputs at height 1.
        for (i, row) in all.iter().enumerate() {
            assert_eq!(row["index"], i as u64);
        }
        assert_eq!(all[0]["height"], 0);
        assert_eq!(all[5]["height"], 1);
        assert_eq!(all[2]["cm"], word8_to_hex(&cm(1)));
        assert_eq!(all[3]["cm"], word8_to_hex(&cm(2)));
        // An envelope comes back in its four hex parts.
        assert!(all[2]["envelope"]["kem_ct"].is_string());

        // Paging from the middle returns the tail, in the same order.
        let page = ok(&st, "rand_getCommitments", json!([2, 100])).await;
        assert_eq!(page.as_array().unwrap(), &all[2..]);
        // A limit smaller than the tail truncates it, and one past the end is empty.
        assert_eq!(ok(&st, "rand_getCommitments", json!([0, 2])).await.as_array().unwrap().len(), 2);
        assert_eq!(ok(&st, "rand_getCommitments", json!([9, 100])).await, json!([]));
        // An oversized limit is clamped, not refused.
        assert_eq!(ok(&st, "rand_getCommitments", json!([0, 10_000])).await.as_array().unwrap().len(), 6);
    }

    #[tokio::test]
    async fn get_nullifiers_and_tree_info_track_the_chain() {
        let (_d, st, _gs) = chain();
        let nfs = ok(&st, "rand_getNullifiers", json!([0, 100])).await;
        let nfs = nfs.as_array().unwrap();
        assert_eq!(nfs.len(), 4, "the bundle's four nullifiers, dummies included");
        for row in nfs {
            assert_eq!(row["height"], 1);
        }
        let seen: Vec<&str> = nfs.iter().map(|r| r["nullifier"].as_str().unwrap()).collect();
        assert!(seen.contains(&word8_to_hex(&nf(1)).as_str()));
        assert!(seen.contains(&word8_to_hex(&nf(2)).as_str()));
        // Asking from a later height skips them.
        assert_eq!(ok(&st, "rand_getNullifiers", json!([2, 100])).await, json!([]));

        let info = ok(&st, "rand_getTreeInfo", json!([])).await;
        assert_eq!(info["next_index"], 6);
        assert_eq!(info["nullifiers"], 4);
        assert_eq!(info["root"], word8_to_hex(&st.storage.tree().unwrap().root()));
    }

    #[tokio::test]
    async fn get_anchor_serves_the_head_and_a_named_height() {
        let (_d, st, _gs) = chain();
        let head = ok(&st, "rand_getAnchor", json!([])).await;
        assert_eq!(head["height"], 1);
        assert_eq!(head["root"], word8_to_hex(&st.storage.tree().unwrap().root()));
        let genesis = ok(&st, "rand_getAnchor", json!([0])).await;
        assert_eq!(genesis["height"], 0);
        assert_ne!(genesis["root"], head["root"], "the block changed the tree");
        // A height the chain has not reached is not-found, not an internal error.
        assert_eq!(call(&st, "rand_getAnchor", json!([99])).await.unwrap_err().code, -32001);
    }

    #[tokio::test]
    async fn get_witness_matches_storage() {
        let (_d, st, _gs) = chain();
        for index in 0..4u64 {
            let v = ok(&st, "rand_getWitness", json!([index])).await;
            let (root, path) = st.storage.witness(index, &StubExecutor).unwrap().unwrap();
            assert_eq!(v["index"], index);
            assert_eq!(v["root"], word8_to_hex(&root));
            let got: Vec<String> = v["path"].as_array().unwrap().iter().map(|s| s.as_str().unwrap().into()).collect();
            assert_eq!(got, path.iter().map(word8_to_hex).collect::<Vec<_>>());
            assert_eq!(got.len(), DEPTH);
        }
        // A leaf past the end is null, not an error.
        assert_eq!(ok(&st, "rand_getWitness", json!([6])).await, Value::Null);
    }

    #[tokio::test]
    async fn mint_rejects_a_bad_address() {
        let gs = fixtures::genesis(1);
        let (_d, st) = state_for(&gs);
        let err = call(&st, "rand_mint", json!(["not-an-address"])).await.unwrap_err();
        assert_eq!(err.code, -32602);
        // The message carries the address parser's own reason, not a generic one.
        let reason = ShieldedAddress::parse("not-an-address").unwrap_err().to_string();
        assert!(err.message.contains(&reason), "{} does not contain {reason}", err.message);
        // A well-formed address gets past parsing and dies at the (dropped) node channel.
        let good = randprotocol_zkvm::address::address_of(&randprotocol_zkvm::notes::SpendKey([7; 8]).viewing_key()).to_string();
        assert_eq!(call(&st, "rand_mint", json!([good])).await.unwrap_err().code, -32603);
    }

    /// Monorepo #100, item 4: `rand_mint` signs with this node's validator key, and until this
    /// gate only the public listener's method list stood between it and a caller that was not the
    /// operator. The handler now answers a direct loopback caller on the operator's listener and
    /// nobody else: not another address, not a request a proxy relayed (which arrives on
    /// loopback), and each refusal comes before a parameter is read.
    #[tokio::test]
    async fn mint_answers_a_direct_loopback_caller_only() {
        let gs = fixtures::genesis(1);
        let (_d, st) = state_for(&gs);
        let body = || Ok(Json(json!({ "jsonrpc": "2.0", "id": 1, "method": "rand_mint", "params": ["not-an-address"] })));
        let from = |peer: &str| axum::extract::ConnectInfo(peer.parse::<SocketAddr>().unwrap());
        let plain = axum::http::HeaderMap::new;
        let gate = "rand_mint answers direct loopback callers only";

        // Another host on the operator's listener (bound beyond loopback, or a port mapping).
        for stranger in ["203.0.113.44:5000", "10.0.0.7:5000", "[2001:db8::1]:5000"] {
            let (code, Json(out)) = handle_http(State(st.clone()), from(stranger), plain(), body()).await;
            assert_eq!(code, StatusCode::OK);
            assert_eq!(out["error"]["code"], -32000, "{stranger}: {out}");
            assert!(out["error"]["message"].as_str().unwrap().contains(gate), "{stranger}: {out}");
        }
        // A proxy pointed at the operator's listener: loopback, with a forwarding header.
        for &header in RELAY_HEADERS {
            let mut relayed = axum::http::HeaderMap::new();
            relayed.insert(axum::http::HeaderName::from_static(header), axum::http::HeaderValue::from_static("203.0.113.44"));
            let (_, Json(out)) = handle_http(State(st.clone()), from("127.0.0.1:5000"), relayed, body()).await;
            assert_eq!(out["error"]["code"], -32000, "{header}: {out}");
            let message = out["error"]["message"].as_str().unwrap();
            assert!(message.contains(gate) && message.contains("relayed by a proxy"), "{header}: {out}");
        }
        // The public listener says so in its own words, from any address.
        let (_, Json(out)) = handle_http(State(st.for_public_listener()), from("127.0.0.1:5000"), plain(), body()).await;
        assert!(out["error"]["message"].as_str().unwrap().contains("public listener"), "{out}");
        // The operator: a direct loopback caller (v4, v6, or v4 on a dual-stack socket) gets past
        // the gate — here to the address parser, which is what refuses this request.
        for operator in ["127.0.0.1:5000", "[::1]:5000", "[::ffff:127.0.0.1]:5000"] {
            let (_, Json(out)) = handle_http(State(st.clone()), from(operator), plain(), body()).await;
            assert_eq!(out["error"]["code"], -32602, "{operator}: {out}");
        }
        // And the node's own in-process callers are unchanged.
        assert_eq!(call(&st, "rand_mint", json!(["not-an-address"])).await.unwrap_err().code, -32602);
        // The gate is the faucet's alone: a read from the same stranger is served.
        let read = Ok(Json(json!({ "jsonrpc": "2.0", "id": 1, "method": "rand_chainId", "params": [] })));
        let (_, Json(out)) = handle_http(State(st.clone()), from("203.0.113.44:5000"), plain(), read).await;
        assert_eq!(out["result"], json!(st.chain_id));
    }

    /// An over-long address parameter is refused on its length, before it reaches the base58
    /// decoder — which is quadratic in its input and runs on a worker the node loop shares.
    #[tokio::test]
    async fn an_oversized_address_is_refused_before_it_is_parsed() {
        let gs = fixtures::genesis(1);
        let (_d, st) = state_for(&gs);
        let huge = format!("rand1{}", "1".repeat(3000));
        let err = call(&st, "rand_mint", json!([huge])).await.unwrap_err();
        assert_eq!(err.code, -32602);
        assert!(err.message.contains("3005 characters"), "{}", err.message);
        assert!(err.message.contains(&MAX_ADDRESS_CHARS.to_string()), "{}", err.message);
        // The cap is generous: a real address is well under it and still parses.
        let good = randprotocol_zkvm::address::address_of(&randprotocol_zkvm::notes::SpendKey([7; 8]).viewing_key()).to_string();
        assert!(good.len() < MAX_ADDRESS_CHARS, "a real address is {} characters", good.len());
        assert!(ShieldedAddress::parse(&good).is_ok());
        // Issue #217: every KEM scheme's address fits under the cap and parses.
        for s in randprotocol_core::kem::KemScheme::ALL {
            let a = randprotocol_zkvm::pq_kem::address_of(&randprotocol_zkvm::notes::SpendKey([7; 8]).viewing_key(), s).to_string();
            assert!(a.len() < MAX_ADDRESS_CHARS, "a {s} address is {} characters", a.len());
            assert_eq!(ShieldedAddress::parse_any(&a).unwrap().kem_scheme(), Some(s));
        }
    }

    #[tokio::test]
    async fn estimate_fee_answers_per_action_kind() {
        let gs = fixtures::genesis(1);
        let (_d, st) = state_for(&gs);
        let fee = |spec| ok(&st, "rand_estimateFee", json!([spec]));
        assert_eq!(fee(json!({"kind": "bundle"})).await, randprotocol_core::gas::BUNDLE_BASE.to_string());
        assert_eq!(
            fee(json!({"kind": "deploy", "words": 10})).await,
            randprotocol_core::gas::fee_floor(&Action::Deploy { base_pc: 0, words: vec![0; 10], public: vec![] }).to_string()
        );
        assert_eq!(
            fee(json!({"kind": "call", "tier": 12})).await,
            (randprotocol_core::gas::BUNDLE_BASE + randprotocol_core::gas::call_fee(12, 0)).to_string()
        );
        // An odd or out-of-range tier is a parameter error, never a truncated `as u8`.
        for bad in [11u64, 9, 22, 256] {
            let e = call(&st, "rand_estimateFee", json!([{"kind": "call", "tier": bad}])).await.unwrap_err();
            assert_eq!(e.code, -32602, "tier {bad}");
        }
        assert_eq!(call(&st, "rand_estimateFee", json!([{"kind": "transfer"}])).await.unwrap_err().code, -32602);
    }

    /// Spec 2026-09-28 §8: under a policy the estimate is the policy floor of the header; the
    /// two heights are optional and default to "no table"; without a policy the old answer.
    #[tokio::test]
    async fn estimate_fee_prices_the_header_under_a_policy() {
        use randprotocol_core::gas::{self, GasPolicy};
        let gs = fixtures::genesis(1);
        let (_d, mut st) = state_for(&gs);
        // A plain closure can't express the HRTB `Fn(&'a RpcState, Value) -> (impl Future + 'a)`
        // that borrowing `st` per call and returning `ok`'s future would need; a nested async fn
        // states the same borrow explicitly.
        async fn fee(st: &RpcState, spec: Value) -> Value {
            ok(st, "rand_estimateFee", json!([spec])).await
        }
        let old = (gas::BUNDLE_BASE + gas::call_fee(14, 1_300_000)).to_string();
        assert_eq!(fee(&st, json!({"kind": "call", "tier": 14, "bytes": 1_300_000})).await, old);
        st.limits = st.limits.with_gas_policy(Some(GasPolicy::DEFAULT));
        assert_eq!(
            fee(&st, json!({"kind": "call", "tier": 14, "bytes": 1_300_000})).await,
            GasPolicy::DEFAULT.call_floor(14, 0, 0, 1_300_000).to_string()
        );
        assert_eq!(
            fee(&st, json!({"kind": "call", "tier": 14, "bytes": 3_200_000, "keccak_log_height": 12, "sha256_log_height": 13})).await,
            GasPolicy::DEFAULT.call_floor(14, 12, 13, 3_200_000).to_string()
        );
        for bad in [json!(-1), json!("5"), json!(300)] {
            let e = call(&st, "rand_estimateFee", json!([{"kind": "call", "tier": 14, "keccak_log_height": bad}])).await.unwrap_err();
            assert_eq!(e.code, -32602, "{bad}");
        }
    }

    /// The deploy estimate refuses what the chain's own cap refuses — the genesis cap, not the
    /// constant — so a wallet asking first learns about an oversized program before it proves.
    #[tokio::test]
    async fn estimate_fee_for_a_deploy_reads_the_chains_program_cap() {
        let spec = |words: usize| json!([{"kind": "deploy", "words": words}]);
        let floor = |words: usize| {
            randprotocol_core::gas::fee_floor(&Action::Deploy { base_pc: 0, words: vec![0; words], public: vec![] }).to_string()
        };
        // A chain without `max_program_words`: today's 4 096.
        let gs = fixtures::genesis(1);
        let (_d, st) = state_for(&gs);
        assert_eq!(ok(&st, "rand_estimateFee", spec(4096)).await, floor(4096));
        let e = call(&st, "rand_estimateFee", spec(5000)).await.unwrap_err();
        assert_eq!(e.code, -32602);
        assert!(e.message.contains("4096"), "the error names the cap: {}", e.message);
        // A chain cut with the zkVM's limit.
        let mut gs = fixtures::genesis(1);
        gs.ledger.set_max_program_words(randprotocol_core::gas::MAX_PROGRAM_WORDS_LIMIT);
        let (_d, st) = state_for(&gs);
        assert_eq!(ok(&st, "rand_estimateFee", spec(5000)).await, floor(5000));
        assert_eq!(ok(&st, "rand_estimateFee", spec(65_535)).await, floor(65_535));
        let e = call(&st, "rand_estimateFee", spec(65_536)).await.unwrap_err();
        assert!(e.message.contains("65535"), "{}", e.message);
    }

    /// A genesis whose ledger raises every call limit (spec §3): 8 MiB proofs, 20 MiB blocks, a
    /// 64 KiB call envelope, 64 public words and an 8 192-word program cap.
    fn raised_genesis() -> GenesisState {
        let mut gs = genesis_with(7, vec![alloc_note(20, 1_000), alloc_note(21, 2_000)]);
        gs.ledger.set_max_program_words(8192);
        gs.ledger.set_max_proof_bytes(8 << 20);
        gs.ledger.set_max_block_bytes(20 << 20);
        gs.ledger.set_max_call_envelope_bytes(64 << 10);
        gs.ledger.set_max_program_public_words(64);
        gs
    }

    /// `rand_getLimits`: the chain's limits (five caps and `envelope_bytes`), so a wallet derives its caps instead of
    /// hard-coding them. A default chain reports today's constants.
    #[tokio::test]
    async fn get_limits_reports_the_chains_limits() {
        let gs = fixtures::genesis(1);
        let (_d, st) = state_for(&gs);
        assert_eq!(
            ok(&st, "rand_getLimits", json!([])).await,
            json!({
                "max_program_words": 4096,
                "max_proof_bytes": 2_097_152,
                "max_block_bytes": 4_194_304,
                "max_call_envelope_bytes": 18_432,
                "max_program_public_words": 0,
                "envelope_bytes": null,
                "hardening_v6": false,
                "hc_auth": null,
                "hc_auth_multisig": null,
                "gas_price": null,
                "byte_price": null,
                "gas_metering": null,
                "bundle_gas_limit": null,
                "adjust_bps": null,
                "max_gas_price": null,
                "max_byte_price": null,
                "byte_load": null,
                "admission_by_vote": false,
                "testnet": false,
                "slashing": null,
                "binding_domain": 0,
                "proof_window_blocks": null,
                "program_state": null,
                "multisig": null,
                "fee_rules": null,
                "perps": null,
            })
        );
        let gs = raised_genesis();
        let (_d, st) = state_for(&gs);
        assert_eq!(
            ok(&st, "rand_getLimits", json!([])).await,
            json!({
                "max_program_words": 8192,
                "max_proof_bytes": 8 << 20,
                "max_block_bytes": 20 << 20,
                "max_call_envelope_bytes": 64 << 10,
                "max_program_public_words": 64,
                "envelope_bytes": null,
                "hardening_v6": false,
                "hc_auth": null,
                "hc_auth_multisig": null,
                "gas_price": null,
                "byte_price": null,
                "gas_metering": null,
                "bundle_gas_limit": null,
                "adjust_bps": null,
                "max_gas_price": null,
                "max_byte_price": null,
                "byte_load": null,
                "admission_by_vote": false,
                "testnet": false,
                "slashing": null,
                "binding_domain": 0,
                "proof_window_blocks": null,
                "program_state": null,
                "multisig": null,
                "fee_rules": null,
                "perps": null,
            })
        );
        // Spec 2026-09-26 §2.4: a memo chain reports its exact envelope size.
        let mut gs = raised_genesis();
        gs.ledger.set_envelope_bytes(Some(randprotocol_core::notes::MEMO_ENVELOPE_BYTES));
        let (_d, st) = state_for(&gs);
        assert_eq!(
            ok(&st, "rand_getLimits", json!([])).await,
            json!({
                "max_program_words": 8192,
                "max_proof_bytes": 8 << 20,
                "max_block_bytes": 20 << 20,
                "max_call_envelope_bytes": 64 << 10,
                "max_program_public_words": 64,
                "envelope_bytes": 1860,
                "hardening_v6": false,
                "hc_auth": null,
                "hc_auth_multisig": null,
                "gas_price": null,
                "byte_price": null,
                "gas_metering": null,
                "bundle_gas_limit": null,
                "adjust_bps": null,
                "max_gas_price": null,
                "max_byte_price": null,
                "byte_load": null,
                "admission_by_vote": false,
                "testnet": false,
                "slashing": null,
                "binding_domain": 0,
                "proof_window_blocks": null,
                "program_state": null,
                "multisig": null,
                "fee_rules": null,
                "perps": null,
            })
        );
        // The v0.6 switch: what a wallet reads to prove its calls over the call binding (INT-4).
        let mut gs = raised_genesis();
        gs.ledger.set_hardening_v6(true);
        let (_d, st) = state_for(&gs);
        assert_eq!(ok(&st, "rand_getLimits", json!([])).await["hardening_v6"], json!(true));
        // Split authorisation: a wallet reads `hc_auth` to build a v3 transaction.
        let mut gs = raised_genesis();
        gs.ledger.set_hc_auth(Some([7; 8]));
        let (_d, st) = state_for(&gs);
        assert_eq!(ok(&st, "rand_getLimits", json!([])).await["hc_auth"], json!(word8_to_hex(&[7; 8])));
        assert!(ok(&st, "rand_getLimits", json!([])).await["hc_auth_multisig"].is_null(), "null without the field");
        assert!(ok(&st, "rand_status", json!([])).await.as_object().unwrap().contains_key("hc_auth_multisig"));
        // Private multisig: a wallet reads `hc_auth_multisig` to know whether this chain admits a
        // multisig spend at all.
        let mut gs = raised_genesis();
        gs.ledger.set_hc_auth(Some([7; 8]));
        gs.ledger.set_hc_auth_multisig(Some([8; 8]));
        let (_d, st) = state_for(&gs);
        assert_eq!(ok(&st, "rand_getLimits", json!([])).await["hc_auth_multisig"], json!(word8_to_hex(&[8; 8])));
        assert_eq!(st.max_body_bytes, rpc_max_body_bytes(8 << 20, ChainLimits::of(&gs.ledger).max_call_envelope_bytes, true));
        // BIND-1: the genesis `binding_domain`, so a wallet can refuse early a chain whose ledger
        // would refuse the form it signs; `0` on every chain without the field (above).
        let mut gs = raised_genesis();
        gs.ledger.set_binding_domain(randprotocol_core::BindingDomain::Genesis(gs.hash()));
        let (_d, st) = state_for(&gs);
        assert_eq!(ok(&st, "rand_getLimits", json!([])).await["binding_domain"], json!(1));
    }

    /// Spec 2026-09-28 §8: a node with a gas policy announces it; review focus 3: zero prices
    /// mean no policy and the reply reads as before.
    #[tokio::test]
    async fn get_limits_announces_the_gas_policy() {
        let gs = fixtures::genesis(1);
        let (_d, mut st) = state_for(&gs);
        st.limits = st.limits.with_gas_policy(Some(randprotocol_core::gas::GasPolicy::DEFAULT));
        let v = ok(&st, "rand_getLimits", json!([])).await;
        // Prices are RAND amounts, so decimal strings like every other u64 amount (docs/rpc.md).
        assert_eq!(v["gas_price"], "100");
        assert_eq!(v["byte_price"], "800");
        assert_eq!(v["gas_metering"], "header");
        assert_eq!(v["max_proof_bytes"], 2_097_152, "the chain's limits are unchanged");
        st.limits = st.limits.with_gas_policy(randprotocol_core::gas::GasPolicy::from_prices(0, 0));
        let v = ok(&st, "rand_getLimits", json!([])).await;
        assert_eq!(v["gas_price"], serde_json::Value::Null);
        assert_eq!(v["byte_price"], serde_json::Value::Null);
        assert_eq!(v["gas_metering"], serde_json::Value::Null);
    }

    /// Task B4 (spec §3.3, §7.1, §8): a chain's own `gas` section, reported by `rand_getLimits`
    /// and priced by `rand_estimateFee`'s call arm — the declared limit, not the header's
    /// `gas_max` ceiling.
    #[tokio::test]
    async fn get_limits_serves_the_chains_gas_section() {
        use randprotocol_core::gas::{self, GasConfig, GasMetering};
        let mut gs = fixtures::genesis(1);
        gs.ledger.set_gas(Some(GasConfig {
            gas_price: 100,
            byte_price: 800,
            bundle_gas_limit: 22_527,
            metering: GasMetering::Circuit,
            dynamic: None,
        }));
        let (_d, st) = state_for(&gs);
        let v = ok(&st, "rand_getLimits", json!([])).await;
        assert_eq!(v["gas_price"], "100");
        assert_eq!(v["byte_price"], "800");
        assert_eq!(v["bundle_gas_limit"], 22_527);
        assert_eq!(v["gas_metering"], "circuit");
        assert_eq!(v["adjust_bps"], serde_json::Value::Null, "no dynamic section");
        assert_eq!((v["max_gas_price"].clone(), v["max_byte_price"].clone(), v["byte_load"].clone()), (Value::Null, Value::Null, Value::Null));

        let fee = ok(&st, "rand_estimateFee", json!([{"kind": "call", "tier": 12, "bytes": 1_300_000, "gas": 3_000}])).await;
        assert_eq!(fee, gas::circuit_call_floor(100, 800, 3_000, 1_300_000).to_string());
        let e = call(&st, "rand_estimateFee", json!([{"kind": "call", "tier": 12}])).await.unwrap_err();
        assert_eq!(e.code, -32602, "under the section a call estimate needs its gas");

        // `with_gas_policy` never overrides a chain's own section: the node's flags are ignored.
        let overridden = st.limits.clone().with_gas_policy(Some(randprotocol_core::gas::GasPolicy::DEFAULT));
        assert_eq!(overridden, st.limits, "a node policy cannot override the chain's own gas section");
    }

    /// Task B7 (spec §7.1, §8): under `dynamic`, `rand_getLimits` and `rand_status` serve the
    /// TIP's live prices, not the genesis snapshot `ChainLimits::of` took at startup. The
    /// production path is `publish_status`, which this harness's stand-in node loop never runs
    /// (it only answers a handful of `NodeCommand`s) — so the test sets `NodeStatus::gas_prices`
    /// by hand after the commit, exactly as `publish_status` would on the real node loop.
    #[tokio::test]
    async fn rand_get_limits_and_status_follow_the_tips_moved_prices() {
        use randprotocol_core::gas::{DynamicGas, GasConfig, GasMetering};
        let mut gs = fixtures::genesis(1);
        gs.ledger.set_gas(Some(GasConfig {
            gas_price: 100,
            byte_price: 800,
            bundle_gas_limit: 22_527,
            metering: GasMetering::Circuit,
            dynamic: Some(DynamicGas {
                target_block_bytes: 4_096,
                target_block_gas: 20_000,
                adjust_bps: 1_250,
                min_gas_price: 100,
                min_byte_price: 800,
                max_gas_price: Some(1_000),
                max_byte_price: Some(80_000),
                byte_load: Some(randprotocol_core::gas::ByteLoad::Paying),
            }),
        }));
        let (_d, st) = state_for(&gs);

        // Before any commit: the genesis snapshot (the section's own starting prices), and the
        // status method reports no published prices yet (this harness's stand-in loop only).
        let v = ok(&st, "rand_getLimits", json!([])).await;
        assert_eq!(v["gas_price"], "100");
        assert_eq!(v["byte_price"], "800");
        // Audit v6, POOL-2: the ceilings and the byte load are the genesis's, served as set.
        assert_eq!((v["max_gas_price"].clone(), v["max_byte_price"].clone(), v["byte_load"].clone()), (json!("1000"), json!("80000"), json!("paying")));
        assert_eq!(ok(&st, "rand_status", json!([])).await["gas_prices"], serde_json::Value::Null);

        // An over-target block (double `target_block_bytes`, at-target gas): `close_block`
        // raises `byte_price` and leaves `gas_price` where it is.
        let mut ledger = gs.ledger.clone();
        ledger.set_height(1);
        ledger.set_timestamp_ms(1);
        ledger.apply_transactions(&[], &key(1).address(), &StubExecutor).unwrap();
        ledger.close_block(1, &key(1).address(), 8_192, 20_000, &StubExecutor);
        let moved = ledger.gas_prices();
        assert!(moved.byte_price > 800, "an over-target block raises byte_price: {moved:?}");
        assert_eq!(moved.gas_price, 100, "an at-target block leaves gas_price alone");
        let b1 = make_block_unchecked(&gs.block, &ledger, vec![], &key(1));
        st.storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();

        // What `publish_status` publishes after this commit on the real node loop.
        st.status.write().unwrap().gas_prices = Some(moved.into());

        let v = ok(&st, "rand_getLimits", json!([])).await;
        assert_eq!(v["gas_price"], moved.gas_price.to_string());
        assert_eq!(v["byte_price"], moved.byte_price.to_string());
        let s = ok(&st, "rand_status", json!([])).await;
        assert_eq!(s["gas_prices"]["gas_price"], moved.gas_price.to_string());
        assert_eq!(s["gas_prices"]["byte_price"], moved.byte_price.to_string());

        // `rand_estimateFee`'s call arm prices at the moved byte price too.
        let fee = ok(&st, "rand_estimateFee", json!([{"kind": "call", "tier": 12, "bytes": 1_300_000, "gas": 3_000}])).await;
        assert_eq!(fee, randprotocol_core::gas::circuit_call_floor(moved.gas_price, moved.byte_price, 3_000, 1_300_000).to_string());
    }

    /// A chain with no `gas` section reports the node policy exactly as before — `dynamic`
    /// tracking is only wired for a chain that has a section (`gas_metering == Some("circuit")`);
    /// `tip_gas_prices` is never consulted here even if `NodeStatus::gas_prices` were somehow set.
    #[tokio::test]
    async fn without_a_gas_section_the_node_policy_is_unaffected_by_dynamic_tracking() {
        let gs = fixtures::genesis(1);
        let (_d, mut st) = state_for(&gs);
        st.limits = st.limits.with_gas_policy(Some(randprotocol_core::gas::GasPolicy::DEFAULT));
        // A stray published price (never happens in practice without a `gas` section) must not
        // leak into a chain running the plain node policy.
        st.status.write().unwrap().gas_prices =
            Some(GasPricesStatus { gas_price: 999, byte_price: 999 });
        let v = ok(&st, "rand_getLimits", json!([])).await;
        assert_eq!(v["gas_price"], "100");
        assert_eq!(v["byte_price"], "800");
        assert_eq!(v["gas_metering"], "header");
    }

    #[test]
    fn the_rpc_body_cap_counts_three_proofs_on_a_multisig_chain() {
        let (p, e) = (4 << 20, 65_536);
        assert_eq!(rpc_max_body_bytes(p, e, true) - rpc_max_body_bytes(p, e, false), 2 * p, "one more hex-encoded proof at the cap");
    }

    /// The RPC's local limits follow a 20 MiB ledger (spec §8): the body limit is the same formula
    /// over the genesis proof and envelope caps, and `rand_sendTransaction`'s pre-check is the
    /// chain's block cap — a transaction over 4 MiB reaches the node loop instead of being refused.
    #[tokio::test]
    async fn the_rpc_limits_follow_a_20_mib_ledger() {
        use randprotocol_core::gas::MAX_ATTESTATION_BYTES;
        use randprotocol_core::notes::{BUNDLE_SLOTS, MAX_ENVELOPE_BYTES};
        let default = ChainLimits::of(&fixtures::genesis(1).ledger);
        assert_eq!(default.rpc_max_body_bytes(), RPC_MAX_BODY_BYTES, "a default chain keeps today's limit");

        let gs = raised_genesis();
        let (_d, st) = state_for(&gs);
        let want = 2 * (2 * (8 << 20) + BUNDLE_SLOTS * MAX_ENVELOPE_BYTES + (64 << 10) + MAX_ATTESTATION_BYTES + 64 * 1024) + 256 * 1024;
        assert_eq!(st.max_body_bytes, want);
        assert_eq!(ChainLimits::of(&gs.ledger).rpc_max_body_bytes(), want);

        let tx = largest_transaction_the_part_caps_allow();
        assert!(tx.encoded_len() > randprotocol_core::gas::MAX_BLOCK_BYTES);
        let err = call(&st, "rand_sendTransaction", json!([hex::encode(tx.encode())])).await.unwrap_err();
        // The stand-in loop drops the reply: the transaction got past the RPC's own check.
        assert_eq!(err.code, -32603, "{}", err.message);
        assert!(!err.message.contains("block limit"), "{}", err.message);

        // And the served body limit is the state's: a body past today's limit is dispatched.
        let (addr, task) = serve("127.0.0.1:0".parse().unwrap(), st).await.unwrap();
        let filler = "zz".repeat(RPC_MAX_BODY_BYTES / 2);
        let raw = serde_json::to_vec(&json!({ "jsonrpc": "2.0", "id": 1, "method": "rand_sendTransaction", "params": [filler] })).unwrap();
        assert!(raw.len() > RPC_MAX_BODY_BYTES && raw.len() < want);
        let resp = reqwest::Client::new()
            .post(format!("http://{addr}"))
            .header("content-type", "application/json")
            .body(raw)
            .send()
            .await
            .expect("the server answers");
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let v: Value = resp.json().await.unwrap();
        assert_eq!(v["error"]["code"], -32602, "the dispatcher saw it: {v}");
        task.abort();
    }

    /// `rand_estimateFee` prices a deploy's public words like code words, refuses more than the
    /// chain's public cap in the shape of its program-cap error, and takes a call's bytes (optional,
    /// default 0) into the byte term.
    #[tokio::test]
    async fn estimate_fee_prices_public_words_and_call_bytes() {
        use randprotocol_core::gas::{call_fee, fee_floor, BUNDLE_BASE, CALL_FREE_BYTES, CALL_PER_KIB};
        let deploy = |words: usize, public: usize| json!([{"kind": "deploy", "words": words, "public_words": public}]);
        let floor = |words: usize, public: usize| {
            fee_floor(&Action::Deploy { base_pc: 0, words: vec![0; words], public: vec![0; public] }).to_string()
        };
        // A default chain: public cap 0, so 0 public words is the old estimate and 1 is refused.
        let gs = fixtures::genesis(1);
        let (_d, st) = state_for(&gs);
        assert_eq!(ok(&st, "rand_estimateFee", deploy(10, 0)).await, floor(10, 0));
        let e = call(&st, "rand_estimateFee", deploy(10, 1)).await.unwrap_err();
        assert_eq!(e.code, -32602);
        assert!(e.message.contains("public_words must be at most 0"), "{}", e.message);

        let gs = raised_genesis();
        let (_d, st) = state_for(&gs);
        assert_eq!(ok(&st, "rand_estimateFee", deploy(10, 5)).await, floor(10, 5));
        assert_eq!(ok(&st, "rand_estimateFee", deploy(10, 64)).await, floor(10, 64));
        assert_ne!(floor(10, 5), floor(10, 0), "public words are paid for");
        let e = call(&st, "rand_estimateFee", deploy(10, 65)).await.unwrap_err();
        assert_eq!(e.code, -32602);
        assert!(e.message.contains("64"), "the error names the cap: {}", e.message);
        // `public_words` is parsed strictly, like `bytes`: optional, but never silently 0.
        let no_public = json!([{"kind": "deploy", "words": 10}]);
        assert_eq!(ok(&st, "rand_estimateFee", no_public).await, floor(10, 0), "public_words is optional");
        let null_public = json!([{"kind": "deploy", "words": 10, "public_words": null}]);
        assert_eq!(ok(&st, "rand_estimateFee", null_public).await, floor(10, 0));
        for bad in [json!("many"), json!(-1), json!(1.5), json!("5")] {
            let spec = json!([{"kind": "deploy", "words": 10, "public_words": bad}]);
            let e = call(&st, "rand_estimateFee", spec).await.unwrap_err();
            assert_eq!(e.code, -32602, "public_words {bad}");
            assert!(e.message.contains("public_words must be a non-negative integer"), "{}", e.message);
        }

        let call_spec = |bytes: Value| json!([{"kind": "call", "tier": 12, "bytes": bytes}]);
        let plain = (BUNDLE_BASE + call_fee(12, 0)).to_string();
        assert_eq!(ok(&st, "rand_estimateFee", json!([{"kind": "call", "tier": 12}])).await, plain, "bytes is optional");
        assert_eq!(ok(&st, "rand_estimateFee", call_spec(json!(0))).await, plain);
        assert_eq!(ok(&st, "rand_estimateFee", call_spec(json!(CALL_FREE_BYTES))).await, plain, "the free allowance");
        let over = CALL_FREE_BYTES + 1;
        let fee = BUNDLE_BASE + call_fee(12, over);
        assert_eq!(fee, BUNDLE_BASE + call_fee(12, 0) + CALL_PER_KIB);
        assert_eq!(ok(&st, "rand_estimateFee", call_spec(json!(over))).await, fee.to_string());
        for bad in [json!("many"), json!(-1), json!(1.5)] {
            let e = call(&st, "rand_estimateFee", call_spec(bad.clone())).await.unwrap_err();
            assert_eq!(e.code, -32602, "bytes {bad}");
        }
    }

    /// A chain with a program deployed with public words and one without, and a call to the
    /// first; returns the two ids, the call and the public words.
    async fn public_program_chain() -> (tempfile::TempDir, RpcState, ProgramId, ProgramId, Transaction, Vec<u32>) {
        let gs = raised_genesis();
        let (dir, st) = state_for(&gs);
        let mut ledger = gs.ledger.clone();
        let mut probe = gs.ledger.clone();
        let words = vec![0x13u32; 4];
        let public = vec![1u32, 2, 0xdead_beef];
        let pid = randprotocol_core::program::program_id_with_public(0, &words, &public);
        let plain_words = vec![0x93u32; 4];
        let plain = randprotocol_core::program::program_id(0, &plain_words);
        let with_bundle = |nfs: [Word8; 2], cms: [Word8; 2], fee: u64, action| {
            let b = bundle_tx(&ledger, nfs, cms, fee).bundle.expect("bundle_tx always carries one");
            randprotocol_core::confidential::StubExecutor::bound(Transaction::shielded(gs.chain_id, b, action))
        };
        let deploy = Action::Deploy { base_pc: 0, words: words.clone(), public: public.clone() };
        let deploy = with_bundle([nf(1), nf(2)], [cm(1), cm(2)], randprotocol_core::gas::fee_floor(&deploy), deploy);
        let deploy_plain = Action::Deploy { base_pc: 0, words: plain_words, public: vec![] };
        let deploy_plain = with_bundle([nf(3), nf(4)], [cm(3), cm(4)], randprotocol_core::gas::fee_floor(&deploy_plain), deploy_plain);
        let call_tx = with_bundle(
            [nf(5), nf(6)],
            [cm(5), cm(6)],
            randprotocol_core::gas::BUNDLE_BASE + randprotocol_core::gas::call_fee(12, 0),
            Action::Call {
                program: pid,
                proof: StubExecutor::make_proof_with_public(&pid, 12, [7; 8], &public),
                input_envelope: None,
            },
        );
        let mut b1 = make_block(&gs.block, &mut ledger, vec![deploy, deploy_plain, call_tx.clone()], &key(1));
        b1.receipts = probe.apply_block(&b1.block, &StubExecutor).unwrap();
        st.storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        (dir, st, pid, plain, call_tx, public)
    }

    /// A program's public input over the RPC: `rand_getProgram` gains its length and digest,
    /// `rand_getProgramPublic` serves the words as hex of their little-endian bytes, and the
    /// call's receipt carries `h_pub`. A program without one reports 0, `null` and `""`.
    #[tokio::test]
    async fn a_programs_public_input_is_served_with_its_digest_and_the_receipts_h_pub() {
        let (_d, st, pid, plain, call_tx, public) = public_program_chain().await;
        let digest = word8_to_hex(&StubExecutor.public_digest(&public));

        let v = ok(&st, "rand_getProgram", json!([pid.to_hex()])).await;
        assert_eq!(v["public_words_len"], 3);
        assert_eq!(v["public_digest"], digest);
        assert_eq!(v["words_len"], 4, "the existing fields are unchanged");
        let v = ok(&st, "rand_getProgram", json!([plain.to_hex()])).await;
        assert_eq!(v["public_words_len"], 0);
        assert_eq!(v["public_digest"], Value::Null);

        assert_eq!(ok(&st, "rand_getProgramPublic", json!([pid.to_hex()])).await, json!("0100000002000000efbeadde"));
        assert_eq!(ok(&st, "rand_getProgramPublic", json!([plain.to_hex()])).await, json!(""));
        assert_eq!(ok(&st, "rand_getProgramPublic", json!([Hash::ZERO.to_hex()])).await, Value::Null);
        assert_eq!(call(&st, "rand_getProgramPublic", json!(["zz"])).await.unwrap_err().code, -32602);

        let r = ok(&st, "rand_getReceipt", json!([call_tx.hash().to_hex()])).await;
        assert_eq!(r["h_pub"], digest);

        // A deploy transaction shows its public input's length beside its code's.
        let block = st.storage.block_by_height(1).unwrap().unwrap();
        let v = ok(&st, "rand_getTransaction", json!([block.transactions[0].hash().to_hex()])).await;
        assert_eq!((&v["tx"]["action"]["kind"], &v["tx"]["action"]["program"]), (&json!("deploy"), &json!(pid.to_hex())));
        assert_eq!((&v["tx"]["action"]["words"], &v["tx"]["action"]["public_words_len"]), (&json!(4), &json!(3)));
        let v = ok(&st, "rand_getTransaction", json!([block.transactions[1].hash().to_hex()])).await;
        assert_eq!(v["tx"]["action"]["public_words_len"], 0);
    }

    #[tokio::test]
    async fn send_transaction_rejects_a_stale_anchor() {
        let (_d, st, gs) = chain();
        // A bundle anchored to a root the ledger has never recorded. The node channel is dropped
        // in these tests, so drive the ledger's own admission check — the error the node relays.
        let ledger = gs.ledger.clone();
        let mut tx = bundle_tx(&ledger, [nf(5), nf(6)], [cm(5), cm(6)], bundle_fee());
        ledger.validate(&tx, &StubExecutor).expect("the honest bundle is admissible");
        tx.bundle.as_mut().unwrap().anchor = [0xdead; 8];
        let err = ledger.validate(&tx, &StubExecutor).unwrap_err();
        assert!(
            matches!(err, randprotocol_core::TxError::UnknownAnchor { window: 256 }),
            "the anchor is checked before the digest it no longer matches: {err}"
        );
        assert!(err.to_string().contains("anchor"), "{err}");
        // The transport half: a malformed transaction is -32602 before the node is ever asked.
        assert_eq!(call(&st, "rand_sendTransaction", json!(["zz"])).await.unwrap_err().code, -32602);
        assert_eq!(call(&st, "rand_sendTransaction", json!(["00"])).await.unwrap_err().code, -32602);
    }

    /// #152: `rand_sendTransaction`'s faster-hex decode gives exactly `hex::decode`'s verdicts —
    /// the same bytes for every valid body (either case, mixed, with or without `0x`), a refusal
    /// for every odd length and every non-hex character, at every position a SIMD lane boundary
    /// could hide one in.
    #[test]
    fn the_hex_body_decodes_as_hex_does() {
        use rand::{Rng, SeedableRng};
        let mut rng = rand::rngs::StdRng::seed_from_u64(152);
        for len in [0usize, 1, 2, 7, 15, 16, 31, 32, 33, 63, 64, 65, 127, 1000, 4097] {
            let bytes: Vec<u8> = (0..len).map(|_| rng.gen()).collect();
            let lower = hex::encode(&bytes);
            let upper = lower.to_uppercase();
            let mixed: String = lower.chars().enumerate().map(|(i, c)| if i % 3 == 0 { c.to_ascii_uppercase() } else { c }).collect();
            for body in [lower.clone(), upper, mixed, format!("0x{lower}")] {
                assert_eq!(decode_hex_body(&body), Some(bytes.clone()), "{len} bytes");
                assert_eq!(decode_hex_body(&body).ok_or(()), hex::decode(body.strip_prefix("0x").unwrap_or(&body)).map_err(|_| ()));
            }
            if len > 0 {
                assert_eq!(decode_hex_body(&lower[1..]), None, "odd length");
                for pos in [0, lower.len() / 2, lower.len() - 1] {
                    for bad in ['g', 'G', 'x', ' ', '/', ':', '@', '`', '\u{7f}'] {
                        let mut b = lower.clone().into_bytes();
                        b[pos] = bad as u8;
                        let b = String::from_utf8(b).unwrap();
                        assert_eq!(decode_hex_body(&b), None, "{bad:?} at {pos} of {len} bytes");
                        assert!(hex::decode(&b).is_err());
                    }
                }
            }
        }
        assert_eq!(decode_hex_body("0x"), Some(vec![]));
        assert_eq!(decode_hex_body("0X00"), None, "only a lowercase 0x prefix, as before");
    }

    #[tokio::test]
    async fn status_reports_note_and_nullifier_counts() {
        let (_d, st, _gs) = chain();
        {
            let mut s = st.status.write().unwrap();
            s.notes = st.storage.notes_count().unwrap();
            s.nullifiers = st.storage.nullifiers_count().unwrap();
            s.tree_root = word8_to_hex(&st.storage.tree().unwrap().root());
            s.hc_bundle = word8_to_hex(&st.storage.hc_bundle().unwrap());
        }
        let v = ok(&st, "rand_status", json!([])).await;
        assert_eq!(v["notes"], 6);
        assert_eq!(v["nullifiers"], 4);
        assert_eq!(v["tree_root"], word8_to_hex(&st.storage.tree().unwrap().root()));
        assert_eq!(v["hc_bundle"], word8_to_hex(&fixtures::HC));
        assert!(v["hc_auth"].is_null(), "present, null without split authorisation");
        assert_eq!(v["binding_domain"], 0, "BIND-1: present, 0 without the genesis field");
        // Written by the node loop's publish_status, which these tests don't run: zero here, and
        // present — an operator must be able to see the node is holding keys at all.
        assert_eq!(v["viewing_keys"], 0);
    }

    #[tokio::test]
    async fn a_transaction_reads_back_without_naming_a_party() {
        let (_d, st, _gs) = chain();
        let b1 = st.storage.block_by_height(1).unwrap().unwrap();
        let tx = &b1.transactions[0];
        let v = ok(&st, "rand_getTransaction", json!([tx.hash().to_hex()])).await;
        assert_eq!(v["height"], 1);
        let j = &v["tx"];
        assert_eq!(j["action"]["kind"], "none");
        // Node I3: every u64 amount the RPC serves is a decimal string.
        assert_eq!(j["bundle"]["fee"], bundle_fee().to_string());
        assert_eq!(j["bundle"]["nullifiers"][0], word8_to_hex(&nf(1)));
        // No sender, no recipient, no amount: the redacted shape is the point.
        let text = serde_json::to_string(j).unwrap();
        for banned in ["\"from\"", "\"to\"", "\"nonce\"", "\"sender\""] {
            assert!(!text.contains(banned), "{banned} leaked into tx_json: {text}");
        }
        assert_eq!(ok(&st, "rand_getTransaction", json!([Hash::ZERO.to_hex()])).await, Value::Null);
    }

    /// A deploy and two calls — one with a sealed input envelope, one without — committed at
    /// height 1 under one program. Shared by the call-envelope test and the receipts-paging
    /// tests below, which only need the program id and the two call hashes.
    async fn receipt_chain() -> (tempfile::TempDir, RpcState, ProgramId, Transaction, Transaction) {
        let gs = genesis_with(1, vec![alloc_note(20, 1_000), alloc_note(21, 2_000)]);
        let (dir, st) = state_for(&gs);
        let mut ledger = gs.ledger.clone();
        let mut probe = gs.ledger.clone();

        let words = vec![0x13u32; 4];
        let pid = randprotocol_core::program::program_id(0, &words);
        let deploy_fee = randprotocol_core::gas::fee_floor(&Action::Deploy { base_pc: 0, words: words.clone(), public: vec![] });
        let call_fee = randprotocol_core::gas::BUNDLE_BASE + randprotocol_core::gas::call_fee(12, 0);
        let with_bundle = |nfs: [Word8; 2], cms: [Word8; 2], fee: u64, action| {
            let b = bundle_tx(&ledger, nfs, cms, fee).bundle.expect("bundle_tx always carries one");
            randprotocol_core::confidential::StubExecutor::bound(Transaction::shielded(gs.chain_id, b, action))
        };
        let h_in: Word8 = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let envelope = randprotocol_core::types::CallEnvelope {
            kem_ct: vec![0xab; 1088],
            to_sender: vec![0xcd; 60],
            to_auditor: vec![0xef; 60],
            body: vec![0x12; 96],
        };
        let deploy = with_bundle([nf(1), nf(2)], [cm(1), cm(2)], deploy_fee, Action::Deploy { base_pc: 0, words, public: vec![] });
        let sealed = with_bundle(
            [nf(3), nf(4)],
            [cm(3), cm(4)],
            call_fee,
            Action::Call {
                program: pid,
                proof: StubExecutor::make_proof_with_h_in(&pid, 12, [7; 8], h_in),
                input_envelope: Some(envelope.clone()),
            },
        );
        let bare = with_bundle(
            [nf(5), nf(6)],
            [cm(5), cm(6)],
            call_fee,
            Action::Call {
                program: pid,
                proof: StubExecutor::make_proof(&pid, 12, [8; 8]),
                input_envelope: None,
            },
        );
        let txs = vec![deploy.clone(), sealed.clone(), bare.clone()];
        let mut b1 = make_block(&gs.block, &mut ledger, txs, &key(1));
        // The receipts the ledger itself produced for that block — what a node commits.
        b1.receipts = probe.apply_block(&b1.block, &StubExecutor).unwrap();
        st.storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();

        (dir, st, pid, sealed, bare)
    }

    /// The call-input envelope's read path (spec §6.1): a receipt carries the sealed transcript,
    /// and one method hands it back verbatim in hex so a viewing key — never the node — can open
    /// it. A call made without one, or a transaction that is not a call at all, is `null`.
    #[tokio::test]
    async fn get_call_envelope_serves_the_sealed_transcript_of_a_call() {
        let (_d, st, pid, sealed, bare) = receipt_chain().await;
        // The deploy `receipt_chain` committed alongside `sealed` and `bare`, at index 0 of the
        // same block — a transaction that is not a call at all.
        let deploy = st.storage.block_by_height(1).unwrap().unwrap().transactions[0].clone();
        let h_in: Word8 = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let envelope = randprotocol_core::types::CallEnvelope {
            kem_ct: vec![0xab; 1088],
            to_sender: vec![0xcd; 60],
            to_auditor: vec![0xef; 60],
            body: vec![0x12; 96],
        };

        let v = ok(&st, "rand_getCallEnvelope", json!([sealed.hash().to_hex()])).await;
        assert_eq!(v["tx"], sealed.hash().to_hex());
        // The associated data the four parts below are bound to: without it nothing opens.
        assert_eq!(v["h_in"], word8_to_hex(&h_in));
        assert_eq!(v["kem_ct"], hex::encode(&envelope.kem_ct));
        assert_eq!(v["to_sender"], hex::encode(&envelope.to_sender));
        assert_eq!(v["to_auditor"], hex::encode(&envelope.to_auditor));
        assert_eq!(v["body"], hex::encode(&envelope.body));

        // The receipt itself still reports only the public outcome; the transcript is a
        // separate, explicit request.
        let r = ok(&st, "rand_getReceipt", json!([sealed.hash().to_hex()])).await;
        assert_eq!((&r["program"], &r["tier"], &r["height"]), (&json!(pid.to_hex()), &json!(12), &json!(1)));
        assert_eq!(r["h_in"], word8_to_hex(&h_in), "the receipt carries H_IN whether or not there is an envelope");
        assert!(r["kem_ct"].is_null(), "the transcript itself is a separate request");
        assert!(r["h_pub"].is_null(), "a program without a public input has no H_PUB");
        let bare_receipt = ok(&st, "rand_getReceipt", json!([bare.hash().to_hex()])).await;
        assert_eq!(bare_receipt["h_in"], word8_to_hex(&[0; 8]));

        // A call that forfeited disclosure, a transaction that is not a call, and a hash the
        // chain has never seen are all null rather than errors.
        for h in [bare.hash(), deploy.hash(), Hash::ZERO] {
            assert_eq!(ok(&st, "rand_getCallEnvelope", json!([h.to_hex()])).await, Value::Null, "{h}");
        }
    }

    /// A program's receipts, height then index, paged the way `rand_getCompactBlocks` pages
    /// blocks: an unbounded or oversized `limit` is clamped, an empty range is an empty page,
    /// `next_height` is the first height the page did not serve, and a page never splits a
    /// height — a `limit` that lands inside one still returns that whole height's receipts.
    #[tokio::test]
    async fn get_receipts_pages_one_program_by_height_and_index() {
        let (_d, st, pid, sealed, bare) = receipt_chain().await;
        let v = ok(&st, "rand_getReceipts", json!([pid.to_hex(), 0, 10])).await;
        let txs: Vec<&str> = v["receipts"].as_array().unwrap().iter().map(|r| r["tx"].as_str().unwrap()).collect();
        assert_eq!(txs, vec![sealed.hash().to_hex(), bare.hash().to_hex()]);
        assert!(v["next_height"].is_null());
        assert_eq!(v["receipts"][0], ok(&st, "rand_getReceipt", json!([sealed.hash().to_hex()])).await, "one object shape");
        // `limit` 1 lands inside height 1's pair of receipts: the page still holds both rather
        // than splitting the height, and there is nothing above it to resume from.
        let v = ok(&st, "rand_getReceipts", json!([pid.to_hex(), 0, 10, 1])).await;
        assert_eq!(v["receipts"].as_array().unwrap().len(), 2);
        assert!(v["next_height"].is_null());
        let v = ok(&st, "rand_getReceipts", json!([pid.to_hex(), 2, 10])).await;
        assert!(v["receipts"].as_array().unwrap().is_empty());
        let e = call(&st, "rand_getReceipts", json!([pid.to_hex(), 5, 2])).await.err().unwrap();
        assert_eq!(e.code, -32602);
        let v = ok(&st, "rand_getReceipts", json!([pid.to_hex(), 0, 10, 100_000])).await;
        assert_eq!(v["receipts"].as_array().unwrap().len(), 2, "the limit is capped, not refused");
    }

    /// `rand_getWitness`, folded over several leaves at once: one root, one path per index, and
    /// an index past the tree is `null` rather than an error.
    #[tokio::test]
    async fn get_witnesses_folds_many_paths_from_one_tree() {
        let gs = genesis_with(1, vec![alloc_note(20, 1_000), alloc_note(21, 2_000)]);
        let (_d, st) = state_for(&gs);
        let v = ok(&st, "rand_getWitnesses", json!([[0, 1, 7]])).await;
        let one = ok(&st, "rand_getWitness", json!([1])).await;
        assert_eq!(v["root"], one["root"]);
        assert_eq!(v["witnesses"][1]["path"], one["path"]);
        assert_eq!(v["witnesses"][1]["index"], 1);
        assert!(v["witnesses"][2]["path"].is_null(), "past the tree is null, not an error");
        let too_many: Vec<u64> = (0..33).collect();
        let e = call(&st, "rand_getWitnesses", json!([too_many])).await.err().unwrap();
        assert_eq!(e.code, -32602);
    }

    /// Audit v3, RPC-1: tree rebuilds are capped process-wide. With every slot taken a witness
    /// request waits rather than spawning another full-tree build, and runs once a slot frees.
    #[tokio::test]
    async fn witness_rebuilds_wait_for_a_slot_when_every_slot_is_taken() {
        let gs = genesis_with(1, vec![alloc_note(20, 1_000), alloc_note(21, 2_000)]);
        let (_d, st) = state_for(&gs);
        let held = WITNESS_BUILDS.acquire_many(MAX_CONCURRENT_WITNESS_BUILDS as u32).await.unwrap();
        let st2 = st.clone();
        let pending = tokio::spawn(async move { ok(&st2, "rand_getWitnesses", json!([[0, 1]])).await });
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(!pending.is_finished(), "a rebuild ran with no slot free");
        drop(held);
        let v = tokio::time::timeout(std::time::Duration::from_secs(5), pending).await.unwrap().unwrap();
        assert_eq!(v["witnesses"][0]["index"], 0);
    }

    /// RPC's range reads share tokio's blocking pool with the node loop's history-pruning pass,
    /// which the loop awaits. With every RPC blocking slot taken, a further range read is refused
    /// busy after a short wait instead of queuing another blocking thread — so a flood of
    /// `rand_getBlocks` can never own the pool the prune pass needs.
    #[tokio::test]
    async fn a_range_read_is_refused_busy_when_every_rpc_blocking_slot_is_taken() {
        let (_d, st, _gs) = chain();
        let held = st.read_slots.all.clone().acquire_many_owned(MAX_CONCURRENT_RPC_BLOCKING as u32).await.unwrap();
        let started = std::time::Instant::now();
        let r = tokio::time::timeout(BLOCKING_SLOT_WAIT * 4, call(&st, "rand_getBlocks", json!([0, 0]))).await;
        drop(held);
        let e = r.expect("a range read queued past the slot wait instead of being refused").unwrap_err();
        assert_eq!(e.code, -32000);
        assert!(e.message.contains("busy"), "{}", e.message);
        assert!(started.elapsed() >= BLOCKING_SLOT_WAIT);
        // A slot freed, the same read runs.
        assert_eq!(ok(&st, "rand_getBlocks", json!([0, 0])).await.as_array().unwrap().len(), 1);
    }

    /// Phase S2: the register, not the genesis set. A validator that has bonded in but whose
    /// epoch has not arrived is listed with everything the register holds about it and
    /// `active: false` — which is the whole reason the row carries the flag.
    #[tokio::test]
    async fn validators_report_the_whole_register_and_who_is_active() {
        let (_d, st, _gs) = chain();
        let newcomer = key(9);
        let payout = ShieldedAddress { pk: [3; 8], kem_ek: vec![4; randprotocol_core::notes::KEM_EK_BYTES] };
        st.storage
            .overwrite_validator_for_testing(
                &newcomer.address(),
                &randprotocol_core::ledger::ValidatorEntry {
                    public_key: newcomer.public_key().clone(),
                    stake: 700,
                    pending: vec![(4, 250)],
                    rewards: 11,
                    payout: payout.clone(),
                    nonce: 3,
                    activation_epoch: 0,
                },
            )
            .unwrap();

        let v = ok(&st, "rand_getValidators", json!([])).await;
        let rows = v.as_array().unwrap();
        assert_eq!(rows.len(), 2, "every registered validator, in address order");
        let row = |addr: randprotocol_core::Address| {
            rows.iter().find(|r| r["address"] == addr.to_base58()).expect("listed").clone()
        };

        let genesis = row(key(1).address());
        // Every amount is a decimal string: JSON numbers are not safe integers past 2^53, and a
        // stake is 10^9 units per RAND.
        assert_eq!(genesis["stake"], Value::String(randprotocol_core::ledger::staking::MIN_STAKE.to_string()));
        assert_eq!(genesis["rewards"], Value::String(bundle_fee().to_string()), "the block's fee");
        assert_eq!(genesis["pending"], json!([]));
        assert_eq!(genesis["nonce"], 0);
        assert_eq!(genesis["active"], true);

        let new = row(newcomer.address());
        assert_eq!(new["stake"], Value::String("700".into()));
        assert_eq!(new["pending"], json!([{ "release_epoch": 4, "amount": "250" }]));
        assert_eq!(new["rewards"], Value::String("11".into()));
        assert_eq!(new["payout"], Value::String(payout.to_string()));
        assert_eq!(new["nonce"], 3);
        assert_eq!(new["active"], false, "in the register, not in the current set");
    }

    /// Audit v6, STAKE-2: `rand_getAdmitted` serves the admitted set from storage with the flag
    /// and the bound, `rand_getLimits` tells a wallet whether a registration needs the vote, and
    /// `tx_json` names the action with its candidate and voters.
    #[tokio::test]
    async fn get_admitted_serves_the_admitted_set_and_tx_json_names_the_vote() {
        use crate::storage::fixtures::{admission_genesis, admit_tx, make_block};
        // A chain without the flag: nothing to serve, and no vote asked.
        let (_d, st, _) = chain();
        assert_eq!(ok(&st, "rand_getAdmitted", json!([])).await, json!({ "admission_by_vote": false, "max": 256, "admitted": [] }));
        assert_eq!(ok(&st, "rand_getLimits", json!([])).await["admission_by_vote"], json!(false));

        let gs = admission_genesis(&[&key(1)]);
        let (_d, st) = state_for(&gs);
        assert_eq!(ok(&st, "rand_getLimits", json!([])).await["admission_by_vote"], json!(true));
        assert_eq!(ok(&st, "rand_getAdmitted", json!([])).await, json!({ "admission_by_vote": true, "max": 256, "admitted": [] }));
        let newcomer = key(9);
        let mut ledger = gs.ledger.clone();
        let vote = admit_tx(&ledger, &newcomer, &[&key(1)]);
        let b1 = make_block(&gs.block, &mut ledger, vec![vote.clone()], &key(1));
        st.storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(
            ok(&st, "rand_getAdmitted", json!([])).await,
            json!({ "admission_by_vote": true, "max": 256, "admitted": [newcomer.address().to_base58()] })
        );
        assert!(PUBLIC_METHODS.contains(&"rand_getAdmitted"), "a read a wallet needs is on the public listener");
        assert_eq!(
            tx_json(&vote, None, &StubExecutor)["action"],
            json!({
                "kind": "admit_validator",
                "candidate": newcomer.address().to_base58(),
                "candidate_key": newcomer.public_key().to_hex(),
                "voters": [key(1).address().to_base58()],
            })
        );
    }

    /// Audit v6, STAKE-1: `tx_json` names the evidence (offender, view, the two headers),
    /// `rand_getValidators` serves each key's jail, and `rand_getLimits.slashing` the section.
    #[tokio::test]
    async fn the_slashing_surface_names_the_evidence_the_jail_and_the_section() {
        use crate::storage::fixtures::{make_block, slash_tx, slashing_genesis};
        let (_d, st, _) = chain();
        assert_eq!(ok(&st, "rand_getLimits", json!([])).await["slashing"], Value::Null);
        let keys = [key(1), key(2), key(3), key(4)];
        let gs = slashing_genesis(&keys.iter().collect::<Vec<_>>());
        let (_d, st) = state_for(&gs);
        assert_eq!(ok(&st, "rand_getLimits", json!([])).await["slashing"], json!({ "equivocation_bps": 1000, "jail_epochs": 4 }));
        let proposer = keys.iter().find(|k| k.address() == gs.validators.leader(1)).unwrap();
        let offender = keys.iter().find(|k| k.address() != proposer.address()).unwrap();
        let mut ledger = gs.ledger.clone();
        let evidence = slash_tx(&ledger, offender, 1, 1);
        let rendered = tx_json(&evidence, None, &StubExecutor)["action"].clone();
        let randprotocol_core::types::Action::SlashEquivocation { first, second } = &evidence.action else { unreachable!() };
        assert_eq!(
            rendered,
            json!({
                "kind": "slash_equivocation", "offender": offender.address().to_base58(), "view": 1,
                "first": { "hash": first.hash().to_hex(), "height": 1 },
                "second": { "hash": second.hash().to_hex(), "height": 1 },
            })
        );
        let b1 = make_block(&gs.block, &mut ledger, vec![evidence], proposer);
        st.storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let rows = ok(&st, "rand_getValidators", json!([])).await;
        let row = |a: randprotocol_core::Address| rows.as_array().unwrap().iter().find(|r| r["address"] == a.to_base58()).unwrap().clone();
        assert_eq!(row(offender.address())["jailed_until"], json!(5));
        assert_eq!(row(proposer.address())["jailed_until"], Value::Null);
    }

    /// Audit v6, STAKE-2: the genesis `testnet` marker is served by `rand_getLimits` and
    /// `rand_status`, so a wallet and an explorer can show it; `false` on a chain without it.
    #[tokio::test]
    async fn get_limits_and_status_serve_the_testnet_marker() {
        let (_d, st, _) = chain();
        assert_eq!(ok(&st, "rand_getLimits", json!([])).await["testnet"], json!(false));
        assert_eq!(ok(&st, "rand_status", json!([])).await["testnet"], json!(false));
        let mut g = fixtures::genesis_file_of(7, &[&key(1)], vec![], 2);
        g.testnet = Some(true);
        let gs = g.build(&StubExecutor).unwrap();
        let (_d, st) = state_for(&gs);
        assert_eq!(ok(&st, "rand_getLimits", json!([])).await["testnet"], json!(true));
        {
            st.status.write().unwrap_or_else(|e| e.into_inner()).testnet = gs.testnet;
        }
        assert_eq!(ok(&st, "rand_status", json!([])).await["testnet"], json!(true));
    }

    /// Issue #118: `rand_getLimits.proof_window_blocks` is the genesis field, `null` without it.
    #[tokio::test]
    async fn get_limits_serves_the_proof_window() {
        let (_d, st, _) = chain();
        assert_eq!(ok(&st, "rand_getLimits", json!([])).await["proof_window_blocks"], Value::Null);
        let mut g = fixtures::genesis_file_of(7, &[&key(1)], vec![], 2);
        g.proof_window_blocks = Some(1024);
        let gs = g.build(&StubExecutor).unwrap();
        let (_d, st) = state_for(&gs);
        assert_eq!(ok(&st, "rand_getLimits", json!([])).await["proof_window_blocks"], json!(1024));
    }

    #[tokio::test]
    async fn get_epoch_reports_the_schedule_and_the_set_the_register_would_derive_next() {
        let (_d, st, gs) = chain();
        let v = ok(&st, "rand_getEpoch", json!([])).await;
        assert_eq!(v["epoch"], 0);
        assert_eq!(v["epoch_blocks"], gs.epoch_blocks);
        // The only validator meets the minimum, so it is what the next epoch would run with.
        assert_eq!(v["next_set"], json!([key(1).address().to_base58()]));
    }

    #[tokio::test]
    async fn get_mempool_info_reports_the_node_loops_answer() {
        let gs = genesis_with(7, vec![alloc_note(20, 1_000)]);
        let (_d, st) = state_for(&gs);
        let v = ok(&st, "rand_getMempoolInfo", json!([])).await;
        assert_eq!(v, json!({ "count": 2, "bytes": 100, "oldest_ms": 5, "max_count": 10_000 }));
    }

    /// Four hashes, four outcomes: committed (found in storage), pending and rejected (the
    /// node loop's stub answers, keyed by the `0xAA`/`0xBB` fixture bytes), and unknown (neither).
    #[tokio::test]
    async fn get_transaction_status_distinguishes_committed_pending_rejected_unknown() {
        let (_d, storage, gs, blocks) = fixtures::chain_fixture(1);
        let st = state_over(Arc::new(storage), &gs);
        let committed = blocks[0].block.transactions[0].hash();
        let v = ok(
            &st,
            "rand_getTransactionStatus",
            json!([[committed.to_hex(), Hash([0xAA; 32]).to_hex(), Hash([0xBB; 32]).to_hex(), Hash([0xCC; 32]).to_hex()]]),
        )
        .await;
        assert_eq!(v[0]["status"], "committed");
        assert_eq!(v[0]["height"], 1);
        assert_eq!(v[0]["index"], 0);
        assert_eq!(v[1]["status"], "pending");
        assert_eq!(v[2]["status"], "rejected");
        assert_eq!(v[2]["reason"], "bad mint signature");
        assert_eq!(v[3]["status"], "unknown");
        assert_eq!(v[3]["hash"], Hash([0xCC; 32]).to_hex());
        let many: Vec<String> = (0..65).map(|i| Hash([i as u8; 32]).to_hex()).collect();
        assert_eq!(call(&st, "rand_getTransactionStatus", json!([many])).await.err().unwrap().code, -32602);
    }

    /// A height or a hash, each answered by storage when committed; a hash storage has never
    /// heard of falls through to the node loop's tree state (the `0xAA`/`0xBB`/else stub).
    #[tokio::test]
    async fn get_finality_by_height_hash_and_tree_state() {
        let (_d, storage, gs, blocks) = fixtures::chain_fixture(2);
        let st = state_over(Arc::new(storage), &gs);
        let v = ok(&st, "rand_getFinality", json!([1])).await;
        assert_eq!(v["status"], "committed");
        assert_eq!(v["hash"], blocks[0].block.hash().to_hex());
        let v = ok(&st, "rand_getFinality", json!([blocks[1].block.hash().to_hex()])).await;
        assert_eq!(v["status"], "committed");
        assert_eq!(v["height"], 2);
        let v = ok(&st, "rand_getFinality", json!([Hash([0xAA; 32]).to_hex()])).await;
        assert_eq!(v["status"], "certified");
        assert_eq!(v["qc_view"], 12);
        let v = ok(&st, "rand_getFinality", json!([Hash([0xBB; 32]).to_hex()])).await;
        assert_eq!(v["status"], "proposed");
        assert_eq!(ok(&st, "rand_getFinality", json!([99])).await["status"], "unknown");
        assert_eq!(ok(&st, "rand_getFinality", json!([Hash([0xCC; 32]).to_hex()])).await["status"], "unknown");
    }

    /// The race M3 names: storage misses, the block commits, and the node loop — which prunes a
    /// committed block from its tree — answers `unknown`. The dispatcher's second storage look
    /// must turn that into `committed`. The stand-in loop commits the block itself, between
    /// the dispatcher's first look and its reply, to place the commit exactly there.
    #[tokio::test]
    async fn get_finality_by_hash_reads_committed_when_the_block_commits_mid_lookup() {
        let (_d, storage, gs, blocks) = fixtures::chain_fixture(2);
        let storage = Arc::new(storage);
        let mut ledger = storage.load_ledger(&StubExecutor).unwrap();
        ledger.set_height(3);
        let cb3 = make_block(&blocks[1].block, &mut ledger, vec![], &key(1));
        let hash = cb3.block.hash();
        let mut st = state_over(storage.clone(), &gs);
        let (tx, mut rx) = mpsc::channel(4);
        st.node = tx;
        tokio::spawn(async move {
            let mut pending = Some(cb3);
            while let Some(cmd) = rx.recv().await {
                if let NodeCommand::Finality { reply, .. } = cmd {
                    if let Some(cb) = pending.take() {
                        storage.commit(std::slice::from_ref(&cb), &ledger, &[], &StubExecutor).unwrap();
                    }
                    let _ = reply.send(Finality::Unknown);
                }
            }
        });
        let v = ok(&st, "rand_getFinality", json!([hash.to_hex()])).await;
        assert_eq!(v, json!({ "status": "committed", "height": 3, "hash": hash.to_hex() }));
        // A hash nobody has stays `unknown` through the second look.
        assert_eq!(ok(&st, "rand_getFinality", json!([Hash([0xCC; 32]).to_hex()])).await["status"], "unknown");
    }

    /// A single view or an inclusive `[from, to]` range, under the current set (epoch 3, per the
    /// node loop's stub); a range wider than `MAX_PROPOSER_VIEWS` is refused, without ever
    /// allocating the range first — `[0, u64::MAX]` must answer promptly rather than try to
    /// build a 2^64-entry `Vec`.
    /// Issue #214: `rand_getPqLegacyKeys` serves the tip ledger's level-3 report — under this
    /// build's policy no heights, no custody account on a test chain, and the genesis validators'
    /// Dilithium2 keys listed as legacy.
    #[tokio::test]
    async fn get_pq_legacy_keys_serves_the_level3_report() {
        let gs = genesis_with(7, vec![alloc_note(20, 1_000)]);
        let (_d, st) = state_for(&gs);
        let v = ok(&st, "rand_getPqLegacyKeys", json!([])).await;
        assert_eq!((v["agility_height"].clone(), v["level3_height"].clone(), v["level3_active"].clone()), (Value::Null, Value::Null, json!(false)));
        assert_eq!(v["custody_accounts"], json!([]));
        let keys = v["keys"].as_array().unwrap();
        assert_eq!(keys.len(), gs.validators.len());
        assert!(keys.iter().all(|k| k["role"] == "Validator" && k["scheme"] == "dilithium2"), "{keys:?}");
        // Issue #216: the custody-hybrid fields, unscheduled; every listed key needs level 3.
        assert_eq!((v["hybrid_height"].clone(), v["hybrid_active"].clone()), (Value::Null, json!(false)));
        assert!(keys.iter().all(|k| k["needs"] == "level3"), "{keys:?}");
        assert!(!PUBLIC_METHODS.contains(&"rand_getPqLegacyKeys"), "operator-side");
    }

    #[tokio::test]
    async fn get_proposer_maps_views_under_the_current_set() {
        let gs = genesis_with(7, vec![alloc_note(20, 1_000)]);
        let (_d, st) = state_for(&gs);
        let v = ok(&st, "rand_getProposer", json!([5])).await;
        assert_eq!(v["epoch"], 3);
        assert_eq!(v["proposers"].as_array().unwrap().len(), 1);
        assert_eq!(v["proposers"][0]["view"], 5);
        assert_eq!(v["proposers"][0]["proposer"], randprotocol_core::Address([5u8; 32]).to_base58());
        let v = ok(&st, "rand_getProposer", json!([5, 8])).await;
        let proposers = v["proposers"].as_array().unwrap();
        assert_eq!(proposers.len(), 4);
        assert_eq!(proposers[3]["view"], 8);
        assert_eq!(proposers[3]["proposer"], randprotocol_core::Address([8u8; 32]).to_base58());
        assert_eq!(call(&st, "rand_getProposer", json!([1, 100])).await.err().unwrap().code, -32602);
        assert_eq!(call(&st, "rand_getProposer", json!([8, 5])).await.err().unwrap().code, -32602);
        // Overflow-safe count check: refused before any allocation, and no timeout/OOM.
        assert_eq!(call(&st, "rand_getProposer", json!([0, u64::MAX])).await.err().unwrap().code, -32602);
        let v = ok(&st, "rand_getProposer", json!([u64::MAX - 1, u64::MAX])).await;
        assert_eq!(v["proposers"].as_array().unwrap().len(), 2);
    }

    /// The supply audit: hidden note values, public boundary crossings. The one number that
    /// matters is `invariant_holds` — everything issued is either in the pool or in the register.
    #[tokio::test]
    async fn get_supply_accounts_for_everything_the_chain_issued() {
        // Enough in the pool to pay a fee out of: `chain()`'s two tiny alloc notes are smaller
        // than one bundle base, which is a fixture artefact rather than a chain that could exist.
        let gs = fixtures::genesis_with(1, vec![alloc_note(20, 5 * randprotocol_core::UNITS_PER_RAND)]);
        let (_d, st) = state_for(&gs);
        let mut ledger = gs.ledger.clone();
        let tx = bundle_tx(&ledger, [nf(1), nf(2)], [cm(1), cm(2)], bundle_fee());
        let b1 = make_block(&gs.block, &mut ledger, vec![tx], &key(1));
        st.storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();

        let v = ok(&st, "rand_getSupply", json!([])).await;
        let stake = randprotocol_core::ledger::staking::MIN_STAKE;
        let alloc = 5 * randprotocol_core::UNITS_PER_RAND;
        assert_eq!(v["height"], 1);
        assert_eq!(v["genesis_deposited"], Value::String(alloc.to_string()));
        assert_eq!(v["genesis_staked"], Value::String(stake.to_string()));
        assert_eq!(v["faucet_minted"], Value::String("0".into()));
        assert_eq!(v["withdraw_deposited"], Value::String("0".into()));
        assert_eq!(v["burned"], Value::String("0".into()));
        // The block's one bundle moved its fee out of the pool and into the proposer's rewards.
        assert_eq!(v["fees_paid"], Value::String(bundle_fee().to_string()));
        assert_eq!(v["pool_value"], Value::String((alloc - bundle_fee()).to_string()));
        assert_eq!(v["register_total"], Value::String((stake + bundle_fee()).to_string()));
        assert_eq!(v["total_supply"], Value::String((alloc + stake).to_string()));
        assert_eq!(v["invariant_holds"], true);
    }

    /// Genesis vesting: `rand_getVesting` serves an entry's terms and what the schedule says at
    /// the head; `rand_getVestingSummary` the per-class totals; `rand_getVestingSchedule` the
    /// owner-free lockup table; `rand_getSupply` the register as the identity's third half. A
    /// chain without the section answers `enabled: false`.
    #[tokio::test]
    async fn the_vesting_register_is_served_and_audited() {
        use randprotocol_core::ledger::vesting::{Class, VestingConfig, VestingEntryConfig};
        let rand = randprotocol_core::UNITS_PER_RAND;
        let holder = key(40);
        let (_p, plain) = state_for(&fixtures::genesis_with(1, vec![]));
        assert_eq!(ok(&plain, "rand_getVestingSummary", json!([])).await, json!({ "enabled": false }));
        assert_eq!(ok(&plain, "rand_getVesting", json!(["07".repeat(32)])).await, json!({ "enabled": false }));
        assert_eq!(ok(&plain, "rand_getSupply", json!([])).await["vesting_issued"], "0");

        let mut g = fixtures::genesis_file_of(7, &[&key(1)], vec![], 2);
        let entry = |id: u8, class: Class, amount: u64, linear_ms: u64| VestingEntryConfig {
            id: [id; 32],
            class,
            beneficiary: holder.public_key().clone(),
            revokers: Vec::new(),
            threshold: None,
            treasury: None,
            amount,
            start_ms: 0,
            cliff_ms: 0,
            linear_ms,
            step_ms: None,
        };
        // Audit v6, STAKE-3: the team entry is revocable by 2 of 3 keys, to a treasury.
        let mut team = entry(8, Class::Team, 4 * rand, 1_000);
        let revokers = [key(50), key(51), key(52)];
        let treasury = ShieldedAddress { pk: [6; 8], kem_ek: vec![6; randprotocol_core::notes::KEM_EK_BYTES] };
        team.revokers = revokers.iter().map(|k| k.public_key().clone()).collect();
        team.threshold = Some(2);
        team.treasury = Some(treasury.to_string());
        g.vesting = Some(VestingConfig { entries: vec![entry(7, Class::Investor, 10 * rand, 2), team] });
        let gs = g.build(&StubExecutor).unwrap();
        let (_d, st) = state_for(&gs);
        let mut ledger = gs.ledger.clone();
        // Block 1 (t = 1): half of entry 7 has vested; claim 5 RAND of it.
        let to = ShieldedAddress { pk: [5; 8], kem_ek: vec![5; randprotocol_core::notes::KEM_EK_BYTES] };
        let (time, r, envelope) = (0u32, [3; 8], fixtures::env(4));
        let m = randprotocol_core::types::actions::claim_vested_message(
            &ledger.signing_domain().genesis, 7, &[7; 32], 5 * rand, 0, &to, time, &r, &envelope,
        );
        let claim = Transaction {
            chain_id: 7,
            bundle: None,
            action: Action::ClaimVested { entry: [7; 32], amount: 5 * rand, nonce: 0, to, time, r, envelope, signature: holder.sign(m.as_bytes()) },
        };
        let b1 = make_block(&gs.block, &mut ledger, vec![claim], &key(1));
        st.storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();

        let v = ok(&st, "rand_getVesting", json!(["07".repeat(32)])).await;
        assert_eq!(v["class"], "investor");
        assert_eq!(v["beneficiary"], holder.address().to_base58());
        assert_eq!(v["revocable"], false);
        assert_eq!((v["revokers"].clone(), v["threshold"].clone(), v["treasury"].clone()), (json!([]), json!(0), Value::Null));
        let t = ok(&st, "rand_getVesting", json!(["08".repeat(32)])).await;
        assert_eq!(t["revocable"], true);
        assert_eq!(t["revokers"], json!(revokers.iter().map(|k| k.address().to_base58()).collect::<Vec<_>>()), "in list order");
        assert_eq!((t["threshold"].clone(), t["treasury"].clone()), (json!(2), json!(treasury.to_string())));
        assert_eq!(v["amount"], (10 * rand).to_string());
        assert_eq!(v["claimed"], (5 * rand).to_string());
        assert_eq!(v["vested_now"], (5 * rand).to_string(), "t = 1 of 2");
        assert_eq!(v["claimable_now"], "0");
        assert_eq!((v["nonce"].clone(), v["revoke_nonce"].clone()), (json!(1), json!(0)));
        assert_eq!(v["locked_now"], (5 * rand).to_string());
        assert_eq!(v["as_of_ms"], 1, "the head block's timestamp");
        let later = ok(&st, "rand_getVesting", json!(["07".repeat(32), 2])).await;
        assert_eq!((later["as_of_ms"].clone(), later["vested_now"].clone()), (json!(2), json!((10 * rand).to_string())));
        assert_eq!(ok(&st, "rand_getVesting", json!(["09".repeat(32)])).await, Value::Null);
        assert_eq!(call(&st, "rand_getVesting", json!(["07"])).await.err().unwrap().code, -32602);

        let sum = ok(&st, "rand_getVestingSummary", json!([])).await;
        assert_eq!(sum["issued"], (14 * rand).to_string());
        assert_eq!(sum["released"], (5 * rand - randprotocol_core::gas::BUNDLE_BASE).to_string());
        let classes = sum["classes"].as_array().unwrap();
        assert_eq!(classes.len(), 2, "only the classes that have entries");
        assert_eq!(classes[0]["class"], "team");
        assert_eq!(classes[1]["locked"], (5 * rand).to_string());
        let team_locked = 4 * rand - 4 * rand / 1_000;
        assert_eq!(sum["locked"], (5 * rand + team_locked).to_string());

        let table = ok(&st, "rand_getVestingSchedule", json!([0, 1_000, 500])).await;
        let points = table["points"].as_array().unwrap();
        assert_eq!(points.len(), 3);
        assert_eq!(points[0], json!({ "t_ms": 0, "locked": (14 * rand).to_string() }));
        assert_eq!(points[2], json!({ "t_ms": 1_000, "locked": "0" }));
        assert_eq!(call(&st, "rand_getVestingSchedule", json!([0, 1_000_000, 1])).await.err().unwrap().code, -32602);

        let supply = ok(&st, "rand_getSupply", json!([])).await;
        assert_eq!(supply["vesting_issued"], (14 * rand).to_string());
        assert_eq!(supply["vesting_in_register"], (9 * rand).to_string());
        assert_eq!(supply["vesting_locked"], (5 * rand + team_locked).to_string());
        assert_eq!(supply["invariant_holds"], true);
    }

    /// Audit v5 (TOK-2): under `tokens.burn_registration_fee` a registration's fee is destroyed —
    /// `burned` and `registration_fees_burned` up by it, the proposer's `rewards` (so
    /// `register_total`) without it — and the identity still holds, the burned fee on its right.
    #[tokio::test]
    async fn get_supply_reports_the_burned_registration_fees() {
        let (mut gs, _) = fixtures::bridged_genesis(1);
        let fee = gs.ledger.tokens().unwrap().registration_fee;
        gs.ledger.set_tokens(Some(gs.ledger.tokens().unwrap().clone().with_burn_registration_fee(true)));
        // The fixture allocates nothing: tell the audit what genesis issued so it can hold.
        gs.ledger.set_genesis_supply(10 * fee, gs.ledger.supply().genesis_staked);
        let (_d, st) = state_for(&gs);
        let mut ledger = st.storage.load_ledger(&StubExecutor).unwrap();
        let register = fixtures::register_token_tx(&ledger, 5_000, 40);
        let b1 = make_block(&gs.block, &mut ledger, vec![register], &key(1));
        st.storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let v = ok(&st, "rand_getSupply", json!([])).await;
        assert_eq!(v["burned"], Value::String(fee.to_string()));
        assert_eq!(v["registration_fees_burned"], Value::String(fee.to_string()));
        assert_eq!(v["fees_paid"], Value::String(randprotocol_core::gas::BUNDLE_BASE.to_string()), "the proposer got the base only");
        assert_eq!(v["invariant_holds"], true, "{v}");
    }

    /// Fee feedback (`fees.burn_base`, `docs/fees.md` §1.3): `rand_getSupply` serves the burned
    /// bases as `base_fees_burned` — `"0"` on a plain chain — and the identity holds with them on
    /// its right; the proposer's `fees_paid` is the tip only.
    #[tokio::test]
    async fn get_supply_reports_the_burned_bases() {
        use randprotocol_core::gas::BUNDLE_BASE;
        let (_d, st, _) = chain();
        assert_eq!(ok(&st, "rand_getSupply", json!([])).await["base_fees_burned"], Value::String("0".into()), "a plain chain");

        let mut gs = genesis_with(7, vec![alloc_note(20, 1_000)]);
        gs.ledger.set_fees(randprotocol_core::ledger::FeesConfig { burn_base: Some(true), subsidy_net_of_fees: None, burn_floor: None, proposer_share_bps: None, prove_base: None, usd_subsidy: None });
        gs.ledger.set_genesis_supply(1_000 * BUNDLE_BASE, gs.ledger.supply().genesis_staked);
        let (_d, st) = state_for(&gs);
        let mut ledger = st.storage.load_ledger(&StubExecutor).unwrap();
        let tx = bundle_tx(&ledger, [nf(1), nf(2)], [cm(1), cm(2)], BUNDLE_BASE + 5);
        let b1 = make_block(&gs.block, &mut ledger, vec![tx], &key(1));
        st.storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let v = ok(&st, "rand_getSupply", json!([])).await;
        assert_eq!(v["base_fees_burned"], Value::String(BUNDLE_BASE.to_string()));
        assert_eq!(v["burned"], Value::String(BUNDLE_BASE.to_string()));
        assert_eq!(v["fees_paid"], Value::String("5".into()), "the proposer got the tip only");
        assert_eq!(v["invariant_holds"], true, "{v}");
    }

    /// Fee feedback: `rand_getLimits.fee_rules` is served only on a chain whose genesis `fees`
    /// section sets a flag `true` — `null` without the section and with one that sets none.
    #[tokio::test]
    async fn get_limits_serves_the_fee_rules_only_under_a_fees_section() {
        use randprotocol_core::ledger::FeesConfig;
        let (_d, st, _) = chain();
        assert_eq!(ok(&st, "rand_getLimits", json!([])).await["fee_rules"], Value::Null);
        let limits_with = |fees: FeesConfig| async move {
            let mut g = fixtures::genesis_file_of(7, &[&key(1)], vec![], 2);
            g.fees = Some(fees);
            let gs = g.build(&StubExecutor).unwrap();
            let (_d, st) = state_for(&gs);
            ok(&st, "rand_getLimits", json!([])).await
        };
        let off = limits_with(FeesConfig { burn_base: Some(false), subsidy_net_of_fees: None, burn_floor: None, proposer_share_bps: None, prove_base: None, usd_subsidy: None }).await;
        assert_eq!(off["fee_rules"], Value::Null, "a section with no true flag is no section");
        let on = limits_with(FeesConfig { burn_base: Some(true), subsidy_net_of_fees: None, burn_floor: None, proposer_share_bps: None, prove_base: None, usd_subsidy: None }).await;
        assert_eq!(on["fee_rules"], json!({ "burn_base": true, "subsidy_net_of_fees": false, "burn_floor": false, "proposer_share_bps": null, "prove_base": null, "usd_subsidy": null }));
        assert_eq!(on["gas_metering"], Value::Null, "nothing else moves");
        // Issue #135: the full-floor burn is served beside the base it widens.
        let floor = limits_with(FeesConfig { burn_base: Some(true), subsidy_net_of_fees: None, burn_floor: Some(true), proposer_share_bps: None, prove_base: None, usd_subsidy: None }).await;
        assert_eq!(floor["fee_rules"], json!({ "burn_base": true, "subsidy_net_of_fees": false, "burn_floor": true, "proposer_share_bps": null, "prove_base": null, "usd_subsidy": null }));
    }

    /// The dollar-indexed subsidy: `rand_getRandPrice` judges `fresh` for the next block (the
    /// height an aggregate submitted now is paid at) and `rand_getEmission.current` follows it —
    /// the dollar target while the price is fresh, the RAND schedule clamped to the cap once it is
    /// stale; on a chain
    /// without the section the price is `null`.
    #[tokio::test]
    async fn the_rand_price_and_the_emission_follow_freshness_for_the_next_block() {
        use randprotocol_core::ledger::fees::{FeesConfig, UsdSubsidy};
        let (_d, plain, _) = chain();
        assert_eq!(ok(&plain, "rand_getRandPrice", json!([])).await, Value::Null);

        let mut gs = fixtures::usd_genesis(&[&key(1)]);
        let cfg = randprotocol_core::ledger::aggregation::AggregationConfig {
            bond: 100 * randprotocol_core::UNITS_PER_RAND,
            max_covers: 3,
            subsidy_base: 100 * randprotocol_core::UNITS_PER_RAND,
            halving_blocks: 210_000,
            window: 256,
            admitted_shapes: vec![],
        };
        gs.ledger.set_aggregation(Some(cfg.clone()));
        // Prices usable for one block: set at 0, fresh for block 1, stale for block 2.
        gs.ledger.set_fees(FeesConfig { usd_subsidy: Some(UsdSubsidy { price_max_age_blocks: 1, ..fixtures::usd_section() }), ..Default::default() });
        let (_d, st) = state_for(&gs);
        assert_eq!(
            ok(&st, "rand_getRandPrice", json!([])).await,
            json!({ "price_micros_per_rand": "150000", "set_at_height": 0, "nonce": 0, "fresh": true, "max_age_blocks": 1 })
        );
        assert_eq!(ok(&st, "rand_getEmission", json!([])).await["subsidy"]["current"], json!("31940000"));

        let mut ledger = gs.ledger.clone();
        let b1 = make_block(&gs.block, &mut ledger, vec![], &key(1));
        st.storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(ok(&st, "rand_getRandPrice", json!([])).await["fresh"], json!(false), "age 2 at block 2");
        assert_eq!(
            ok(&st, "rand_getEmission", json!([])).await["subsidy"]["current"],
            json!(randprotocol_core::gas::subsidy(0, &cfg).min(fixtures::usd_section().max_subsidy_per_block).to_string()),
            "stale: the RAND schedule, clamped to the cap"
        );
    }

    /// The fee split (`docs/compute-optimization.md` §6.2–§6.3): on an aggregating chain under
    /// `fees { proposer_share_bps: 4000, prove_base: 600000 }`, `rand_getLimits.fee_rules` serves
    /// both — the share as a number, `prove_base` as a decimal string like every amount — and
    /// `rand_estimateFee` adds `prove_base` to every kind's floor, so a wallet's default pays the
    /// chain's floor. Each field alone serves the other as `null`.
    #[tokio::test]
    async fn fee_rules_serve_the_split_and_estimate_fee_adds_prove_base() {
        use randprotocol_core::gas::{self, BUNDLE_BASE};
        use randprotocol_core::ledger::FeesConfig;
        let served = |fees: FeesConfig| async move {
            let mut gs = genesis_with(7, vec![alloc_note(20, 1_000)]);
            gs.ledger.set_aggregation(Some(randprotocol_core::ledger::aggregation::AggregationConfig {
                bond: 100 * randprotocol_core::UNITS_PER_RAND,
                max_covers: 3,
                subsidy_base: 100 * randprotocol_core::UNITS_PER_RAND,
                halving_blocks: 210_000,
                window: 256,
                admitted_shapes: vec![],
            }));
            gs.ledger.set_fees(fees);
            let (d, st) = state_for(&gs);
            (d, st)
        };
        let (_d, st) = served(FeesConfig { proposer_share_bps: Some(4000), prove_base: Some(600_000), ..FeesConfig::default() }).await;
        assert_eq!(
            ok(&st, "rand_getLimits", json!([])).await["fee_rules"],
            json!({ "burn_base": false, "subsidy_net_of_fees": false, "burn_floor": false, "proposer_share_bps": 4000, "prove_base": "600000", "usd_subsidy": null })
        );
        let fee = |spec: Value| {
            let st = &st;
            async move { ok(st, "rand_estimateFee", json!([spec])).await.as_str().unwrap().parse::<u64>().unwrap() }
        };
        assert_eq!(fee(json!({"kind": "bundle"})).await, BUNDLE_BASE + 600_000);
        assert_eq!(fee(json!({"kind": "deploy", "words": 10})).await, BUNDLE_BASE + gas::deploy_fee(10) + 600_000);
        assert_eq!(fee(json!({"kind": "call", "tier": 12})).await, BUNDLE_BASE + gas::call_fee(12, 0) + 600_000);

        let (_d, st) = served(FeesConfig { proposer_share_bps: Some(4000), ..FeesConfig::default() }).await;
        assert_eq!(
            ok(&st, "rand_getLimits", json!([])).await["fee_rules"],
            json!({ "burn_base": false, "subsidy_net_of_fees": false, "burn_floor": false, "proposer_share_bps": 4000, "prove_base": null, "usd_subsidy": null })
        );
        assert_eq!(ok(&st, "rand_estimateFee", json!([{"kind": "bundle"}])).await, BUNDLE_BASE.to_string(), "no prove_base, no change");
        let (_d, st) = served(FeesConfig { prove_base: Some(600_000), ..FeesConfig::default() }).await;
        assert_eq!(
            ok(&st, "rand_getLimits", json!([])).await["fee_rules"],
            json!({ "burn_base": false, "subsidy_net_of_fees": false, "burn_floor": false, "proposer_share_bps": null, "prove_base": "600000", "usd_subsidy": null })
        );
    }

    /// Issue #135 over the whole RPC surface, every flag on: `fees { burn_base,
    /// subsidy_net_of_fees, burn_floor }` on an aggregating chain. `rand_getLimits.fee_rules`
    /// serves all three `true`. Block 1 mixes a transfer, a Deploy (the bundle an aggregate
    /// covers, its stored proof a real fixture proof, 60 over its base-plus-per-word floor), a
    /// tier-12 Call (the tier schedule's floor, no `gas` section) and the aggregator's
    /// registration; block 2 the aggregate. `rand_getSupply.base_fees_burned` is the three
    /// floors plus the registration's base and `invariant_holds` is true; and `rand_getAggregate`'s
    /// `proving_share` is the covered Deploy's `fee − floor` (60), never `fee − BUNDLE_BASE` (which
    /// would add the per-word term back), with `subsidy` the schedule net of it and `subsidy +
    /// proving_share` the payout note's amount.
    #[tokio::test]
    async fn under_all_three_fee_rules_the_rpc_serves_the_rules_the_floors_burned_and_a_fee_minus_floor_share() {
        use randprotocol_core::gas::{self, BUNDLE_BASE};
        use randprotocol_core::ledger::aggregation::{AdmittedShape, AggregationConfig};
        use randprotocol_core::types::actions::{aggregate_signing_hash, aggregator_register_message, AggregatorRegistration};
        use randprotocol_core::types::{CoveredBundle, DeclaredShape, FriProfile};

        let proof = crate::agg_executor::fixture_proof(0);
        let shape = DeclaredShape {
            profile: FriProfile::Test,
            tier: proof.tier.0 as u8,
            program_log_height: proof.program_log_height,
            input_log_height: proof.input_log_height,
            keccak_log_height: proof.keccak_log_height,
            sha256_log_height: proof.sha256_log_height,
            public_log_height: proof.public_log_height,
            mem_log_height: proof.mem_log_height,
        };
        let hc_words: [u32; 8] = std::array::from_fn(|k| u32::try_from(proof.public_values[randprotocol_core::types::pv::HC0 + k]).unwrap());
        let hc = Hash(randprotocol_core::notes::word8_to_bytes(&hc_words));
        let bond = 100 * randprotocol_core::UNITS_PER_RAND;
        let schedule = 100 * randprotocol_core::UNITS_PER_RAND;
        let mut gs = genesis_with(7, vec![alloc_note(20, 200 * randprotocol_core::UNITS_PER_RAND)]);
        gs.ledger.set_aggregation(Some(AggregationConfig {
            bond,
            max_covers: 3,
            subsidy_base: schedule,
            halving_blocks: 210_000,
            window: 256,
            admitted_shapes: vec![AdmittedShape { shape, hc, aggregate_program_digest: StubExecutor.aggregate_program_digest(&shape).unwrap() }],
        }));
        gs.ledger.set_fees(fixtures::burn_floor_rules(true));
        let (_d, st) = state_for(&gs);
        assert_eq!(
            ok(&st, "rand_getLimits", json!([])).await["fee_rules"],
            json!({ "burn_base": true, "subsidy_net_of_fees": true, "burn_floor": true, "proposer_share_bps": null, "prove_base": null, "usd_subsidy": null }),
            "all three flags served"
        );

        // Block 1. The Deploy's stub twin is what the ledger applies; the stored one carries the
        // real fixture proof the aggregate's record is read from.
        let transfer = bundle_tx(&gs.ledger, [nf(1), nf(2)], [cm(1), cm(2)], BUNDLE_BASE + 5);
        let (pid, deploy_twin) = fixtures::deploy_program_tx(&gs.ledger, 31, 0x13, 60);
        let deploy_floor = gas::fee_floor(&deploy_twin.action);
        let mut deploy = deploy_twin.clone();
        deploy.bundle.as_mut().unwrap().proof = proof.to_bytes();
        let call_proof = StubExecutor::make_proof(&pid, 12, [7; 8]);
        let call_floor = BUNDLE_BASE + gas::call_fee(12, gas::call_bytes(&call_proof, None));
        let call = StubExecutor::bound(Transaction::shielded(
            7,
            fixtures::bundle(&gs.ledger, [nf(5), nf(6)], [cm(5), cm(6)], call_floor + 9),
            Action::Call { program: pid, proof: call_proof, input_envelope: None },
        ));
        let kp = key(7);
        let payout = ShieldedAddress { pk: [7; 8], kem_ek: vec![8; randprotocol_core::notes::KEM_EK_BYTES] };
        let registration = AggregatorRegistration {
            public_key: kp.public_key().clone(),
            payout: payout.clone(),
            signature: kp.sign(aggregator_register_message(7, &payout).as_bytes()),
        };
        let mut b = fixtures::bundle(&gs.ledger, [nf(3), nf(4)], [cm(3), cm(4)], BUNDLE_BASE);
        b.burn_r = bond;
        b.proof = StubExecutor::make_bundle_proof(&fixtures::HC, &StubExecutor.bundle_digest(&b.digest_input()), &[0; 8]);
        let register = StubExecutor::bound(Transaction::shielded(7, b, Action::RegisterAggregator { registration }));

        let twins = vec![transfer.clone(), deploy_twin.clone(), call.clone(), register.clone()];
        let mut l1 = gs.ledger.clone();
        let twin_block = make_block(&gs.block, &mut l1, twins, &key(1));
        let receipts = gs.ledger.clone().apply_block(&twin_block.block, &StubExecutor).expect("the twin block applies");
        assert_eq!(l1.unsealed_fees()[&deploy_twin.hash()].0, 60, "the covered Deploy buckets fee − its whole floor");
        let mut bucket = l1.unsealed_fees().clone();
        let entry = bucket.remove(&deploy_twin.hash()).unwrap();
        bucket.insert(deploy.hash(), entry);
        l1.set_unsealed_fees(bucket);
        let mut b1 = make_block_unchecked(&gs.block, &l1, vec![transfer, deploy.clone(), call, register], &key(1));
        b1.receipts = receipts;
        st.storage.commit(std::slice::from_ref(&b1), &l1, &[], &StubExecutor).unwrap();

        // Block 2: the aggregate over the Deploy.
        let r = [9u32; 8];
        let covers = vec![deploy.hash()];
        let proof_bytes = b"ok".to_vec();
        let payout_total = l1.payout_total_for(&covers).unwrap();
        let signature = kp.sign(
            aggregate_signing_hash(7, 0, 2, &r, &covers, &Hash::digest(&proof_bytes), &randprotocol_core::types::actions::envelope_digest(&fixtures::env(9)), payout_total)
                .as_bytes(),
        );
        let aggregate = Transaction {
            chain_id: 7,
            bundle: None,
            action: Action::Aggregate {
                covers,
                proof: proof_bytes,
                aggregator: kp.public_key().address(),
                nonce: 0,
                time: 2,
                r,
                envelope: fixtures::env(9),
                signature,
                payout_total,
                layout: randprotocol_core::types::AggregateLayout::Flat,
            },
        };
        let record = st.storage.covered_record(&deploy.hash(), FriProfile::Test).unwrap().unwrap();
        let sidecar: BTreeMap<usize, Vec<CoveredBundle>> = [(0usize, vec![record])].into_iter().collect();
        let mut l2 = l1.clone();
        l2.set_height(2);
        l2.set_timestamp_ms(2);
        l2.apply_transactions_with_covered(std::slice::from_ref(&aggregate), &key(1).address(), &sidecar, &StubExecutor).unwrap();
        l2.record_anchor(2);
        let b2 = make_block_unchecked(&b1, &l2, vec![aggregate.clone()], &key(1));
        st.storage.commit(std::slice::from_ref(&b2), &l2, &[], &StubExecutor).unwrap();

        let supply = ok(&st, "rand_getSupply", json!([])).await;
        assert_eq!(
            supply["base_fees_burned"],
            (BUNDLE_BASE + deploy_floor + call_floor + BUNDLE_BASE).to_string(),
            "the transfer's, the Deploy's and the Call's floors, and the registration's base: {supply}"
        );
        assert_eq!(supply["invariant_holds"], true, "{supply}");

        let v = ok(&st, "rand_getAggregate", json!([aggregate.hash().to_hex()])).await;
        let (subsidy, share): (u64, u64) = (v["subsidy"].as_str().unwrap().parse().unwrap(), v["proving_share"].as_str().unwrap().parse().unwrap());
        assert_eq!(share, deploy.fee() - deploy_floor, "proving_share is the covered bundle's fee − floor");
        assert_ne!(share, deploy.fee() - BUNDLE_BASE, "not fee − BUNDLE_BASE");
        assert_eq!(subsidy, schedule - share, "subsidy_net_of_fees: only the shortfall is minted");
        assert_eq!(supply["subsidised"], v["subsidy"], "rand_getSupply.subsidised is the minted part");
        let [deposit] = b2.deposits.as_slice() else { panic!("the aggregate appends one note: {:?}", b2.deposits) };
        assert_eq!(
            deposit.cm,
            StubExecutor.note_commitment(&payout.pk, &[0; 8], subsidy + share, 0, 2, &r),
            "subsidy + proving_share is the payout note's amount"
        );
    }

    /// The interface review's IFACE-7: under `tokens.burn_registration_fee` the ledger buckets a
    /// registration bundle's `fee − registration_fee − BUNDLE_BASE` (TOK-2), but the work list
    /// served `fee − BUNDLE_BASE` — so an aggregator paying itself from the list derived a payout
    /// note the ledger's commitment would never open to. The list now serves the ledger's own
    /// bucket entry, the number the payout is actually computed from.
    #[tokio::test]
    async fn the_work_lists_excess_is_the_ledgers_bucket_under_a_burned_registration_fee() {
        let (mut gs, _) = fixtures::bridged_genesis(1);
        gs.ledger.set_tokens(Some(gs.ledger.tokens().unwrap().clone().with_burn_registration_fee(true)));
        gs.ledger.set_aggregation(Some(randprotocol_core::ledger::aggregation::AggregationConfig {
            bond: 100 * randprotocol_core::UNITS_PER_RAND,
            max_covers: 3,
            subsidy_base: 100 * randprotocol_core::UNITS_PER_RAND,
            halving_blocks: 210_000,
            window: 256,
            admitted_shapes: vec![],
        }));
        let (_d, st) = state_for(&gs);
        let mut ledger = st.storage.load_ledger(&StubExecutor).unwrap();
        let mut register = fixtures::register_token_tx(&ledger, 5_000, 40);
        // Pay 25 over the floor, so the bucket holds a non-zero excess to compare.
        {
            let b = register.bundle.as_mut().unwrap();
            b.fee += 25;
            let d = StubExecutor.bundle_digest(&b.digest_input());
            b.proof = StubExecutor::make_bundle_proof(&fixtures::HC, &d, &[0; 8]);
        }
        let register = StubExecutor::bound(register);
        let b1 = make_block(&gs.block, &mut ledger, vec![register.clone()], &key(1));
        st.storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let bucket = st.storage.load_ledger(&StubExecutor).unwrap().unsealed_fees()[&register.hash()].0;
        assert_eq!(bucket, 25, "the ledger buckets the excess over the floor and the burned fee");
        let v = ok(&st, "rand_getUnsealed", json!([0, 10])).await;
        let row = v["bundles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["hash"] == register.hash().to_hex())
            .cloned()
            .unwrap_or_else(|| panic!("the registration is coverable work: {v}"));
        assert_eq!(row["excess"], Value::String(bucket.to_string()), "{row}");
    }

    /// The aggregation counters (spec §5.3): reported separately, and the invariant holds on a
    /// chain with a live registration — which needs the aggregator register's bonds counted in
    /// the register half, `Ledger::audit()`'s own rule.
    #[tokio::test]
    async fn get_supply_reports_the_aggregation_counters_on_a_gated_chain() {
        let bond = 100 * randprotocol_core::UNITS_PER_RAND;
        let mut gs = fixtures::genesis_with(1, vec![alloc_note(20, 200 * randprotocol_core::UNITS_PER_RAND)]);
        gs.ledger.set_aggregation(Some(randprotocol_core::ledger::aggregation::AggregationConfig {
            bond,
            max_covers: 3,
            subsidy_base: 100 * randprotocol_core::UNITS_PER_RAND,
            halving_blocks: 210_000,
            window: 256,
            admitted_shapes: vec![],
        }));
        let (_d, st) = state_for(&gs);
        // Block 1: a registration, whose bundle burns exactly the bond.
        let mut ledger = gs.ledger.clone();
        let kp = key(7);
        let payout = randprotocol_core::notes::ShieldedAddress {
            pk: [7; 8],
            kem_ek: vec![8; randprotocol_core::notes::KEM_EK_BYTES],
        };
        let registration = randprotocol_core::types::actions::AggregatorRegistration {
            public_key: kp.public_key().clone(),
            payout: payout.clone(),
            signature: kp.sign(
                randprotocol_core::types::actions::aggregator_register_message(1, &payout).as_bytes(),
            ),
        };
        let mut b = randprotocol_core::notes::Bundle {
            anchor: ledger.root(),
            nullifiers: crate::storage::fixtures::pad4([nf(1), nf(2)]),
            commitments: crate::storage::fixtures::pad4([cm(1), cm(2)]),
            fee: bundle_fee(),
            burn_a: 0,
            burn_r: bond,
            burn_asset: 0,
            time: 1,
            envelopes: [fixtures::env(1), fixtures::env(2), fixtures::env(1), fixtures::env(2)],
            proof: vec![],
            auth_commit: [0; 8],
            auth_proof: Vec::new(),
        };
        let d = StubExecutor.bundle_digest(&b.digest_input());
        b.proof = StubExecutor::make_bundle_proof(&fixtures::HC, &d, &[0; 8]);
        let register = randprotocol_core::confidential::StubExecutor::bound(Transaction::shielded(1, b, randprotocol_core::types::Action::RegisterAggregator { registration }));
        let b1 = make_block(&gs.block, &mut ledger, vec![register], &key(1));
        st.storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();

        let v = ok(&st, "rand_getSupply", json!([])).await;
        assert_eq!(v["height"], 1);
        assert_eq!(v["subsidised"], Value::String("0".into()));
        assert_eq!(v["sealed_blocks"], Value::String("0".into()));
        assert_eq!(v["aggregator_bonds"], Value::String(bond.to_string()));
        assert_eq!(v["slashed"], Value::String("0".into()));
        assert_eq!(v["burned"], Value::String(bond.to_string()));
        assert_eq!(v["invariant_holds"], true, "{v}");
    }

    /// Emission (spec §5.1): inflation is a fixed zero (every RAND in existence traces to a
    /// genesis allocation or a bounded subsidy, never an unbounded mint), and the subsidy
    /// schedule is `null` on a chain with no aggregation section at all — `rand_getSupply`'s
    /// counters exist regardless, but the schedule they are measured against does not.
    #[tokio::test]
    async fn get_emission_is_zero_inflation_and_the_subsidy_schedule() {
        let gs = genesis_with(7, vec![alloc_note(20, 1_000)]);
        let (_d, st) = state_for(&gs);
        let v = ok(&st, "rand_getEmission", json!([])).await;
        assert_eq!(v["inflation"], "0");
        assert!(v["subsidy"].is_null(), "no aggregation section on this genesis");
        assert_eq!(v["faucet"], false);

        let (_d2, st2, ..) = gated_chain();
        let v = ok(&st2, "rand_getEmission", json!([])).await;
        let s = &v["subsidy"];
        assert_eq!(s["base"], (100 * randprotocol_core::UNITS_PER_RAND).to_string());
        assert_eq!(s["halving_blocks"], 210_000);
        assert_eq!(s["sealed_blocks"], 1, "the fixture's one committed aggregate");
        assert_eq!(s["current"], (100 * randprotocol_core::UNITS_PER_RAND).to_string());
        assert_eq!(s["next_halving_at"], 210_000);
    }

    /// The emission arm reads the config and `sealed_blocks` from meta alone (no ledger
    /// rebuild), and its halving math saturates instead of overflowing at the top of `u64`.
    /// Needs no recursion fixture: the section is synthetic, since only its numbers are read.
    #[tokio::test]
    async fn get_emission_reads_meta_and_saturates_the_next_halving() {
        use randprotocol_core::ledger::aggregation::AggregationConfig;
        let mut gs = genesis_with(7, vec![alloc_note(20, 1_000)]);
        let cfg = AggregationConfig {
            bond: 100,
            max_covers: 4,
            subsidy_base: 1_000,
            halving_blocks: 3,
            window: 16,
            admitted_shapes: vec![],
        };
        gs.ledger.set_aggregation(Some(cfg));
        let mut supply = gs.ledger.supply();
        supply.sealed_blocks = 7;
        gs.ledger.set_supply(supply);
        let (_d, st) = state_for(&gs);
        let s = &ok(&st, "rand_getEmission", json!([])).await["subsidy"];
        assert_eq!(s["sealed_blocks"], 7);
        assert_eq!(s["current"], "250", "two halvings in: 1000 >> 2");
        assert_eq!(s["next_halving_at"], 9);

        let mut top = gs.clone();
        let mut supply = top.ledger.supply();
        supply.sealed_blocks = u64::MAX;
        top.ledger.set_supply(supply);
        let (_d2, st2) = state_for(&top);
        let s = &ok(&st2, "rand_getEmission", json!([])).await["subsidy"];
        assert_eq!(s["current"], "0");
        assert_eq!(s["next_halving_at"], u64::MAX, "saturates rather than overflowing");
    }

    /// An explorer can name and summarise every new action. Amounts that are public by design
    /// (the staking register, a burn, a deposit) are shown; ciphertexts are lengths only. This
    /// case passes no registry, which is what a bridge-less chain has: an attestation's asset
    /// index and amount then come back `null` rather than guessed at.
    #[test]
    fn tx_json_renders_the_bridge_governance_actions() {
        use randprotocol_core::bridge::PqSignature;
        let gs = fixtures::genesis_with(1, vec![]);
        let pq = |i: u8| PqSignature { index: i, signature: vec![i; 4] };
        let bundle_less = |action| tx_json(&Transaction { chain_id: 1, bundle: None, action }, None, &StubExecutor)["action"].clone();
        let pause = bundle_less(Action::PauseMints { nonce: 3, signature: randprotocol_core::Signature::empty() });
        assert_eq!(pause, json!({ "kind": "pause_mints", "nonce": 3 }));
        let unpause = bundle_less(Action::UnpauseMints { nonce: 4, pq_signatures: vec![pq(0), pq(2)] });
        assert_eq!(unpause, json!({ "kind": "unpause_mints", "nonce": 4, "pq_signers": [0, 2] }));
        let paid = |action| {
            let t = fixtures::bundle_tx(&gs.ledger, [nf(1), nf(2)], [cm(1), cm(2)], bundle_fee());
            let tx = randprotocol_core::confidential::StubExecutor::bound(Transaction::shielded(1, t.bundle.unwrap(), action));
            tx_json(&tx, None, &StubExecutor)["action"].clone()
        };
        let reg = paid(Action::RegisterBridgedToken {
            name: "Shielded USD".into(),
            symbol: "zUSD".into(),
            salt: [0x27; 32],
            chain: 2,
            token: [0xda; 32],
            decimals: 6,
            nonce: 0,
            pq_signatures: vec![pq(0), pq(1)],
        });
        assert_eq!(reg["kind"], "register_bridged_token");
        assert_eq!((&reg["name"], &reg["symbol"], &reg["chain"], &reg["decimals"], &reg["nonce"]), (&json!("Shielded USD"), &json!("zUSD"), &json!(2), &json!(6), &json!(0)));
        assert_eq!(reg["salt"], hex::encode([0x27; 32]));
        assert_eq!(reg["asset_id"], randprotocol_core::ledger::tokens::bridged_asset_id("Shielded USD", "zUSD", &[0x27; 32]).to_hex());
        assert_eq!(reg["pq_signers"], json!([0, 1]));
        let list = paid(Action::ListBacking { token_index: 1, chain: 5, token: [0xc6; 32], decimals: 6, nonce: 6, pq_signatures: vec![pq(3)] });
        assert_eq!(
            list,
            json!({ "kind": "list_backing", "token_index": 1, "chain": 5, "token": hex::encode([0xc6; 32]), "decimals": 6, "nonce": 6, "pq_signers": [3] })
        );
        // Bridge rules v2: the two rotations, bundle-less; the new keys hex, the signers by index.
        let keys: Vec<randprotocol_core::PublicKey> = (0..2u8).map(|i| key(0x40 + i).public_key().clone()).collect();
        let rotate = bundle_less(Action::RotatePqGuardians { new_pq_guardians: keys.clone(), nonce: 7, pq_signatures: vec![pq(1), pq(4)] });
        assert_eq!(
            rotate,
            json!({ "kind": "rotate_pq_guardians", "new_pq_guardians": [keys[0].to_hex(), keys[1].to_hex()], "nonce": 7, "pq_signers": [1, 4] })
        );
        let pause_key = bundle_less(Action::RotatePauseKey { new_pause_key: keys[1].clone(), nonce: 8, pq_signatures: vec![pq(0)] });
        assert_eq!(pause_key, json!({ "kind": "rotate_pause_key", "new_pause_key": keys[1].to_hex(), "nonce": 8, "pq_signers": [0] }));
        // Audit v6, BRG-14: the possession-carrying rotations (a count of holders' signatures,
        // never the bytes) and the cancel (its kind by name).
        let v2 = bundle_less(Action::RotatePqGuardiansV2 { new_pq_guardians: keys.clone(), possession: vec![vec![1; 4], vec![2; 4]], nonce: 9, pq_signatures: vec![pq(2)] });
        assert_eq!(
            v2,
            json!({ "kind": "rotate_pq_guardians_v2", "new_pq_guardians": [keys[0].to_hex(), keys[1].to_hex()], "possession_signatures": 2, "nonce": 9, "pq_signers": [2] })
        );
        let pause_v2 = bundle_less(Action::RotatePauseKeyV2 { new_pause_key: keys[0].clone(), possession: vec![3; 4], nonce: 10, pq_signatures: vec![pq(1)] });
        assert_eq!(pause_v2, json!({ "kind": "rotate_pause_key_v2", "new_pause_key": keys[0].to_hex(), "nonce": 10, "pq_signers": [1] }));
        let cancel = bundle_less(Action::CancelRotation { kind: 1, nonce: 11, signature: randprotocol_core::crypto::Signature::empty() });
        assert_eq!(cancel, json!({ "kind": "cancel_rotation", "rotation_kind": "pause_key", "nonce": 11 }));
    }

    /// Genesis vesting: the four actions render their public register facts.
    #[test]
    fn tx_json_renders_the_vesting_actions() {
        use randprotocol_core::crypto::{Address, Signature};
        let bundle_less = |action: Action| {
            let tx = Transaction { chain_id: 7, bundle: None, action };
            tx_json(&tx, None, &StubExecutor)["action"].clone()
        };
        let to = ShieldedAddress { pk: [1; 8], kem_ek: vec![2; 32] };
        let env = Envelope { kem_ct: vec![], to_receiver: vec![], to_sender: vec![], body: vec![] };
        let claim = bundle_less(Action::ClaimVested {
            entry: [0xab; 32],
            amount: 5_000_000_000,
            nonce: 2,
            to: to.clone(),
            time: 9,
            r: [0; 8],
            envelope: env.clone(),
            signature: Signature::empty(),
        });
        assert_eq!(claim, json!({ "kind": "claim_vested", "entry": "ab".repeat(32), "amount": "5000000000", "nonce": 2, "time": 9 }));
        let revoke = bundle_less(Action::RevokeVesting {
            entry: [0xab; 32],
            unvested: 7,
            nonce: 3,
            to,
            time: 9,
            r: [0; 8],
            envelope: env,
            signatures: [0u8, 2]
                .iter()
                .map(|i| randprotocol_core::types::actions::RevokerSignature { index: *i, signature: Signature::empty() })
                .collect(),
        });
        assert_eq!(revoke, json!({ "kind": "revoke_vesting", "entry": "ab".repeat(32), "unvested": "7", "nonce": 3, "time": 9, "signers": [0, 2] }));
        let bond = bundle_less(Action::BondVested {
            entry: [1; 32],
            validator: Address([2; 32]),
            amount: 3,
            registration: None,
            nonce: 0,
            signature: Signature::empty(),
        });
        assert_eq!(bond["kind"], "bond_vested");
        assert_eq!(bond["validator"], Address([2; 32]).to_base58());
        assert_eq!(bond["registers"], false);
        let unbond = bundle_less(Action::UnbondVested { entry: [1; 32], amount: 3, nonce: 1, signature: Signature::empty() });
        assert_eq!(unbond, json!({ "kind": "unbond_vested", "entry": "01".repeat(32), "amount": "3", "nonce": 1 }));
    }

    #[test]
    fn tx_json_renders_every_new_action_kind() {
        let gs = fixtures::genesis_with(1, vec![]);
        let b = |nfs: [Word8; 2], cms: [Word8; 2]| {
            let t = fixtures::bundle_tx(&gs.ledger, nfs, cms, bundle_fee());
            t.bundle.expect("bundle_tx always carries one")
        };
        let v = randprotocol_core::Address([3; 32]);
        let sig = randprotocol_core::Signature::empty();
        let recipient = ShieldedAddress { pk: [4; 8], kem_ek: vec![6; randprotocol_core::notes::KEM_EK_BYTES] };
        let envelope = Envelope { kem_ct: vec![1; 8], to_receiver: vec![], to_sender: vec![], body: vec![2; 8] };

        let j = |action| {
            let tx = randprotocol_core::confidential::StubExecutor::bound(Transaction::shielded(1, b([nf(1), nf(2)], [cm(1), cm(2)]), action));
            tx_json(&tx, None, &StubExecutor)["action"].clone()
        };

        let bond = j(Action::Bond { validator: v, amount: 500, registration: None });
        assert_eq!(bond["kind"], "bond");
        assert_eq!(bond["validator"], v.to_base58());
        assert_eq!(bond["amount"], "500");
        assert_eq!(bond["registered"], false);

        // The two validator-signed actions ride bundle-less, so they are rendered as they ride.
        let bundle_less =
            |action| tx_json(&Transaction { chain_id: 1, bundle: None, action }, None, &StubExecutor);
        let unbond = bundle_less(Action::Unbond { validator: v, amount: 7, nonce: 2, signature: sig.clone() });
        assert!(unbond["bundle"].is_null(), "an unbond carries no bundle");
        let unbond = unbond["action"].clone();
        assert_eq!((&unbond["kind"], &unbond["amount"], &unbond["nonce"]), (&json!("unbond"), &json!("7"), &json!(2)));
        assert!(!serde_json::to_string(&unbond).unwrap().contains("signature"), "a signature is not explorer data");

        let w = bundle_less(Action::Withdraw {
            validator: v,
            amount: 9,
            nonce: 3,
            time: 42,
            r: [5; 8],
            envelope: envelope.clone(),
            signature: sig,
        });
        assert!(w["bundle"].is_null(), "a withdraw carries no bundle");
        let w = w["action"].clone();
        assert_eq!(
            (&w["kind"], &w["validator"], &w["amount"], &w["nonce"], &w["time"]),
            (&json!("withdraw"), &json!(v.to_base58()), &json!("9"), &json!(3), &json!(42))
        );
        assert!(!serde_json::to_string(&w).unwrap().contains("\"r\""), "the note's blinding is not explorer data");

        let at = j(Action::BridgeAttest {
            attestation: vec![9; 520],
            recipient: recipient.clone(),
            r: [5; 8],
            time: 4,
            asset: 1,
            envelope,
            pq_signatures: vec![
                randprotocol_core::bridge::PqSignature { index: 0, signature: vec![1; 4] },
                randprotocol_core::bridge::PqSignature { index: 3, signature: vec![2; 4] },
            ],
        });
        assert_eq!(at["kind"], "bridge_attest");
        // B3: which PQ guardians co-signed, by index — public, and what an explorer shows.
        assert_eq!(at["pq_signers"], json!([0, 3]));
        assert_eq!(at["attestation_len"], 520);
        assert_eq!(at["recipient"], recipient.to_string());
        assert_eq!(at["asset"], 1, "the index the action names, which is a field of it");
        assert_eq!(at["time"], 4);
        // Public, and the last word a recipient needs to rebuild the deposit note itself.
        assert_eq!(at["r"], word8_to_hex(&[5; 8]));
        assert!(at["amount"].is_null(), "an attestation's amount is inside it, not on the action");
        assert!(at["asset_index"].is_null(), "and its asset index is in the registry, which there is none of");
        assert!(at["commitment"].is_null(), "with no registry there is no index to compute a leaf under");

        let burn = j(Action::BridgeBurn {
            asset: 2,
            amount: 400,
            relayer_fee: 100,
            to_chain: 5,
            token: [0xcd; 32],
            to: [0xab; 32],
        });
        assert_eq!(burn["kind"], "bridge_burn");
        assert_eq!(
            (&burn["asset"], &burn["amount"], &burn["relayer_fee"], &burn["to_chain"]),
            (&json!(2), &json!("400"), &json!("100"), &json!(5))
        );
        assert_eq!(burn["to"], "ab".repeat(32));
        assert!(burn.get("asset_bundle").is_none(), "a burn is single-bundle: no second bundle to render");

        // A holder burn publishes its asset and amount — what audits the supply — and nothing
        // else of its own.
        let tb = j(Action::TokenBurn { asset: 3, amount: 400 });
        assert_eq!(tb["kind"], "token_burn");
        assert_eq!((&tb["asset"], &tb["amount"]), (&json!(3), &json!("400")));
        assert!(tb.get("asset_bundle").is_none());

        // A call reports its envelope's size, or null when it carries none.
        let plain = j(Action::Call { program: Hash::ZERO, proof: vec![1; 40], input_envelope: None });
        assert_eq!(plain["kind"], "call");
        assert_eq!(plain["input_envelope_len"], Value::Null);
        let sealed = j(Action::Call {
            program: Hash::ZERO,
            proof: vec![1; 40],
            input_envelope: Some(randprotocol_core::CallEnvelope {
                kem_ct: vec![1; 1088],
                to_sender: vec![2; 48],
                to_auditor: vec![3; 48],
                body: vec![4; 96],
            }),
        });
        assert_eq!(sealed["input_envelope_len"], 1088 + 48 + 48 + 96);
        // Still redacted: no ciphertext of any kind reaches the explorer.
        let text = serde_json::to_string(&sealed).unwrap();
        assert!(!text.contains("body") && !text.contains("kem_ct"), "{text}");
    }

    /// `bundle_json` is the hidden-asset bundle's public face, exactly: the anchor, four
    /// nullifiers, four commitments, the RAND fee, the three burn fields, the time and the
    /// lengths of the proof and the four envelopes — and no field naming the asset a transfer
    /// moved, because the bundle has none (spec §4). A holder burn publishes what it burns
    /// (`burn_a` 400 of `burn_asset` 3, `burn_r` 0); a bond publishes the RAND it burns in
    /// `burn_r`; a plain transfer shows three zeros.
    #[test]
    fn bundle_json_renders_the_four_slots_and_the_three_burn_fields_and_never_an_asset() {
        let gs = fixtures::genesis_with(1, vec![]);
        let with = |action: Action, burn_asset: u32, burn_a: u64, burn_r: u64| {
            let mut b = fixtures::bundle(&gs.ledger, [nf(1), nf(2)], [cm(1), cm(2)], bundle_fee());
            (b.burn_asset, b.burn_a, b.burn_r) = (burn_asset, burn_a, burn_r);
            b.proof = StubExecutor::make_bundle_proof(&fixtures::HC, &StubExecutor.bundle_digest(&b.digest_input()), &[0; 8]);
            let tx = StubExecutor::bound(Transaction::shielded(1, b, action));
            (tx_json(&tx, None, &StubExecutor)["bundle"].clone(), tx)
        };

        let (transfer, tx) = with(Action::None, 0, 0, 0);
        let keys: std::collections::BTreeSet<&str> = transfer.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [
                "anchor", "nullifiers", "commitments", "fee", "burn_a", "burn_r", "burn_asset", "time", "proof_len",
                "envelope_len", "auth_commit", "auth_proof_bytes"
            ]
            .into_iter()
            .collect(),
            "exactly the public fields, and no `asset`"
        );
        let b = tx.bundle.as_ref().unwrap();
        assert_eq!(transfer["nullifiers"], json!(b.nullifiers.iter().map(word8_to_hex).collect::<Vec<_>>()));
        assert_eq!(transfer["commitments"], json!(b.commitments.iter().map(word8_to_hex).collect::<Vec<_>>()));
        assert_eq!(transfer["nullifiers"].as_array().unwrap().len(), 4);
        assert_eq!(transfer["commitments"].as_array().unwrap().len(), 4);
        assert_eq!(transfer["envelope_len"], json!(b.envelopes.iter().map(|e| e.len()).collect::<Vec<_>>()));
        assert_eq!(transfer["envelope_len"].as_array().unwrap().len(), 4);
        // A pre-v3 bundle: no auth commitment, no auth proof.
        assert_eq!((&transfer["auth_commit"], &transfer["auth_proof_bytes"]), (&json!(word8_to_hex(&[0; 8])), &json!(0)));
        let mut split = tx.clone();
        let sb = split.bundle.as_mut().unwrap();
        (sb.auth_commit, sb.auth_proof) = ([5; 8], vec![1; 77]);
        let split = tx_json(&split, None, &StubExecutor)["bundle"].clone();
        assert_eq!((&split["auth_commit"], &split["auth_proof_bytes"]), (&json!(word8_to_hex(&[5; 8])), &json!(77)));
        assert_eq!((&transfer["fee"], &transfer["time"]), (&json!(bundle_fee().to_string()), &json!(b.time)));
        assert_eq!(
            (&transfer["burn_a"], &transfer["burn_r"], &transfer["burn_asset"]),
            (&json!("0"), &json!("0"), &json!(0)),
            "a transfer — of RAND or of any token — burns nothing"
        );

        let (burn, _) = with(Action::TokenBurn { asset: 3, amount: 400 }, 3, 400, 0);
        assert_eq!(
            (&burn["burn_a"], &burn["burn_r"], &burn["burn_asset"]),
            (&json!("400"), &json!("0"), &json!(3)),
            "a holder burn's public amount and asset"
        );
        let (bridge_burn, _) = with(
            Action::BridgeBurn { asset: 2, amount: 900, relayer_fee: 100, to_chain: 5, token: [0xcd; 32], to: [0xab; 32] },
            2,
            900,
            0,
        );
        assert_eq!((&bridge_burn["burn_a"], &bridge_burn["burn_asset"]), (&json!("900"), &json!(2)));
        let (bond, _) = with(Action::Bond { validator: randprotocol_core::Address([3; 32]), amount: 500, registration: None }, 0, 0, 500);
        assert_eq!((&bond["burn_a"], &bond["burn_r"], &bond["burn_asset"]), (&json!("0"), &json!("500"), &json!(0)));
        // The whole rendered transaction of a transfer names no asset anywhere.
        let text = serde_json::to_string(&tx_json(&tx, None, &StubExecutor)).unwrap();
        assert!(!text.contains("\"asset\""), "{text}");
    }

    /// A token transfer and a RAND payment are the same thing to everyone without a key (spec
    /// §4): both `Action::None`, both four slots, both zero burns — the two rendered bundles have
    /// the same keys and the same values everywhere except the words themselves. What tells them
    /// apart is the note plaintext, which only `rand_checkTransaction` with the sender's key
    /// reveals, slot by slot — `bundle:0` … `bundle:3`, the dummy slots included — each against
    /// its own leaf. The note's `asset` appears there and nowhere a keyless reader can look:
    /// `rand_getTransaction`, `rand_getBlockByHeight` and `rand_getCompactBlocks`.
    #[tokio::test]
    async fn a_token_transfer_reveals_its_asset_only_to_its_keys_in_any_of_the_four_slots() {
        use crate::viewing::testkit::{key_vk, sealed_to};
        use randprotocol_zkvm::notes::Note;
        use randprotocol_zkvm::viewing::TxKey;

        let gs = genesis_with(7, vec![alloc_note(20, 1_000)]);
        let (_dir, st) = state_for(&gs);
        let mut ledger = gs.ledger.clone();
        let (alice, bob) = (key_vk(1), key_vk(2));
        // Bob pays Alice 250 of token 5 (slot 0), keeps 750 of it as change (slot 1), keeps 9 000
        // RAND of change after the fee (slot 2), and slot 3 is a zero-value RAND dummy to himself.
        let notes = [
            Note::new(alice.pk(), bob.pk(), 250, 5, 0),
            Note::new(bob.pk(), bob.pk(), 750, 5, 0),
            Note::new(bob.pk(), bob.pk(), 9_000, 0, 0),
            Note::new(bob.pk(), bob.pk(), 0, 0, 0),
        ];
        let keys: [TxKey; 4] = std::array::from_fn(|k| TxKey([40 + k as u8; 32]));
        let owners = [&alice, &bob, &bob, &bob];
        let mut b = fixtures::bundle(&ledger, [[31; 8], [32; 8]], [[0; 8], [0; 8]], bundle_fee());
        for k in 0..4 {
            b.commitments[k] = notes[k].commitment();
            b.envelopes[k] = sealed_to(&bob, owners[k], &notes[k], &keys[k]);
        }
        b.proof = StubExecutor::make_bundle_proof(&fixtures::HC, &StubExecutor.bundle_digest(&b.digest_input()), &[0; 8]);
        let token_tx = StubExecutor::bound(Transaction::shielded(gs.chain_id, b, Action::None));
        let before = ledger.next_index();
        let b1 = make_block(&gs.block, &mut ledger, vec![token_tx.clone()], &key(1));
        st.storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();

        // Each slot's key discloses that slot and only it, at its own leaf, asset included.
        for k in 0..4 {
            let v = ok(&st, "rand_checkTransaction", json!([token_tx.hash().to_hex(), hex::encode(keys[k].0)])).await;
            let d = v["disclosed"].as_array().unwrap();
            assert_eq!(d.len(), 1, "slot {k}");
            assert_eq!(d[0]["output"], format!("bundle:{k}"));
            assert_eq!(d[0]["index"], json!(before + k as u64));
            assert_eq!(d[0]["cm"], word8_to_hex(&notes[k].commitment()));
            assert_eq!(d[0]["note"]["asset"], json!(notes[k].asset), "slot {k}");
            assert_eq!(d[0]["note"]["amount"], json!(notes[k].amount.to_string()));
        }

        // Without a key: the transaction, the block and the compact block carry no asset field
        // at all, and the transfer's bundle renders exactly as a RAND payment's does.
        let as_tx = ok(&st, "rand_getTransaction", json!([token_tx.hash().to_hex()])).await;
        let as_block = ok(&st, "rand_getBlockByHeight", json!([1])).await;
        let as_compact = ok(&st, "rand_getCompactBlocks", json!([1, 1])).await;
        for (what, v) in [("tx", &as_tx), ("block", &as_block), ("compact", &as_compact)] {
            let text = serde_json::to_string(v).unwrap();
            assert!(!text.contains("\"asset\""), "{what}: {text}");
        }
        let compact_tx = &as_compact[0]["transactions"][0];
        assert_eq!(compact_tx["commitments"].as_array().unwrap().len(), 4);
        assert_eq!(compact_tx["nullifiers"].as_array().unwrap().len(), 4);
        let rand_payment = fixtures::bundle_tx(&ledger, [[33; 8], [34; 8]], [[35; 8], [36; 8]], bundle_fee());
        let shape = |v: &Value| {
            let mut o = v.as_object().unwrap().clone();
            for word in ["anchor", "nullifiers", "commitments", "time", "envelope_len"] {
                o.remove(word);
            }
            o
        };
        assert_eq!(
            shape(&as_tx["tx"]["bundle"]),
            shape(&tx_json(&rand_payment, None, &StubExecutor)["bundle"]),
            "the fee, the three zero burns and the proof length: a RAND payment's"
        );
        assert_eq!(as_tx["tx"]["action"], json!({ "kind": "none" }));
    }

    /// A bridged chain with one committed attestation (1000 units of the test token — asset 1,
    /// the genesis listing's index — to the fixture recipient) and one committed burn of 400
    /// with a relayer fee of 100.
    fn bridged_chain() -> (tempfile::TempDir, RpcState, GenesisState, randprotocol_core::Transaction) {
        let (gs, secrets) = fixtures::bridged_genesis(1);
        let (dir, st) = state_for(&gs);
        let mut ledger = gs.ledger.clone();
        let att = fixtures::attest_tx(&ledger, fixtures::attestation(&secrets, &fixtures::recipient(), 1_000, 0), 20);
        let b1 = make_block(&gs.block, &mut ledger, vec![att.clone()], &key(1));
        st.storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let burn = fixtures::burn_tx(&ledger, 1, 400, 100, 30);
        let b2 = make_block(&b1, &mut ledger, vec![burn], &key(1));
        st.storage.commit(std::slice::from_ref(&b2), &ledger, &[], &StubExecutor).unwrap();
        (dir, st, gs, att)
    }

    /// Bridge rules v2 (audit v4): `rand_getBridgeState` serves the rotation nonce a signer reads
    /// before it signs `M_rotate_pq`/`M_rotate_pause`, and the two cap parameters — the global cap
    /// as a decimal string, like every amount.
    #[tokio::test]
    async fn bridge_state_reports_the_rotation_nonce_and_the_v2_rules() {
        let (gs, _) = fixtures::bridged_genesis_v2(1);
        let (_d, st) = state_for(&gs);
        let mut ledger = gs.ledger.clone();
        let rotate = fixtures::rotate_pause_tx(&ledger, &key(0x99), 0);
        let b1 = make_block(&gs.block, &mut ledger, vec![rotate.clone()], &key(1));
        st.storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let v = ok(&st, "rand_getBridgeState", json!([])).await;
        assert_eq!(v["rotation_nonce"], 1);
        assert_eq!(
            v["rules_v2"],
            json!({
                "global_mint_cap_per_window": "1000000", "cap_window_secs": 86_400,
                "global_minted_in_window": "0", "global_mint_headroom": "1000000",
            })
        );
        assert_eq!(v["pause_key"], key(0x99).public_key().to_hex(), "the rotated key");
        let t = ok(&st, "rand_getTransaction", json!([rotate.hash().to_hex()])).await;
        assert_eq!(t["tx"]["action"]["kind"], "rotate_pause_key");
    }

    /// v0.8.11 (monorepo #97): `rand_getBridgeState` serves the genesis hash the bound
    /// co-signature `M3` names and the height it is required from — `null` while none is
    /// scheduled, the ledger's height once it is — and `rand_getTransaction` renders the fork's
    /// two new actions.
    #[tokio::test]
    async fn bridge_state_reports_the_genesis_hash_and_the_bound_cosignature_height() {
        let (gs, _) = fixtures::bridged_genesis_v2(1);
        let (_d, mut st) = state_for(&gs);
        let v = ok(&st, "rand_getBridgeState", json!([])).await;
        assert_eq!(v["genesis_hash"], gs.hash().to_hex());
        assert_eq!(v["pq_cosign_genesis_bound_from"], serde_json::Value::Null);
        st.hardening2_from = Some(1_234);
        let v = ok(&st, "rand_getBridgeState", json!([])).await;
        assert_eq!(v["pq_cosign_genesis_bound_from"], 1_234);

        let cancel = randprotocol_core::Transaction {
            chain_id: 1,
            bundle: None,
            action: Action::CancelRotationQuorum {
                kind: 1,
                nonce: 3,
                pq_signatures: vec![randprotocol_core::bridge::PqSignature { index: 2, signature: vec![0; 4] }],
            },
        };
        assert_eq!(
            tx_json(&cancel, None, &StubExecutor)["action"],
            json!({ "kind": "cancel_rotation_quorum", "rotation_kind": "pause_key", "nonce": 3, "pq_signers": [2] })
        );
        let admit = randprotocol_core::Transaction {
            chain_id: 1,
            bundle: None,
            action: Action::AdmitStake { validator: key(1).address(), ceiling: 5_000, signatures: vec![(key(2).public_key().clone(), key(2).sign(b"m"))] },
        };
        assert_eq!(
            tx_json(&admit, None, &StubExecutor)["action"],
            json!({ "kind": "admit_stake", "validator": key(1).address().to_base58(), "ceiling": "5000", "voters": [key(2).address().to_base58()] })
        );
    }

    /// Audit v6, BRG-19. Under bridge rules v2 the ledger judges a deposit against rolling
    /// windows — one per backing, one for every backing together — and the UTC-day counter bounds
    /// nothing. The RPC went on serving that counter as `minted_today`, and nothing served the
    /// windows: twelve hours after a deposit, across midnight, it read zero and a tool took the
    /// whole cap for headroom while the ledger still counted the deposit against both windows
    /// (and would refuse a lock the site had just called fine). The rows now carry the figures
    /// `check_lock` reads, and the smaller of the two headrooms.
    #[tokio::test]
    async fn under_rules_v2_the_mint_figures_are_the_rolling_windows_not_the_utc_day() {
        let (gs, secrets) = fixtures::bridged_genesis_v2(1);
        let (_d, st) = state_for(&gs);
        let mut ledger = gs.ledger.clone();
        let att = fixtures::attest_tx(&ledger, fixtures::attestation(&secrets, &fixtures::recipient(), 1_000, 0), 20);
        // 18:00 on day 0, then an empty block at 06:00 on day 1: a new UTC day, the same window.
        let b1 = crate::storage::fixtures::make_block_at(&gs.block, &mut ledger, vec![att], &key(1), 64_800_000);
        st.storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let b2 = crate::storage::fixtures::make_block_at(&b1, &mut ledger, vec![], &key(1), 108_000_000);
        st.storage.commit(std::slice::from_ref(&b2), &ledger, &[], &StubExecutor).unwrap();
        let stored = st.storage.tokens().unwrap().unwrap();
        assert_eq!(stored.backing(1, 2, &fixtures::TOKEN).unwrap().minted_on(1), 0, "the day counter reads nothing on day 1");
        let windows = stored.ext().windows.as_ref().expect("rules v2");
        assert_eq!(windows.backing_minted(1, 2, &fixtures::TOKEN, 108_000), 1_000, "the ledger still counts it");

        let assets = ok(&st, "rand_getAssets", json!([])).await;
        let row = &assets[0];
        assert_eq!(row["minted_today"], "1000", "the figure the cap is checked against, not the stale day counter's zero");
        assert_eq!(row["minted_in_window"], "1000");
        assert_eq!(row["mint_window_secs"], 86_400);
        // The global window (1 000 000 in this fixture) is the tighter of the two caps.
        assert_eq!(row["mint_headroom"], "999000");
        let v = ok(&st, "rand_getBridgeState", json!([])).await;
        assert_eq!(v["assets"], assets, "both reads serve the same rows");
        assert_eq!(
            v["rules_v2"],
            json!({
                "global_mint_cap_per_window": "1000000", "cap_window_secs": 86_400,
                "global_minted_in_window": "1000", "global_mint_headroom": "999000",
            })
        );
        let supply = ok(&st, "rand_getTokenSupply", json!([1])).await;
        assert_eq!(supply["backings"][0]["minted_in_window"], "1000");
        assert_eq!(supply["backings"][0]["mint_headroom"], "999000");
        // A day-counter chain keeps its shape and says there is no window.
        let (_d, st, _gs, _) = bridged_chain();
        let assets = ok(&st, "rand_getAssets", json!([])).await;
        assert_eq!((&assets[0]["minted_in_window"], &assets[0]["mint_window_secs"]), (&Value::Null, &Value::Null));
        assert_eq!(assets[0]["mint_headroom"], (100_000u64 * 100_000_000 - 1_000).to_string());
    }

    /// The bridge's public state, as a relayer and a guardian read it: who signs, who may
    /// emit, what is registered and how many messages have gone out. No balance anywhere —
    /// bridged value is notes.
    #[tokio::test]
    async fn bridge_state_reports_guardians_emitters_and_the_registry() {
        let (_d, st, _gs, _) = bridged_chain();
        let v = ok(&st, "rand_getBridgeState", json!([])).await;
        assert_eq!(v["enabled"], true);
        assert_eq!(v["emitter"], hex::encode([1u8; 32]));
        assert_eq!(v["emitters"]["2"], hex::encode([2u8; 32]));
        assert_eq!(v["guardian_set_index"], 0);
        assert_eq!(v["guardians"].as_array().unwrap().len(), 6);
        // B3: the PQ guardian set, hex, index-aligned with the guardians.
        let pq: Vec<String> = fixtures::pq_keys().iter().map(|k| k.public_key().to_hex()).collect();
        assert_eq!(v["pq_guardians"], json!(pq));
        // B1/B4: the brake and the two governance nonces a signer reads before it signs.
        assert_eq!(v["mint_paused"], false);
        assert_eq!((&v["pause_nonce"], &v["list_nonce"]), (&json!(0), &json!(0)));
        assert_eq!(v["pause_key"], fixtures::key(0x7f).public_key().to_hex());
        assert_eq!(v["registration_fee"], "1000000000", "B4: what a registration owes past the base");
        assert_eq!(v["burn_sequence"], 1);
        // Bridge rules v2 (audit v4): chain 14's shape has the nonce at zero and no rules.
        assert_eq!(v["rotation_nonce"], 0);
        assert_eq!(v["rules_v2"], Value::Null);
        // `next_index` is gone with the bridge's own registry: there is no index left to predict,
        // because a bridged token is listed before it can be deposited.
        assert!(v.get("next_index").is_none(), "no index to predict any more");
        assert!(!serde_json::to_string(&v).unwrap().contains("balance"));

        // The registry alone, which is what a wallet needs to read a note's `asset` word. Its
        // rows are the token registry's backings now — one per coin, in the shape they have
        // always had plus the `locked` a burn is bounded by (spec §12) and the coin's own source
        // `decimals`, which the wallet derives a burn's release unit from (bridge-06/audit O-5).
        // This fixture's one token has one coin, 1 000 deposited and 400 burned.
        let asset = randprotocol_core::bridge::asset_id(2, &fixtures::TOKEN);
        let row = json!({
            "index": 1, "chain": 2, "token": hex::encode(fixtures::TOKEN), "asset_id": asset.to_hex(),
            "decimals": 8, "locked": "600",
            // B1: the registry's per-backing daily cap, and this coin's counter — the 1 000
            // deposited on the fixture's day 0; the burn released custody, not the counter.
            "mint_cap_per_day": (100_000u64 * 100_000_000).to_string(), "minted_today": "1000", "mint_day": 0,
            "minted_in_window": null, "mint_window_secs": null, "mint_headroom": (100_000u64 * 100_000_000 - 1_000).to_string(),
        });
        assert_eq!(ok(&st, "rand_getAssets", json!([])).await, json!([row]));
        assert_eq!(v["assets"], json!([row]));

        // And the id the registry is keyed by is derivable from the two wire fields.
        let id = ok(&st, "rand_bridgeAssetId", json!([2, hex::encode(fixtures::TOKEN)])).await;
        assert_eq!(id, asset.to_hex());
        let bad = call(&st, "rand_bridgeAssetId", json!([2, "aabb"])).await.unwrap_err();
        assert_eq!(bad.code, -32602);
    }

    /// B1's counter as served: `minted_today` is what the cap would count on the head's day, so a
    /// counter left from an earlier day reads zero once the head's block time crosses midnight —
    /// never the stale figure — and `mint_day` names the day the figure is for. The stored counter
    /// itself does not move until the next deposit.
    #[tokio::test]
    async fn minted_today_is_the_heads_day_figure_across_a_day_boundary() {
        let (_d, st, _gs, _) = bridged_chain();
        let row = |v: &Value| (v[0]["minted_today"].clone(), v[0]["mint_day"].clone());
        let assets = ok(&st, "rand_getAssets", json!([])).await;
        assert_eq!(row(&assets), (json!("1000"), json!(0)), "day 0: the 1 000 deposited today");

        // An empty block one day and a second later.
        let mut ledger = st.storage.load_ledger(&StubExecutor).unwrap();
        let parent = st.storage.head_block().unwrap();
        let b3 = crate::storage::fixtures::make_block_at(&parent, &mut ledger, vec![], &key(1), 86_401_000);
        st.storage.commit(std::slice::from_ref(&b3), &ledger, &[], &StubExecutor).unwrap();
        let stored = st.storage.tokens().unwrap().unwrap();
        let b = stored.backing(1, 2, &fixtures::TOKEN).unwrap();
        assert_eq!((b.minted_today, b.mint_day), (1_000, 0), "the stored counter is untouched");

        let assets = ok(&st, "rand_getAssets", json!([])).await;
        assert_eq!(row(&assets), (json!("0"), json!(1)), "day 1: nothing minted yet, not the stale 1 000");
        let state = ok(&st, "rand_getBridgeState", json!([])).await;
        assert_eq!(state["assets"], assets, "both reads serve the same rows");
    }

    /// The governance nonces a signer and the wallet read are the committed ones, the moment the
    /// block lands: a `RegisterBridgedToken` moves `list_nonce`, a `ListBacking` moves it again,
    /// and a `PauseMints` flips the brake and moves `pause_nonce` — each in a block that carries
    /// no attestation and no burn. A stale read here is what built the E2E gate's first
    /// `ListBacking` on nonce 0.
    #[tokio::test]
    async fn bridge_state_serves_the_governance_nonces_as_soon_as_they_commit() {
        let (_d, st, _gs, _) = bridged_chain();
        let nonces = |v: &Value| (v["mint_paused"].clone(), v["pause_nonce"].clone(), v["list_nonce"].clone());
        let v = ok(&st, "rand_getBridgeState", json!([])).await;
        assert_eq!(nonces(&v), (json!(false), json!(0), json!(0)));

        let mut ledger = st.storage.load_ledger(&StubExecutor).unwrap();
        let mut parent = st.storage.head_block().unwrap();
        let mut commit = |tx: randprotocol_core::Transaction, ledger: &mut randprotocol_core::Ledger| {
            let b = make_block(&parent, ledger, vec![tx], &key(1));
            st.storage.commit(std::slice::from_ref(&b), ledger, &[], &StubExecutor).unwrap();
            parent = b.block;
        };

        commit(fixtures::register_bridged_tx(&ledger, 0, 40), &mut ledger);
        let v = ok(&st, "rand_getBridgeState", json!([])).await;
        assert_eq!(nonces(&v), (json!(false), json!(0), json!(1)), "the registration spent list nonce 0");

        let index = ledger.tokens().unwrap().bridged(2, &fixtures::COIN_A).unwrap().index;
        commit(fixtures::list_backing_tx(&ledger, index, 1, 50), &mut ledger);
        let v = ok(&st, "rand_getBridgeState", json!([])).await;
        assert_eq!(nonces(&v), (json!(false), json!(0), json!(2)), "the listing spent list nonce 1");

        commit(fixtures::pause_tx(&ledger, 0), &mut ledger);
        let v = ok(&st, "rand_getBridgeState", json!([])).await;
        assert_eq!(nonces(&v), (json!(true), json!(1), json!(2)), "paused, pause nonce spent");
    }

    /// The outbound message a burn emitted, for guardians to sign, keyed by its sequence.
    #[tokio::test]
    async fn bridge_burn_serves_the_outbound_message() {
        let (_d, st, _gs, _) = bridged_chain();
        let v = ok(&st, "rand_getBridgeBurn", json!([0])).await;
        assert_eq!(v["sequence"], 0);
        assert_eq!(v["height"], 2);
        let body = hex::decode(v["body_hex"].as_str().unwrap()).unwrap();
        assert_eq!(v["digest"], hex::encode(randprotocol_core::bridge::digest(&body)));
        assert_eq!(ok(&st, "rand_getBridgeBurn", json!([1])).await, Value::Null);
    }

    /// v0.6.8, `bridge.fees` over RPC. Without the group: `fees` is null, a burn's
    /// `release_amount` equals its `amount` and `fee` is "0", and a header carries no burn. With
    /// it: `fees` names the group, `rand_getBridgeBurn` serves the release the signed body carries
    /// beside the burned amount and the fee, `tx_json` renders `deposit_amount`, `release_amount`
    /// and each `fee_note` (whose commitment is a leaf), a header carries the burn with its proofs
    /// stripped under its real hash, and the compact blocks attribute every fee leaf to its
    /// transaction.
    #[tokio::test]
    async fn bridge_fees_are_served_on_the_state_the_burn_the_transaction_and_the_headers() {
        // Without the group.
        let (_d, st, _gs, _) = bridged_chain();
        let v = ok(&st, "rand_getBridgeState", json!([])).await;
        assert_eq!(v["fees"], Value::Null);
        let b = ok(&st, "rand_getBridgeBurn", json!([0])).await;
        assert_eq!((&b["amount"], &b["release_amount"], &b["fee"]), (&json!("400"), &json!("400"), &json!("0")));
        let headers = ok(&st, "rand_getBlocks", json!([2, 2])).await;
        assert_eq!(headers[0]["public_notes"], json!([]), "no burn carried without the group");

        // With it.
        let fees = randprotocol_core::bridge::BridgeFees { mint_bps: 10, burn_bps: 10, recipient: fixtures::fee_treasury() };
        let (gs, secrets) = fixtures::bridged_genesis_with_fees(1, None, None, None, Some(fees.clone()));
        let (_d, st) = state_for(&gs);
        let mut ledger = gs.ledger.clone();
        let att = fixtures::attest_tx(&ledger, fixtures::attestation(&secrets, &fixtures::recipient(), 1_000_000, 0), 20);
        let b1 = make_block(&gs.block, &mut ledger, vec![att.clone()], &key(1));
        st.storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let burn = fixtures::burn_tx(&ledger, 1, 500_000, 100, 30);
        let b2 = make_block(&b1, &mut ledger, vec![burn.clone()], &key(1));
        st.storage.commit(std::slice::from_ref(&b2), &ledger, &[], &StubExecutor).unwrap();

        let v = ok(&st, "rand_getBridgeState", json!([])).await;
        assert_eq!(v["fees"], json!({ "mint_bps": 10, "burn_bps": 10, "recipient": fixtures::fee_treasury().to_string() }));
        let b = ok(&st, "rand_getBridgeBurn", json!([0])).await;
        assert_eq!((&b["amount"], &b["release_amount"], &b["fee"]), (&json!("500000"), &json!("499500"), &json!("500")));
        let body = randprotocol_core::bridge::Body::decode(&hex::decode(b["body_hex"].as_str().unwrap()).unwrap()).unwrap();
        let Ok(randprotocol_core::bridge::Payload::Transfer(t)) = randprotocol_core::bridge::Payload::decode(&body.payload) else { panic!() };
        assert_eq!(t.amount_u128(), Some(499_500), "release_amount is what the guardians sign");

        let leaves: Vec<String> =
            st.storage.notes_from(0, 100).unwrap().iter().map(|(_, r)| word8_to_hex(&r.cm)).collect();
        let a = ok(&st, "rand_getTransaction", json!([att.hash().to_hex()])).await["tx"]["action"].clone();
        assert_eq!((&a["amount"], &a["deposit_amount"]), (&json!("1000000"), &json!("999000")));
        assert_eq!(a["fee_note"]["amount"], "1000");
        assert!(leaves.contains(&a["commitment"].as_str().unwrap().to_string()), "the net deposit is a leaf");
        assert!(leaves.contains(&a["fee_note"]["commitment"].as_str().unwrap().to_string()), "and so is the fee note");
        let k = ok(&st, "rand_getTransaction", json!([burn.hash().to_hex()])).await["tx"]["action"].clone();
        assert_eq!((&k["amount"], &k["release_amount"], &k["fee_note"]["amount"]), (&json!("500000"), &json!("499500"), &json!("500")));
        assert!(leaves.contains(&k["fee_note"]["commitment"].as_str().unwrap().to_string()));

        let headers = ok(&st, "rand_getBlocks", json!([2, 2])).await;
        let carried = &headers[0]["public_notes"][0];
        assert_eq!(carried["hash"], burn.hash().to_hex(), "under its real id");
        assert_eq!(carried["proofs_stripped"], true);
        let stripped = Transaction::decode(&hex::decode(carried["raw"].as_str().unwrap()).unwrap()).unwrap();
        let bundle = stripped.bundle.as_ref().unwrap();
        assert!(bundle.proof.is_empty() && bundle.auth_proof.is_empty());
        assert_eq!(stripped.action, burn.action);

        let compact = ok(&st, "rand_getCompactBlocks", json!([1, 2])).await;
        assert_eq!(compact[0]["transactions"][0]["commitments"].as_array().unwrap().len(), 6, "bundle, deposit, fee note");
        assert_eq!(compact[1]["transactions"][0]["commitments"].as_array().unwrap().len(), 5, "bundle, fee note");
        assert_eq!(compact[0]["commitments"], json!([]), "nothing left unattributed");
        assert_eq!(compact[1]["commitments"], json!([]));
    }

    /// A chain whose genesis has no `bridge` section answers every bridge read rather than
    /// erroring: disabled, and empty.
    #[tokio::test]
    async fn the_bridge_reads_degrade_on_an_unbridged_chain() {
        let (_d, st, _gs) = chain();
        assert_eq!(ok(&st, "rand_getBridgeState", json!([])).await, json!({ "enabled": false }));
        assert_eq!(ok(&st, "rand_getAssets", json!([])).await, json!([]));
        assert_eq!(ok(&st, "rand_getBridgeBurn", json!([0])).await, Value::Null);
        // The asset id is arithmetic on its two arguments, so it answers anywhere.
        assert!(ok(&st, "rand_bridgeAssetId", json!([2, hex::encode([7u8; 32])])).await.is_string());
    }

    // ------------------------------------------------------------ the token registry (RPL §6)

    /// [`bridged_chain`]'s bridged token at index 1 (1 000 deposited, 400 burned), then a native
    /// token registered at index 2 with an initial 5 000 to the fixture recipient (height 3) and
    /// 700 more minted at nonce 0 (height 4). Returns the registration and the mint.
    fn token_chain() -> (tempfile::TempDir, RpcState, GenesisState, Transaction, Transaction) {
        let (dir, st, gs, _) = bridged_chain();
        let mut ledger = st.storage.load_ledger(&StubExecutor).unwrap();
        let parent = st.storage.block_by_height(2).unwrap().unwrap();
        let register = fixtures::register_token_tx(&ledger, 5_000, 40);
        let b3 = make_block(&parent, &mut ledger, vec![register.clone()], &key(1));
        st.storage.commit(std::slice::from_ref(&b3), &ledger, &[], &StubExecutor).unwrap();
        let mint = fixtures::token_mint_tx(&ledger, 2, 700, 0, 50);
        let b4 = make_block(&b3, &mut ledger, vec![mint.clone()], &key(1));
        st.storage.commit(std::slice::from_ref(&b4), &ledger, &[], &StubExecutor).unwrap();
        (dir, st, gs, register, mint)
    }

    /// Audit v7, RPC-5 (issue #121): a header page is bounded by what it *answers*, not only by
    /// the block bytes it reads — it ends before the header that would take the reply past the
    /// budget, never before the first one, so a walk always advances.
    #[tokio::test]
    async fn a_header_page_is_bounded_by_the_size_of_its_reply() {
        let (_d, st, _gs, _, _) = token_chain();
        let all = block_headers_page(&st.storage, 1, 4, usize::MAX, usize::MAX).unwrap();
        assert_eq!(all.len(), 4);
        // The reply's own size: the array, the headers, a comma between each two.
        let two = 2 + json_len(&all[0]) + 1 + json_len(&all[1]);
        assert_eq!(two, json_len(&Value::Array(all[..2].to_vec())), "the count is the serialised size");
        let page = block_headers_page(&st.storage, 1, 4, usize::MAX, two).unwrap();
        assert_eq!(page, all[..2].to_vec(), "ends before the header that would cross the budget");
        assert!(json_len(&Value::Array(page)) <= two);
        let page = block_headers_page(&st.storage, 1, 4, usize::MAX, two - 1).unwrap();
        assert_eq!(page, all[..1].to_vec());
        // A budget the first header alone crosses still answers it: the walk advances.
        let one = block_headers_page(&st.storage, 1, 4, usize::MAX, 0).unwrap();
        assert_eq!(one, all[..1].to_vec());
        const { assert!(MAX_HEADER_REPLY_BYTES * 4 <= 64 << 20, "well below the wallet's 64 MiB reply cap") };
    }

    /// Audit v7, RPC-5: a deposit, a registration and a mint are carried with their proofs
    /// stripped, as a burn and an invoke already were — the bundle proof, the auth proof and a
    /// deposit's Dilithium2 co-signatures — under the real transaction id, marked
    /// `proofs_stripped`, every field a note is rebuilt from intact. Carried whole, a deposit was
    /// ~2.9 MB of proofs doubled by hex, and a dozen took a page past the wallet's reply cap.
    #[tokio::test]
    async fn a_header_carries_a_deposit_a_mint_and_a_registration_without_their_proofs() {
        let (_d, st, _gs, register, mint) = token_chain();
        // Production-sized proofs on each carried transaction (the stub's are a few bytes).
        let fatten = |t: &Transaction| {
            let mut t = t.clone();
            let b = t.bundle.as_mut().expect("each carries a fee bundle");
            b.proof = vec![7; 3 << 20];
            b.auth_proof = vec![8; 1 << 20];
            if let Action::BridgeAttest { pq_signatures, .. } = &mut t.action {
                pq_signatures.extend((0..8).map(|i| randprotocol_core::bridge::PqSignature { index: i, signature: vec![9; 2420] }));
            }
            t
        };
        for (h, kind) in [(1u64, "bridge_attest"), (3, "register_token"), (4, "token_mint")] {
            let mut b = st.storage.block_by_height(h).unwrap().unwrap();
            assert_eq!(b.transactions.len(), 1);
            b.transactions = vec![fatten(&b.transactions[0])];
            let fat = b.transactions[0].clone();
            let header = header_json(&b, false, None);
            assert!(json_len(&header) < 64 << 10, "{kind}: a {}-byte header carries the proofs", json_len(&header));
            let carried = header["public_notes"].as_array().unwrap();
            assert_eq!(carried.len(), 1, "{kind}");
            assert_eq!(carried[0]["hash"], fat.hash().to_hex(), "{kind}: under its real id");
            assert_eq!(carried[0]["proofs_stripped"], true, "{kind}");
            let copy = Transaction::decode(&hex::decode(carried[0]["raw"].as_str().unwrap()).unwrap()).unwrap();
            let bundle = copy.bundle.as_ref().unwrap();
            assert!(bundle.proof.is_empty() && bundle.auth_proof.is_empty(), "{kind}");
            assert_eq!(bundle.time, fat.bundle.as_ref().unwrap().time, "{kind}");
            assert_eq!(bundle.envelopes, fat.bundle.as_ref().unwrap().envelopes, "{kind}: the envelopes stay");
            match (&copy.action, &fat.action) {
                (
                    Action::BridgeAttest { attestation, recipient, r, time, asset, envelope, pq_signatures },
                    Action::BridgeAttest { attestation: a, recipient: rc, r: rr, time: t, asset: s, envelope: e, .. },
                ) => {
                    assert!(pq_signatures.is_empty(), "the co-signatures are stripped");
                    assert_eq!((attestation, recipient, r, time, asset, envelope), (a, rc, rr, t, s, e), "the attestation stays whole");
                }
                (copied, original) => assert_eq!(copied, original, "{kind}: the action stays whole"),
            }
        }
        // And through the method, on the committed (stub-proved) chain.
        let headers = ok(&st, "rand_getBlocks", json!([1, 4])).await;
        let hashes: Vec<&Value> = headers.as_array().unwrap().iter().flat_map(|h| h["public_notes"].as_array().unwrap()).map(|e| &e["hash"]).collect();
        assert_eq!(hashes.len(), 3, "the deposit, the registration and the mint; the burn without the group is not carried");
        assert!(hashes.contains(&&json!(register.hash().to_hex())) && hashes.contains(&&json!(mint.hash().to_hex())));
        for h in headers.as_array().unwrap() {
            for e in h["public_notes"].as_array().unwrap() {
                assert_eq!(e["proofs_stripped"], true);
            }
        }
    }

    /// The native token's full row, as `rand_getTokens` and `rand_getToken` serve it.
    fn native_row(st: &RpcState) -> Value {
        let tokens = st.storage.tokens().unwrap().unwrap();
        let id = tokens.get(2).unwrap().id;
        let issuer = fixtures::issuer();
        json!({
            "index": 2,
            "id": id.to_hex(),
            "id_text": randprotocol_core::token_id::encode(&id),
            "name": "Test Coin",
            "symbol": "TST",
            "decimals": 6,
            "authority": {
                "kind": "key",
                "key": issuer.public_key().to_hex(),
                "address": issuer.public_key().address().to_base58(),
            },
            "mint_nonce": 1,
            "total_supply": "5700",
            "registered_at": 3,
        })
    }

    /// The whole registry, paged, in the shape `wallet::resolve_asset` reads: `{ tokens: [...] }`
    /// whose rows carry `index`, `id` and `id_text` — plus every public field of a token, the
    /// bridged token's backings with the amount each coin's contract holds.
    #[tokio::test]
    async fn the_token_listing_serves_every_row_paged() {
        let (_d, st, _gs, _, _) = token_chain();
        let tokens = st.storage.tokens().unwrap().unwrap();
        let v = ok(&st, "rand_getTokens", json!([0, 1000])).await;
        assert_eq!(v["enabled"], true);
        assert_eq!(v["registration_fee"], json!(tokens.registration_fee.to_string()));
        assert_eq!(v["next_index"], 3);
        assert_eq!(v["max_tokens"], Value::Null, "TOK-1: no cap on a chain-14-shaped genesis");
        assert_eq!(v["burn_registration_fee"], false, "TOK-2: the fee goes to the proposer on a chain-14-shaped genesis");
        let rows = v["tokens"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1], native_row(&st));

        let bridged = &rows[0];
        let id1 = tokens.get(1).unwrap().id;
        assert_eq!(bridged["index"], 1);
        assert_eq!(bridged["id"], id1.to_hex());
        assert_eq!(bridged["id_text"], randprotocol_core::token_id::encode(&id1));
        assert_eq!(bridged["total_supply"], "600");
        assert_eq!(
            bridged["authority"],
            json!({ "kind": "bridge", "backings": [
                {
                    "chain": 2, "token": hex::encode(fixtures::TOKEN), "decimals": 8, "locked": "600",
                    "mint_cap_per_day": (100_000u64 * 100_000_000).to_string(), "minted_today": "1000", "mint_day": 0,
            "minted_in_window": null, "mint_window_secs": null, "mint_headroom": (100_000u64 * 100_000_000 - 1_000).to_string(),
                }
            ] })
        );

        // Paging: from an index, at most `limit` rows, ascending.
        let from2 = ok(&st, "rand_getTokens", json!([2, 1000])).await;
        assert_eq!(from2["tokens"], json!([native_row(&st)]));
        let first = ok(&st, "rand_getTokens", json!([0, 1])).await;
        assert_eq!(first["tokens"].as_array().unwrap().len(), 1);
        assert_eq!(first["tokens"][0]["index"], 1);
        assert_eq!(ok(&st, "rand_getTokens", json!([3])).await["tokens"], json!([]));
        // No parameters is the first page; an oversized limit is clamped, not refused.
        assert_eq!(ok(&st, "rand_getTokens", json!([])).await["tokens"].as_array().unwrap().len(), 2);
        assert_eq!(ok(&st, "rand_getTokens", json!([0, 1_000_000])).await["tokens"].as_array().unwrap().len(), 2);
    }

    /// Audit v4 (TOK-1): a genesis cap on the registry is served as `max_tokens`, survives the
    /// store, and the listing pages by range — a page from an index past the last row is empty.
    /// Audit v5 (TOK-2): the burn flag rides the same extension, served as `burn_registration_fee`.
    #[tokio::test]
    async fn the_token_listing_serves_the_genesis_cap() {
        let (mut gs, _) = fixtures::bridged_genesis(1);
        let capped = gs
            .ledger
            .tokens()
            .unwrap()
            .clone()
            .with_max_tokens(3)
            .with_burn_registration_fee(true)
            .with_bound_note_value(true)
            .with_incremental_root(true);
        gs.ledger.set_tokens(Some(capped));
        let (_d, st) = state_for(&gs);
        let v = ok(&st, "rand_getTokens", json!([])).await;
        assert_eq!(v["max_tokens"], 3);
        assert_eq!(v["burn_registration_fee"], true, "TOK-2");
        assert_eq!(v["bound_note_value"], true, "deep scan 2026-09-24: the note-value bound is served beside the other flags");
        assert_eq!(v["incremental_root"], true, "audit v6 TOK-1: the incremental root is served beside them");
        assert!(st.storage.tokens().unwrap().unwrap().burns_registration_fee(), "the flag rides the store");
        assert!(st.storage.tokens().unwrap().unwrap().incremental_root(), "the rows layout rides the store");
        assert_eq!(v["tokens"].as_array().unwrap().len(), 1);
        assert_eq!(ok(&st, "rand_getTokens", json!([2, 10])).await["tokens"], json!([]));
        assert_eq!(st.storage.tokens().unwrap().unwrap().max_tokens(), 3, "the cap rides the store");
    }

    /// One token by index, by 64 hex (any case, `0x` or not) or by its `rpl1…` text form; the
    /// supply alone, with each backing's locked amount, for the bridge audit.
    #[tokio::test]
    async fn one_token_by_index_hex_or_rpl1_and_its_supply() {
        let (_d, st, _gs, _, _) = token_chain();
        let row = native_row(&st);
        let hex_id = row["id"].as_str().unwrap().to_string();
        let text = row["id_text"].as_str().unwrap().to_string();
        for key in [
            json!(2),
            json!("2"),
            json!(hex_id),
            json!(format!("0x{}", hex_id.to_ascii_uppercase())),
            json!(text),
            json!(text.to_ascii_uppercase()),
        ] {
            assert_eq!(ok(&st, "rand_getToken", json!([key.clone()])).await, row, "{key}");
        }
        assert_eq!(ok(&st, "rand_getToken", json!([0])).await, Value::Null, "RAND is not a registered token");
        assert_eq!(ok(&st, "rand_getToken", json!([9])).await, Value::Null);
        assert_eq!(ok(&st, "rand_getToken", json!(["ab".repeat(32)])).await, Value::Null);
        // A mistyped text form is an error, never some other token.
        let mut typo = text.clone();
        typo.replace_range(10..11, if &text[10..11] == "q" { "p" } else { "q" });
        assert_eq!(call(&st, "rand_getToken", json!([typo])).await.unwrap_err().code, -32602);
        assert_eq!(call(&st, "rand_getToken", json!(["rpl1".repeat(1000)])).await.unwrap_err().code, -32602);
        assert_eq!(call(&st, "rand_getToken", json!(["nonsense"])).await.unwrap_err().code, -32602);
        // Non-ASCII input is refused, never a panic on a character boundary.
        assert_eq!(call(&st, "rand_getToken", json!(["rplé"])).await.unwrap_err().code, -32602);
        assert_eq!(call(&st, "rand_getToken", json!(["ééé"])).await.unwrap_err().code, -32602);

        assert_eq!(
            ok(&st, "rand_getTokenSupply", json!([2])).await,
            json!({ "total_supply": "5700", "backings": [] })
        );
        assert_eq!(
            ok(&st, "rand_getTokenSupply", json!([1])).await,
            json!({ "total_supply": "600", "backings": [
                {
                    "chain": 2, "token": hex::encode(fixtures::TOKEN), "decimals": 8, "locked": "600",
                    "mint_cap_per_day": (100_000u64 * 100_000_000).to_string(), "minted_today": "1000", "mint_day": 0,
            "minted_in_window": null, "mint_window_secs": null, "mint_headroom": (100_000u64 * 100_000_000 - 1_000).to_string(),
                }
            ] })
        );
        assert_eq!(ok(&st, "rand_getTokenSupply", json!([9])).await, Value::Null);
    }

    /// A chain without the tokens gate answers every token read: disabled, empty, nothing found.
    #[tokio::test]
    async fn the_token_reads_degrade_on_a_chain_without_the_gate() {
        let (_d, st, _gs) = chain();
        assert_eq!(ok(&st, "rand_getTokens", json!([0, 1000])).await, json!({ "enabled": false, "tokens": [] }));
        assert_eq!(ok(&st, "rand_getToken", json!([1])).await, Value::Null);
        assert_eq!(ok(&st, "rand_getTokenSupply", json!([1])).await, Value::Null);
    }

    /// The wallet's own parser (`wallet::resolve_asset`) over this node's listing, through a real
    /// HTTP round trip: an `rpl1…` id, 64 hex, `0x` hex upper case, and a miss.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_wallet_resolves_a_token_id_through_the_node_listing() {
        let (_d, st, _gs, _, _) = token_chain();
        let row = native_row(&st);
        let bridged = ok(&st, "rand_getToken", json!([1])).await;
        let (addr, task) = serve("127.0.0.1:0".parse().unwrap(), st).await.unwrap();
        let rpc = randprotocol_client::RpcClient::new(format!("http://{addr}"));
        use randprotocol_client::wallet::resolve_asset;
        let text = row["id_text"].as_str().unwrap();
        let hex_id = row["id"].as_str().unwrap();
        assert_eq!(resolve_asset(&rpc, text).await.unwrap(), 2);
        assert_eq!(resolve_asset(&rpc, hex_id).await.unwrap(), 2);
        assert_eq!(resolve_asset(&rpc, &format!("0x{}", hex_id.to_ascii_uppercase())).await.unwrap(), 2);
        assert_eq!(resolve_asset(&rpc, bridged["id_text"].as_str().unwrap()).await.unwrap(), 1);
        let miss = randprotocol_core::token_id::encode(&Hash([9; 32]));
        assert!(resolve_asset(&rpc, &miss).await.is_err());
        task.abort();
    }

    /// The three kinds the wallet's public-note rebuild scans for (`PUBLIC_NOTE_KINDS` in
    /// `randprotocol-client`'s `wallet.rs`) — renaming one silently stops every wallet finding
    /// its deposits and mints — and every public word of each minted note: recipient, amount,
    /// asset, `time` and `r`.
    #[tokio::test]
    async fn the_public_note_kinds_render_every_word_of_their_note() {
        let (_d, st, _gs, register, mint) = token_chain();
        let tokens = st.storage.tokens().unwrap();
        let (secrets_gs, secrets) = fixtures::bridged_genesis(1);
        let att = fixtures::attest_tx(&secrets_gs.ledger, fixtures::attestation(&secrets, &fixtures::recipient(), 10, 0), 60);
        assert_eq!(tx_json(&att, tokens.as_ref(), &StubExecutor)["action"]["kind"], "bridge_attest");

        let m = tx_json(&mint, tokens.as_ref(), &StubExecutor)["action"].clone();
        let Action::TokenMint { r, time, .. } = &mint.action else { unreachable!() };
        assert_eq!(m["kind"], "token_mint");
        assert_eq!(
            (&m["asset"], &m["amount"], &m["recipient"], &m["time"], &m["r"]),
            (&json!(2), &json!("700"), &json!(fixtures::recipient().to_string()), &json!(time), &json!(word8_to_hex(r)))
        );

        let g = tx_json(&register, tokens.as_ref(), &StubExecutor)["action"].clone();
        let Action::RegisterToken { initial: Some(init), .. } = &register.action else { unreachable!() };
        assert_eq!(g["kind"], "register_token");
        assert_eq!(g["index"], 2);
        assert_eq!(g["initial_amount"], "5000");
        assert_eq!(
            (&g["initial"]["recipient"], &g["initial"]["time"], &g["initial"]["r"], &g["initial"]["amount"]),
            (
                &json!(fixtures::recipient().to_string()),
                &json!(init.time),
                &json!(word8_to_hex(&init.r)),
                &json!("5000")
            )
        );
        // A registration without an initial mint renders `initial: null`, not a note.
        let mut bare = register.clone();
        if let Action::RegisterToken { initial, .. } = &mut bare.action {
            *initial = None;
        }
        assert_eq!(tx_json(&bare, tokens.as_ref(), &StubExecutor)["action"]["initial"], Value::Null);
    }

    // ---------------------------------- RPL-2: program state and the invoke

    /// The RPL-2 fixture chain two blocks in, behind an RPC state: block 1 deploys the program
    /// and registers tokens 1 (plain) and 2 (the program's own); block 2 holds one invoke —
    /// 1 000 RAND units and 500 of token 1 deposited, cell 1 created, two RAND notes paid out
    /// and 40 of token 2 minted — and a plain transfer behind it. Returns the invoke and its
    /// transition.
    fn rpl2_state() -> (tempfile::TempDir, RpcState, Transaction, randprotocol_core::ledger::program_state::Transition) {
        use fixtures::{rpl2_cell, rpl2_invoke_tx, rpl2_payout, RPL2_FEE};
        use randprotocol_core::ledger::program_state::{Inflow, Transition};
        let gs = fixtures::rpl2_genesis(7);
        let (dir, st) = state_for(&gs);
        let mut ledger = gs.ledger.clone();
        let b1 = make_block(&gs.block, &mut ledger, fixtures::rpl2_setup_txs(&gs.ledger), &key(1));
        st.storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let transition = Transition {
            reads: vec![rpl2_cell(1, 0)],
            writes: vec![rpl2_cell(1, 5)],
            inflow: Inflow::Deposit,
            pays: vec![rpl2_payout(0, 300, 1), rpl2_payout(0, 200, 2)],
            mints: vec![rpl2_payout(2, 40, 3)],
        };
        let invoke = rpl2_invoke_tx(&ledger, 10, RPL2_FEE, (1_000, 1, 500), transition.clone());
        let transfer = fixtures::v3_tx(&ledger, 20, bundle_fee(), Action::None);
        let mut probe = ledger.clone();
        let mut b2 = make_block(&b1, &mut ledger, vec![invoke.clone(), transfer], &key(1));
        b2.receipts = probe.apply_block(&b2.block, &StubExecutor).unwrap();
        st.storage.commit(std::slice::from_ref(&b2), &ledger, &[], &StubExecutor).unwrap();
        (dir, st, invoke, transition)
    }

    /// Issue #168: `rand_getBlockContext` serves a closed block's facts and the exact words the
    /// ledger splices into a version-2 context for it — the same words, read off the ledger —
    /// defaults to the newest closed block, names a height outside the window, and answers
    /// `{"enabled": false}` on a chain without the window.
    #[tokio::test]
    async fn get_block_context_serves_the_words_the_ledger_builds() {
        use fixtures::{ref_block_genesis_file, ref_block_next, REF_T0_MS, REF_WINDOW};
        let gs = ref_block_genesis_file(7).build(&StubExecutor).unwrap();
        let (_dir, st) = state_for(&gs);
        assert_eq!(st.limits.program_state.as_ref().unwrap().reference_block_window, REF_WINDOW);
        assert_eq!(ok(&st, "rand_getLimits", json!([])).await["program_state"]["reference_block_window"], json!(REF_WINDOW));
        let e = call(&st, "rand_getBlockContext", json!([])).await.unwrap_err();
        assert!(e.message.contains("no block has closed"), "{}", e.message);
        let mut ledger = gs.ledger.clone();
        let mut parent = fixtures::ref_block_genesis_parent(&gs);
        for _ in 0..3 {
            parent = ref_block_next(&st.storage, &parent, &mut ledger, vec![]);
        }
        let secs = (REF_T0_MS + 2 * 4_000) / 1000;
        let (facts, words) = ledger.block_context(2).unwrap();
        assert_eq!(facts.timestamp_secs(), secs);
        assert_eq!(
            ok(&st, "rand_getBlockContext", json!([2])).await,
            json!({
                "enabled": true,
                "height": 2,
                "timestamp": secs,
                "timestamp_ms": REF_T0_MS + 8_000,
                "chain_id": 7,
                "basefee": "100",
                "has_randomness": false,
                "randomness": "00".repeat(32),
                "window": REF_WINDOW,
                "oldest": 1,
                "newest": 3,
                "context_version": 2,
                "offset": 11,
                "words": words.to_vec(),
            })
        );
        assert_eq!(words[..8], [2, 0, secs as u32, (secs >> 32) as u32, 7, 0, 100, 0]);
        // No height, or null: the newest closed block.
        for params in [json!([]), json!([null])] {
            assert_eq!(ok(&st, "rand_getBlockContext", params).await["height"], json!(3));
        }
        // Outside the window, by name; a non-number is a parameter error too.
        for (h, needle) in [(json!(4), "not closed yet"), (json!(0), "too old"), (json!("x"), "height")] {
            let e = call(&st, "rand_getBlockContext", json!([h])).await.unwrap_err();
            assert_eq!(e.code, -32602, "{h}");
            assert!(e.message.contains(needle), "{h}: {}", e.message);
        }
        assert!(PUBLIC_METHODS.contains(&"rand_getBlockContext"));

        // A chain without the window: off, and `rand_getLimits` has no such key.
        let (_dir, plain, _, _) = rpl2_state();
        assert_eq!(ok(&plain, "rand_getBlockContext", json!([])).await, json!({ "enabled": false }));
        assert_eq!(ok(&plain, "rand_getBlockContext", json!([1])).await, json!({ "enabled": false }));
        assert!(ok(&plain, "rand_getLimits", json!([])).await["program_state"].get("reference_block_window").is_none());
    }

    /// The randomness beacon over RPC: `rand_getBeacon` serves the value and every validator's
    /// commitment as of the committed head (or one validator's), `rand_getBlockContext` carries
    /// the block's value in its randomness words, a reveal and a commit render by name, and a
    /// chain without the section answers `{"enabled": false}` with no new key in its limits.
    #[tokio::test]
    async fn get_beacon_serves_the_state_and_the_block_context_carries_the_value() {
        use fixtures::{beacon_genesis_file, beacon_next, beacon_seeds, BEACON_DELAY};
        let gs = beacon_genesis_file(7).build(&StubExecutor).unwrap();
        let (_dir, st) = state_for(&gs);
        let seeds = beacon_seeds(7);
        let me = key(1).address().to_base58();
        let genesis = gs.ledger.beacon().unwrap().clone();
        assert_eq!(ok(&st, "rand_getLimits", json!([])).await["program_state"]["beacon_commit_delay_blocks"], json!(BEACON_DELAY));
        let row = |commitment: [u8; 32]| {
            json!({ "validator": me, "commitment": hex::encode(commitment), "nonce": 0, "pending": null, "due": hex::encode(commitment) })
        };
        assert_eq!(
            ok(&st, "rand_getBeacon", json!([])).await,
            json!({ "enabled": true, "height": 0, "value": hex::encode(genesis.value), "commit_delay_blocks": BEACON_DELAY, "validators": [row(seeds.commitment())] })
        );
        let mut ledger = gs.ledger.clone();
        let b1 = beacon_next(&st.storage, &fixtures::ref_block_genesis_parent(&gs), &mut ledger, &seeds, vec![]);
        let value = ledger.beacon().unwrap().value;
        let (reveal, _) = seeds.reveal_for(&seeds.commitment()).unwrap();
        let out = ok(&st, "rand_getBeacon", json!([me])).await;
        assert_eq!(out, json!({ "enabled": true, "height": 1, "value": hex::encode(value), "commit_delay_blocks": BEACON_DELAY, "validators": [row(reveal)] }));
        assert_ne!(value, genesis.value);
        // The reference block's context: the flag, and the same 32 bytes.
        let ctx = ok(&st, "rand_getBlockContext", json!([1])).await;
        assert_eq!((&ctx["has_randomness"], &ctx["randomness"]), (&json!(true), &json!(hex::encode(value))));
        assert_eq!(ctx["words"][8], json!(1));
        // The block's first transaction renders as a reveal.
        let tx = tx_json(&b1.block.transactions[0], None, &StubExecutor);
        assert_eq!((&tx["action"]["kind"], &tx["action"]["reveal"]), (&json!("beacon_reveal"), &json!(hex::encode(reveal))));
        // A validator with no entry: an empty list. A string that is no address: a parameter error.
        let stranger = key(9).address().to_base58();
        assert_eq!(ok(&st, "rand_getBeacon", json!([stranger])).await["validators"], json!([]));
        for bad in [json!(["not an address !"]), json!([7])] {
            assert_eq!(call(&st, "rand_getBeacon", bad).await.unwrap_err().code, -32602);
        }
        assert!(PUBLIC_METHODS.contains(&"rand_getBeacon"));

        // A chain without the section: off, no key in the limits, no randomness in the context.
        let (_dir, plain, _, _) = rpl2_state();
        assert_eq!(ok(&plain, "rand_getBeacon", json!([])).await, json!({ "enabled": false }));
        assert_eq!(ok(&plain, "rand_getBeacon", json!([me])).await, json!({ "enabled": false }));
        assert!(ok(&plain, "rand_getLimits", json!([])).await["program_state"].get("beacon_commit_delay_blocks").is_none());
    }

    /// An invoke's payout and mint notes are public (recipient, amount, asset, blinding, the
    /// bundle's time), so a header carries the invoke in `public_notes` like a deposit or a mint:
    /// a v0.6.8 wallet reads that page and fetches no block, and without the invoke there it found
    /// a payout only through the envelope the invoker sealed, which nothing checks. Carried with
    /// every proof stripped (bundle, auth, call) under its real id, the transition intact.
    #[tokio::test]
    async fn a_header_carries_an_invoke_with_its_proofs_stripped() {
        let (_d, st, invoke, transition) = rpl2_state();
        let headers = ok(&st, "rand_getBlocks", json!([2, 2])).await;
        let carried = headers[0]["public_notes"].as_array().unwrap();
        assert_eq!(carried.len(), 1, "the invoke, not the plain transfer beside it: {carried:?}");
        assert_eq!(carried[0]["hash"], invoke.hash().to_hex(), "under its real id");
        assert_eq!(carried[0]["proofs_stripped"], true);
        let stripped = Transaction::decode(&hex::decode(carried[0]["raw"].as_str().unwrap()).unwrap()).unwrap();
        let bundle = stripped.bundle.as_ref().unwrap();
        assert!(bundle.proof.is_empty() && bundle.auth_proof.is_empty());
        assert_eq!(bundle.time, invoke.bundle.as_ref().unwrap().time, "the payouts' time");
        let Action::Invoke { proof, transition: t, .. } = &stripped.action else { panic!("{:?}", stripped.action) };
        assert!(proof.is_empty(), "the call proof is stripped too");
        assert_eq!(t, &transition);
    }

    /// A multisig pay's notes are public as an invoke's are (every word in the action, stamped
    /// with its `time`), so a header carries the pay in `public_notes`: the wallet's header-page
    /// scan reads only carried transactions. It carries no proof, so the carried copy is the
    /// transaction itself and its raw decodes back to it.
    #[tokio::test]
    async fn a_header_carries_a_multisig_pay_in_public_notes() {
        let gs = fixtures::multisig_genesis(7);
        let (_d, st) = state_for(&gs);
        let mut ledger = gs.ledger.clone();
        let id = fixtures::multisig_id(7);
        let pay = fixtures::multisig_pay_tx(&ledger, id, 0, vec![fixtures::rpl2_payout(0, randprotocol_core::UNITS_PER_RAND, 1)], &[0, 1]);
        let b1 = make_block(&gs.block, &mut ledger, vec![pay.clone()], &key(1));
        st.storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let headers = ok(&st, "rand_getBlocks", json!([1, 1])).await;
        let carried = headers[0]["public_notes"].as_array().unwrap();
        assert_eq!(carried.len(), 1, "{carried:?}");
        assert_eq!(carried[0]["hash"], pay.hash().to_hex(), "under its real id");
        let raw = Transaction::decode(&hex::decode(carried[0]["raw"].as_str().unwrap()).unwrap()).unwrap();
        assert_eq!(raw, pay, "nothing to strip: the carried copy is the transaction");
        assert_eq!(raw.hash(), pay.hash());
    }

    /// `tx_json` renders an invoke as a call plus the transition it declared: cells as 64-hex
    /// pairs, the inflow by name, and each payout with every word of its note — the recipient,
    /// the amount as a decimal string, the *bundle's* `time`, the blinding and the leaf the
    /// chain appended — under the field names a `token_mint` uses.
    #[tokio::test]
    async fn tx_json_renders_an_invoke_with_its_transition_and_payout_notes() {
        use randprotocol_core::ledger::program_state::payout_commitment;
        let (_d, st, invoke, transition) = rpl2_state();
        let (program, _) = fixtures::rpl2_program();
        let time = invoke.bundle.as_ref().unwrap().time;
        assert_eq!(time, 1, "the bundle's time, stamped at the height it was built on");
        let Action::Invoke { proof, .. } = &invoke.action else { unreachable!() };
        let key = |k: u32| word8_to_hex(&[k, 0, 0, 0, 0, 0, 0, 0]);
        let payout = |p: &randprotocol_core::ledger::program_state::Payout| {
            json!({
                "asset": p.asset,
                "amount": p.amount.to_string(),
                "recipient": p.recipient.to_string(),
                "time": 1,
                "r": word8_to_hex(&p.r),
                "cm": word8_to_hex(&payout_commitment(p, time, &StubExecutor)),
            })
        };
        let want = json!({
            "kind": "invoke",
            "program": program.to_hex(),
            "proof_len": proof.len(),
            "input_envelope_len": null,
            "transition": {
                "reads": [{ "key": key(1), "value": "00".repeat(32) }],
                "writes": [{ "key": key(1), "value": key(5) }],
                "inflow": "deposit",
                "pays": [payout(&transition.pays[0]), payout(&transition.pays[1])],
                "mints": [payout(&transition.mints[0])],
            },
        });
        let rendered = tx_json(&invoke, None, &StubExecutor);
        assert_eq!(rendered["action"], want);
        // A cell key is its eight words little-endian, like every `Word8` on this RPC.
        assert_eq!(key(1), format!("01{}", "00".repeat(31)));
        assert_eq!(rendered["action"]["transition"]["pays"][0]["amount"], "300");
        // What came in is the bundle's, rendered with the bundle.
        assert_eq!(rendered["bundle"]["burn_r"], "1000");
        assert_eq!((rendered["bundle"]["burn_asset"].clone(), rendered["bundle"]["burn_a"].clone()), (json!(1), json!("500")));
        // Served the same through the RPC, and the rendered leaves are the appended ones.
        let served = ok(&st, "rand_getTransaction", json!([invoke.hash().to_hex()])).await;
        assert_eq!(served["tx"]["action"], want);
        assert_eq!(served["height"], 2);
        let rows = st.storage.notes_in_heights(2, 2, usize::MAX).unwrap();
        let cms: Vec<String> = rows[4..7].iter().map(|(_, r)| word8_to_hex(&r.cm)).collect();
        assert_eq!(json!(cms), json!([want["transition"]["pays"][0]["cm"], want["transition"]["pays"][1]["cm"], want["transition"]["mints"][0]["cm"]]));
        // The other inflow words, and an envelope's length.
        let mut other = invoke.clone();
        if let Action::Invoke { transition, input_envelope, .. } = &mut other.action {
            transition.inflow = randprotocol_core::ledger::program_state::Inflow::Burn;
            *input_envelope = Some(randprotocol_core::types::CallEnvelope { kem_ct: vec![1; 4], to_sender: vec![2; 4], to_auditor: vec![], body: vec![3; 8] });
        }
        let j = tx_json(&other, None, &StubExecutor);
        assert_eq!(j["action"]["transition"]["inflow"], "burn");
        assert_eq!(j["action"]["input_envelope_len"], 16);
        if let Action::Invoke { transition, .. } = &mut other.action {
            *transition = fixtures::rpl2_transition();
        }
        let j = tx_json(&other, None, &StubExecutor);
        assert_eq!(j["action"]["transition"], json!({ "reads": [], "writes": [], "inflow": "none", "pays": [], "mints": [] }));
    }

    /// The three program-state reads, the limits, the fee estimate and the supply audit on a
    /// chain with the section — and what a chain without it answers.
    #[tokio::test]
    async fn program_state_is_served_priced_and_audited() {
        let (_d, st, _invoke, _t) = rpl2_state();
        let (program, _) = fixtures::rpl2_program();
        let pid = program.to_hex();
        let key = |k: u32| word8_to_hex(&[k, 0, 0, 0, 0, 0, 0, 0]);
        let zeros = "00".repeat(32);

        // One cell: present, absent (zeros), and a program nobody deployed (zeros too).
        assert_eq!(ok(&st, "rand_getProgramCell", json!([pid, key(1)])).await, json!({ "key": key(1), "value": key(5) }));
        assert_eq!(ok(&st, "rand_getProgramCell", json!([pid, format!("0x{}", key(1))])).await["value"], key(5), "0x is accepted");
        assert_eq!(ok(&st, "rand_getProgramCell", json!([pid, key(2)])).await, json!({ "key": key(2), "value": zeros }));
        assert_eq!(ok(&st, "rand_getProgramCell", json!(["ab".repeat(32), key(1)])).await["value"], zeros);
        for bad in [json!([pid]), json!([pid, "01"]), json!([pid, 1]), json!(["zz", key(1)])] {
            assert_eq!(call(&st, "rand_getProgramCell", bad.clone()).await.unwrap_err().code, -32602, "{bad}");
        }

        // The vault, ascending by asset; an empty one is `[]`.
        assert_eq!(
            ok(&st, "rand_getProgramVault", json!([pid])).await,
            json!([{ "asset": 0, "amount": "500" }, { "asset": 1, "amount": "500" }])
        );
        assert_eq!(ok(&st, "rand_getProgramVault", json!(["ab".repeat(32)])).await, json!([]));

        // Cells page in key order. Three more cells, written straight into the stored blob's
        // ledger twin through another block.
        let mut ledger = crate::node::reload_ledger(&st.storage, &fixtures::rpl2_genesis(7), &StubExecutor).unwrap();
        let parent = st.storage.committed_block(2).unwrap().unwrap();
        let more = randprotocol_core::ledger::program_state::Transition {
            writes: vec![fixtures::rpl2_cell(3, 7), fixtures::rpl2_cell(4, 8), fixtures::rpl2_cell(9, 9)],
            ..fixtures::rpl2_transition()
        };
        let tx = fixtures::rpl2_invoke_tx(&ledger, 30, fixtures::RPL2_FEE, (0, 0, 0), more);
        let b3 = make_block(&parent, &mut ledger, vec![tx], &fixtures::key(1));
        st.storage.commit(std::slice::from_ref(&b3), &ledger, &[], &StubExecutor).unwrap();
        let cell = |k: u32, v: u32| json!({ "key": key(k), "value": key(v) });
        assert_eq!(
            ok(&st, "rand_getProgramCells", json!([pid])).await,
            json!({ "cells": [cell(1, 5), cell(3, 7), cell(4, 8), cell(9, 9)], "next": null })
        );
        assert_eq!(ok(&st, "rand_getProgramCells", json!([pid, null])).await["cells"].as_array().unwrap().len(), 4);
        let page = ok(&st, "rand_getProgramCells", json!([pid, { "limit": 2 }])).await;
        assert_eq!(page, json!({ "cells": [cell(1, 5), cell(3, 7)], "next": key(3) }));
        let page = ok(&st, "rand_getProgramCells", json!([pid, { "after": page["next"], "limit": 2 }])).await;
        assert_eq!(page, json!({ "cells": [cell(4, 8), cell(9, 9)], "next": null }), "a full last page still ends the walk");
        assert_eq!(ok(&st, "rand_getProgramCells", json!([pid, { "after": key(9) }])).await, json!({ "cells": [], "next": null }));
        assert_eq!(ok(&st, "rand_getProgramCells", json!([pid, { "limit": 0 }])).await["cells"].as_array().unwrap().len(), 1, "at least one");
        let clamped = ok(&st, "rand_getProgramCells", json!([pid, { "limit": 1_000_000 }])).await;
        assert_eq!(clamped["cells"].as_array().unwrap().len(), 4, "an oversized limit is clamped to the page cap, not refused");
        assert_eq!(ok(&st, "rand_getProgramCells", json!(["ab".repeat(32)])).await, json!({ "cells": [], "next": null }));
        for bad in [json!([pid, 5]), json!([pid, { "after": "01" }]), json!([pid, { "limit": "many" }])] {
            assert_eq!(call(&st, "rand_getProgramCells", bad.clone()).await.unwrap_err().code, -32602, "{bad}");
        }

        // The limits carry the section; an invoke is priced as a call plus the cell fee.
        let limits = ok(&st, "rand_getLimits", json!([])).await;
        assert_eq!(
            limits["program_state"],
            json!({ "cell_fee": fixtures::CELL_FEE.to_string(), "max_reads": 8, "max_writes": 8, "max_payouts": 4 })
        );
        let spec = |kind: &str, extra: Value| {
            let mut s = json!({ "kind": kind, "tier": 12, "bytes": 1_300_000, "gas": 3_000 });
            for (k, v) in extra.as_object().unwrap() {
                s[k] = v.clone();
            }
            json!([s])
        };
        let fee = |v: Value| v.as_str().unwrap().parse::<u64>().unwrap();
        let as_call = fee(ok(&st, "rand_estimateFee", spec("call", json!({}))).await);
        assert_eq!(fee(ok(&st, "rand_estimateFee", spec("invoke", json!({}))).await), as_call, "no cell created");
        assert_eq!(
            fee(ok(&st, "rand_estimateFee", spec("invoke", json!({ "created_cells": 3 }))).await),
            as_call + 3 * fixtures::CELL_FEE
        );
        for bad in [json!({ "created_cells": 9 }), json!({ "created_cells": "two" }), json!({ "created_cells": -1 })] {
            assert_eq!(call(&st, "rand_estimateFee", spec("invoke", bad.clone())).await.unwrap_err().code, -32602, "{bad}");
        }
        assert_eq!(call(&st, "rand_estimateFee", json!([{ "kind": "invoke" }])).await.unwrap_err().code, -32602, "a tier, like a call");

        // The supply audit: RAND paid out of vaults is in the pool, what they hold is its own term.
        let supply = ok(&st, "rand_getSupply", json!([])).await;
        assert_eq!((supply["program_rand_out"].clone(), supply["program_rand_held"].clone()), (json!("500"), json!("500")));
        assert_eq!(supply["invariant_holds"], true, "{supply}");
        assert_eq!(supply["total_supply"], ledger.audit().total_supply().to_string());

        // A chain without the section: `enabled: false`, null limits, zero counters, no estimate.
        let (_p, plain) = state_for(&fixtures::genesis_with(1, vec![]));
        for (method, params) in [
            ("rand_getProgramCell", json!([pid, key(1)])),
            ("rand_getProgramCells", json!([pid])),
            ("rand_getProgramVault", json!([pid])),
        ] {
            assert_eq!(ok(&plain, method, params).await, json!({ "enabled": false }), "{method}");
        }
        assert_eq!(ok(&plain, "rand_getLimits", json!([])).await["program_state"], Value::Null);
        let supply = ok(&plain, "rand_getSupply", json!([])).await;
        assert_eq!((supply["program_rand_out"].clone(), supply["program_rand_held"].clone()), (json!("0"), json!("0")));
        let e = call(&plain, "rand_estimateFee", json!([{ "kind": "invoke", "tier": 12 }])).await.unwrap_err();
        assert_eq!(e.code, -32602);
        assert!(e.message.contains("program_state"), "{}", e.message);
        // All three are on the public listener.
        for method in ["rand_getProgramCell", "rand_getProgramCells", "rand_getProgramVault"] {
            assert!(PUBLIC_METHODS.contains(&method), "{method}");
        }
    }

    // ---- RPL-3: perps ----

    /// A perps chain (the storage fixtures' section) four blocks in: block 1 a deposit by key
    /// 50 and validator 1's oracle price, block 2 a withdrawal request, block 3 empty, block 4 a
    /// state proof of `0..=3` paying the request in part. Returns the state, the ledger after
    /// block 3 and after block 4, and the five transactions in order.
    fn perps_state(
    ) -> (tempfile::TempDir, RpcState, randprotocol_core::Ledger, randprotocol_core::Ledger, Vec<Transaction>) {
        use fixtures::{make_perps_block, perp_deposit_tx, perp_oracle_tx, perp_state_proof_tx, perp_withdraw_tx};
        use randprotocol_core::ledger::perps::PerpPayout;
        let gs = fixtures::perps_genesis(7);
        let (dir, st) = state_for(&gs);
        let trader = key(50);
        let mut ledger = gs.ledger.clone();
        let deposit = perp_deposit_tx(&ledger, &trader, 300, 5_000_000);
        let oracle = perp_oracle_tx(7, &key(1), 1_000_000, 1);
        let b1 = make_perps_block(&gs.block, &mut ledger, vec![deposit.clone(), oracle.clone()], &key(1));
        // The engine pays a request in full or not at all (I4): the proof below pays all of it.
        let withdraw = perp_withdraw_tx(7, &trader, 1, 1_500_000, 1);
        let request = randprotocol_core::notes::word8_from_bytes(withdraw.hash().as_bytes()).unwrap();
        let b2 = make_perps_block(&b1, &mut ledger, vec![withdraw.clone()], &key(1));
        let b3 = make_perps_block(&b2, &mut ledger, vec![], &key(1));
        st.storage.commit(&[b1, b2, b3.clone()], &ledger, &[], &StubExecutor).unwrap();
        let at3 = ledger.clone();
        let proof = perp_state_proof_tx(&ledger, 3, [77; 8], vec![PerpPayout { request, amount: 1_500_000 }], 10);
        (dir, st, at3, ledger, vec![deposit, oracle, withdraw, proof])
    }

    /// Commit `perps_state`'s block 4 (the state proof) on top of `at3`.
    fn commit_perps_proof(
        st: &RpcState,
        at3: &randprotocol_core::Ledger,
        proof: &Transaction,
    ) -> randprotocol_core::Ledger {
        let mut ledger = at3.clone();
        let b3 = st.storage.committed_block(3).unwrap().unwrap();
        let b4 = fixtures::make_perps_block(&b3, &mut ledger, vec![proof.clone()], &key(1));
        st.storage.commit(std::slice::from_ref(&b4), &ledger, &[], &StubExecutor).unwrap();
        ledger
    }

    /// `rand_getPerps` on a chain without the section is `{"enabled": false}` and nothing else;
    /// the account reads answer in their own shapes (no account: `null`, an empty last page);
    /// there is no input row to serve; `rand_getLimits.perps` is null
    /// and the supply's perps terms are zero. All four methods are on the public listener.
    #[tokio::test]
    async fn the_perp_methods_on_a_chain_without_the_section() {
        let (_p, plain) = state_for(&fixtures::genesis_with(1, vec![]));
        assert_eq!(ok(&plain, "rand_getPerps", json!([])).await, json!({ "enabled": false }));
        assert_eq!(ok(&plain, "rand_getPerpAccount", json!(["ab".repeat(32)])).await, Value::Null);
        assert_eq!(ok(&plain, "rand_getPerpAccounts", json!([])).await, json!({ "accounts": [], "next": null }));
        assert_eq!(ok(&plain, "rand_getPerpInputs", json!([0])).await, Value::Null);
        assert_eq!(ok(&plain, "rand_getLimits", json!([])).await["perps"], Value::Null);
        let supply = ok(&plain, "rand_getSupply", json!([])).await;
        assert_eq!((supply["perps_rand_out"].clone(), supply["perps_rand_held"].clone()), (json!("0"), json!("0")));
        for method in ["rand_getPerps", "rand_getPerpAccount", "rand_getPerpAccounts", "rand_getPerpInputs"] {
            assert!(PUBLIC_METHODS.contains(&method), "{method}");
        }
    }

    /// `rand_getPerps` on a perps chain: the genesis section's fields under the names the prover
    /// and the web page parse (hex64 roots and commitment, the markets as the genesis lists
    /// them), the proved root and height, the head, the heights a next proof must cover, each
    /// market's median as a decimal string, and the two counts. Then the inputs a prover reads
    /// per height — the words and their digest, the ledger's `D_h` — and `null` once a proof has
    /// covered the height.
    #[tokio::test]
    async fn rand_get_perps_and_inputs_on_a_perps_chain() {
        use randprotocol_core::ledger::perps::{domain, perp_digest};
        let (_d, st, at3, _, txs) = perps_state();
        let cfg = fixtures::perps_config();
        let v = ok(&st, "rand_getPerps", json!([])).await;
        assert_eq!(
            v,
            json!({
                "enabled": true,
                "collateral_asset": 0,
                "max_tier": 16,
                "max_window_blocks": 8,
                "sparse_windows": false,
                "max_window_heights": 0,
                "engine_program_log_height": 0,
                "max_pending_digests": 0,
                "state_proof_keys": [],
                "max_block_inputs": 8,
                "min_deposit": "1000",
                "engine_hc": word8_to_hex(&cfg.engine_hc),
                "genesis_root": word8_to_hex(&cfg.genesis_root),
                "markets": [{
                    "id": 0, "symbol": "BTC-PERP", "lot": 1_000_000, "tick": 1_000, "max_leverage": 10,
                    "maintenance_bps": 500, "taker_fee_bps": 5, "maker_fee_bps": 2,
                }],
                "proved_root": word8_to_hex(&cfg.genesis_root),
                "proved_height": 0,
                "head_height": 3,
                "pending_heights": [1, 2, 3],
                "pending_heights_more": false,
                "medians": [{ "market": 0, "price": "1000000" }],
                "accounts": 1,
                "pending_withdrawals": 1,
                "bound_payouts": false,
                "initial_collateral": "0",
                "collateral_in": "5000000",
                "collateral_out": "0",
                "collateral_held": "5000000",
            })
        );
        assert_eq!(v["engine_hc"].as_str().unwrap().len(), 64);

        for h in 1..=3u64 {
            let inputs = ok(&st, "rand_getPerpInputs", json!([h])).await;
            let words: Vec<u32> = serde_json::from_value(inputs["words"].clone()).unwrap();
            assert_eq!(Some(&words), st.storage.perp_inputs(h).unwrap().as_ref(), "height {h}");
            assert_eq!(inputs["height"], h);
            assert_eq!(
                inputs["digest"],
                word8_to_hex(&at3.perps().unwrap().digest(h).unwrap()),
                "height {h}: the ledger's D_h"
            );
            assert_eq!(inputs["digest"], word8_to_hex(&perp_digest(&StubExecutor, domain::BLOCK, &words)));
        }
        assert_eq!(ok(&st, "rand_getPerpInputs", json!([4])).await, Value::Null, "above the head");
        for bad in [json!([]), json!(["one"]), json!([-1])] {
            assert_eq!(call(&st, "rand_getPerpInputs", bad.clone()).await.unwrap_err().code, -32602, "{bad}");
        }

        // The proof lands: the window moves, the request is paid, the covered rows are gone.
        let after = commit_perps_proof(&st, &at3, &txs[3]);
        let v = ok(&st, "rand_getPerps", json!([])).await;
        assert_eq!((v["proved_root"].clone(), v["proved_height"].clone()), (json!(word8_to_hex(&[77; 8])), json!(3)));
        assert_eq!((v["head_height"].clone(), v["pending_heights"].clone()), (json!(4), json!([4])));
        assert_eq!(v["pending_withdrawals"], 0);
        for h in 1..=3u64 {
            assert_eq!(ok(&st, "rand_getPerpInputs", json!([h])).await, Value::Null, "height {h} is proved");
        }
        let inputs = ok(&st, "rand_getPerpInputs", json!([4])).await;
        assert_eq!(inputs["digest"], word8_to_hex(&after.perps().unwrap().digest(4).unwrap()));

        // A row whose digest the ledger no longer holds (a read racing the proof's commit) is
        // served with the digest recomputed over its words.
        let words = st.storage.perp_inputs(4).unwrap().unwrap();
        st.storage.put_perp_inputs(2, &words).unwrap();
        let raced = ok(&st, "rand_getPerpInputs", json!([2])).await;
        assert_eq!(raced["digest"], word8_to_hex(&perp_digest(&StubExecutor, domain::BLOCK, &words)));

        // The supply identity holds with the exchange's RAND in it: 5 000 000 in, 1 500 000 out.
        let supply = ok(&st, "rand_getSupply", json!([])).await;
        assert_eq!(
            (supply["perps_rand_out"].clone(), supply["perps_rand_held"].clone()),
            (json!("1500000"), json!("3500000"))
        );
        assert_eq!(supply["invariant_holds"], true, "{supply}");
        assert_eq!(supply["total_supply"], after.audit().total_supply().to_string());

        // The limits a wallet sizes a proof by.
        let limits = ok(&st, "rand_getLimits", json!([])).await;
        assert_eq!(
            limits["perps"],
            json!({
                "collateral_asset": 0, "max_tier": 16, "max_window_blocks": 8, "max_payouts": 8,
                "max_block_inputs": 8, "min_deposit": "1000",
            })
        );
    }

    /// One account by id and the pages of all of them: the trading key, the nonce window (the
    /// high-water mark and the bitmap as a decimal string) and the account's pending
    /// withdrawals; an unknown id is `null`, a malformed one refused.
    #[tokio::test]
    async fn rand_get_perp_account_and_accounts() {
        use randprotocol_core::ledger::perps::account_id;
        let (_d, st, at3, _, txs) = perps_state();
        let trader = key(50);
        let id = word8_to_hex(&account_id(trader.public_key()));
        let request = word8_to_hex(&randprotocol_core::notes::word8_from_bytes(txs[2].hash().as_bytes()).unwrap());
        let want = json!({
            "account": id,
            "trading_key": trader.public_key().to_hex(),
            "nonce_high": 1,
            "used": "1",
            "withdrawals": [{ "request": request, "amount": "1500000", "height": 2 }],
        });
        assert_eq!(ok(&st, "rand_getPerpAccount", json!([id])).await, want);
        assert_eq!(ok(&st, "rand_getPerpAccount", json!([format!("0x{id}")])).await, want, "0x is accepted");
        assert_eq!(ok(&st, "rand_getPerpAccount", json!(["ab".repeat(32)])).await, Value::Null);
        for bad in [json!([]), json!(["abc"]), json!([7])] {
            assert_eq!(call(&st, "rand_getPerpAccount", bad.clone()).await.unwrap_err().code, -32602, "{bad}");
        }
        assert_eq!(
            ok(&st, "rand_getPerpAccounts", json!([])).await,
            json!({ "accounts": [want.clone()], "next": null })
        );
        let page = ok(&st, "rand_getPerpAccounts", json!([{ "after": null, "limit": 1 }])).await;
        assert_eq!(page, json!({ "accounts": [want.clone()], "next": null }), "nothing follows the one account");
        let past = ok(&st, "rand_getPerpAccounts", json!([{ "after": id, "limit": 5 }])).await;
        assert_eq!(past, json!({ "accounts": [], "next": null }));
        assert_eq!(call(&st, "rand_getPerpAccounts", json!([{ "after": "zz" }])).await.unwrap_err().code, -32602);
        assert_eq!(call(&st, "rand_getPerpAccounts", json!([3])).await.unwrap_err().code, -32602);
        // Paid: the account no longer lists the request.
        commit_perps_proof(&st, &at3, &txs[3]);
        assert_eq!(ok(&st, "rand_getPerpAccount", json!([id])).await["withdrawals"], json!([]));
    }

    /// `tx_json` renders each perp action with its public fields — never the withdrawal's
    /// envelope — and a compact block attributes a state proof's payout note to it.
    #[tokio::test]
    async fn tx_json_renders_the_perp_actions_and_compact_blocks_attribute_payouts() {
        use randprotocol_core::ledger::perps::account_id;
        let (_d, st, at3, _, txs) = perps_state();
        let after = commit_perps_proof(&st, &at3, &txs[3]);
        let trader = key(50);
        let action = |tx: &Transaction| {
            let tokens = st.storage.tokens().unwrap();
            tx_json(tx, tokens.as_ref(), &StubExecutor)["action"].clone()
        };
        let id = word8_to_hex(&account_id(trader.public_key()));
        assert_eq!(
            action(&txs[0]),
            json!({ "kind": "perp_deposit", "trading_key": trader.public_key().to_hex(), "account": id })
        );
        assert_eq!(
            action(&txs[1]),
            json!({
                "kind": "perp_oracle", "validator": key(1).public_key().address().to_base58(),
                "prices": [{ "market": 0, "price": "1000000" }], "nonce": 1,
            })
        );
        assert_eq!(
            action(&txs[2]),
            json!({
                "kind": "perp_withdraw", "account": id, "nonce": 1, "amount": "1500000",
                "recipient": fixtures::recipient().to_string(), "time": 1,
            })
        );
        let request = word8_to_hex(&randprotocol_core::notes::word8_from_bytes(txs[2].hash().as_bytes()).unwrap());
        let Action::PerpStateProof { proof, .. } = &txs[3].action else { unreachable!() };
        assert_eq!(
            action(&txs[3]),
            json!({
                "kind": "perp_state_proof", "from_height": 0, "to_height": 3, "new_root": word8_to_hex(&[77; 8]),
                "payouts": [{ "request": request, "amount": "1500000" }], "fees": "10", "proof_bytes": proof.len(),
            })
        );
        let order = fixtures::perp_signed(
            7,
            &trader,
            Action::PerpOrder {
                account: account_id(trader.public_key()),
                body: randprotocol_core::ledger::perps::PerpOrderBody {
                    nonce: 4,
                    market: 0,
                    side: 1,
                    kind: 0,
                    tif: 2,
                    reduce_only: true,
                    price: 1_234_000,
                    size: 5_000_000,
                },
                signature: randprotocol_core::Signature::empty(),
            },
        );
        assert_eq!(
            action(&order),
            json!({
                "kind": "perp_order", "account": id,
                // The order as signed, under its own field names — nested, since its `kind`
                // (limit or market) would collide with the action's.
                "body": {
                    "nonce": 4, "market": 0, "side": 1, "kind": 0, "tif": 2, "reduce_only": true,
                    "price": "1234000", "size": "5000000",
                },
            })
        );
        let cancel = fixtures::perp_signed(
            7,
            &trader,
            Action::PerpCancel {
                account: account_id(trader.public_key()),
                nonce: 5,
                target: 4,
                signature: randprotocol_core::Signature::empty(),
            },
        );
        assert_eq!(action(&cancel), json!({ "kind": "perp_cancel", "account": id, "nonce": 5, "target": 4 }));
        // The served block renders the same.
        let block = ok(&st, "rand_getBlockByHeight", json!([2])).await;
        assert_eq!(block["transactions"][0]["action"]["kind"], "perp_withdraw");
        assert!(block["transactions"][0]["action"].get("envelope").is_none());

        // The compact block: the proof (no bundle) owns exactly its one payout note.
        assert_eq!(crate::storage::derived_note_count(&txs[3]), 1);
        let v = ok(&st, "rand_getCompactBlocks", json!([4, 4])).await;
        let b = &v.as_array().unwrap()[0];
        assert_eq!(b["commitments"], json!([]));
        let leaves = b["transactions"][0]["commitments"].as_array().unwrap();
        assert_eq!(leaves.len(), 1);
        let rows = st.storage.notes_in_heights(4, 4, 10).unwrap();
        assert_eq!(leaves[0]["cm"], word8_to_hex(&rows[0].1.cm));
        assert!(after.has_commitment(&rows[0].1.cm));
    }

    /// Multisig accounts: `rand_getMultisig` (known, unknown, and a chain without the section),
    /// the five `multisig_*` supply rows, the `multisig` limits object, `tx_json` for the four
    /// actions — a pay's payouts each with the leaf the chain appended — and a pay's derived
    /// notes.
    #[tokio::test]
    async fn the_multisig_register_is_served_priced_and_audited() {
        use fixtures::{multisig_id, multisig_pay_tx, multisig_rotate_tx, rpl2_payout, MULTISIG_BALANCE, MULTISIG_CREATE_FEE, MULTISIG_SIGNERS};
        use randprotocol_core::ledger::program_state::payout_commitment;
        let gs = fixtures::multisig_genesis(7);
        let (_d, st) = state_for(&gs);
        let id = multisig_id(7);
        let u = randprotocol_core::UNITS_PER_RAND;
        let base = randprotocol_core::gas::BUNDLE_BASE;
        let mut ledger = gs.ledger.clone();
        let pays = vec![rpl2_payout(0, u, 1), rpl2_payout(0, 2 * u, 2)];
        let pay = multisig_pay_tx(&ledger, id, 0, pays.clone(), &[0, 2]);
        let b1 = make_block(&gs.block, &mut ledger, vec![pay.clone()], &key(1));
        st.storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let held = MULTISIG_BALANCE - 3 * u - base;

        // The account: its signers in list order, its threshold, the nonce the pay moved, the vault.
        let signers: Vec<String> = MULTISIG_SIGNERS.iter().map(|s| key(*s).public_key().to_hex()).collect();
        assert_eq!(
            ok(&st, "rand_getMultisig", json!([hex::encode(id)])).await,
            json!({
                "enabled": true, "id": hex::encode(id), "signers": signers, "threshold": 2, "nonce": 1,
                "vault": [{ "asset": 0, "amount": held.to_string() }],
            })
        );
        assert_eq!(ok(&st, "rand_getMultisig", json!(["ab".repeat(32)])).await, Value::Null, "an unknown id");
        for bad in [json!([]), json!(["01"]), json!([1])] {
            assert_eq!(call(&st, "rand_getMultisig", bad.clone()).await.unwrap_err().code, -32602, "{bad}");
        }

        // The supply rows: issued at genesis, nothing deposited, 3 RAND paid out as notes (in the
        // pool), one base paid to the proposer, the rest held.
        let supply = ok(&st, "rand_getSupply", json!([])).await;
        let rows = ["multisig_issued", "multisig_rand_in", "multisig_rand_out", "multisig_base_out", "multisig_rand_held"]
            .map(|k| supply[k].clone());
        assert_eq!(rows, [MULTISIG_BALANCE, 0, 3 * u, base, held].map(|v| json!(v.to_string())), "{supply}");
        assert_eq!(supply["invariant_holds"], true, "{supply}");
        assert_eq!(supply["total_supply"], ledger.audit().total_supply().to_string());
        assert_eq!(supply["pool_value"], ledger.audit().pool_value.to_string(), "with_multisig chained last");

        // The limits.
        assert_eq!(
            ok(&st, "rand_getLimits", json!([])).await["multisig"],
            json!({ "create_fee": MULTISIG_CREATE_FEE.to_string(), "max_signers": 10, "max_payouts": 4 })
        );

        // A pay: every payout with every word of its note, stamped with the action's own `time`,
        // and the signers by index. The rendered leaves are the appended ones.
        let Action::MultisigPay { time, .. } = &pay.action else { unreachable!() };
        let want = json!({
            "kind": "multisig_pay", "account": hex::encode(id), "nonce": 0, "time": time,
            "pays": pays.iter().map(|p| payout_json(p, *time, &StubExecutor)).collect::<Vec<_>>(),
            "signers": [0, 2],
        });
        assert_eq!(tx_json(&pay, None, &StubExecutor)["action"], want);
        let served = ok(&st, "rand_getTransaction", json!([pay.hash().to_hex()])).await;
        assert_eq!(served["tx"]["action"], want);
        let leaves: Vec<String> = st.storage.notes_in_heights(1, 1, usize::MAX).unwrap().iter().map(|(_, r)| word8_to_hex(&r.cm)).collect();
        assert_eq!(json!(leaves), json!([want["pays"][0]["cm"], want["pays"][1]["cm"]]));
        assert_eq!(want["pays"][0]["cm"], word8_to_hex(&payout_commitment(&pays[0], *time, &StubExecutor)));
        // Its derived notes are those leaves; a rotate derives none.
        let derived = derived_note_cms(&pay, None, &StubExecutor);
        assert_eq!(derived.iter().map(word8_to_hex).collect::<Vec<_>>(), leaves);

        // A rotate: the new set by count, the signers of the old set by index.
        let rotate = multisig_rotate_tx(&ledger, id, 1, &[71, 72, 73], 3, &[1, 2]);
        assert_eq!(
            tx_json(&rotate, None, &StubExecutor)["action"],
            json!({ "kind": "multisig_rotate", "account": hex::encode(id), "nonce": 1, "threshold": 3, "signer_count": 3, "signed_by": [1, 2] })
        );
        assert!(derived_note_cms(&rotate, None, &StubExecutor).is_empty());

        // A create and a deposit ride a bundle (rendered with it); the action is its own fields.
        let mut create = bundle_tx(&ledger, [[1; 8], [2; 8]], [[3; 8], [4; 8]], bundle_fee());
        create.action = Action::CreateMultisig {
            salt: [5; 32],
            signers: vec![key(71).public_key().clone(), key(72).public_key().clone()],
            threshold: 1,
        };
        assert_eq!(
            tx_json(&create, None, &StubExecutor)["action"],
            json!({ "kind": "create_multisig", "salt": hex::encode([5u8; 32]), "threshold": 1, "signer_count": 2 })
        );
        let mut deposit = create.clone();
        deposit.action = Action::MultisigDeposit { account: id };
        assert_eq!(tx_json(&deposit, None, &StubExecutor)["action"], json!({ "kind": "multisig_deposit", "account": hex::encode(id) }));

        // A chain without the section: `enabled: false`, null limits, zero rows.
        let (_p, plain) = state_for(&fixtures::genesis_with(1, vec![]));
        assert_eq!(ok(&plain, "rand_getMultisig", json!([hex::encode(id)])).await, json!({ "enabled": false }));
        assert_eq!(ok(&plain, "rand_getLimits", json!([])).await["multisig"], Value::Null);
        let supply = ok(&plain, "rand_getSupply", json!([])).await;
        for k in ["multisig_issued", "multisig_rand_in", "multisig_rand_out", "multisig_base_out", "multisig_rand_held"] {
            assert_eq!(supply[k], json!("0"), "{k}");
        }
        assert!(PUBLIC_METHODS.contains(&"rand_getMultisig"), "a read a wallet needs is on the public listener");
    }

    /// An invoke's receipt is a call's: `rand_getReceipt` and `rand_getReceipts` carry it, the
    /// WebSocket's `receipts` topic is fed the same rows, and a served block needs it.
    #[tokio::test]
    async fn an_invoke_leaves_a_calls_receipt() {
        let (_d, st, invoke, _t) = rpl2_state();
        let (program, _) = fixtures::rpl2_program();
        let r = ok(&st, "rand_getReceipt", json!([invoke.hash().to_hex()])).await;
        assert_eq!(r["tx"], invoke.hash().to_hex());
        assert_eq!(r["program"], program.to_hex());
        assert_eq!((r["tier"].clone(), r["height"].clone(), r["index"].clone()), (json!(10), json!(2), json!(0)));
        assert_eq!(r["outputs"], json!([9, 8, 7, 6, 5, 4, 3, 2]), "the program's eight output words");
        let page = ok(&st, "rand_getReceipts", json!([program.to_hex(), 0, 10])).await;
        assert_eq!(page["receipts"], json!([r]));
        // The same row is what a commit hands the `receipts` topic.
        let stored = st.storage.receipt(&invoke.hash()).unwrap().expect("stored with the block");
        assert_eq!(receipt_json(&stored), r);
        // Serving the block to a peer needs the invoke's receipt as it needs a call's.
        let served = st.storage.committed_block(2).unwrap().unwrap();
        assert_eq!(served.receipts, vec![stored]);
    }

    /// A compact block attributes an invoke's payout notes to it — the bundle's four slots, then
    /// one leaf per payout with the payout's own envelope — and the transaction behind it starts
    /// at the right leaf.
    #[tokio::test]
    async fn compact_blocks_attribute_an_invokes_payout_notes() {
        let (_d, st, invoke, transition) = rpl2_state();
        let v = ok(&st, "rand_getCompactBlocks", json!([2, 2])).await;
        let block = &v.as_array().unwrap()[0];
        assert_eq!(block["commitments"], json!([]), "every leaf of the block belongs to a transaction");
        let txs = block["transactions"].as_array().unwrap();
        let (first, second) = (txs[0]["commitments"].as_array().unwrap(), txs[1]["commitments"].as_array().unwrap());
        assert_eq!((first.len(), second.len()), (7, 4));
        assert_eq!(txs[0]["hash"], invoke.hash().to_hex());
        let rows = st.storage.notes_in_heights(2, 2, usize::MAX).unwrap();
        for (k, leaf) in first.iter().chain(second.iter()).enumerate() {
            assert_eq!(leaf["index"], rows[k].0, "leaf {k}");
            assert_eq!(leaf["cm"], word8_to_hex(&rows[k].1.cm), "leaf {k}");
        }
        let time = invoke.bundle.as_ref().unwrap().time;
        for (k, p) in transition.payouts().enumerate() {
            let cm = randprotocol_core::ledger::program_state::payout_commitment(p, time, &StubExecutor);
            assert_eq!(first[4 + k]["cm"], word8_to_hex(&cm), "payout {k}");
            assert_eq!(first[4 + k]["envelope"], envelope_json(&p.envelope), "payout {k}: its own envelope");
        }
        // The commitment feed a wallet trial-decrypts serves them in the same place.
        let feed = ok(&st, "rand_getCommitments", json!([rows[4].0, 3])).await;
        assert_eq!(feed.as_array().unwrap().len(), 3);
        assert_eq!(feed[0]["cm"], first[4]["cm"]);
    }

    /// `rand_checkTransaction` computes the chain's one derived note for a `TokenMint` and a
    /// registration's initial mint exactly as the notes index appended it, so the minter's
    /// `TxKey` can be checked against it.
    #[tokio::test]
    async fn the_derived_note_of_a_mint_and_a_registration_is_the_appended_leaf() {
        let (_d, st, _gs, register, mint) = token_chain();
        let tokens = st.storage.tokens().unwrap();
        for (tx, height) in [(&register, 3), (&mint, 4)] {
            let rows = st.storage.notes_in_heights(height, height, 100).unwrap();
            let derived = derived_note_cms(tx, tokens.as_ref(), &StubExecutor);
            assert_eq!(derived.len(), 1, "one derived note");
            assert_eq!(rows.last().unwrap().1.cm, derived[0], "height {height}: the last leaf is the minted note");
        }
        let mut bare = register.clone();
        if let Action::RegisterToken { initial, .. } = &mut bare.action {
            *initial = None;
        }
        assert!(derived_note_cms(&bare, tokens.as_ref(), &StubExecutor).is_empty());
    }

    /// On a bridged chain the explorer resolves an attestation against the registry: the
    /// deposit's amount and the note's asset index, neither of which is a field of the action.
    #[tokio::test]
    async fn an_attestation_renders_its_deposit_against_the_registry() {
        let (_d, st, _gs, att) = bridged_chain();
        let v = ok(&st, "rand_getTransaction", json!([att.hash().to_hex()])).await;
        let action = &v["tx"]["action"];
        assert_eq!(action["kind"], "bridge_attest");
        assert_eq!(action["amount"], "1000");
        assert_eq!(action["asset_index"], 1);
        // On a committed attest the two indices agree by rule, not by luck: admission refuses a
        // transaction whose `asset` is not the one the registry resolves.
        assert_eq!(action["asset"], action["asset_index"]);
        assert_eq!(action["recipient"], fixtures::recipient().to_string());
        // Every word of the deposit note is here, `r` included, so its recipient can rebuild the
        // note from the wire alone — the recovery path for a hostile or garbage envelope
        // (`docs/bridge.md` §8). Nothing about a deposit is secret; only later spends are.
        // Since F1 that blinding is the attestation digest's — the ledger admits no other — so the
        // explorer's `r` is reproducible from the attestation bytes the same transaction carries.
        let Action::BridgeAttest { attestation, .. } = &att.action else { panic!("an attest") };
        let r = randprotocol_core::ledger::bridge_notes::deposit_r(attestation).expect("the digest derives it");
        assert_eq!(action["r"], word8_to_hex(&r), "the note's blinding, as the action published it");
        assert_eq!(action["time"], 0, "the note's own time word, not the height it applied at");
        // Monorepo #97: the lock's source chain and its sequence there, as the guardians signed
        // them — what a chain cut reads to place the next chain's replay floor.
        let body = randprotocol_core::bridge::Attestation::decode(attestation).expect("a committed attestation decodes").body;
        assert_eq!(action["emitter_chain"], json!(body.emitter_chain));
        assert_eq!(action["sequence"], json!(body.sequence));
        // And the commitment the chain computed from exactly those fields is the leaf it appended.
        let cm = randprotocol_core::ledger::bridge_notes::deposit_commitment(
            &fixtures::recipient(),
            1_000,
            1,
            0,
            &r,
            &StubExecutor,
        );
        assert_eq!(action["commitment"], word8_to_hex(&cm));
        let leaves = st.storage.notes_from(0, 100).unwrap();
        assert!(leaves.iter().any(|(_, row)| row.cm == cm), "the rendered commitment is a leaf of the tree");
        // The same transaction inside its block renders the same way.
        let block = ok(&st, "rand_getBlockByHeight", json!([1])).await;
        assert_eq!(block["transactions"][0]["action"], *action);
    }

    #[tokio::test]
    async fn unknown_methods_still_report_method_not_found() {
        let gs = fixtures::genesis(1);
        let (_d, st) = state_for(&gs);
        assert_eq!(call(&st, "rand_getBalance", json!([])).await.unwrap_err().code, -32601);
        assert_eq!(call(&st, "rand_getAccount", json!([])).await.unwrap_err().code, -32601);
        // The bridge holds notes, not per-address balances, so the account-era balance read is
        // gone for good rather than waiting on a later phase.
        assert_eq!(call(&st, "rand_getAssetBalance", json!([])).await.unwrap_err().code, -32601);
    }

    // --------------------------------------------------------- the request body limit
    //
    // The retired limit was `2 * MAX_PROOF_BYTES + 256 KiB` — sized for *one* hex-encoded proof.
    // A constraint-set-5 `Call` carries two proofs (the fee bundle's, measured 1 321 773 bytes on
    // chain 8, plus the call's own ~1.2 MB), so its hex JSON is ~5 MB: axum refused the body with a
    // plain-text 413, and the wallet reported the unparseable reply as
    // "expected value at line 1 column 1" after ~100 s of proving.

    /// The largest transaction the *per-part* caps allow: a bundle at `MAX_PROOF_BYTES` with two
    /// maximal output envelopes, and a `Call` carrying a second `MAX_PROOF_BYTES` proof and a
    /// maximal input envelope.
    ///
    /// Deliberately **not** an admissible transaction: two maximal proofs are over
    /// `MAX_BLOCK_BYTES`, so no block can carry it and admission refuses it as
    /// `TxError::TransactionTooLarge`. It is the right fixture for the *body* limit, which has to be
    /// wide enough that the limit is never what refuses a transaction — the block rule is.
    fn largest_transaction_the_part_caps_allow() -> Transaction {
        largest_transaction_under(
            randprotocol_core::gas::MAX_PROOF_BYTES,
            randprotocol_core::types::actions::MAX_CALL_ENVELOPE_BYTES,
        )
    }

    /// [`largest_transaction_the_part_caps_allow`] on a chain whose genesis sets the proof and
    /// call-envelope caps: a `Call` carrying two proofs at `max_proof_bytes`, the bundle's four
    /// envelopes at `MAX_ENVELOPE_BYTES` and an input envelope at `max_call_envelope_bytes`.
    fn largest_transaction_under(max_proof_bytes: usize, max_call_envelope_bytes: usize) -> Transaction {
        use randprotocol_core::notes::{Bundle, MAX_ENVELOPE_BYTES};
        use randprotocol_core::types::actions::CallEnvelope;

        let big_envelope = || Envelope {
            kem_ct: vec![1u8; MAX_ENVELOPE_BYTES / 4],
            to_receiver: vec![2u8; MAX_ENVELOPE_BYTES / 4],
            to_sender: vec![3u8; MAX_ENVELOPE_BYTES / 4],
            body: vec![4u8; MAX_ENVELOPE_BYTES / 4],
        };
        let bundle = Bundle {
            anchor: [1; 8],
            nullifiers: crate::storage::fixtures::pad4([nf(1), nf(2)]),
            commitments: crate::storage::fixtures::pad4([cm(1), cm(2)]),
            fee: randprotocol_core::gas::BUNDLE_BASE,
            burn_a: 0,
            burn_r: 0,
            burn_asset: 0,
            time: 1,
            envelopes: [big_envelope(), big_envelope(), big_envelope(), big_envelope()],
            proof: vec![9u8; max_proof_bytes],
            auth_commit: [0; 8],
            auth_proof: Vec::new(),
        };
        let call = Action::Call {
            program: Hash::digest(b"program"),
            proof: vec![8u8; max_proof_bytes],
            input_envelope: Some(CallEnvelope {
                kem_ct: vec![1u8; max_call_envelope_bytes / 4],
                to_sender: vec![2u8; max_call_envelope_bytes / 4],
                to_auditor: vec![3u8; max_call_envelope_bytes / 4],
                body: vec![4u8; max_call_envelope_bytes / 4],
            }),
        };
        randprotocol_core::confidential::StubExecutor::bound(Transaction::shielded(7, bundle, call))
    }

    /// A deploy at the zkVM's own limit (`max_program_words` = 65 535, a v0.4 genesis's ceiling)
    /// fits every byte cap on its way to a block, even beside a bundle proof at the proof cap: the
    /// ledger's whole-transaction cap (`MAX_BLOCK_BYTES`, which is also the block's), the RPC
    /// request body, gossip's transmit size (`network::GOSSIP_MAX_TRANSMIT_SIZE`, `network::start`),
    /// and the sync reader's limit on a `CommittedBlock` carrying it
    /// (`network::SYNC_RESPONSE_WIRE_LIMIT`, `network::codec::cbor_size`). So raising the program
    /// cap needs no byte cap raised with it.
    #[test]
    fn a_deploy_at_the_zkvm_program_limit_fits_every_byte_cap() {
        let mut tx = largest_transaction_the_part_caps_allow();
        tx.action = Action::Deploy { base_pc: 0, words: vec![0x13; randprotocol_core::gas::MAX_PROGRAM_WORDS_LIMIT], public: vec![] };
        let encoded = tx.encode();
        assert!(encoded.len() > 4 * randprotocol_core::gas::MAX_PROGRAM_WORDS_LIMIT, "the words are all there");
        assert!(
            encoded.len() <= randprotocol_core::gas::MAX_BLOCK_BYTES,
            "{} B against the {} B transaction and block cap",
            encoded.len(),
            randprotocol_core::gas::MAX_BLOCK_BYTES
        );
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "rand_sendTransaction", "params": [hex::encode(&encoded)] });
        let posted = serde_json::to_vec(&body).unwrap().len();
        assert!(posted <= RPC_MAX_BODY_BYTES, "{posted} B posted against a {RPC_MAX_BODY_BYTES} B limit");
        assert!(
            encoded.len() <= crate::network::GOSSIP_MAX_TRANSMIT_SIZE,
            "gossip carries bincode, under its {} B transmit size",
            crate::network::GOSSIP_MAX_TRANSMIT_SIZE
        );

        // The sync reader's limit: a peer catching up receives this transaction wrapped in a
        // `CommittedBlock`, cbor-encoded (`network::codec`), not the bincode `encoded` above — a
        // different wire form with its own overhead, so it gets its own assertion against its own
        // limit rather than reusing `encoded.len()`.
        let gs = fixtures::genesis(1);
        let cb = make_block_unchecked(&gs.block, &gs.ledger, vec![tx], &key(1));
        let wire = crate::network::codec::cbor_size(&cb).unwrap() as u64;
        assert!(
            wire <= crate::network::SYNC_RESPONSE_WIRE_LIMIT,
            "{wire} B against the {} B sync reader limit",
            crate::network::SYNC_RESPONSE_WIRE_LIMIT
        );
    }

    /// The body limit is never the thing that refuses a transaction: it is wide enough for anything
    /// the per-part caps allow, so what refuses an over-large one is the block rule, with a message
    /// about blocks.
    #[test]
    fn the_body_limit_is_wider_than_any_transaction_the_part_caps_allow() {
        let tx = largest_transaction_the_part_caps_allow();
        let encoded = tx.encode();
        // Two proofs' worth, not one: this is the term the old limit was missing.
        assert!(
            encoded.len() > 2 * randprotocol_core::gas::MAX_PROOF_BYTES,
            "the fixture should carry two maximal proofs: {} B",
            encoded.len()
        );

        // What `send_transaction` actually posts.
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "rand_sendTransaction", "params": [hex::encode(&encoded)] });
        let posted = serde_json::to_vec(&body).unwrap().len();
        assert!(
            posted <= RPC_MAX_BODY_BYTES,
            "the widest transaction the part caps allow must fit: {posted} B posted against a {RPC_MAX_BODY_BYTES} B limit"
        );

        // And the retired limit would have refused it, which is the bug.
        let old_limit = 2 * randprotocol_core::gas::MAX_PROOF_BYTES + 256 * 1024;
        assert!(posted > old_limit, "the old limit should have refused this: {posted} B against {old_limit} B");
    }

    /// The four-slot bundle's byte headroom on a chain-13-sized genesis (8 MiB proofs, 64 KiB
    /// call envelopes, 20 MiB blocks), where — unlike a default chain — the widest transaction
    /// the part caps allow is *admissible*: two 8 MiB proofs, four 2 048-byte envelopes and a
    /// 64 KiB input envelope come to ~16.07 MiB, under the block. It must then fit every byte
    /// cap on its way into a block: the RPC body (hex doubles it; the formula's
    /// `BUNDLE_SLOTS * MAX_ENVELOPE_BYTES` term is the four envelopes, 8 KiB where the two-slot
    /// bundle's was 4 KiB), gossip's transmit size (`max_block_bytes + 1 MiB`, so any transaction
    /// the block cap admits fits with 1 MiB of framing to spare) and the sync budget and reader
    /// limit for a block carrying it.
    #[test]
    fn the_widest_four_envelope_transaction_fits_every_byte_cap_on_a_20_mib_chain() {
        use randprotocol_core::notes::{BUNDLE_SLOTS, MAX_ENVELOPE_BYTES};
        let gs = raised_genesis();
        let limits = ChainLimits::of(&gs.ledger);
        let tx = largest_transaction_under(gs.ledger.max_proof_bytes(), gs.ledger.max_call_envelope_bytes());
        let bundle = tx.bundle.as_ref().unwrap();
        assert_eq!(bundle.envelopes.len(), BUNDLE_SLOTS);
        assert!(bundle.envelopes.iter().all(|e| e.len() == MAX_ENVELOPE_BYTES), "every slot's envelope at the cap");
        let encoded = tx.encode();
        assert!(encoded.len() <= gs.ledger.max_block_bytes(), "admissible here: {} B", encoded.len());

        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "rand_sendTransaction", "params": [hex::encode(&encoded)] });
        let posted = serde_json::to_vec(&body).unwrap().len();
        assert!(posted <= limits.rpc_max_body_bytes(), "{posted} B posted against {} B", limits.rpc_max_body_bytes());

        let wire = crate::network::WireLimits::for_ledger(&gs.ledger);
        assert!(encoded.len() + (1 << 20) <= wire.gossip_max_transmit_size, "gossip carries it with 1 MiB to spare");
        assert!(encoded.len() as u64 <= wire.sync_max_wire_bytes, "a block of it is inside one sync batch's budget");
        assert!(2 * wire.sync_max_wire_bytes <= wire.sync_response_wire_limit);
    }

    /// A transaction larger than a block is refused at the RPC, before it reaches the node loop, and
    /// the message names the block limit rather than the body limit.
    ///
    /// The body limit admits it on purpose (above): the two caps answer different questions, and
    /// without this check a transaction no block could ever carry would be handed to the mempool.
    #[tokio::test]
    async fn a_transaction_larger_than_a_block_is_refused_naming_the_block_limit() {
        let gs = genesis_with(7, vec![alloc_note(20, 1_000)]);
        let (_dir, st) = state_for(&gs);
        let tx = largest_transaction_the_part_caps_allow();
        let encoded_len = tx.encoded_len();
        assert!(encoded_len > randprotocol_core::gas::MAX_BLOCK_BYTES, "the fixture must be unminable: {encoded_len} B");

        let err = call(&st, "rand_sendTransaction", json!([hex::encode(tx.encode())])).await.unwrap_err();
        assert_eq!(err.code, -32000, "{}", err.message);
        assert!(err.message.contains(&randprotocol_core::gas::MAX_BLOCK_BYTES.to_string()), "{}", err.message);
        assert!(err.message.contains(&encoded_len.to_string()), "{}", err.message);
    }

    /// A body over the limit comes back as a JSON-RPC error naming the limit — parseable, where the
    /// plain-text 413 was not.
    #[tokio::test]
    async fn a_body_over_the_limit_is_refused_as_json_naming_the_limit() {
        let gs = genesis_with(7, vec![alloc_note(20, 1_000)]);
        let (_dir, st) = state_for(&gs);
        let (addr, task) = serve("127.0.0.1:0".parse().unwrap(), st).await.unwrap();

        // Just over: a valid JSON-RPC envelope whose hex payload pushes it past the limit.
        let filler = "ab".repeat(RPC_MAX_BODY_BYTES / 2);
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "rand_sendTransaction", "params": [filler] });
        let raw = serde_json::to_vec(&body).unwrap();
        assert!(raw.len() > RPC_MAX_BODY_BYTES, "the fixture must exceed the limit: {} B", raw.len());

        let resp = reqwest::Client::new()
            .post(format!("http://{addr}"))
            .header("content-type", "application/json")
            .body(raw)
            .send()
            .await
            .expect("the server answers");
        assert_eq!(resp.status(), reqwest::StatusCode::PAYLOAD_TOO_LARGE, "the HTTP status stays honest");

        // The point: the body parses as JSON-RPC rather than being plain text.
        let v: Value = resp.json().await.expect("an oversized body must still answer JSON");
        assert_eq!(v["jsonrpc"], "2.0");
        assert_eq!(v["error"]["code"], -32600);
        let msg = v["error"]["message"].as_str().unwrap_or_default();
        assert!(msg.contains(&RPC_MAX_BODY_BYTES.to_string()), "the message must name the limit: {msg}");

        task.abort();
    }

    /// Issue #157: eight concurrent ~1.6 MB `rand_sendTransaction`s against a budget of three
    /// bodies. Exactly three reach the node loop, which holds their replies (as a node does while
    /// it verifies); the other five are answered `-32005` (HTTP 503, `Retry-After`) at once, the
    /// budget never over its limit. Released, the three get their hashes and the budget is empty
    /// again; a retry then goes through. Deterministic: every step waits on a message, none on a
    /// clock — the held three cannot answer before the test replies, so whatever answers first
    /// is a refusal.
    #[tokio::test]
    async fn concurrent_large_submissions_past_the_admission_budget_are_told_to_retry() {
        const N: usize = 8;
        const HELD: usize = 3;
        let gs = genesis_with(7, vec![alloc_note(20, 1_000)]);
        let (_dir, st) = state_for(&gs);
        let tx = |i: u32| Transaction {
            chain_id: gs.chain_id,
            bundle: None,
            action: Action::Deploy { base_pc: i, words: vec![0x13; 200_000], public: vec![] },
        };
        let body = |i: u32| serde_json::to_vec(&json!({ "jsonrpc": "2.0", "id": i, "method": "rand_sendTransaction", "params": [hex::encode(tx(i).encode())] })).unwrap();
        let len = body(0).len();
        assert!(len > 1_500_000 && (0..N as u32).all(|i| body(i).len() == len), "equal, large bodies: {len} B");
        // Each body is charged at `body_charge` (OPS-602): room for three, not for a fourth.
        let charged = crate::admission::body_charge(len);
        let budget = crate::admission::AdmissionBudget::new(HELD * charged + charged / 2);
        // A stand-in node loop that answers nothing until the test says so.
        let (node_tx, mut node_rx) = mpsc::channel(N);
        let st = RpcState { admission: budget.clone(), node: node_tx, ..st };
        let (addr, task) = serve("127.0.0.1:0".parse().unwrap(), st).await.unwrap();

        let (done_tx, mut done) = mpsc::unbounded_channel();
        for i in 0..N as u32 {
            let (raw, done_tx) = (body(i), done_tx.clone());
            // Every outcome is sent, a transport error included, so a failure fails the test
            // rather than leaving it waiting for an answer that never comes.
            tokio::spawn(async move {
                let answer = async {
                    let resp = reqwest::Client::new().post(format!("http://{addr}")).header("content-type", "application/json").body(raw).send().await?;
                    let status = resp.status();
                    let retry_after = resp.headers().get("retry-after").and_then(|v| v.to_str().ok()).map(str::to_string);
                    Ok::<_, reqwest::Error>((status, retry_after, resp.json::<Value>().await?))
                };
                let _ = done_tx.send(answer.await.map_err(|e| e.to_string()));
            });
        }

        let mut held = Vec::new();
        for _ in 0..HELD {
            match node_rx.recv().await.expect("a submission reaches the node") {
                NodeCommand::SubmitTx { tx, reply } => held.push((tx.hash(), reply)),
                _ => panic!("only submissions are sent"),
            }
        }
        for _ in 0..N - HELD {
            let (status, retry_after, v) = done.recv().await.unwrap().expect("the refused request is answered, not reset");
            assert_eq!(status, reqwest::StatusCode::SERVICE_UNAVAILABLE, "{v}");
            assert_eq!(retry_after.as_deref(), Some("1"));
            assert_eq!(v["error"]["code"], json!(BUSY_CODE), "{v}");
            assert!(v["error"]["message"].as_str().unwrap().starts_with("busy:"), "{v}");
            assert_eq!(v["error"]["data"]["limit"], json!(budget.limit()));
        }
        assert_eq!(budget.in_use(), HELD * charged, "three bodies charged, never more than the budget");
        assert!(node_rx.try_recv().is_err(), "no fourth submission reached the node");

        for (hash, reply) in held.drain(..) {
            reply.send(Ok(hash)).unwrap();
        }
        for _ in 0..HELD {
            let (status, _, v) = done.recv().await.unwrap().expect("answered");
            assert_eq!(status, reqwest::StatusCode::OK);
            assert!(v["result"].as_str().is_some_and(|h| h.len() == 64), "{v}");
        }
        assert_eq!(budget.in_use(), 0, "every charge is back once its response is out");

        // With room again, the same request a refused caller retries reaches the node.
        let raw = body(7);
        let retry = tokio::spawn(async move { reqwest::Client::new().post(format!("http://{addr}")).header("content-type", "application/json").body(raw).send().await.unwrap().status() });
        let NodeCommand::SubmitTx { tx: got, reply } = node_rx.recv().await.unwrap() else { panic!("a submission") };
        reply.send(Ok(got.hash())).unwrap();
        assert_eq!(retry.await.unwrap(), reqwest::StatusCode::OK);
        task.abort();
    }

    /// Audit v12, OPS-602: the 27 Oct burst shape re-run against the v0.8.3 byte budget, in
    /// process. Bursts of ~2.9 MB transactions (5.8 MB hex bodies) are sent at once to an RPC whose
    /// budget is the default on a 1 967 MB validator (`default_for`: RAM/16, floored at one largest
    /// submission). The stand-in node loop applies `Node::submit_tx`'s rule — the decoded
    /// transaction charged against the same budget, `AdmissionBusy` when it does not fit — and
    /// pools a held transaction before answering, as the node's verdict does.
    ///
    /// Asserted: the bytes in flight never exceed the budget (sampled throughout); every
    /// submission is answered either with its hash or with `-32005`, never reset or lost; and every
    /// hash acknowledged is one the node pooled — nothing is acknowledged and then dropped. Each
    /// such submission counts ~20 MB (its 5.8 MB body at `body_charge`, three times over, plus the
    /// decoded transaction), so six fit the 2 GB default (~117 MiB) and the rest of the 27 Oct
    /// burst of eight is told `-32005`; before monorepo#26 the body counted once, all eight fit,
    /// and the heap they held was about three times what the budget named
    /// (`tests/burst_memory.rs` measures it). A burst twice that size is cut the same way.
    #[tokio::test]
    async fn the_27_oct_burst_shape_stays_inside_the_2gb_default_budget() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let gs = genesis_with(7, vec![alloc_note(20, 1_000)]);
        let (_dir, st) = state_for(&gs);
        // ~2.9 MB encoded: 725 000 four-byte words.
        let tx = |i: u32| Transaction {
            chain_id: gs.chain_id,
            bundle: None,
            action: Action::Deploy { base_pc: i, words: vec![0x13; 725_000], public: vec![] },
        };
        let tx_len = tx(0).encoded_len();
        assert!((2_850_000..2_950_000).contains(&tx_len), "a 27 Oct-sized transaction: {tx_len} B");
        let body = |i: u32| serde_json::to_vec(&json!({ "jsonrpc": "2.0", "id": i, "method": "rand_sendTransaction", "params": [hex::encode(tx(i).encode())] })).unwrap();
        assert!(body(0).len() <= st.max_body_bytes, "the body fits the RPC's cap");
        const HOST_RAM: u64 = 1_967 * 1_000_000;
        let limit = crate::admission::AdmissionBudget::default_for(
            HOST_RAM,
            crate::admission::AdmissionBudget::floor_for(st.max_body_bytes, st.limits.max_block_bytes),
        );
        let per_submission = crate::admission::body_charge(body(0).len()) + crate::admission::charge_of(&tx(0));

        for burst in [8usize, 16] {
            let budget = crate::admission::AdmissionBudget::new(limit);
            let (node_tx, mut node_rx) = mpsc::channel(burst);
            let st = RpcState { admission: budget.clone(), node: node_tx, ..st.clone() };
            let (addr, task) = serve("127.0.0.1:0".parse().unwrap(), st).await.unwrap();

            // A sampler that watches the budget for the whole burst.
            let (peak, stop) = (std::sync::Arc::new(AtomicUsize::new(0)), std::sync::Arc::new(AtomicBool::new(false)));
            let sampler = {
                let (budget, peak, stop) = (budget.clone(), peak.clone(), stop.clone());
                tokio::spawn(async move {
                    while !stop.load(Ordering::Relaxed) {
                        peak.fetch_max(budget.in_use(), Ordering::Relaxed);
                        tokio::task::yield_now().await;
                    }
                })
            };

            let (done_tx, mut done) = mpsc::unbounded_channel();
            for i in 0..burst as u32 {
                let (raw, done_tx) = (body(i), done_tx.clone());
                tokio::spawn(async move {
                    let answer = async {
                        let resp = reqwest::Client::new().post(format!("http://{addr}")).header("content-type", "application/json").body(raw).send().await?;
                        let status = resp.status();
                        Ok::<_, reqwest::Error>((status, resp.json::<Value>().await?))
                    };
                    let _ = done_tx.send(answer.await.map_err(|e| e.to_string()));
                });
            }

            // Until every submission is either held by the node or answered.
            let (mut held, mut answers) = (Vec::new(), Vec::new());
            while held.len() + answers.len() < burst {
                tokio::select! {
                    Some(cmd) = node_rx.recv() => {
                        let NodeCommand::SubmitTx { tx, reply } = cmd else { panic!("only submissions are sent") };
                        match budget.try_charge(crate::admission::charge_of(&tx)) {
                            Ok(charge) => held.push((tx, reply, charge)),
                            Err(busy) => { let _ = reply.send(Err(MempoolError::AdmissionBusy(busy))); }
                        }
                        peak.fetch_max(budget.in_use(), Ordering::Relaxed);
                    }
                    Some(a) = done.recv() => answers.push(a.expect("every refusal is answered, not reset")),
                }
            }
            assert!(budget.in_use() <= budget.limit());
            // The verdicts: each held transaction is pooled, then its caller hears its hash.
            let mut pooled = std::collections::HashSet::new();
            for (tx, reply, charge) in held.drain(..) {
                pooled.insert(tx.hash().to_hex());
                drop(charge);
                reply.send(Ok(tx.hash())).unwrap();
            }
            while answers.len() < burst {
                answers.push(done.recv().await.unwrap().expect("answered"));
            }
            stop.store(true, Ordering::Relaxed);
            sampler.await.unwrap();

            let mut acked = std::collections::HashSet::new();
            let mut busy = 0;
            for (status, v) in &answers {
                if let Some(h) = v["result"].as_str() {
                    assert_eq!(*status, reqwest::StatusCode::OK);
                    acked.insert(h.to_string());
                } else {
                    assert_eq!(v["error"]["code"], json!(BUSY_CODE), "anything not acknowledged is -32005: {v}");
                    busy += 1;
                }
            }
            assert_eq!(acked, pooled, "burst {burst}: every acknowledged transaction was pooled, none acknowledged and dropped");
            assert_eq!(acked.len() + busy, burst);
            let peak = peak.load(Ordering::Relaxed);
            assert!(peak <= limit, "burst {burst}: {peak} bytes in flight over the {limit} budget");
            assert_eq!(budget.in_use(), 0, "every charge is back");
            let fits = limit / per_submission;
            if burst <= fits {
                assert_eq!(busy, 0, "a burst of {burst} fits a 2 GB host's default budget ({fits} would)");
            } else {
                assert!(busy >= burst - fits, "burst {burst}: at most {fits} admitted, {busy} told to retry");
                assert!(acked.len() <= fits);
            }
            task.abort();
        }
    }

    /// A body within the limit still reaches the dispatcher, and a malformed one answers JSON too.
    #[tokio::test]
    async fn a_malformed_body_answers_json_rather_than_plain_text() {
        let gs = genesis_with(7, vec![alloc_note(20, 1_000)]);
        let (_dir, st) = state_for(&gs);
        let (addr, task) = serve("127.0.0.1:0".parse().unwrap(), st).await.unwrap();

        let resp = reqwest::Client::new()
            .post(format!("http://{addr}"))
            .header("content-type", "application/json")
            .body("{not json".to_string())
            .send()
            .await
            .expect("the server answers");
        let v: Value = resp.json().await.expect("a malformed body must still answer JSON");
        assert_eq!(v["error"]["code"], -32600);

        // A well-formed request over the same server still works.
        let ok: Value = reqwest::Client::new()
            .post(format!("http://{addr}"))
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "rand_chainId", "params": [] }))
            .send()
            .await
            .expect("answers")
            .json()
            .await
            .expect("json");
        assert_eq!(ok["result"], 7);

        task.abort();
    }

    /// Everything a light wallet needs to trial-decrypt and track spends, per block, with no proof
    /// bytes: the leaf index, the commitment, the envelope, and the nullifiers the transaction spent.
    #[tokio::test]
    async fn compact_blocks_carry_every_note_and_nullifier_per_transaction() {
        let (_d, st, _gs) = chain();
        let v = ok(&st, "rand_getCompactBlocks", json!([0, 1])).await;
        let blocks = v.as_array().unwrap();
        assert_eq!(blocks.len(), 2, "genesis and the one committed block");

        // Height 0 owns the genesis deposits, which belong to no transaction.
        assert_eq!(blocks[0]["height"], 0);
        assert_eq!(blocks[0]["transactions"], json!([]));
        let genesis_notes = blocks[0]["commitments"].as_array().unwrap();
        assert_eq!(genesis_notes.len(), 2);
        assert_eq!(genesis_notes[0]["index"], 0);

        let b1 = &blocks[1];
        let head = st.storage.block_by_height(1).unwrap().unwrap();
        assert_eq!(b1["hash"], head.hash().to_hex());
        assert_eq!(b1["timestamp_ms"], head.header.timestamp_ms);
        assert_eq!(b1["commitments"], json!([]), "every note of this block belongs to a transaction");
        let txs = b1["transactions"].as_array().unwrap();
        assert_eq!(txs.len(), 1);
        assert_eq!(txs[0]["hash"], head.transactions[0].hash().to_hex());
        let nfs4 = crate::storage::fixtures::pad4([nf(1), nf(2)]);
        assert_eq!(txs[0]["nullifiers"], json!(nfs4.iter().map(word8_to_hex).collect::<Vec<_>>()), "all four slots");
        let cms = txs[0]["commitments"].as_array().unwrap();
        assert_eq!(cms.len(), 4, "all four output slots, dummies included");
        assert_eq!((&cms[0]["index"], &cms[0]["cm"]), (&json!(2), &json!(word8_to_hex(&cm(1)))));
        assert_eq!((&cms[1]["index"], &cms[1]["cm"]), (&json!(3), &json!(word8_to_hex(&cm(2)))));
        // The envelope goes out in its four hex parts, exactly as getCommitments serves it.
        assert!(cms[0]["envelope"]["kem_ct"].is_string());
        // And no proof bytes anywhere: that is the whole point of a compact block.
        let text = serde_json::to_string(&v).unwrap();
        assert!(!text.contains("proof"), "a compact block carries no proof: {}", &text[..200.min(text.len())]);
    }

    /// The range is clamped, not refused; a backwards range is a parameter error.
    #[tokio::test]
    async fn compact_blocks_clamp_the_range_and_stop_at_the_head() {
        let (_d, st, _gs) = chain();
        // Past the head: a short reply, never an error.
        let v = ok(&st, "rand_getCompactBlocks", json!([0, 99])).await;
        assert_eq!(v.as_array().unwrap().len(), 2);
        // A range longer than the cap is truncated to MAX_COMPACT_BLOCKS blocks, from `from_height`.
        let v = ok(&st, "rand_getCompactBlocks", json!([0, MAX_COMPACT_BLOCKS + 500])).await;
        assert_eq!(v.as_array().unwrap().len(), 2, "the head stops it first here");
        // Backwards is a parameter error, and so is a missing bound.
        assert_eq!(call(&st, "rand_getCompactBlocks", json!([1, 0])).await.unwrap_err().code, -32602);
        assert_eq!(call(&st, "rand_getCompactBlocks", json!([0])).await.unwrap_err().code, -32602);
        // A range that starts past the head is empty, not an error.
        assert_eq!(ok(&st, "rand_getCompactBlocks", json!([50, 60])).await, json!([]));
    }

    /// A chain long enough for the block cap to be the binding one: the reply stops at
    /// `MAX_COMPACT_BLOCKS` blocks counted from `from_height`, and the caller resumes from the
    /// last height it got plus one.
    #[tokio::test]
    async fn compact_blocks_stop_at_the_block_cap() {
        let gs = genesis_with(1, vec![alloc_note(20, 1_000)]);
        let (_d, st) = state_for(&gs);
        let mut ledger = gs.ledger.clone();
        let mut parent = gs.block.clone();
        let blocks = MAX_COMPACT_BLOCKS as u32 + 5;
        for i in 0..blocks {
            let w = 1_000 + i * 4;
            let tx = bundle_tx(&ledger, [[w; 8], [w + 1; 8]], [[w + 2; 8], [w + 3; 8]], bundle_fee());
            let b = make_block(&parent, &mut ledger, vec![tx], &key(1));
            st.storage.commit(std::slice::from_ref(&b), &ledger, &[], &StubExecutor).unwrap();
            parent = b.block.clone();
        }
        // 2 notes a block is well under the row cap, so the block cap is what ends this reply.
        let v = ok(&st, "rand_getCompactBlocks", json!([0, blocks])).await;
        let rows = v.as_array().unwrap();
        assert_eq!(rows.len(), MAX_COMPACT_BLOCKS as usize);
        assert_eq!(rows[0]["height"], 0);
        assert_eq!(rows[MAX_COMPACT_BLOCKS as usize - 1]["height"], MAX_COMPACT_BLOCKS - 1);
        // Resuming from the last height plus one picks up exactly where it stopped.
        let next = ok(&st, "rand_getCompactBlocks", json!([MAX_COMPACT_BLOCKS, blocks])).await;
        assert_eq!(next.as_array().unwrap()[0]["height"], MAX_COMPACT_BLOCKS);
    }

    /// Headers are a hundred bytes each and a wallet's block walk pays one round trip per page,
    /// so `rand_getBlocks` pages far more of them than `rand_getCompactBlocks` pages blocks: at
    /// 128 a 240 000-block chain over a remote RPC was ~1 900 round trips, a quarter of an hour.
    #[tokio::test]
    async fn get_blocks_pages_more_headers_than_compact_blocks_page_blocks() {
        let gs = genesis_with(1, vec![alloc_note(20, 1_000)]);
        let (_d, st) = state_for(&gs);
        let mut ledger = gs.ledger.clone();
        let mut parent = gs.block.clone();
        let blocks = MAX_BLOCK_HEADERS + 5;
        for _ in 0..blocks {
            let b = make_block(&parent, &mut ledger, vec![], &key(1));
            st.storage.commit(std::slice::from_ref(&b), &ledger, &[], &StubExecutor).unwrap();
            parent = b.block.clone();
        }
        const { assert!(MAX_BLOCK_HEADERS >= 8 * MAX_COMPACT_BLOCKS, "a header page is many block pages") };
        let v = ok(&st, "rand_getBlocks", json!([0, blocks])).await;
        let rows = v.as_array().unwrap();
        assert_eq!(rows.len(), MAX_BLOCK_HEADERS as usize);
        assert_eq!(rows[MAX_BLOCK_HEADERS as usize - 1]["height"], MAX_BLOCK_HEADERS - 1);
        // Resuming from the last height plus one picks up exactly where it stopped.
        let next = ok(&st, "rand_getBlocks", json!([MAX_BLOCK_HEADERS, blocks])).await;
        assert_eq!(next.as_array().unwrap()[0]["height"], MAX_BLOCK_HEADERS);
    }

    /// The row cap ends a reply early, but never before one whole block: a block holding more
    /// notes than the cap still comes back complete, and it comes back alone.
    #[tokio::test]
    async fn compact_blocks_serve_a_fat_block_whole_and_alone() {
        let gs = genesis_with(1, vec![alloc_note(20, 1_000)]);
        let (_d, st) = state_for(&gs);
        let mut ledger = gs.ledger.clone();
        // One block of 600 transfers: 1200 leaves, well past the 1000-row cap.
        let fat: Vec<_> = (0..600u32)
            .map(|i| {
                let w = 1_000 + i * 4;
                bundle_tx(&ledger, [[w; 8], [w + 1; 8]], [[w + 2; 8], [w + 3; 8]], bundle_fee())
            })
            .collect();
        let b1 = make_block(&gs.block, &mut ledger, fat, &key(1));
        st.storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let tx = bundle_tx(&ledger, [[9001; 8], [9002; 8]], [[9003; 8], [9004; 8]], bundle_fee());
        let b2 = make_block(&b1, &mut ledger, vec![tx], &key(1));
        st.storage.commit(std::slice::from_ref(&b2), &ledger, &[], &StubExecutor).unwrap();

        let v = ok(&st, "rand_getCompactBlocks", json!([1, 2])).await;
        let rows = v.as_array().unwrap();
        assert_eq!(rows.len(), 1, "the fat block fills the page on its own");
        assert_eq!(rows[0]["height"], 1);
        let txs = rows[0]["transactions"].as_array().unwrap();
        assert_eq!(txs.len(), 600);
        let notes: usize = txs.iter().map(|t| t["commitments"].as_array().unwrap().len()).sum();
        assert_eq!(notes, 2400, "the block is served whole however far past the cap it is: four leaves a bundle");
        assert_eq!(rows[0]["commitments"], json!([]), "and every leaf is attributed to its transaction");
        // The caller resumes at the last height it got plus one and gets the next block.
        let next = ok(&st, "rand_getCompactBlocks", json!([2, 2])).await;
        assert_eq!(next.as_array().unwrap().len(), 1);
        assert_eq!(next[0]["height"], 2);
    }

    /// The two notes the wire does not carry, rendered end to end: a `Withdraw`'s deposit, which
    /// reaches storage as a `cb.deposits` entry, and a `BridgeAttest`'s, which reaches it through
    /// `created_notes`. Both live in one block, in both orders, and both must come back under the
    /// transaction that produced them — which is what `docs/rpc.md` promises a wallet.
    #[tokio::test]
    async fn compact_blocks_attribute_the_notes_the_ledger_derives() {
        for attest_first in [false, true] {
            let (_d, storage, gs, secrets, b1, mut ledger, v) = fixtures::bridged_chain_funded_for_a_withdraw(40);
            let storage = Arc::new(storage);
            let st = state_over(storage.clone(), &gs);
            let time = ledger.height() as u32;
            let withdraw = fixtures::withdraw_tx(gs.chain_id, &v, 2 * bundle_fee(), 0, time, [13; 8]);
            let att =
                fixtures::attest_tx(&ledger, fixtures::attestation(&secrets, &fixtures::recipient(), 1_000, 0), 20);
            let txs = if attest_first { vec![att.clone(), withdraw] } else { vec![withdraw, att.clone()] };
            let b2 = fixtures::make_block_voted(&b1, &mut ledger, txs, &v, &[&v]);
            let withdraw_leaf = b2.deposits[0].index;
            storage.commit(&[b1, b2], &ledger, &[], &StubExecutor).unwrap();
            let expected_deposit = randprotocol_core::ledger::bridge_notes::deposit_note(
                &att,
                ledger.tokens().expect("a bridged genesis lists its tokens"),
                None,
                &StubExecutor,
            )
            .expect("the attestation deposits into a registered asset");

            let v_json = ok(&st, "rand_getCompactBlocks", json!([2, 2])).await;
            let rows = v_json.as_array().unwrap();
            assert_eq!(rows.len(), 1);
            let rendered = rows[0]["transactions"].as_array().unwrap();
            let block = storage.block_by_height(2).unwrap().unwrap();
            assert_eq!(rendered.len(), block.transactions.len(), "attest_first={attest_first}");
            assert_eq!(
                rows[0]["commitments"],
                json!([]),
                "attest_first={attest_first}: every leaf of this block belongs to a transaction"
            );

            // Each transaction owns exactly the slice `commit` appended for it, derived notes
            // included, and the block's transactions together own every leaf stored at height 2.
            let mut total = 0usize;
            for (row, tx) in rendered.iter().zip(&block.transactions) {
                let want = tx.commitments().len() + crate::storage::derived_note_count(tx);
                let got = row["commitments"].as_array().unwrap();
                assert_eq!(got.len(), want, "attest_first={attest_first}: {} owns {want} leaves", tx.hash().to_hex());
                total += got.len();
            }
            assert_eq!(
                total,
                storage.notes_in_heights(2, 2, usize::MAX).unwrap().len(),
                "attest_first={attest_first}: nothing of this block is dropped or double-counted"
            );

            // The withdraw's one note is the leaf the ledger itself named...
            let wi = block.transactions.iter().position(|t| matches!(t.action, Action::Withdraw { .. })).unwrap();
            let w_notes = rendered[wi]["commitments"].as_array().unwrap();
            assert_eq!(w_notes.len(), 1, "attest_first={attest_first}");
            assert_eq!(w_notes[0]["index"], withdraw_leaf, "attest_first={attest_first}");
            // ...and the attest's deposit rides with its bundle's four slots, last of the five.
            let ai = block.transactions.iter().position(|t| matches!(t.action, Action::BridgeAttest { .. })).unwrap();
            let a_notes = rendered[ai]["commitments"].as_array().unwrap();
            assert_eq!(a_notes.len(), 5, "attest_first={attest_first}: four bundle slots and the deposit");
            assert_eq!(a_notes[4]["cm"], word8_to_hex(&expected_deposit.0), "attest_first={attest_first}");
            assert_eq!(
                a_notes[4]["envelope"],
                envelope_json(&expected_deposit.1),
                "attest_first={attest_first}: the envelope the chain sealed, not the action's"
            );
        }
    }

    /// Headers over a range, capped like `rand_getCompactBlocks` and truncated at the head — no
    /// `transactions` field, since that is `rand_getBlockByHeight`'s job.
    #[tokio::test]
    async fn get_blocks_serves_headers_in_a_capped_range() {
        let (_d, storage, gs, blocks) = fixtures::chain_fixture(3);
        let st = state_over(Arc::new(storage), &gs);
        let v = ok(&st, "rand_getBlocks", json!([1, 3])).await;
        let list = v.as_array().unwrap();
        assert_eq!(list.len(), 3);
        assert_eq!(list[0]["height"], 1);
        assert_eq!(list[2]["hash"], blocks[2].block.hash().to_hex());
        assert!(list[0].get("transactions").is_none(), "headers only");
        assert_eq!(list[0]["tx_count"], blocks[0].block.transactions.len());
        let v = ok(&st, "rand_getBlocks", json!([2, 500])).await;
        assert_eq!(v.as_array().unwrap().len(), 2, "past the head is truncated");
        let e = call(&st, "rand_getBlocks", json!([3, 1])).await.err().unwrap();
        assert_eq!(e.code, -32602);
    }

    // --------------------------------------------------------- viewing keys
    //
    /// Audit v3, VK-3 (decision D5: the facility is for this node's own explorer). Nothing in the
    /// RPC authenticates anyone, so a stranger who could import would fill all 64 slots and lock
    /// the operator out until a restart, or keep scans running against the node. The methods
    /// answer loopback only unless the operator opened them.
    #[tokio::test]
    async fn viewing_methods_answer_loopback_only_unless_opened() {
        use crate::viewing::testkit::{key_vk, nk_hex};
        let (_d, st, _gs) = chain();
        let nk = nk_hex(&key_vk(1));
        for method in ["rand_importViewingKey", "rand_getViewingNotes", "rand_removeViewingKey"] {
            let e = call_from(&st, "203.0.113.9:4000", method, json!([nk])).await.unwrap_err();
            assert_eq!(e.code, -32000, "{method}");
            assert!(e.message.contains("loopback"), "{method}: {}", e.message);
        }
        // The same call from loopback is served.
        assert!(call_from(&st, "127.0.0.1:4000", "rand_importViewingKey", json!([nk])).await.is_ok());
        // And an operator who opened the facility is served from anywhere.
        let open = RpcState { viewing_open: true, ..st.clone() };
        assert!(call_from(&open, "203.0.113.9:4000", "rand_importViewingKey", json!([nk])).await.is_ok());
    }

    // Node-side import (`rand_importViewingKey` + `rand_getViewingNotes`, the Zcash
    // `z_importviewingkey` analogue) and the per-transaction disclosure check
    // (`rand_checkTransaction`, Monero's `check_tx_proof`). The fixture chain every case here
    // runs on: block 1 pays Alice 500 (sealed by Bob) and Bob 700 (sealed by Alice) in one
    // bundle, block 2 pays Alice 900 — on top of one genesis alloc, so five leaves.

    /// The two-block chain above, plus the running ledger and tip so a test can extend it, and
    /// the three notes (which cannot be rebuilt later: `Note::new` draws a fresh `r`).
    fn viewing_chain() -> (
        tempfile::TempDir,
        RpcState,
        randprotocol_core::Ledger,
        randprotocol_core::Block,
        randprotocol_zkvm::notes::Note,
        randprotocol_zkvm::notes::Note,
        randprotocol_zkvm::notes::Note,
    ) {
        use crate::viewing::testkit::{key_vk, note_for, sealed_to};
        use randprotocol_zkvm::viewing::TxKey;

        let gs = genesis_with(7, vec![alloc_note(20, 1_000)]);
        let (dir, st) = state_for(&gs);
        let mut ledger = gs.ledger.clone();
        let (alice, bob) = (key_vk(1), key_vk(2));

        let a500 = note_for(&alice, &bob, 500);
        let b700 = note_for(&bob, &alice, 700);
        let mut bundle =
            fixtures::bundle(&ledger, [[31; 8], [32; 8]], [a500.commitment(), b700.commitment()], bundle_fee());
        bundle.envelopes[0] = sealed_to(&bob, &alice, &a500, &TxKey([11; 32]));
        bundle.envelopes[1] = sealed_to(&alice, &bob, &b700, &TxKey([12; 32]));
        let tx1 = randprotocol_core::confidential::StubExecutor::bound(Transaction::shielded(gs.chain_id, bundle, Action::None));
        let b1 = make_block(&gs.block, &mut ledger, vec![tx1], &key(1));
        st.storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();

        let a900 = note_for(&alice, &bob, 900);
        let mut bundle = fixtures::bundle(&ledger, [[33; 8], [34; 8]], [a900.commitment(), [44; 8]], bundle_fee());
        bundle.envelopes[0] = sealed_to(&bob, &alice, &a900, &TxKey([13; 32]));
        bundle.envelopes[1] = fixtures::env(9);
        let tx2 = randprotocol_core::confidential::StubExecutor::bound(Transaction::shielded(gs.chain_id, bundle, Action::None));
        let b2 = make_block(&b1, &mut ledger, vec![tx2], &key(1));
        st.storage.commit(std::slice::from_ref(&b2), &ledger, &[], &StubExecutor).unwrap();

        (dir, st, ledger, b2.block, a500, b700, a900)
    }

    /// Import a key, scan, and read back exactly that key's view of the pool: Alice's two
    /// receipts and the note she sent, in tree order — and, for Bob, the mirror image.
    #[tokio::test]
    async fn import_and_scan_finds_the_keys_notes_and_nobody_elses() {
        use crate::viewing::testkit::{key_vk, nk_hex};
        let (_d, st, ..) = viewing_chain();
        let (alice, bob) = (key_vk(1), key_vk(2));

        let v = ok(&st, "rand_importViewingKey", json!([nk_hex(&alice)])).await;
        assert_eq!(v, json!({ "imported": true, "rescan_from_height": 0, "viewing_keys": 1 }));
        // Re-importing the same key is a no-op, not a second key and not a rescan.
        let v = ok(&st, "rand_importViewingKey", json!([nk_hex(&alice)])).await;
        assert_eq!((&v["imported"], &v["viewing_keys"]), (&json!(false), &json!(1)));

        let v = ok(&st, "rand_getViewingNotes", json!([nk_hex(&alice)])).await;
        assert_eq!((&v["scanned_index"], &v["next_index"], &v["complete"]), (&json!(9), &json!(9), &json!(true)));
        let rows = v["notes"].as_array().unwrap();
        assert_eq!(rows.len(), 3);
        // In tree order: received 500 at height 1, sent 700 at height 1, received 900 at 2 —
        // each bundle four leaves, the two dummy slots opening to nobody.
        assert_eq!((&rows[0]["index"], &rows[0]["role"], &rows[0]["height"]), (&json!(1), &json!("received"), &json!(1)));
        assert_eq!((&rows[1]["index"], &rows[1]["role"]), (&json!(2), &json!("sent")));
        assert_eq!((&rows[2]["index"], &rows[2]["role"], &rows[2]["height"]), (&json!(5), &json!("received"), &json!(2)));
        // Amounts are strings, like every amount this RPC reports as chain state.
        assert_eq!(rows[0]["note"]["amount"], "500");
        assert_eq!(rows[1]["note"]["amount"], "700");
        assert_eq!(rows[2]["note"]["amount"], "900");
        // A received row carries the nullifier (a function of this key) and its spent state; a
        // sent row has neither — the note belongs to someone else.
        assert!(rows[0]["nullifier"].is_string());
        assert_eq!(rows[0]["spent"], false);
        assert!(rows[1]["nullifier"].is_null());
        assert!(rows[1]["spent"].is_null());

        // Bob's key sees the mirror image: he sent the 500 and the 900, and owns the 700.
        ok(&st, "rand_importViewingKey", json!([nk_hex(&bob)])).await;
        let v = ok(&st, "rand_getViewingNotes", json!([nk_hex(&bob)])).await;
        let roles: Vec<&str> = v["notes"].as_array().unwrap().iter().map(|r| r["role"].as_str().unwrap()).collect();
        assert_eq!(roles, ["sent", "received", "sent"]);

        // A key nobody imported is not-found; a malformed one is a parameter error, on both
        // methods, before any storage read.
        let err = call(&st, "rand_getViewingNotes", json!([nk_hex(&key_vk(9))])).await.unwrap_err();
        assert_eq!(err.code, -32001);
        for bad in ["zz", "00", "abab"] {
            assert_eq!(call(&st, "rand_importViewingKey", json!([bad])).await.unwrap_err().code, -32602, "{bad}");
            assert_eq!(call(&st, "rand_getViewingNotes", json!([bad])).await.unwrap_err().code, -32602, "{bad}");
        }
    }

    /// The rescan floor: importing from height 2 never touches block 1's leaves, so the one note
    /// found is the 900 — and the reply still reports the whole tree was walked from there.
    #[tokio::test]
    async fn import_with_a_rescan_height_skips_earlier_notes() {
        use crate::viewing::testkit::{key_vk, nk_hex};
        let (_d, st, ..) = viewing_chain();
        let alice = key_vk(1);
        let v = ok(&st, "rand_importViewingKey", json!([nk_hex(&alice), 2])).await;
        assert_eq!(v, json!({ "imported": true, "rescan_from_height": 2, "viewing_keys": 1 }));
        let v = ok(&st, "rand_getViewingNotes", json!([nk_hex(&alice)])).await;
        assert_eq!(v["complete"], true);
        let rows = v["notes"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!((&rows[0]["index"], &rows[0]["note"]["amount"]), (&json!(5), &json!("900".to_string())));
    }

    /// A spend shows up as soon as its nullifier is committed: the received note's `spent` flips
    /// and the nullifier the row already carried is the one the chain published.
    #[tokio::test]
    async fn viewing_notes_report_a_spend_once_its_nullifier_lands() {
        use crate::viewing::testkit::{key_vk, nk_hex};
        let (_d, st, mut ledger, parent, a500, _, _) = viewing_chain();
        let alice = key_vk(1);
        ok(&st, "rand_importViewingKey", json!([nk_hex(&alice)])).await;

        let nf = alice.nullifier(&a500.commitment());
        let tx = fixtures::bundle_tx(&ledger, [nf, [77; 8]], [[55; 8], [56; 8]], bundle_fee());
        let b3 = make_block(&parent, &mut ledger, vec![tx], &key(1));
        st.storage.commit(std::slice::from_ref(&b3), &ledger, &[], &StubExecutor).unwrap();

        let v = ok(&st, "rand_getViewingNotes", json!([nk_hex(&alice)])).await;
        let rows = v["notes"].as_array().unwrap();
        // The scan also picked up the new block's four leaves (placeholder envelopes, no match),
        // and the 500 is now spent — by exactly the nullifier the row reports.
        assert_eq!(v["scanned_index"], 13);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["nullifier"], word8_to_hex(&nf));
        assert_eq!(rows[0]["spent"], true);
        assert_eq!(rows[2]["spent"], false, "the 900 is untouched");
    }

    /// The import cap: `MAX_VIEWING_KEYS` distinct keys and no more; a key already held is still
    /// a no-op at the cap.
    #[tokio::test]
    async fn the_import_cap_is_enforced() {
        let gs = fixtures::genesis(7);
        let (_d, st) = state_for(&gs);
        for i in 0..crate::viewing::MAX_VIEWING_KEYS {
            let v = ok(&st, "rand_importViewingKey", json!([word8_to_hex(&[i as u32 + 1; 8])])).await;
            assert_eq!(v["viewing_keys"], i + 1);
        }
        let err = call(&st, "rand_importViewingKey", json!([word8_to_hex(&[0xbeef; 8])])).await.unwrap_err();
        assert_eq!(err.code, -32000);
        assert!(err.message.contains(&crate::viewing::MAX_VIEWING_KEYS.to_string()), "{}", err.message);
        let v = ok(&st, "rand_importViewingKey", json!([word8_to_hex(&[1u32; 8])])).await;
        assert_eq!(v["imported"], false);
    }

    /// Monero's `check_tx_proof` shape: the key that sealed a slot discloses exactly that slot's
    /// note, bound to its on-chain commitment and leaf; any other key discloses nothing.
    #[tokio::test]
    async fn check_transaction_discloses_what_the_key_sealed_and_nothing_more() {
        let (_d, st, _ledger, _parent, a500, b700, _a900) = viewing_chain();
        let tx1 = st.storage.block_by_height(1).unwrap().unwrap().transactions[0].clone();

        // The key that sealed the 500 discloses exactly it: slot 0 of the bundle, at leaf 1.
        let v = ok(&st, "rand_checkTransaction", json!([tx1.hash().to_hex(), hex::encode([11u8; 32])])).await;
        assert_eq!((&v["tx"], &v["height"]), (&json!(tx1.hash().to_hex()), &json!(1)));
        let d = v["disclosed"].as_array().unwrap();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0]["output"], "bundle:0");
        assert_eq!((&d[0]["cm"], &d[0]["index"]), (&json!(word8_to_hex(&a500.commitment())), &json!(1)));
        assert_eq!((&d[0]["note"]["amount"], &d[0]["note"]["pk"]), (&json!("500".to_string()), &json!(word8_to_hex(&a500.pk))));
        // This chain's genesis carries no `envelope_bytes`, so the sealed shape is legacy and
        // carries no memo at all.
        assert_eq!(d[0]["note"]["memo"], Value::Null);

        // The other slot's key discloses the 700; a key that sealed nothing in this transaction
        // discloses nothing — the negative case is an empty list, never an error.
        let v = ok(&st, "rand_checkTransaction", json!([tx1.hash().to_hex(), hex::encode([12u8; 32])])).await;
        let d = v["disclosed"].as_array().unwrap();
        assert_eq!(d.len(), 1);
        assert_eq!((&d[0]["output"], &d[0]["note"]["pk"]), (&json!("bundle:1".to_string()), &json!(word8_to_hex(&b700.pk))));
        let v = ok(&st, "rand_checkTransaction", json!([tx1.hash().to_hex(), hex::encode([99u8; 32])])).await;
        assert_eq!(v["disclosed"], json!([]));

        // An unknown transaction is null; malformed parameters are -32602, and the key is parsed
        // before the hash is ever looked up (cheap before expensive).
        assert_eq!(ok(&st, "rand_checkTransaction", json!([Hash::ZERO.to_hex(), hex::encode([11u8; 32])])).await, Value::Null);
        for bad in ["zz", "00", "abab"] {
            assert_eq!(call(&st, "rand_checkTransaction", json!([Hash::ZERO.to_hex(), bad])).await.unwrap_err().code, -32602, "{bad}");
        }
        assert_eq!(call(&st, "rand_checkTransaction", json!(["zz", hex::encode([11u8; 32])])).await.unwrap_err().code, -32602);
    }

    /// Task 6 (spec 2026-09-26 §2.4): on a chain whose genesis declares `envelope_bytes`, a
    /// disclosure carries the memo the sender sealed — and `None` (never an empty string) for a
    /// slot sealed with no memo at all, even in the memo-carrying format.
    #[tokio::test]
    async fn check_transaction_discloses_the_memo_on_a_memo_chain() {
        use crate::viewing::testkit::key_vk;
        use randprotocol_core::notes::{EnvelopeFormat, MEMO_ENVELOPE_BYTES};
        use randprotocol_zkvm::address::{address_of, seal_note_as};
        use randprotocol_zkvm::viewing::TxKey;

        // No alloc: an alloc note's own envelope would have to be exactly `envelope_bytes` too
        // (`Genesis::build`'s `AllocEnvelopeSize` check), and this test cares only about the
        // bundle's own envelopes below.
        let mut g = crate::storage::fixtures::genesis_file_of(7, &[&key(1)], vec![], randprotocol_core::genesis::EPOCH_BLOCKS_DEFAULT);
        g.envelope_bytes = Some(MEMO_ENVELOPE_BYTES as u32);
        let gs = g.build(&StubExecutor).unwrap();
        let (_d, st) = state_for(&gs);
        let mut ledger = gs.ledger.clone();
        let (alice, bob) = (key_vk(1), key_vk(2));

        let a500 = crate::viewing::testkit::note_for(&alice, &bob, 500);
        let b700 = crate::viewing::testkit::note_for(&bob, &alice, 700);
        let mut bundle = fixtures::bundle(&ledger, [[31; 8], [32; 8]], [a500.commitment(), b700.commitment()], bundle_fee());
        // Under `envelope_bytes` every one of the four slots must be exactly that long (spec
        // §2.4), not just the two this test opens — pad the dummy slots to the declared length.
        for e in bundle.envelopes.iter_mut() {
            *e = Envelope { kem_ct: vec![], to_receiver: vec![], to_sender: vec![], body: vec![9; MEMO_ENVELOPE_BYTES] };
        }
        bundle.envelopes[0] =
            seal_note_as(EnvelopeFormat::Memo, &bob, &address_of(&alice), &a500, &TxKey([11; 32]), "invoice 7").unwrap();
        bundle.envelopes[1] = seal_note_as(EnvelopeFormat::Memo, &alice, &address_of(&bob), &b700, &TxKey([12; 32]), "").unwrap();
        let tx1 = randprotocol_core::confidential::StubExecutor::bound(Transaction::shielded(gs.chain_id, bundle, Action::None));
        let b1 = make_block(&gs.block, &mut ledger, vec![tx1.clone()], &key(1));
        st.storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();

        let v = ok(&st, "rand_checkTransaction", json!([tx1.hash().to_hex(), hex::encode([11u8; 32])])).await;
        let d = v["disclosed"].as_array().unwrap();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0]["note"]["memo"], json!("invoice 7"));

        // The other slot was sealed in the same memo-carrying format, but with an empty memo —
        // it discloses no memo at all, not an empty string.
        let v = ok(&st, "rand_checkTransaction", json!([tx1.hash().to_hex(), hex::encode([12u8; 32])])).await;
        let d = v["disclosed"].as_array().unwrap();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0]["note"]["memo"], Value::Null);
    }

    /// The new methods sit inside the same sequential batch as every other: the import lands
    /// before the read that follows it in the array, and the replies line up by position.
    #[tokio::test]
    async fn the_viewing_methods_are_batch_safe() {
        use crate::viewing::testkit::{key_vk, nk_hex};
        let (_d, st, ..) = viewing_chain();
        let tx1 = st.storage.block_by_height(1).unwrap().unwrap().transactions[0].clone();
        let (_, Json(v)) = handle(
            State(st.clone()),
            axum::extract::ConnectInfo("127.0.0.1:9000".parse().unwrap()),
            Ok(Json(json!([
                { "jsonrpc": "2.0", "id": 1, "method": "rand_importViewingKey", "params": [nk_hex(&key_vk(1))] },
                { "jsonrpc": "2.0", "id": 2, "method": "rand_getViewingNotes", "params": [nk_hex(&key_vk(1))] },
                { "jsonrpc": "2.0", "id": 3, "method": "rand_checkTransaction", "params": [tx1.hash().to_hex(), hex::encode([11u8; 32])] }
            ]))),
        )
        .await;
        let rows = v.as_array().unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["result"]["imported"], true);
        assert_eq!(rows[1]["result"]["notes"].as_array().unwrap().len(), 3);
        assert_eq!(rows[2]["result"]["disclosed"].as_array().unwrap().len(), 1);
    }

    // --------------------------------------------------------- batch requests
    //
    // These drive the axum handler directly rather than through `call`/`ok`, which go straight to
    // `dispatch`: batching lives in `handle`, above the dispatcher, and the shape under test is
    // the HTTP reply — its status as well as its body.

    /// A JSON array of request objects comes back as an array of responses, in order, one per
    /// request — including the errors, so a client can correlate by position as well as by id.
    #[tokio::test]
    async fn a_batch_answers_every_request_in_order() {
        let (_d, st, _gs) = chain();
        let (code, Json(v)) = handle(
            State(st.clone()),
            axum::extract::ConnectInfo("127.0.0.1:9000".parse().unwrap()),
            Ok(Json(json!([
                { "jsonrpc": "2.0", "id": 1, "method": "rand_chainId", "params": [] },
                { "jsonrpc": "2.0", "id": "two", "method": "rand_getTreeInfo", "params": [] },
                { "jsonrpc": "2.0", "id": 3, "method": "rand_nope", "params": [] }
            ]))),
        )
        .await;
        assert_eq!(code, StatusCode::OK, "a parsed body is always 200, errors inside it or not");
        let rows = v.as_array().unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!((&rows[0]["id"], &rows[0]["result"]), (&json!(1), &json!(st.chain_id)));
        assert_eq!(rows[1]["id"], json!("two"));
        assert_eq!(rows[1]["result"]["next_index"], 6);
        assert_eq!((&rows[2]["id"], &rows[2]["error"]["code"]), (&json!(3), &json!(-32601)));
        // A single request object still answers with a single object, exactly as before.
        let (_, Json(one)) = handle(
            State(st.clone()),
            axum::extract::ConnectInfo("127.0.0.1:9000".parse().unwrap()),
            Ok(Json(json!({ "jsonrpc": "2.0", "id": 9, "method": "rand_chainId", "params": [] }))),
        )
        .await;
        assert_eq!(one["result"], json!(st.chain_id));
        assert!(one.get("error").is_none());
    }

    /// The three shapes a batch can get wrong, each a single error object rather than an array —
    /// there is no per-request id to attach them to.
    #[tokio::test]
    async fn a_malformed_batch_is_one_invalid_request_error() {
        let (_d, st, _gs) = chain();
        let err = |v: Value| async {
            let (_, Json(r)) = handle(State(st.clone()), axum::extract::ConnectInfo("127.0.0.1:9000".parse().unwrap()), Ok(Json(v))).await;
            r
        };

        let empty = err(json!([])).await;
        assert_eq!(empty["error"]["code"], -32600);
        assert_eq!(empty["id"], Value::Null);

        let over: Vec<Value> = (0..=MAX_BATCH)
            .map(|i| json!({ "jsonrpc": "2.0", "id": i, "method": "rand_chainId", "params": [] }))
            .collect();
        let big = err(json!(over)).await;
        assert_eq!(big["error"]["code"], -32600);
        assert!(big["error"]["message"].as_str().unwrap().contains(&MAX_BATCH.to_string()));

        // Not an object and not an array.
        assert_eq!(err(json!("hello")).await["error"]["code"], -32600);
    }

    /// Notifications are refused rather than silently dropped: every request here either reads (the
    /// answer is the point) or submits (a dropped submission is an invisible wallet bug), and
    /// refusing keeps one response per request so a client can correlate by position.
    #[tokio::test]
    async fn a_notification_is_refused_with_a_null_id() {
        let (_d, st, _gs) = chain();
        let (_, Json(v)) = handle(
            State(st.clone()),
            axum::extract::ConnectInfo("127.0.0.1:9000".parse().unwrap()),
            Ok(Json(json!([
                { "jsonrpc": "2.0", "method": "rand_chainId", "params": [] },
                { "jsonrpc": "2.0", "id": null, "method": "rand_chainId", "params": [] }
            ]))),
        )
        .await;
        let rows = v.as_array().unwrap();
        assert_eq!(rows.len(), 2, "one response per request, notifications included");
        assert_eq!(rows[0]["error"]["code"], -32600);
        assert!(rows[0]["error"]["message"].as_str().unwrap().contains("notification"));
        assert_eq!(rows[0]["id"], Value::Null);
        // An explicit null id is a request, not a notification, and is answered as always.
        assert_eq!(rows[1]["result"], json!(st.chain_id));
    }

    /// A request object that does not deserialize at all still gets a response, with the id it
    /// carried if it carried a readable one.
    #[tokio::test]
    async fn an_undecodable_request_object_still_gets_a_response() {
        let (_d, st, _gs) = chain();
        let (_, Json(v)) = handle(
            State(st.clone()),
            axum::extract::ConnectInfo("127.0.0.1:9000".parse().unwrap()),
            Ok(Json(json!([
                { "jsonrpc": "2.0", "id": 4 },                      // no method
                { "jsonrpc": "2.0", "id": 5, "method": 7 }          // method is not a string
            ]))),
        )
        .await;
        let rows = v.as_array().unwrap();
        assert_eq!(rows.len(), 2);
        for (i, row) in rows.iter().enumerate() {
            assert_eq!(row["error"]["code"], -32600, "row {i}");
            assert_eq!(row["id"], json!(4 + i as u64), "the id is echoed even when nothing else parses");
        }
    }

    /// An element that is not an object at all is an element like any other: it gets its own error
    /// response with a null id, and the valid requests around it are still answered.
    ///
    /// The nested arrays are the case worth pinning: batching is decided once, on the *body*, so an
    /// array inside a batch is a bad request object rather than a second batch to recurse into.
    #[tokio::test]
    async fn a_batch_element_that_is_not_an_object_does_not_lose_its_neighbours() {
        let (_d, st, _gs) = chain();
        let (code, Json(v)) = handle(
            State(st.clone()),
            axum::extract::ConnectInfo("127.0.0.1:9000".parse().unwrap()),
            Ok(Json(json!([
                { "jsonrpc": "2.0", "id": 1, "method": "rand_chainId", "params": [] },
                7,
                "not a request",
                [],
                [{ "jsonrpc": "2.0", "id": 8, "method": "rand_chainId", "params": [] }],
                { "jsonrpc": "2.0", "id": 2, "method": "rand_chainId", "params": [] }
            ]))),
        )
        .await;
        assert_eq!(code, StatusCode::OK);
        let rows = v.as_array().unwrap();
        assert_eq!(rows.len(), 6, "one response per element, whatever the element was");
        assert_eq!(rows[0]["result"], json!(st.chain_id));
        assert_eq!(rows[5]["result"], json!(st.chain_id));
        for (i, row) in rows.iter().enumerate().take(5).skip(1) {
            assert_eq!(row["error"]["code"], -32600, "row {i}");
            assert_eq!(row["id"], Value::Null, "row {i}: nothing to echo");
            assert!(row.get("result").is_none(), "row {i}: an error response carries no result");
        }
    }

    #[tokio::test]
    async fn version_reports_build_and_chain() {
        let gs = genesis_with(7, vec![alloc_note(20, 1_000)]);
        let (_d, st) = state_for(&gs);
        let v = ok(&st, "rand_getVersion", json!([])).await;
        // Not `env!("CARGO_PKG_VERSION")` on both sides: that compares the crate with itself and
        // passed happily through v0.2, v0.3 and v0.4 while the field reported 0.1.0 (audit v3,
        // PROC-3). The workspace version is bumped with each tag, and this is what notices when it
        // is not.
        assert_eq!(v["version"], "0.8.10", "bump the workspace version in Cargo.toml with the tag");
        // The full 40-hex commit, `-dirty` when tracked files differed at build time, or
        // "unknown" when neither git nor a `.git-rev` could say — never a short or stale form.
        let sha = v["git_sha"].as_str().unwrap();
        let commit = sha.strip_suffix("-dirty").unwrap_or(sha);
        assert!(
            sha == "unknown" || (commit.len() == 40 && commit.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())),
            "{v}"
        );
        assert_eq!(v["chain_id"], 7);
        assert!(v["hc_bundle"].is_string());
        assert!(v["hc_auth"].is_null(), "no split authorisation on this chain");
        {
            st.status.write().unwrap().hc_auth = Some(word8_to_hex(&[9; 8]));
        }
        let v = ok(&st, "rand_getVersion", json!([])).await;
        assert_eq!(v["hc_auth"], json!(word8_to_hex(&[9; 8])));
        assert!(v["fri_profile"].is_string());
    }

    #[tokio::test]
    async fn genesis_hash_is_the_stored_one() {
        let gs = genesis_with(7, vec![alloc_note(20, 1_000)]);
        let (_d, st) = state_for(&gs);
        let v = ok(&st, "rand_getGenesisHash", json!([])).await;
        assert_eq!(v, json!(gs.hash().to_hex()));
    }

    #[test]
    fn health_reads_ok_syncing_and_behind() {
        let mut s = NodeStatus { height: 100, sync_target: 101, prune_floor: 0, prune_history_secs: None, ..NodeStatus::default() };
        assert_eq!(health_json(&s), json!({ "status": "ok" }));
        s.sync_target = 140;
        s.sync_inflight_age_ms = Some(20);
        assert_eq!(health_json(&s), json!({ "status": "syncing", "behind": 40 }));
        s.sync_inflight_age_ms = None;
        assert_eq!(health_json(&s), json!({ "status": "behind", "behind": 40 }));
    }

    #[test]
    fn health_reports_disk_low_ahead_of_everything_else() {
        let s = NodeStatus { disk_low: true, disk_free_bytes: 123, sync_inflight_age_ms: Some(5), ..NodeStatus::default() };
        let v = health_json(&s);
        assert_eq!(v["status"], "disk_low");
        assert_eq!(v["free_bytes"], "123");
    }

    /// OPS-601: the early warning rides beside the status word, never replacing it (a roll waits
    /// on `ok`), and carries the free bytes and the measured days left.
    #[test]
    fn health_carries_disk_warn_beside_the_status_word() {
        let s = NodeStatus {
            disk_warn: true,
            disk_free_bytes: 10 << 30,
            disk_bytes_per_day: Some(5 << 30),
            disk_days_left: Some(1.2),
            ..NodeStatus::default()
        };
        let v = health_json(&s);
        assert_eq!(v["status"], "ok");
        assert_eq!(v["disk_warn"], true);
        assert_eq!(v["free_bytes"], (10u64 << 30).to_string());
        assert_eq!(v["disk_bytes_per_day"], (5u64 << 30).to_string());
        assert_eq!(v["disk_days_left"], 1.2);
        let quiet = health_json(&NodeStatus::default());
        assert_eq!(quiet, json!({ "status": "ok" }), "no warning, no extra keys");
    }

    /// Twelve timed blocks, pruned to a floor of 10, behind the RPC.
    fn pruned_state() -> (tempfile::TempDir, RpcState, GenesisState, Vec<randprotocol_core::consensus::CommittedBlock>) {
        let (dir, st, gs, blocks) = crate::storage::fixtures::timed_chain(12);
        assert_eq!(st.prune_history(u64::MAX, 10, crate::storage::PRUNE_PASS_MAX).unwrap(), 9);
        let st = Arc::new(st);
        let state = state_over(st, &gs);
        (dir, state, gs, blocks)
    }

    #[tokio::test]
    async fn a_pruned_height_answers_32010_with_the_floor_and_an_unknown_height_above_it_does_not() {
        let (_dir, st, _gs, blocks) = pruned_state();
        let e = call(&st, "rand_getBlockByHeight", json!([3])).await.unwrap_err();
        assert_eq!(e.code, -32010);
        assert_eq!(e.message, "pruned: height 3 is below this node's retention floor 10");
        assert_eq!(e.data, Some(json!({ "floor": 10 })));
        assert_eq!(ok(&st, "rand_getBlockByHeight", json!([99])).await, Value::Null);
        assert!(ok(&st, "rand_getBlockByHeight", json!([11])).await.is_object());
        // Ranges starting below the floor are refused rather than served empty.
        assert_eq!(call(&st, "rand_getBlocks", json!([3, 11])).await.unwrap_err().code, -32010);
        assert_eq!(call(&st, "rand_getCompactBlocks", json!([3, 11])).await.unwrap_err().code, -32010);
        assert_eq!(ok(&st, "rand_getBlocks", json!([10, 12])).await.as_array().unwrap().len(), 3);
        // Finality by height, and by a pruned hash (null + floor).
        assert_eq!(call(&st, "rand_getFinality", json!([3])).await.unwrap_err().code, -32010);
        let pruned_hash = blocks[2].block.hash().to_hex();
        let e = call(&st, "rand_getBlockByHash", json!([pruned_hash])).await;
        assert_eq!(e.unwrap(), Value::Null);
        // Genesis is never pruned.
        assert!(ok(&st, "rand_getBlockByHeight", json!([0])).await.is_object());
        // A range that starts at genesis but reaches pruned heights is refused, keyed on height 1.
        let e = call(&st, "rand_getBlocks", json!([0, 20])).await.unwrap_err();
        assert_eq!(e.code, -32010);
        assert_eq!(e.message, "pruned: height 1 is below this node's retention floor 10");
        assert_eq!(call(&st, "rand_getCompactBlocks", json!([0, 20])).await.unwrap_err().code, -32010);
        // Genesis alone is still served.
        assert_eq!(ok(&st, "rand_getBlocks", json!([0, 0])).await.as_array().unwrap().len(), 1);
        // `rand_getReceipts` is a range method too: a range reaching below the floor is refused
        // rather than silently answering an empty page (final-review fix #4).
        let pid = Hash::ZERO.to_hex();
        assert_eq!(call(&st, "rand_getReceipts", json!([pid, 0, 20])).await.unwrap_err().code, -32010);
        assert!(ok(&st, "rand_getReceipts", json!([pid, 10, 12])).await.is_object());
    }

    #[tokio::test]
    async fn a_transaction_whose_block_is_pruned_answers_32010_not_block_missing() {
        let (_dir, st, _gs, blocks) = pruned_state();
        let tx = blocks[2].block.transactions[0].hash();
        // Re-insert the location row by hand: the shape of a row the pass could not resolve.
        st.storage.put_tx_location_for_test(&tx, 3, 0).unwrap();
        let e = call(&st, "rand_getTransaction", json!([tx.to_hex()])).await.unwrap_err();
        assert_eq!(e.code, -32010);
        assert_eq!(e.data, Some(json!({ "floor": 10 })));
        let e = call(&st, "rand_checkTransaction", json!([tx.to_hex(), hex::encode([1u8; 32])])).await.unwrap_err();
        assert_eq!(e.code, -32010);
        // A hash with no row at all keeps today's null, and status keeps `unknown` with the floor.
        assert_eq!(ok(&st, "rand_getTransaction", json!([Hash::ZERO.to_hex()])).await, Value::Null);
        let v = ok(&st, "rand_getTransactionStatus", json!([[Hash::ZERO.to_hex()]])).await;
        assert_eq!(v[0]["status"], "unknown");
        assert_eq!(v[0]["floor"], 10);
    }

    #[tokio::test]
    async fn rand_status_reports_the_floor_and_the_window() {
        let (_dir, st, _gs, _blocks) = pruned_state();
        let v = ok(&st, "rand_status", json!([])).await;
        assert_eq!(v["prune_floor"], 0, "the status struct is filled by the node loop, absent here");
        assert!(v.get("prune_history_secs").is_some());
    }

    /// Plan Task 2b: `rand_status.msauth_key` names where the multisig auth verifier key came
    /// from — `"absent"` by default (no `hc_auth_multisig`), `"loaded"` from the pinned blob,
    /// `"built"` under `--build-msauth-key`.
    #[tokio::test]
    async fn rand_status_reports_the_msauth_key_source() {
        use crate::msauth_key::MsauthKeySource;
        let (_dir, st, _gs, _blocks) = pruned_state();
        assert_eq!(ok(&st, "rand_status", json!([])).await["msauth_key"], "absent");
        for (source, want) in [(MsauthKeySource::Loaded, "loaded"), (MsauthKeySource::Built, "built"), (MsauthKeySource::Absent, "absent")] {
            st.status.write().unwrap().msauth_key = source;
            assert_eq!(ok(&st, "rand_status", json!([])).await["msauth_key"], want);
            assert_eq!(source.as_str(), want);
        }
    }
}
