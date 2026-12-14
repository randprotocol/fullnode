//! The node event loop: owns the HotStuff replica, mempool, storage handle and
//! network handle; turns consensus `Action`s into I/O and network events into
//! consensus input.

use crate::admission::{self, AdmissionBudget, AdmissionCharge, GossipOutcome, Verdict, VerifySource, VerifyLimits};
use crate::compact;
use crate::constraint_set::{Binding, Truncation};
use crate::dandelion::{Dandelion, DandelionConfig, DandelionStats, Decision, Edge, EmbargoAction, FluffReason, LoopAction};
use crate::mempool::{Mempool, MempoolError};
use crate::network::{
    self, CompactBlock, GossipId, GossipMessage, NetworkConfig, NetworkEvent, NetworkHandle, Status, SyncRequest, SyncResponse,
};
use crate::rpc::{self, NodeCommand, NodeStatus, RpcState};
use crate::storage::{Storage, VerifyMode};
use anyhow::{anyhow, Context, Result};
use libp2p::{Multiaddr, PeerId};
use randprotocol_core::confidential::ConfidentialExecutor;
use randprotocol_core::consensus::{Action, CommittedBlock, ConsensusConfig, ConsensusError, ConsensusMessage, HotStuff, NotHeld, PreApplied};
use randprotocol_core::Block;
use randprotocol_core::genesis::{Genesis, GenesisState};
use randprotocol_core::{Hash, Keypair, Ledger, ShieldedAddress, Transaction, ValidatorSet, Word8, FAUCET_MAX_UNITS};
use randprotocol_zkvm::executor::ZkExecutor;
use randprotocol_zkvm::notes::{Note, SpendKey};
use randprotocol_zkvm::viewing::TxKey;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering, Ordering::SeqCst};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, mpsc, oneshot};

const SYNC_BATCH: u32 = 100;

/// Smallest batch the client falls back to after a failure. One block always fits, whatever it
/// carries.
const SYNC_BATCH_MIN: u32 = 1;

/// Charged to every batch before its first block: the CBOR framing around the blocks themselves
/// (the `SyncResponse::Blocks` variant, and the array header, which grows to 9 bytes at most).
/// Generous on purpose — the budget should over-estimate the response, never under-estimate it.
const SYNC_RESPONSE_FRAMING_BYTES: u64 = 64;

/// How long the node waits for a sync response before it abandons the request, on a default
/// chain; a running node uses its own [`network::WireLimits::sync_request_timeout`] (the same
/// floor, raised for a chain whose sync responses may weigh more).
///
/// The wire's own timeout, deliberately. A shorter deadline here abandons a request that is still
/// alive, and the node then discarded the response when it arrived: the 10 s give-up this replaces
/// meant only a batch answered inside 10 s counted, and a 1-vCPU droplet serving 100 blocks from
/// RocksDB on the same event loop that verifies proofs frequently took longer. This is an upper
/// bound rather than the usual case — a request that fails reports `SyncFailed` and is re-picked at
/// once.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) const SYNC_GIVE_UP: Duration = network::SYNC_REQUEST_TIMEOUT;

#[derive(Clone, Debug)]
pub struct NodeConfig {
    pub datadir: PathBuf,
    pub seed: [u8; 32],
    /// The key file's signature scheme (issue #214): the node's key is `seed` under it.
    pub scheme: randprotocol_core::crypto::SigScheme,
    pub listen: Vec<Multiaddr>,
    pub bootstrap: Vec<Multiaddr>,
    pub rpc_addr: SocketAddr,
    pub enable_mdns: bool,
    pub validator: bool,
    pub block_interval: Duration,
    pub base_timeout: Duration,
    pub max_timeout: Duration,
    /// Chain integrity check at startup; damaged tail is truncated and resynced from peers.
    pub verify: VerifyMode,
    /// Let the viewing-key RPC methods answer callers that are not on loopback. Off by default:
    /// nothing in the RPC authenticates anyone, and the facility is meant for this node's own
    /// explorer (audit v3, VK-3).
    pub viewing_open: bool,
    /// Keep the raw proofs of sealed bundles (spec §6.2's archive flag): the pruning pass
    /// never runs when set.
    pub keep_raw_proofs: bool,
    /// Refuse to start with less than this free on the data directory's filesystem, and report
    /// `disk_low` in `rand_getHealth` under [`disk::DISK_LOW_FACTOR`] times it (audit v4 OPS-3).
    /// `--min-free-disk-mb`, default 1 GB; zero disables the guard.
    pub min_free_disk_bytes: u64,
    /// Proof-verification workers (`--verify-workers`); `None` sizes them to the host
    /// ([`VerifyLimits::for_host`], spec 2026-10-05 §6).
    pub verify_workers: Option<usize>,
    /// CON-601: the highest state-proof tier this node verifies for its pool without a built key
    /// (`--max-state-proof-tier`); `None` sizes it to the host
    /// ([`crate::mempool::state_proof_tier_cap_for`]: the memory left for a key build, audit v13
    /// CON-701).
    pub state_proof_tier_cap: Option<u8>,
    /// MSA-4: the multisig register size at which this node stops pooling `CreateMultisig`
    /// (`--max-multisig-accounts`); `None`, the default, is no cap. Node policy only.
    pub multisig_account_cap: Option<u64>,
    /// Apply incoming proposals on the consensus loop, as before (`--apply-proposals-inline`,
    /// spec 2026-10-11 off-loop apply §4.5); `false`, the default, applies them on a blocking
    /// worker ([`OFFLOOP_APPLIES`]).
    pub apply_inline: bool,
    /// Keep only this much block history (history pruning spec §1); `None` keeps everything.
    pub prune_history: Option<Duration>,
    /// Spec 2026-09-28 §4.1: price calls by their proof header; None = no policy.
    pub gas_policy: Option<randprotocol_core::gas::GasPolicy>,
    /// Where the precomputed msauth verifier key is read from, and whether a missing one may be
    /// built here (plan Task 2b; consulted only on a chain naming `hc_auth_multisig`).
    pub msauth: crate::msauth_key::MsauthKeyOptions,
    /// CON-601: where the pinned perps state-proof key files are read from (consulted only on a
    /// chain whose genesis lists `perps.state_proof_keys`).
    pub perps_keys: crate::perps_key::PerpsKeyOptions,
}

impl NodeConfig {
    /// The node's key: `seed` under the key file's scheme (issue #214).
    pub fn keypair(&self) -> Result<Keypair, randprotocol_core::crypto::CryptoError> {
        Keypair::from_seed_with(self.scheme, self.seed)
    }
}

/// Handles returned by `Node::start` so tests and the CLI can observe the node.
pub struct NodeHandle {
    pub rpc_addr: SocketAddr,
    pub network: NetworkHandle,
    pub listen_addrs: Vec<Multiaddr>,
    pub status: Arc<RwLock<NodeStatus>>,
    pub storage: Arc<Storage>,
    pub address: randprotocol_core::Address,
    pub task: tokio::task::JoinHandle<Result<()>>,
    pub rpc_task: tokio::task::JoinHandle<()>,
    /// The public listener's bound address and task, when `--public-rpc` was given.
    pub public_rpc_addr: Option<SocketAddr>,
    pub public_rpc_task: Option<tokio::task::JoinHandle<()>>,
    /// What the startup integrity check did (startup-checkpoint spec §4).
    pub startup: StartupVerify,
    /// What Dandelion++ did on this node (issue #145): for tests and in-process readers only,
    /// never served over RPC ([`DandelionStats`]).
    pub dandelion: Arc<DandelionStats>,
    /// The state-proof tier cap the node's pool started with (audit v14, CON-701: under
    /// `--max-state-proof-tier` the flag; otherwise the held startup default,
    /// [`crate::mempool::startup_state_proof_tier_cap`]). For tests and in-process readers; the
    /// node re-reads its own on the status tick.
    pub state_proof_tier_cap: u8,
}

impl NodeHandle {
    /// Stop the node loop, the RPC server and the network task, releasing the
    /// database so the data directory can be reopened.
    pub async fn shutdown(self) {
        self.network.shutdown().await;
        self.task.abort();
        self.rpc_task.abort();
        if let Some(t) = &self.public_rpc_task {
            t.abort();
        }
        let _ = self.task.await;
        let _ = self.rpc_task.await;
        if let Some(t) = self.public_rpc_task {
            let _ = t.await;
        }
        drop(self.storage);
    }
}

/// The confidential-computation executor a chain's genesis calls for.
///
/// The ledger gates `Deploy`/`Call` with its own `confidential` flag, so there is no
/// disabled-executor variant to pick between: a node always builds a `ZkExecutor`, including on
/// a chain whose genesis sets `confidential: false`. Building the genesis *state* needs one too
/// — the deposit notes go into a real commitment tree — which is why this takes the raw
/// `Genesis` rather than the built `GenesisState`.
///
/// The concrete type is [`AggExecutor`], the `ZkExecutor` plus the rVM-backed aggregate surface:
/// the ledger likewise gates the aggregation actions on `genesis.aggregation`, so on a chain
/// without the section the rVM half is built (cheap — a machine config, no keys) and never
/// called, and a chain with it never meets `ConfidentialError::AggregationUnsupported`.
pub fn executor_for_profile(fri_profile: &str) -> Result<Arc<dyn ConfidentialExecutor>> {
    let profile =
        ZkExecutor::profile_from_str(fri_profile).with_context(|| format!("genesis fri_profile {fri_profile}"))?;
    Ok(Arc::new(crate::agg_executor::AggExecutor::new(profile)))
}

/// The genesis file, its executor, and the state they build. One function because the state
/// cannot be built without the executor and the executor is named by the file.
pub fn load_genesis(datadir: &std::path::Path) -> Result<(GenesisState, Arc<dyn ConfidentialExecutor>)> {
    let path = datadir.join("genesis.json");
    let text = std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let genesis = Genesis::from_json(&text)?;
    let executor = executor_for_profile(&genesis.fri_profile)?;
    // Constraint set 11: a listed chain of an earlier set does not build here; refused by chain id.
    let gs = crate::constraint_set::build_genesis(&genesis, executor.as_ref())?;
    // Private multisig (plan Task 3): the executor's msauth path opens only for a genesis naming
    // `hc_auth_multisig`. On every other chain a multisig-`hc` verify is refused before any
    // decode, so no auth proof can make this node build the ~4 GB msauth key. Here, on the bare
    // executor, before any caching wrapper sees it.
    if gs.ledger.hc_auth_multisig().is_some() {
        executor.enable_auth_multisig();
    }
    // CON-60: the perps section's `max_tier` and engine pin, so the executor knows the chain's
    // canonical state-proof shapes before any committed proof shows them.
    if let Some(c) = gs.ledger.perps().map(|p| &p.config) {
        executor.set_perp_config(c.max_tier, c.engine_program_log_height);
    }
    // CON-601: the genesis' pinned state-proof keys, so the bare executor never builds one —
    // the files themselves are installed by `perps_key::startup` before anything verifies.
    crate::perps_key::set_pins(&gs, executor.as_ref());
    Ok((gs, executor))
}

/// [`reload_ledger_from`] with no preloaded ledger.
pub fn reload_ledger(storage: &Storage, gs: &GenesisState, executor: &dyn ConfidentialExecutor) -> Result<Ledger> {
    reload_ledger_from(storage, gs, executor, None)
}

/// The ledger a restarting node runs on: the persisted state, plus the things that live in the
/// genesis file rather than in the database.
///
/// `epoch_blocks` is one of them, and it is not cosmetic: `Unbond` writes `epoch() +
/// UNBONDING_EPOCHS` into the register, which the state root hashes. A node that came back up
/// with the default 1000 on a chain that runs shorter epochs would compute a release epoch
/// nobody else does, disagree about the state root from its first unbond on, and never rejoin.
/// One function, so a restart cannot pick up some of them and be wrong about the chain.
pub fn reload_ledger_from(
    storage: &Storage,
    gs: &GenesisState,
    executor: &dyn ConfidentialExecutor,
    stored: Option<Ledger>,
) -> Result<Ledger> {
    // A startup that walked the chain already loaded the stored ledger (spec §4.5); the
    // genesis setters below are values from the file, so applying them again is idempotent.
    let mut ledger = match stored {
        Some(l) => l,
        None => storage.load_ledger(executor)?,
    };
    ledger.set_faucet(gs.faucet);
    ledger.set_confidential(gs.confidential);
    ledger.set_epoch_blocks(gs.epoch_blocks);
    // The aggregation gate lives in the genesis file too: without this a restarted chain-9 node
    // would compute state-2 roots and refuse every aggregation action by name.
    ledger.set_aggregation(gs.ledger.aggregation().cloned());
    // And its tree section (tree aggregation, R4): without it a restarted node would refuse every
    // `Tree` aggregate its peers admit — a block-validity split at the first tree.
    ledger.set_aggregation_tree(gs.ledger.aggregation_tree().cloned());
    // And the fee-feedback rules (genesis `fees`, `docs/fees.md` §1.3): `load_ledger` restores the
    // stored copy, but the file is the authority — a node that came back without `burn_base`
    // would pay the base its peers burn and compute a different register: a fork at its first
    // bundle after the restart.
    ledger.set_fees(gs.ledger.fees().clone());
    // The staking gate (audit v4, STAKE-2) lives there too: without this a restarted node would
    // compute `rand-state-2` roots against peers on `rand-state-5`, refuse nothing the faucet
    // budget refuses and seat a bond an epoch early — a fork at its first restart.
    ledger.set_staking(gs.ledger.staking().cloned());
    // The program cap too (v0.4 `max_program_words`): `load_ledger` comes back at the 4 096-word
    // default, and a node that kept it would refuse deploys its peers admit — a fork at the
    // first large program after its first restart.
    ledger.set_max_program_words(gs.ledger.max_program_words());
    // And the call limits, for the same reason: `load_ledger` comes back at today's caps, and a
    // node that kept them would disagree with its peers about which proofs, blocks, envelopes
    // and deploys fit.
    ledger.set_max_proof_bytes(gs.ledger.max_proof_bytes());
    ledger.set_max_block_bytes(gs.ledger.max_block_bytes());
    ledger.set_max_call_envelope_bytes(gs.ledger.max_call_envelope_bytes());
    ledger.set_max_program_public_words(gs.ledger.max_program_public_words());
    // And the exact envelope size (spec 2026-09-26 §2.4): `load_ledger` comes back at `None`,
    // today's at-most rule, and a node that forgot it would admit short envelopes its peers
    // refuse — a fork at its first restart.
    ledger.set_envelope_bytes(gs.ledger.envelope_bytes());
    // And the v0.6 switch (`hardening_v6`, the pc window first): a node that came back without it
    // would admit and apply what its peers refuse — a fork at the first such transaction after its
    // restart.
    ledger.set_hardening_v6(gs.ledger.hardening_v6());
    // And split authorisation's auth guest (genesis `hc_auth`): a node that came back without it
    // would recompute the v1 digest and refuse every v3 bundle its peers apply — a fork at the
    // first transaction after its restart.
    ledger.set_hc_auth(gs.ledger.hc_auth());
    // And private multisig's auth guest (genesis `hc_auth_multisig`): a node that came back
    // without it would refuse every multisig spend its peers apply — a fork at its first restart.
    ledger.set_hc_auth_multisig(gs.ledger.hc_auth_multisig());
    // And the gas section (design 2026-09-28 §4.2, §4.3, §7.1): `load_ledger` comes back at
    // `None`, and a node that kept it would run without the prices and the bundle gas limit its
    // peers enforce.
    ledger.set_gas(gs.ledger.gas().cloned());
    // And the testnet marker (audit v6, STAKE-2): served, not judged, but a node that came
    // back without it would tell wallets a testnet is not one.
    ledger.set_testnet(gs.ledger.testnet());
    // PST-1 (genesis `program_state.refuse_panics`): a node that came back without it would apply
    // a panicked invoke its peers refuse — a fork at the first one after its restart.
    ledger.set_refuse_panicked_invokes(gs.ledger.refuse_panicked_invokes());
    // And the open-mint activation height (chain 22; `staking::OPEN_MINT_ACTIVATIONS`, keyed by
    // the genesis hash, set by `Genesis::build`): a node that came back without it would refuse,
    // from that height, every unlisted mint its peers apply — a fork at the first one.
    ledger.set_open_mint_from(gs.ledger.open_mint_from());
    // And the hardening fork's height (`staking::HARDENING_ACTIVATIONS`, the same table shape):
    // a node that came back without it would apply, from that height, what its peers refuse.
    ledger.set_hardening_from(gs.ledger.hardening_from());
    // And the second hardening fork's (v0.8.11, `staking::HARDENING2_ACTIVATIONS`): the same.
    ledger.set_hardening2_from(gs.ledger.hardening2_from());
    // And the perps engine-v2 fork (`perps::ENGINE_V2_ACTIVATIONS`, else the genesis section's):
    // a node that came back without it would, from the fork height, take the withdrawals its
    // peers refuse, verify V2 windows against the V1 image and never record the `Upgrade` — a
    // fork at the height.
    ledger.set_perps_engine_v2(gs.ledger.perps_engine_v2().copied());
    // And the scheme policy (issue #213; `pq_policy::PQ_AGILITY_ACTIVATIONS`, by genesis hash): a node that came back
    // without it would refuse, from the activation height, every ML-DSA key its peers admit.
    ledger.set_pq_policy(gs.ledger.pq_policy());
    // And level 3's custody accounts (issue #214; `pq_policy::CUSTODY_ACCOUNTS`, keyed by the
    // genesis hash): a node that came back without them would admit, from the level-3 height, a
    // legacy custody signer its peers refuse.
    ledger.set_custody_accounts(gs.ledger.custody_accounts().to_vec());
    // And the proof window (issue #118; genesis `proof_window_blocks`), with the anchor rows past
    // the 256 `load_ledger` reads: a node that came back at 256 would refuse every bundle whose
    // anchor or `time` is older than that and inside the genesis window — applied by its peers,
    // so a fork at the first one after its restart.
    storage.restore_proof_window(&mut ledger, gs)?;
    // And the reference-block window (issue #168; genesis `program_state.reference_block_window`)
    // with the block facts stored for it: a node that came back without them would refuse every
    // `InvokeAt` its peers apply — a fork at the first one after its restart.
    storage.restore_reference_block_window(&mut ledger, gs)?;
    // And the randomness beacon (genesis `beacon`): its state is in the root and decides which
    // reveal a block must open with — a node that came back without it would refuse every block
    // its peers build. Read only under the section; `commit_delay_blocks` is the file's.
    storage.restore_beacon(&mut ledger, gs)?;
    // And the consensus signing domain (audit v4): `load_ledger` comes back at v0, and a node
    // that kept it on a v1 chain would refuse every peer's proposal at the ledger's own
    // signature check.
    ledger.set_signing_domain(gs.signing_domain());
    // And the binding domain (audit v6, BIND-1; genesis `binding_domain`): `load_ledger` comes
    // back at `ChainId`, and a node that kept it on a `binding_domain: 1` chain would recompute
    // every transaction's binding and every signed action message without the genesis hash —
    // refusing each transaction its peers apply, and admitting ones made for any other chain
    // that shares the chain id. A fork at the first transaction after its restart.
    ledger.set_binding_domain(*gs.ledger.binding_domain());
    // And the bridge fees (v0.6.8, genesis `bridge.fees`): stored with the bridge, but a genesis
    // parameter, so the file is the authority — a node that came back without them would mint
    // every deposit whole and release every burn whole while its peers split them, and compute a
    // different bridge root besides: a fork at its first block.
    if let Some(bridge) = ledger.bridge_mut() {
        bridge.fees = gs.ledger.bridge().and_then(|b| b.fees.clone());
    }
    // And the incremental token root (audit v6 TOK-1, issue #86; genesis
    // `tokens.incremental_root`): the store's layout implies it, but the file is the authority
    // — a node that came back without it would hash the registry under `rand-token-registry-3`
    // and the state under `rand-state-4` against peers on `rand-token-registry-4` and
    // `rand-state-tokens-1`: a fork at its first block.
    ledger.set_tokens_incremental_root(gs.ledger.tokens().is_some_and(|t| t.incremental_root()));
    // The incremental nullifier root (spec 2026-10-05 §4.4) rides the store's own row; the
    // genesis says whether there must be one. Missing on a flag-on chain is not rebuildable —
    // the row is the only record of insertion order.
    match (gs.ledger.incremental_nullifier_root(), ledger.nullifier_mmr().is_some()) {
        (true, false) => anyhow::bail!(
            "the genesis says incremental_nullifier_root but the database holds no nullifier_mmr row; the store is damaged or predates the flag — re-sync it (from an archive if it is pruned)"
        ),
        (false, true) => ledger.set_nullifier_mmr(None),
        _ => {}
    }
    // The vesting register is state, not a switch: storage holds it (claims move it), so it is
    // never re-seeded from the file — but the two must agree that the chain has one, or this
    // node would compute a different state-root domain from its peers at its first block.
    if gs.ledger.vesting().is_some() != ledger.vesting().is_some() {
        anyhow::bail!(
            "the genesis file {} a vesting section but the database {} a vesting register",
            if gs.ledger.vesting().is_some() { "has" } else { "has no" },
            if ledger.vesting().is_some() { "holds" } else { "holds no" },
        );
    }
    // Program state (RPL-2) is state too — cells and vaults move with every `Invoke` — and the
    // same presence rule holds: a node on one side of it would hash `rand-state-8` against
    // peers that do not, or refuse every invoke they apply.
    if gs.ledger.program_state().is_some() != ledger.program_state().is_some() {
        anyhow::bail!(
            "the genesis file {} program_state section but the database {} program state",
            if gs.ledger.program_state().is_some() { "has a" } else { "has no" },
            if ledger.program_state().is_some() { "holds" } else { "holds no" },
        );
    }
    // Perps (RPL-3) likewise: state that moves with every perp action, and a state-root domain
    // (`rand-state-9`) only a chain with the section hashes under.
    if gs.ledger.perps().is_some() != ledger.perps().is_some() {
        anyhow::bail!(
            "the genesis file {} perps section but the database {} perps state",
            if gs.ledger.perps().is_some() { "has a" } else { "has no" },
            if ledger.perps().is_some() { "holds" } else { "holds no" },
        );
    }
    // And its genesis section rides in the blob as `cell_fee` does — outside the root, bound by
    // the genesis hash — so the file's copy is what this node runs on (`verify_chain` names a
    // blob that differs, and the repair rewrites it).
    if let (Some(genesis), Some(stored)) = (gs.ledger.perps(), ledger.perps()) {
        if stored.config != genesis.config {
            let mut fixed = stored.clone();
            fixed.config = genesis.config.clone();
            ledger.set_perps(Some(fixed));
        }
    }
    // One field of the blob is not state: `cell_fee` is the genesis parameter, bound into the
    // genesis hash and outside the state root. The file's value is the authority, as for every
    // other genesis parameter this function restores — a stored fee that differed (a damaged
    // blob; nothing on chain moves it) would otherwise price this node's invokes unlike its
    // peers' and refuse blocks they apply. `verify_chain` names such a blob and the repair
    // rewrites it; this makes the running ledger right either way.
    if let (Some(genesis), Some(stored)) = (gs.ledger.program_state(), ledger.program_state()) {
        if stored.cell_fee != genesis.cell_fee {
            let mut fixed = stored.clone();
            fixed.cell_fee = genesis.cell_fee;
            ledger.set_program_state(Some(fixed));
        }
    }
    // The multisig register is state too — accounts, nonces and vaults move with every pay,
    // rotate, create and deposit — under the same presence rule: a node on one side of it would
    // hash `rand-state-multisig-1` against peers that do not, or refuse every multisig action
    // they apply.
    if gs.ledger.multisig().is_some() != ledger.multisig().is_some() {
        anyhow::bail!(
            "the genesis file {} multisig section but the database {} multisig register",
            if gs.ledger.multisig().is_some() { "has a" } else { "has no" },
            if ledger.multisig().is_some() { "holds a" } else { "holds no" },
        );
    }
    // And `create_fee` is the genesis parameter the blob carries, as `cell_fee` is program
    // state's: nothing on chain moves it, so a stored fee that differs is a damaged blob, and the
    // file's value is what this node prices creates at (`verify_chain` names the blob — the fee
    // is inside the register's root — and the repair rewrites it).
    // `max_accounts` (audit v10, MSA-4) is the same kind of parameter: the file's, not the rows'
    // (a store written before the field holds none).
    if let (Some(genesis), Some(stored)) = (gs.ledger.multisig(), ledger.multisig()) {
        if stored.create_fee != genesis.create_fee || stored.max_accounts != genesis.max_accounts {
            let mut fixed = stored.clone();
            fixed.create_fee = genesis.create_fee;
            fixed.max_accounts = genesis.max_accounts;
            ledger.set_multisig(Some(fixed));
        }
    }
    Ok(ledger)
}

/// Audit v6, CON-5: a node that stopped on conflicting finality does not start again on its own.
/// The halt it recorded names what it saw; an operator reads it (`rand-node safety status`),
/// decides what the store is worth — a re-sync from an archive is the usual answer — and clears
/// it (`rand-node safety clear-halt`). Before the chain is even verified: a store this node has
/// reason to distrust is not one to repair in place on a restart loop.
pub fn refuse_a_halted_store(storage: &Storage) -> Result<()> {
    match storage.safety_halt()? {
        None => Ok(()),
        Some(h) => Err(anyhow!(
            "this node stopped on conflicting finality and has not been cleared: at height {} it held committed head {:?} \
             and a certified three-chain tried to commit {:?}, which does not descend from it (recorded at {} ms). \
             Do not restart it blindly: compare its head with the fleet's, re-sync from an archive if it differs, \
             then run `rand-node safety clear-halt --datadir <dir>` (audit v6, CON-5)",
            h.height,
            h.committed,
            h.attempted,
            h.at_ms
        )),
    }
}

/// The snapshot is the head block's state or this node does not start on it (audit v6, OPS-5).
/// A pruned node's startup check is structural — blocks, links, certificates from the floor —
/// and `--verify-chain off` checks nothing, so until this comparison the stored ledger was taken
/// on trust: a damaged or altered nullifier set, note tree or register was resumed on, voted
/// with, and answered from. The head header's `state_root` is certified by the head's QC; the
/// reload reproduces it exactly on an honest store (the restart tests pin that), so any
/// difference is the snapshot's. Not repaired in place: a pruned node holds one ledger and no
/// history to rebuild it from.
pub fn snapshot_is_the_head_state(head_block: &Block, reloaded: &Ledger) -> Result<()> {
    let reloaded_root = reloaded.state_root();
    if reloaded_root != head_block.header.state_root {
        anyhow::bail!(
            "the stored ledger snapshot is not the state of the head block: height {} commits to state root {:?} and the \
             snapshot hashes to {:?}. The store is damaged or was altered; do not run this node on it — re-sync it \
             (from an archive if it is pruned); on an archive, `--verify-chain replay` rebuilds the state from \
             history (audit v6, OPS-5)",
            head_block.height(),
            head_block.header.state_root,
            reloaded_root
        );
    }
    Ok(())
}

/// The consensus replica a node comes back up on: the persisted head and its certificate, the
/// reloaded ledger, the safety state, and **every epoch set storage recorded**.
///
/// One function because the epoch sets are the easy half to forget: a node that resumed with the
/// genesis set alone has no set for the epoch it is actually in, and stalls on `UnknownEpochSet`
/// — it can neither lead, nor vote, nor verify the certificates its peers send it.
pub fn resume_consensus(
    storage: &Storage,
    gs: &GenesisState,
    signer: Option<Keypair>,
    base_timeout: Duration,
    max_timeout: Duration,
    executor: Arc<dyn ConfidentialExecutor>,
) -> Result<HotStuff> {
    resume_consensus_from(storage, gs, signer, base_timeout, max_timeout, executor, None)
}

/// [`resume_consensus`] on the stored ledger the startup walk already loaded, when it did
/// (startup-checkpoint spec §4.5): `None` loads it here. Either way the snapshot is compared
/// with the head's state root (OPS-5) before the replica is built.
pub fn resume_consensus_from(
    storage: &Storage,
    gs: &GenesisState,
    signer: Option<Keypair>,
    base_timeout: Duration,
    max_timeout: Duration,
    executor: Arc<dyn ConfidentialExecutor>,
    stored: Option<Ledger>,
) -> Result<HotStuff> {
    let head_block = storage.head_block()?;
    let head_qc = storage.head_qc()?;
    let ledger = reload_ledger_from(storage, gs, executor.as_ref(), stored)?;
    snapshot_is_the_head_state(&head_block, &ledger)?;
    let safety = storage.load_safety()?;
    // The certified chain above the head (audit v5, CON-4), which `resume` puts back in the
    // tree. A database v0.5.4 wrote holds instead the one locked block it kept beside the lock
    // (audit v4): that is read once more, folded into the pending set below, and its key retired.
    let mut pending = storage.pending_blocks()?;
    let legacy = storage.locked_block()?;
    if pending.is_empty() {
        pending.extend(legacy.clone());
    }
    let mut ccfg = ConsensusConfig::new(gs.chain_id, gs.validators.clone(), gs.hash());
    ccfg.epoch_blocks = gs.epoch_blocks;
    ccfg.domain = gs.signing_domain();
    ccfg.base_timeout = base_timeout;
    ccfg.max_timeout = max_timeout;
    let epoch_sets = storage.load_epoch_sets()?;
    let hs = HotStuff::resume(ccfg, signer, head_block, head_qc, ledger, safety, pending, epoch_sets, executor);
    if legacy.is_some() {
        storage.save_pending_blocks(&hs.certified_chain_blocks())?;
        storage.clear_locked_block()?;
        tracing::info!("the v0.5.4 locked block was folded into the pending set; its key is retired");
    }
    Ok(hs)
}

/// The answer to a by-hash fetch: the block from the tree or the committed chain; failing that,
/// a validator's signed not-held (audit v4, CON-4) so the asker can count its stake toward
/// releasing a lock, and an observer's `Block(None)` — its word carries no stake. A block kept
/// only as an orphan is held, not attested unheld (scan 2026-09-27, CN-3): `Block(None)`. The
/// signed answer comes from `signed` when this hash was answered before in the current view
/// (SW-2): a not-held is over the genesis, the hash and the signer's view (CN-3), so a kept one
/// is as good as a fresh one until the view moves, and a repeated request no longer buys a
/// Dilithium2 signature — at most one per hash and view. The block lookup runs first on every
/// request, so a block that arrives after its not-held was kept is served, never denied.
fn block_by_hash_response(hs: &HotStuff, storage: &Storage, h: &Hash, signed: &mut NotHeldCache) -> SyncResponse {
    match hs.block(h).cloned().or_else(|| storage.block_by_hash(h).ok().flatten()) {
        Some(b) => SyncResponse::Block(Some(b)),
        None if hs.holds_orphan(h) => SyncResponse::Block(None),
        None => match signed.get_or_sign(h, hs.view(), || hs.not_held(h)) {
            Some(n) => SyncResponse::NotHeld(n),
            None => SyncResponse::Block(None),
        },
    }
}

/// Signed not-held answers kept for re-serving (SW-2). A lock-release round asks about one hash
/// — the locked block — so a handful would do; 256 covers every hash a burst of fetches names,
/// at ~3.8 KB each (a Dilithium2 key and signature), under a megabyte.
pub const NOT_HELD_CACHE: usize = 256;

/// This validator's signed not-held answers by hash, oldest evicted first ([`NOT_HELD_CACHE`]).
/// Each carries the view it was signed at (CN-3) and is re-served only in that view.
#[derive(Default)]
struct NotHeldCache {
    by_hash: HashMap<Hash, NotHeld>,
    order: VecDeque<Hash>,
}

impl NotHeldCache {
    /// The kept answer for `h` when it was signed at `view`, else `sign()`'s — replacing a kept
    /// one from an earlier view, so an asker is never handed a stale word as the current one —
    /// kept when there is one (an observer's `None` is not).
    fn get_or_sign(&mut self, h: &Hash, view: u64, sign: impl FnOnce() -> Option<NotHeld>) -> Option<NotHeld> {
        if let Some(n) = self.by_hash.get(h) {
            if n.view == view {
                return Some(n.clone());
            }
        }
        let n = sign()?;
        if let Some(kept) = self.by_hash.get_mut(h) {
            *kept = n.clone();
            return Some(n);
        }
        if self.order.len() >= NOT_HELD_CACHE {
            if let Some(old) = self.order.pop_front() {
                self.by_hash.remove(&old);
            }
        }
        self.order.push_back(*h);
        self.by_hash.insert(*h, n.clone());
        Some(n)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.by_hash.len()
    }
}

/// Why a startup walked the chain instead of trusting the checkpoint (startup-checkpoint spec §4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalkReason {
    /// No checkpoint row (a first start on this store, or a crash between walk and write).
    NoCheckpoint,
    /// The row was written by another build: its sha.
    OtherBuild(String),
    /// This binary's sha is `-dirty` or `unknown`: it neither honours nor writes the row.
    UntrustedBuild,
    /// The row is for another head than the stored one.
    HeadMoved { checkpoint: u64, head: u64 },
    /// The head block did not read back (missing or undecodable): the walk finds and repairs it.
    HeadUnreadable(String),
    /// `--verify-chain replay` or `full`.
    Forced(VerifyMode),
}

impl std::fmt::Display for WalkReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WalkReason::NoCheckpoint => write!(f, "no checkpoint"),
            WalkReason::OtherBuild(old) => write!(f, "checkpoint from build {}", old.get(..12).unwrap_or(old)),
            WalkReason::UntrustedBuild => write!(f, "untrusted build {}", env!("RAND_GIT_SHA")),
            WalkReason::HeadMoved { checkpoint, head } => write!(f, "checkpoint at {checkpoint} but head is {head}"),
            WalkReason::HeadUnreadable(e) => write!(f, "head block unreadable ({e})"),
            WalkReason::Forced(mode) => {
                let mode = match mode {
                    VerifyMode::Replay => "replay",
                    VerifyMode::Full => "full",
                    VerifyMode::Quick => "quick",
                    VerifyMode::Off => "off",
                };
                write!(f, "forced by --verify-chain {mode}")
            }
        }
    }
}

/// What the startup integrity check did (startup-checkpoint spec §4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartupVerify {
    /// `--verify-chain off`.
    Off,
    /// The checkpoint matched: no walk.
    Skipped { height: u64 },
    /// The chain was walked, and why.
    Walked(WalkReason),
}

/// [`startup_check`]'s outcome: the height to resume from, the stored ledger a successful walk
/// loaded (for [`resume_consensus_from`], so startup loads it once), and what was done.
pub struct StartupCheck {
    pub resume: u64,
    pub stored: Option<Ledger>,
    pub verify: StartupVerify,
}

/// Verify the on-disk chain, unless this build's checkpoint vouches for the stored head
/// (startup-checkpoint spec §4). If the tail is damaged, truncate to the last good block
/// (keeping safety state); the missing blocks are re-fetched from peers by the normal sync path.
/// A successful walk writes the checkpoint for the head it verified.
///
/// This form truncates whenever the walk finds a problem: it is for a store already bound to
/// this build's constraint set. `run` and `verify --repair` go through [`startup_check_bound`].
pub fn startup_check(storage: &Storage, gs: &GenesisState, mode: VerifyMode, executor: &dyn ConfidentialExecutor) -> Result<StartupCheck> {
    startup_check_bound(storage, gs, mode, executor, &Truncation::Allowed)
}

/// [`startup_check`] under a truncation policy (issue #166): with [`Truncation::Refused`] — a
/// datadir nothing binds to this build's constraint set — a walk that finds a problem is an error
/// naming it, and the store keeps every block it has.
pub fn startup_check_bound(
    storage: &Storage,
    gs: &GenesisState,
    mode: VerifyMode,
    executor: &dyn ConfidentialExecutor,
    truncation: &Truncation,
) -> Result<StartupCheck> {
    if mode == VerifyMode::Off {
        return Ok(StartupCheck { resume: storage.head()?.height, stored: None, verify: StartupVerify::Off });
    }
    let reason = match (mode, storage.checkpoint_build(), storage.verified_head()?) {
        (VerifyMode::Replay | VerifyMode::Full, _, _) => WalkReason::Forced(mode),
        (_, None, _) => WalkReason::UntrustedBuild,
        (_, Some(_), None) => WalkReason::NoCheckpoint,
        (_, Some(build), Some(m)) if m.build_sha != build => WalkReason::OtherBuild(m.build_sha),
        // The head is read only to compare it with the row: a head block that does not read is
        // damage the walk finds and repairs, not a reason to refuse to start.
        (_, Some(build), Some(m)) => match storage.head() {
            Err(e) => WalkReason::HeadUnreadable(e.to_string()),
            Ok(head) if m.height != head.height || m.block_hash != head.hash => {
                WalkReason::HeadMoved { checkpoint: m.height, head: head.height }
            }
            // The row vouches for the header (its hash); the tip's body and signature are
            // re-checked here, one block's work, so a tip altered under an unchanged header
            // still walks (final review #5).
            Ok(head) => match storage.head_block() {
                Err(e) => WalkReason::HeadUnreadable(e.to_string()),
                Ok(tip) => match tip_fault_of(&tip, gs) {
                    Some(fault) => WalkReason::HeadUnreadable(fault),
                    None => {
                        // The row's `state_root` is copied from the header, not recomputed, and
                        // the header is what the QC certifies — the ledger snapshot it stands for
                        // is a separate blob that no checkpoint vouches for (audit v10, CON-102).
                        // So the skip still loads the snapshot and hashes it against the tip's
                        // root, one state-root computation (OPS-5's comparison, brought forward
                        // from `resume_consensus_from`); the load is handed on, so startup loads
                        // once. A mismatch refuses to start: a pruned node holds no history to
                        // rebuild from, and the walk would only have found the same blob.
                        //
                        // The comparison is on the ledger as the node will run it — after the
                        // genesis file's parameters are put back (`reload_ledger_from`): the raw
                        // load carries none of them, and several are in the state root (staking's
                        // domains and `admission_by_vote`'s wrapper, the gas section's prices), so
                        // a raw root never equals the head's on a chain like 21. The setters are
                        // idempotent, so the reloaded ledger is what is handed on.
                        let ledger = reload_ledger_from(storage, gs, executor, None)?;
                        snapshot_is_the_head_state(&tip, &ledger).with_context(|| {
                            format!(
                                "startup checkpoint at height {} (build {}) honoured for the chain, but the ledger snapshot is not the head's state; \
                                 the walk is not what repairs this",
                                head.height,
                                &build[..12]
                            )
                        })?;
                        tracing::info!("chain verified: checkpoint at {} (build {}), replay skipped; snapshot matches the head's state root", head.height, &build[..12]);
                        return Ok(StartupCheck { resume: head.height, stored: Some(ledger), verify: StartupVerify::Skipped { height: head.height } });
                    }
                },
            },
        },
    };
    tracing::info!("startup verify ({mode:?}): {reason}");
    let t = Instant::now();
    let check = storage.verify_chain(gs, mode, executor)?;
    // `mark_verified_head` is a startup-only write (see its doc): here, before consensus and sync start.
    if check.floor > 0 {
        return match &check.problem {
            None => {
                tracing::info!(
                    "pruned node: history verified from {} to {} ({:?}, {:.1?}); the ledger snapshot is compared with the head's state root at resume",
                    check.floor, check.head, mode, t.elapsed()
                );
                storage.mark_verified_head()?;
                Ok(StartupCheck { resume: check.head, stored: check.stored, verify: StartupVerify::Walked(reason) })
            }
            Some(problem) => {
                // A failed walk leaves no checkpoint behind (final review #2).
                storage.clear_verified_head()?;
                anyhow::bail!("pruned node: {problem}; history cannot be repaired locally — re-sync from the archive")
            }
        };
    }
    match &check.problem {
        None => {
            tracing::info!("chain verified: {} blocks ok ({:?}, {:.1?})", check.head + 1, mode, t.elapsed());
            storage.mark_verified_head()?;
            Ok(StartupCheck { resume: check.head, stored: check.stored, verify: StartupVerify::Walked(reason) })
        }
        Some(problem) => {
            // Cleared before the truncate (which clears it too), so a failure between the two
            // steps still leaves no checkpoint for the damaged head (final review #2).
            storage.clear_verified_head()?;
            truncation.check(check.last_good + 1, problem)?;
            let resume = if check.genesis_ok { check.last_good } else { 0 };
            tracing::warn!(
                "CORRUPT CHAIN at height {}: {problem}; truncating {} -> {} and resyncing from peers",
                check.last_good + 1,
                check.head,
                resume
            );
            let (ledger, perp_inputs) =
                if check.genesis_ok { (check.ledger, check.perp_inputs) } else { (gs.ledger.clone(), Vec::new()) };
            storage.truncate_to(gs, resume, &ledger)?;
            // RPL-3: the input words of every height no proof covers, as the replay closed them
            // — a proof above `resume` may have pruned them, and a prover needs them again now.
            for (height, words) in perp_inputs.iter().filter(|(h, _)| *h <= resume) {
                storage.put_perp_inputs(*height, words)?;
            }
            let again = storage.verify_chain(gs, mode, executor)?;
            if let Some(p) = &again.problem {
                anyhow::bail!("chain still corrupt after truncation: {p}");
            }
            storage.mark_verified_head()?;
            Ok(StartupCheck { resume, stored: again.stored, verify: StartupVerify::Walked(reason) })
        }
    }
}

/// [`startup_check`]'s resume height.
pub fn check_and_repair_chain(storage: &Storage, gs: &GenesisState, mode: VerifyMode, executor: &dyn ConfidentialExecutor) -> Result<u64> {
    Ok(startup_check(storage, gs, mode, executor)?.resume)
}

/// [`startup_check_bound`]'s resume height: `rand-node verify --repair`.
pub fn check_and_repair_chain_bound(
    storage: &Storage,
    gs: &GenesisState,
    mode: VerifyMode,
    executor: &dyn ConfidentialExecutor,
    truncation: &Truncation,
) -> Result<u64> {
    Ok(startup_check_bound(storage, gs, mode, executor, truncation)?.resume)
}

/// The tip block's own checks, as `apply_block_for_sync` makes them: the proposer's signature
/// under the chain's signing domain and the tx root over the stored transactions. `None` when
/// both hold; otherwise what failed.
fn tip_fault_of(tip: &Block, gs: &GenesisState) -> Option<String> {
    // Genesis carries no proposer signature: it is this chain's own block, by hash.
    if tip.height() == 0 {
        if tip.hash() != gs.hash() {
            return Some("block 0 is not this chain's genesis".into());
        }
    } else if !tip.verify_signature(&gs.signing_domain()) {
        return Some(format!("block {} proposer signature does not verify", tip.height()));
    }
    if !tip.verify_tx_root() {
        return Some(format!("block {} tx root does not match its transactions", tip.height()));
    }
    None
}

/// The mode `rand-node verify --repair` repairs with. The repair ignores the checkpoint (final
/// review #1): `quick` honours a same-build row, so `startup_check` would skip, report the
/// store repaired and truncate nothing; `replay` is `quick` with the row ignored.
pub fn repair_mode(mode: VerifyMode) -> VerifyMode {
    match mode {
        VerifyMode::Quick => VerifyMode::Replay,
        other => other,
    }
}

/// `rand-node verify`'s walk: [`Storage::verify_chain`], and a problem clears the checkpoint
/// (final review #2) — with or without `--repair` — so the next `quick` start walks.
pub fn verify_store(storage: &Storage, gs: &GenesisState, mode: VerifyMode, executor: &dyn ConfidentialExecutor) -> Result<crate::storage::ChainCheck> {
    let check = storage.verify_chain(gs, mode, executor)?;
    if check.problem.is_some() {
        storage.clear_verified_head()?;
    }
    Ok(check)
}

/// The retention window must hold the aggregation window (history pruning spec §5): a cover's
/// aggregate is read within it, and pruning it would make sealed blocks unservable.
fn prune_window_check(prune_history: Option<Duration>, window: Option<u64>, block_interval: Duration) -> std::result::Result<(), String> {
    let (Some(keep), Some(window)) = (prune_history, window) else { return Ok(()) };
    let needed = block_interval.saturating_mul(u32::try_from(window).unwrap_or(u32::MAX));
    if keep < needed {
        return Err(format!(
            "prune-history {keep:?} is shorter than the aggregation window ({window} blocks at {block_interval:?} = {needed:?})"
        ));
    }
    Ok(())
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// The chain's FRI profile as the ledger's mirror enum, parsed from the genesis file — which
/// `executor_for_profile` already validated, so the `expect` cannot fire.
fn core_profile(fri_profile: &str) -> randprotocol_core::types::FriProfile {
    match ZkExecutor::profile_from_str(fri_profile).expect("genesis fri_profile was validated at load") {
        randprotocol_zkvm::machine::FriProfile::Test => randprotocol_core::types::FriProfile::Test,
        randprotocol_zkvm::machine::FriProfile::Production => randprotocol_core::types::FriProfile::Production,
    }
}

/// CON-60 (re-review): run `verify`, a pool verification of `tx`, unless it is a state proof
/// whose shape has no key built while a state-proof key build is running
/// ([`randprotocol_zkvm::executor::PerpKeyBuildGate::is_busy`]): then `None`, the caller's
/// `StateProofBusy`, so verify slots do not queue behind a build. The check is advisory — the
/// gate is never held here — so `verify` takes the key slot and then the gate, as every build
/// does; a build that starts after the check can still make one verification wait. Every other
/// transaction, and a state proof whose key is built, runs as before. A block's application is
/// not this path and waits at the gate.
pub(crate) fn pool_verify_without_waiting<T>(tx: &Transaction, executor: &dyn ConfidentialExecutor, verify: impl FnOnce() -> T) -> Option<T> {
    let cold = match &tx.action {
        randprotocol_core::types::Action::PerpStateProof { proof, .. } => executor.perp_proof_shape(proof).is_some_and(|s| !executor.perp_key_ready(&s)),
        _ => false,
    };
    if cold && randprotocol_zkvm::executor::PERP_KEY_BUILD_GATE.is_busy() {
        return None;
    }
    Some(verify())
}

/// The worker's validation of one transaction. An aggregate's covered bundles live in storage,
/// not the ledger, so its admission pre-flights the byte checks (spec §4 step 1), assembles the
/// covered records (§3.2's coverability), and takes the covered-carrying path; every other
/// transaction is the ledger's own `validate`.
pub(crate) fn validate_for_pool(
    tx: &Transaction,
    ledger: &Ledger,
    storage: &Storage,
    profile: randprotocol_core::types::FriProfile,
    executor: &dyn ConfidentialExecutor,
) -> Result<(), randprotocol_core::TxError> {
    validate_for_pool_with(tx, ledger, executor, |window, covers| {
        assemble_covered(storage, ledger.height(), window, profile, covers)
    })
}

/// Runs one admission verification (`f`, [`validate_for_pool`] in the worker) and turns a panic
/// inside it into `TxError::VerifierPanicked` (the 2026-09-27 reviews' coverage gap: Plonky3 has
/// never been fuzzed against malformed production proofs here, and nothing caught a panic).
///
/// Why here and not around each `Machine::verify`: the worker is where a panic does lasting
/// harm. It is a `spawn_blocking` task that sends its verdict at the end, so a panicking verify
/// killed it silently — no verdict, the in-flight slot (`VerifyLimits::in_flight`) never returned,
/// the gossip message never reported (gossipsub then stops forwarding it) — and four such proofs
/// left the node admitting nothing. On the consensus path (block apply) a panic is left to crash
/// the node, as before: every honest node panics on the same bytes, so swallowing it there would
/// turn a verifier bug into a silent fork risk rather than a loud stop.
///
/// `AssertUnwindSafe`: the closure reads a ledger snapshot (an `Arc`, never mutated here), the
/// store (RocksDB handles, read-only here) and the executor, whose one shared mutable state — the
/// verifier-key cache — is behind a `Mutex` whose poisoning later `lock().unwrap()`s would surface
/// as further panics this same guard catches, not as silent corruption.
fn guard_verify(f: impl FnOnce() -> Result<(), randprotocol_core::TxError>) -> Result<(), randprotocol_core::TxError> {
    guard_admission("the proof verifier", f, |what| what)
}

/// [`guard_verify`] for the pool's pre-screen (`Mempool::precheck`), which runs inline on the
/// node's event loop for every gossiped and every submitted transaction, before any signature or
/// proof check (audit v6, ZKV-4's second recommendation). The pre-screen reads proof headers —
/// the canonical-proof rules, the call floor's decode — so it is the first code an outsider's
/// bytes reach, and a panic there took the whole node down rather than one worker. It is a
/// verdict instead: `VerifierPanicked`, never permanent, never cached.
///
/// Not a bound on time: a loop that does not panic is not caught here (ZKV-4's own fix bounds the
/// one that was found). And not extended to block apply or sync, for the reason above.
fn guard_precheck<T>(f: impl FnOnce() -> Result<T, MempoolError>) -> Result<T, MempoolError> {
    guard_admission("the pool pre-screen", f, MempoolError::Invalid)
}

fn guard_admission<T, E>(
    what_ran: &str,
    f: impl FnOnce() -> Result<T, E>,
    refusal: impl FnOnce(randprotocol_core::TxError) -> E,
) -> Result<T, E> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or_else(|payload| {
        let what = payload
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "a non-string panic".into());
        tracing::warn!("{what_ran} panicked during admission: {what}");
        Err(refusal(randprotocol_core::TxError::VerifierPanicked(what)))
    })
}

/// [`validate_for_pool`] over any covered-record source — the store in production, a counting
/// stand-in in the test that pins the order: everything the transaction's own bytes and the
/// register decide runs in `preflight_aggregate`, before `assemble` reads a single cover.
fn validate_for_pool_with(
    tx: &Transaction,
    ledger: &Ledger,
    executor: &dyn ConfidentialExecutor,
    assemble: impl FnOnce(u64, &[Hash]) -> Result<Vec<randprotocol_core::types::CoveredBundle>, randprotocol_core::TxError>,
) -> Result<(), randprotocol_core::TxError> {
    let randprotocol_core::types::Action::Aggregate { covers, .. } = &tx.action else {
        return ledger.validate_for_admission(tx, executor);
    };
    ledger.preflight_aggregate(tx)?;
    let window = ledger.aggregation().expect("preflight checked the gate").window;
    let covered = assemble(window, covers)?;
    ledger.validate_aggregate_for_admission(tx, &covered, executor).map(|_| ())
}

/// The covered-bundle records an aggregate's admission needs (spec §3.2), assembled from the
/// store: the records themselves come from [`Storage::covered_record`] (one read for the raw
/// and the pruned form), and the policy half is here — a stored block is finalised by
/// construction (only committed blocks are stored), chain-9 is implied by the genesis gate, the
/// window (§3.3), and the seal (§6.1): a covered bundle is never coverable again. A stored
/// record that cannot be read back indicts this node's store, not the transaction:
/// `CoverStoreCorrupt`, never a permanent verdict.
fn assemble_covered(
    storage: &Storage,
    head: u64,
    window: u64,
    profile: randprotocol_core::types::FriProfile,
    covers: &[Hash],
) -> Result<Vec<randprotocol_core::types::CoveredBundle>, randprotocol_core::TxError> {
    use randprotocol_core::ledger::aggregation::AggregationError as A;
    use randprotocol_core::TxError;
    covers
        .iter()
        .map(|cover| {
            let corrupt = || TxError::Aggregation(A::CoverStoreCorrupt(*cover));
            let (height, _) = storage.tx_location(cover).map_err(|_| corrupt())?.ok_or(TxError::Aggregation(A::UnknownCover(*cover)))?;
            // The window (spec §3.3): the bundle's block must be newer than `head - window`.
            if height + window <= head {
                return Err(TxError::Aggregation(A::CoverOutsideWindow { cover: *cover, block: height, head }));
            }
            if storage.sealed_by(cover).map_err(|_| corrupt())?.is_some() {
                return Err(TxError::Aggregation(A::CoverSealed(*cover)));
            }
            storage
                .covered_record(cover, profile)
                .map_err(|_| corrupt())?
                .ok_or(TxError::Aggregation(A::CoverNotABundle(*cover)))
        })
        .collect()
}

/// HotStuff's covered source over the store (spec §3.2): the record half of
/// `assemble_covered`, answered against the committed head. The seal and the window are not
/// re-checked here — they are consensus through the ledger's coverable set (the fee bucket
/// records every bundle and drops it at its cover or its sweep; `validate_aggregate` step 4
/// refuses a cover with no entry), so a block that re-covers a sealed bundle is invalid on
/// every replica whatever this source answers. `assemble_covered` keeps the three named
/// verdicts for admission's error reporting.
/// The covered record the sync path keeps for a raw bundle it has just applied, for later
/// aggregates in the same batch: [`crate::agg_executor::covered_bundle_of`], the builder the store's
/// `covered_record` uses — so `HotStuff::covered_sidecar` (through [`StoreCovered`], the off-loop
/// apply's source) and this path hand the ledger the same record, the modq refusal included.
/// `None` for bytes that do not decode or a proof it refuses.
fn sync_raw_cover(proof: &[u8], profile: randprotocol_core::types::FriProfile) -> Option<randprotocol_core::types::CoveredBundle> {
    let proof = postcard::from_bytes::<randprotocol_zkvm::machine::Proof>(proof).ok()?;
    crate::agg_executor::covered_bundle_of(&proof, profile).ok()
}

struct StoreCovered {
    storage: Arc<Storage>,
    profile: randprotocol_core::types::FriProfile,
}

impl randprotocol_core::consensus::CoveredSource for StoreCovered {
    /// The record-only flavor (spec §3.2's data half): existence, bundle-ness, and the public
    /// values and declared shape — one read for the raw and the pruned form. Coverability
    /// *policy* — the window and the seal — is admission's, run on the node's worker
    /// (`assemble_covered` in `validate_for_pool`), never here: whether a cover would still be
    /// coverable today says nothing about the validity of a committed block that covers it,
    /// and a slow syncer replaying an aggregate whose window has since passed must not be
    /// refused for it (the aggregate's own proof, and the ledger's bucket, are the validity).
    fn covered(&self, covers: &[Hash]) -> Option<Vec<randprotocol_core::types::CoveredBundle>> {
        covers
            .iter()
            .map(|cover| match self.storage.covered_record(cover, self.profile) {
                Ok(Some(record)) => Some(record),
                _ => None,
            })
            .collect()
    }
}

/// The form a stored block is served in (spec §7): every transaction whose record is
/// `Pruned` rides as the record's marker form with a side-table entry — the raw hash, the
/// proof hash, the `pv::NUM` (35) public values and the declared shape — in transaction order. A block
/// with no pruned records is raw by construction: the two forms share one wire type.
fn sealed_form_of(storage: &Storage, cb: &CommittedBlock) -> CommittedBlock {
    let mut block = cb.block.clone();
    let mut pruned = Vec::new();
    for tx in &mut block.transactions {
        // The record is keyed by the raw hash, which is `tx.hash()` for a raw-stored tx;
        // for a marker-form one (this block arrived sealed, or this node pruned it — the pass
        // shrinks the block row with the record, INTERFACE-9), the record is found by the proof
        // hash the marker carries.
        let key = match tx.bundle.as_ref().and_then(|b| randprotocol_core::notes::pruned_proof_hash(&b.proof)) {
            Some(ph) => match storage.tx_hash_by_proof_hash(&ph) {
                Ok(Some(k)) => k,
                _ => continue,
            },
            None => tx.hash(),
        };
        let Ok(Some(crate::storage::TxRecord::Pruned { tx_hash, tx: pruned_tx, proof_hash, public_values, shape, .. })) =
            storage.tx_record(&key)
        else {
            continue;
        };
        *tx = pruned_tx;
        pruned.push(randprotocol_core::consensus::PrunedBundle { tx_hash, proof_hash, public_values, shape });
    }
    CommittedBlock { block, pruned, ..cb.clone() }
}

/// The sealed acceptance's coverage half (spec §7), one pruned transaction at a time: the
/// marker must carry a side-table entry, and the entry's raw hash must name a bundle this
/// node has already sealed or this batch carries an aggregate for. Anything else is the
/// raw-form fallback; a marker without an entry is a damaged batch.
fn check_sealed_coverage(storage: &Storage, batch_covers: &BTreeSet<Hash>, cb: &CommittedBlock) -> Result<()> {
    for tx in &cb.block.transactions {
        let Some(proof_hash) = tx.bundle.as_ref().and_then(|bd| randprotocol_core::notes::pruned_proof_hash(&bd.proof)) else {
            continue;
        };
        let Some(p) = cb.pruned.iter().find(|p| p.proof_hash == proof_hash) else {
            anyhow::bail!("block {} carries a pruned bundle with no side-table entry", cb.block.height());
        };
        let covered = storage.sealed_by(&p.tx_hash)?.is_some() || batch_covers.contains(&p.tx_hash);
        if !covered {
            return Err(RawFallback(cb.block.height()).into());
        }
    }
    Ok(())
}

/// INTERFACE-6's residual (issue #59): a sealed-form side-table entry's `shape` is not covered by
/// anything the ledger checks — `apply_block_for_sync` binds the record's transaction, digest and
/// `H_PUB`, never its seven shape bytes — yet this node stores it with the record and hands it to
/// every later reader of that cover (`Storage::covered_record`: a later aggregate's sidecar, the
/// startup replay of the covering aggregate's block, re-serving). An aggregate carried in the same
/// batch binds it (its admission wants every covered shape equal and admitted, and the rVM verify
/// is for that shape); nothing else did. So every entry must name a shape this chain's genesis
/// admits for the guest its public values say it proves (`pv::HC0..7 == admitted.hc`) — the only
/// shapes a covering aggregate can have verified. A chain without an `aggregation` section has no
/// admissible pruned record at all. Refused as a damaged batch, not the raw-form fallback: an
/// honest peer's record carries the shape its own pruning pass read off the verified proof.
fn check_pruned_shapes(
    aggregation: Option<&randprotocol_core::ledger::aggregation::AggregationConfig>,
    height: u64,
    pruned: &[randprotocol_core::consensus::PrunedBundle],
) -> Result<()> {
    for p in pruned {
        let admitted = aggregation.is_some_and(|cfg| {
            cfg.admitted_shapes.iter().any(|a| {
                let hc = randprotocol_core::notes::word8_from_bytes(a.hc.as_bytes()).expect("a Hash is 32 bytes");
                a.shape == p.shape
                    && (0..8).all(|k| p.public_values.get(randprotocol_core::types::pv::HC0 + k) == Some(&(hc[k] as u64)))
            })
        });
        if !admitted {
            anyhow::bail!(
                "block {height} carries a pruned record for {} whose shape is not one this chain admits for its guest",
                p.tx_hash
            );
        }
    }
    Ok(())
}

/// The raw-form fallback (spec §7): a pruned bundle arrived whose covering aggregate is
/// neither applied nor in this batch. Serving closes a batch's coverage before it goes out
/// ([`close_batch_coverage`]), so what remains here is the genuine archive case — the cover
/// sits beyond the reader limit's reach, or the peer's store is torn — and another peer may
/// hold the raw proofs. Not a failure: serving pruned history is policy, not malice, so the
/// peer wears no strike for it.
#[derive(Debug)]
struct RawFallback(u64);

impl std::fmt::Display for RawFallback {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "block {} is pruned history without its covering aggregate", self.0)
    }
}

impl std::error::Error for RawFallback {}

/// How far the chain is known to have committed: the highest height any peer's own `Status`
/// claims, or — while no status has been heard at all — three under the highest proposal this
/// replica has handled (a block is committed under the three-chain rule once three more are
/// certified above it, so a proposal at `h` puts the committed head near `h − 3`, never above).
///
/// The proposal half is for the seconds after a restart (audit v6, PROC-8): a node whose one
/// peer's status had not reached it for 40 s fetched each proposal's parent by hash, spent that
/// peer's allowance, and never batch-synced. A proposal's height is signed by its leader alone
/// — the justify certifies the parent's hash, not its height — so it counts only while there is
/// no status to weigh it against: the most a lying leader buys is a few batch requests from a
/// node that has heard from no peer yet.
fn chain_height_known(best_status: Option<u64>, highest_proposal: u64) -> u64 {
    best_status.unwrap_or_else(|| highest_proposal.saturating_sub(3))
}

/// The sync peer for the next batch request, or `None` when nothing usable exists: the
/// freshest connected peer ahead of `my_height`; and when no peer is connected *and* fresh at
/// once but the chain is known to be ahead (`best_peer_height` says so), any connected peer
/// whose stale answer costs one round trip — the fallback that keeps the cycle alive where a
/// silent stall costs the chain (the sealed-sync stall's shape, shown under load).
/// Whether a proposal with an unknown parent means this replica is far behind (batch-sync the
/// committed blocks) or merely lacks one uncommitted block (fetch it by hash). "Behind" is
/// measured on what the replica *holds* — its pending tip, never below its committed head — the
/// way `sync_from` asks above what it holds (review C2): a replica whose committed head trails
/// but which already holds the committed tail as pending can only be missing an uncommitted
/// parent, and no batch serves one. Six validators sat exactly there on 2026-09-24, batch-syncing
/// blocks they held while the chain waited for their votes.
fn orphan_wants_batch_sync(best_peer_height: u64, committed_height: u64, pending_tip_height: u64) -> bool {
    best_peer_height > pending_tip_height.max(committed_height) + 2
}

/// Record `id` as connected. Belt and braces under the swarm's own inbound cap
/// (`WireLimits::max_established_incoming`, the same `max`): a connected peer is always recorded —
/// the swarm already bounds how many there are, and a validator must never be refused — but the
/// map never grows past `max` on the strength of entries that are *not* connected: at the bound
/// those are dropped first.
///
/// A peer that was here before gets its meters back from `memory` (CN-2) — onto a new entry, or
/// over one gossip or a request made for it while it was not recorded as connected, whose
/// buckets are at most a moment old. Entries dropped at the bound are remembered the same way.
fn connect_peer<'a>(peers: &'a mut HashMap<PeerId, Peer>, memory: &mut PeerMemory, id: PeerId, max: usize) -> &'a mut Peer {
    if !peers.contains_key(&id) && peers.len() >= max {
        peers.retain(|pid, p| {
            if !p.connected {
                memory.remember(*pid, p);
            }
            p.connected
        });
    }
    let p = peer_entry(peers, memory, id);
    if let Some(m) = memory.recall(&id) {
        m.restore(p);
    }
    p.connected = true;
    p
}

/// Record a gossiped `Status` against its *author* `from` (deep scan 2026-09-24, medium): only an
/// existing entry — a peer this node holds, or held, a connection to — is updated. The author of
/// relayed gossip may be several hops away and a peer id is free to mint, so an entry created here
/// would be one nothing ever removes (`PeerDisconnected` is the only removal), a way around the
/// swarm's connection cap. Nothing is lost: sync asks only `connected` peers (`pick_sync_peer`).
fn record_status(peers: &mut HashMap<PeerId, Peer>, from: PeerId, s: Status) {
    if let Some(p) = peers.get_mut(&from) {
        p.status = Some(s);
    }
}

/// The `Status` gossip arm's decision: metered against the peer that *forwarded* the message
/// (`GossipId.propagation_source`, the only one with a connection to spend from — the author may be
/// hops away), then recorded against the author through [`record_status`]. `Ignore`, never
/// `Reject`, over the limit: the message is not wrong, this node is merely not reading it now.
///
/// Read only from its own author (SYNC-1, network scan 2026-09-26): gossipsub runs `Permissive`,
/// so an unsigned message's `source` is whatever its sender wrote, and a `Status` relayed "from"
/// an honest validator with a floor past every height hid that validator from `pick_sync_peer`.
/// `from == forwarder` is the one attribution a connection proves; anything else is `Ignore`d —
/// neither recorded nor forwarded, and not the forwarder's fault, since an honest relay looks the
/// same. Nothing sync needs is lost: only connected peers are asked for blocks, and a publisher
/// floods its own status to every peer it is connected to (gossipsub's `flood_publish`). A peer's
/// own status whose floor is above its own height describes a node holding no head at all:
/// `Reject` — checked after the author, so a relay (an older build forwards without looking) is
/// never blamed for it.
fn on_status_gossip(
    peers: &mut HashMap<PeerId, Peer>,
    limiter: &admission::PeerLimiter,
    from: PeerId,
    forwarder: PeerId,
    s: Status,
    now: Instant,
) -> GossipOutcome {
    // Spent in place on the forwarder's own entry — `TokenBucket` is `Copy`, so a local copy
    // would see a full bucket every time. No entry (a forwarder this node holds no connection
    // to, which gossipsub does not produce) is nothing to meter against: ignored.
    let Some(f) = peers.get_mut(&forwarder) else {
        return GossipOutcome::Report(admission::Acceptance::Ignore);
    };
    if !limiter.allow(&mut f.status_bucket, now) {
        return GossipOutcome::Report(admission::Acceptance::Ignore);
    }
    if from != forwarder {
        return GossipOutcome::Report(admission::Acceptance::Ignore);
    }
    if s.floor > s.height {
        return GossipOutcome::Report(admission::Acceptance::Reject);
    }
    record_status(peers, from, s);
    GossipOutcome::for_consensus()
}

fn pick_sync_peer(
    peers: &HashMap<PeerId, Peer>,
    my_height: u64,
    best_peer_height: u64,
    skipped: &[PeerId],
    now: Instant,
) -> Option<PeerId> {
    let serves = |s: &Status| s.floor <= my_height.saturating_add(1);
    // A peer backed off after a miss — an empty answer to a live request (SYNC-2), a failed or
    // abandoned one (CN-1) — is no candidate on either branch until its back-off expires.
    let askable = |p: &PeerId, peer: &Peer| {
        peer.connected
            && !skipped.contains(p)
            && peer.sync_backoff_until.is_none_or(|until| now >= until)
            && peer.sync_busy_until.is_none_or(|until| now >= until)
    };
    // And once it has expired, a peer's record ranks before its claim (CN-1): fewest consecutive
    // misses first (`sync_backoff` is zero until one, doubles per miss, clears on a batch that
    // applied), the claimed height only among equals. A claimed height costs nothing to make, so
    // ranking on it alone let two silent peers claiming the top take every turn between them, their
    // back-offs expiring while the other held the request. An honest peer that missed once — a
    // metered answer (SW-2) — is outranked only until a clean peer is asked, and a sybil has to
    // serve the chain to climb back, at which point it is no longer in the way.
    let rank = |peer: &Peer, h: u64| (std::cmp::Reverse(peer.sync_backoff), h);
    let best = peers
        .iter()
        .filter(|(p, peer)| askable(p, peer))
        .filter_map(|(p, peer)| peer.status.as_ref().filter(|s| serves(s)).map(|s| (*p, rank(peer, s.height), s.height)))
        .filter(|(_, _, h)| *h > my_height)
        .max_by_key(|(_, r, _)| *r)
        .map(|(p, _, _)| p);
    best.or_else(|| {
        if best_peer_height > my_height + 1 {
            peers
                .iter()
                .filter(|(p, peer)| askable(p, peer))
                .filter(|(_, peer)| peer.status.as_ref().is_none_or(serves))
                .min_by_key(|(_, peer)| peer.sync_backoff)
                .map(|(p, _)| *p)
        } else {
            None
        }
    })
}

/// Every connected peer with a known status, as `"{peer_id} floor={floor} height={height}"` —
/// the operator-readable form of [`Node::sync_from`]'s "no candidate can serve our next height"
/// warning (final-review fix #2). A disconnected peer, or one whose status we have never seen,
/// is omitted: `pick_sync_peer` would never have chosen either as a candidate anyway. Sorted for
/// a stable log line and a deterministic test.
fn no_peer_summary(peers: &HashMap<PeerId, Peer>) -> Vec<String> {
    let mut out: Vec<String> = peers
        .iter()
        .filter(|(_, peer)| peer.connected)
        .filter_map(|(p, peer)| peer.status.as_ref().map(|s| format!("{p} floor={} height={}", s.floor, s.height)))
        .collect();
    out.sort();
    out
}

struct Node {
    cfg: NodeConfig,
    gs: GenesisState,
    /// This node's own validator address, whether or not it is signing today: what
    /// `active_validator` is looked up by.
    address: randprotocol_core::Address,
    executor: Arc<dyn ConfidentialExecutor>,
    storage: Arc<Storage>,
    hs: HotStuff,
    mempool: Mempool,
    net: NetworkHandle,
    status: Arc<RwLock<NodeStatus>>,
    /// The viewing-key registry's live key count, for `publish_status` (audit v3, VK-1). The
    /// registry itself is the `RpcState`'s alone: the node loop never takes its lock.
    viewing_count: Arc<std::sync::atomic::AtomicUsize>,
    /// Committed heads, for whatever WebSocket clients are subscribed. Held here rather than read
    /// back out of the `RpcState` because this is the only place that writes it.
    heads: broadcast::Sender<rpc::HeadSummary>,
    /// Committed blocks' transaction hashes and receipts, sent beside each head, for the
    /// `receipts` and `transaction` topics. Written only here, like `heads`.
    commits: broadcast::Sender<rpc::CommitSummary>,
    /// Refusals that entered the refused cache, with their reason, for the `transaction` topic.
    refusals: broadcast::Sender<(Hash, String)>,
    /// The live WebSocket connection count `ws::upgrade` maintains; reported as
    /// `NodeStatus::ws_clients`.
    ws_conns: Arc<AtomicUsize>,
    /// The faucet's own allowance, per process (node I4): `rand_mint` is fee-less and pooled, so
    /// an unthrottled one is free pool pressure on a chain that keeps the faucet on behind a live
    /// bridge. The same token bucket the gossip limiter uses, over one bucket rather than a map —
    /// the RPC port has no peer identity to meter.
    faucet_limiter: admission::PeerLimiter,
    faucet_bucket: admission::TokenBucket,
    peers: HashMap<PeerId, Peer>,
    /// This chain's sync and gossip byte limits, from its genesis `max_block_bytes`; the same
    /// value the swarm was started with.
    wire: network::WireLimits,
    timeout: Option<(u64, Instant)>,
    propose_at: Option<(u64, Instant)>,
    last_block_at: Instant,
    /// The outstanding batch request: peer, request id, when it went out, and **the height it
    /// asked from**. The height rides here rather than in a field of its own (review round 3, R1)
    /// so it cannot outlive the request — every path that drops the request drops it too, and a
    /// late answer is judged against the height its own request asked for.
    sync_inflight: Option<(PeerId, libp2p::request_response::OutboundRequestId, Instant, u64)>,
    /// Blocks to ask for in the next batch. Halved toward [`SYNC_BATCH_MIN`] after a failure and
    /// reset to [`SYNC_BATCH`] after a batch applies, so a batch size the wire cannot carry is
    /// backed away from instead of retried forever.
    sync_batch: u32,
    /// Ask the next sync from the committed head rather than from the tree's tip: set when the
    /// blocks we hold above the head turn out not to be the ancestors of what peers are serving
    /// (review C2).
    sync_from_committed: bool,
    /// Sync batch requests that *failed*: a wire or codec error, a give-up past the wire timeout,
    /// or a batch we asked for and could not apply. Surfaced in `rand status`, because the
    /// failure mode this counts was invisible on chain 8.
    ///
    /// Deliberately not the same number as [`Node::sync_late_batches`]: one says the round trip was
    /// lost, the other says it was merely slow, and an operator reading a stall needs to tell them
    /// apart.
    sync_failures: u64,
    /// Batches that arrived after their request had been given up on and were applied anyway.
    /// Progress, not failure — but a rising count means the give-up is firing on live requests.
    sync_late_batches: u64,
    /// Transaction bodies this node has fetched by hash for parked compact proposals and placed
    /// (spec 2026-10-08 §5.3): the count of bodies a peer supplied that the mempool and the
    /// recent cache did not. Surfaced in `rand_status` as `compact_fetched`; a value that climbs
    /// with every block says this node is missing the transaction gossip, not just a late one.
    compact_fetched: u64,
    /// By-hash fetches outstanding, with when each was sent: one older than the wire timeout is
    /// abandoned by `fetch_block` (audit v5) — libp2p neither answered nor reported it.
    fetch_inflight: HashMap<libp2p::request_response::OutboundRequestId, (Hash, Instant)>,
    /// Block hash -> (attempts so far, peers already asked) for by-hash fetches.
    fetch_attempts: HashMap<Hash, (usize, Vec<PeerId>)>,
    /// Transaction bodies seen on gossip or in a proposal, beside the pool, so a compact
    /// proposal naming one still waiting for its verdict, or already proposed, is rebuilt
    /// without a fetch (spec 2026-10-08 §5.2, §5.4).
    recent_txs: compact::RecentTxs,
    /// Gossiped bodies the forwarder's transaction limiter refused, kept apart from
    /// `recent_txs` so a compact proposal naming one rebuilds without a fetch (spec 2026-10-08
    /// §0, compact follow-ups). Never verified or pooled, and not served directly — a body used
    /// in a rebuild enters `recent_txs` with the block, as fetched bodies do; a rebuild source
    /// and a park filler only, after the pool and `recent_txs`.
    overflow_txs: compact::OverflowTxs,
    /// The compact proposals waiting for bodies a peer is asked for, by view (spec 2026-10-08
    /// §5.3; final review I2): at most [`PARK_SLOTS`], placed by [`park_slot`], and dropped when
    /// the replica schedules a later view's timeout or holds the block.
    parked: BTreeMap<u64, compact::Parked>,
    /// The first compact proposal's signed header that passed the pre-screen for each
    /// (view, proposer) (final review C1, spec 2026-10-08 §0): a leader that signs a second,
    /// different header for its own view gets it reported `Ignore` and neither rebuilt nor
    /// parked, so equivocating costs each node one signature check rather than a rebuild, and
    /// on a chain that slashes the two headers become a `SlashEquivocation` (audit v6, STAKE-1;
    /// [`FirstCompact`]). Entries under the committed view are pruned on insert, and the map
    /// holds at most [`FIRST_COMPACT_MAX`] entries, the oldest view first out.
    first_compact: BTreeMap<(u64, randprotocol_core::Address), FirstCompact>,
    /// When each block's by-hash fetch was first deferred to batch sync ([`fetch_deferred`]).
    fetch_deferred_since: HashMap<Hash, Instant>,
    /// History-retention passes that deleted at least one block (history pruning spec §1),
    /// counted to space out the compaction pass.
    prune_passes: u64,
    /// Set for the duration of a background `compact_pruned_history` call (final-review fix
    /// #1): compaction is a RocksDB range compaction, potentially the slowest single operation
    /// this node ever runs, and it must never overlap itself or block the node loop, so the
    /// every-64th-pass check spawns it without awaiting and this flag is how the next check
    /// tells "still running" from "safe to start another".
    compacting: Arc<AtomicBool>,
    /// The last time [`Node::sync_from`] logged the "no peer holds our next height" warning,
    /// rate-limited to once per minute so a node stuck behind every peer's retention floor does
    /// not spam its log once per sync attempt.
    no_peer_warned_at: Option<Instant>,
    /// The highest proposal this replica has handled (passed the gossip precheck), for
    /// [`chain_height_known`] while no peer's status has been heard.
    highest_proposal_seen: u64,
    /// Free space on the data directory's filesystem, measured at startup and on every status
    /// tick; what `NodeStatus::disk_free_bytes` and `disk_low` publish (audit v4 OPS-3).
    disk_free_bytes: u64,
    /// The data directory's measured growth (audit v12, OPS-601), and when the early warning was
    /// last logged (once an hour while it holds).
    disk_trend: crate::disk::DiskTrend,
    disk_warned_at: Option<Instant>,
    /// Audit v13, CON-701: when the host-sized state-proof tier cap was last re-measured
    /// ([`Node::refresh_state_proof_tier_cap`]); only without `--max-state-proof-tier`.
    tier_cap_checked_at: Option<Instant>,
    /// CON-701: the memory-left reading the default cap follows
    /// ([`crate::mempool::host_state_proof_tier_cap`]); a field so a test can stand in for the
    /// host (audit v14, CON-752).
    tier_cap_reader: TierCapReader,
    /// Audit v14, CON-701: the engine shapes the startup warm left out because their tier is
    /// above the cap held at startup. Warmed once a re-reading admits their tier
    /// ([`Node::refresh_state_proof_tier_cap`]); never under `--max-state-proof-tier`.
    deferred_perp_warm: DeferredPerpWarm,
    /// Transaction hashes this node has already refused for a reason about their bytes, so a
    /// re-gossiped copy costs a hash lookup instead of a proof verification.
    refused: admission::RefusedCache,
    /// RPL-3 (final fix wave, I1): state proofs refused `ProofRefused` over the segment the tip
    /// builds for them, so the same junk proof re-sent against the same proved root is refused
    /// without verifying its STARK again ([`admission::ProofRefusedCache`]).
    proof_refused: admission::ProofRefusedCache,
    /// Policy only — every bucket lives on its [`Peer`], so nothing here has to track the peer set.
    limiter: admission::PeerLimiter,
    /// The policy over every peer's `status_bucket` (see [`on_status_gossip`]).
    status_limiter: admission::PeerLimiter,
    /// The policy over every peer's `consensus_bucket` (see [`on_consensus_gossip`]).
    consensus_limiter: admission::PeerLimiter,
    /// The byte policy over every peer's `consensus_byte_bucket` ([`consensus_byte_limiter`], CN-4).
    consensus_byte_limiter: admission::PeerLimiter,
    /// This validator's beacon seed file (genesis `beacon`): the reveal source the replica
    /// proposes with, kept so a rebuilt replica (`HotStuff::resume` after a sync) gets it again.
    /// `None` on an observer and on every chain without the section.
    beacon_seeds: Option<Arc<crate::beacon::SeedSource>>,
    /// The policy over every peer's `binding_bucket` ([`crate::peer_bindings::on_binding_gossip`]).
    binding_limiter: admission::PeerLimiter,
    /// The policy over every peer's `stem_bucket` (Dandelion++, issue #145).
    stem_limiter: admission::PeerLimiter,
    /// The validators' libp2p identities this node has verified, and the operator's pinned ones
    /// (audit v6, NET-1): reserved at the swarm, persisted, and SYNC-3's "validator peer".
    peer_bindings: crate::peer_bindings::PeerBindings,
    /// This validator's key, for signing its own binding; `None` on a node without `--validator`,
    /// which has no validator identity to state.
    binding_signer: Option<Keypair>,
    /// When this node last announced its binding, and whether a peer connected since
    /// ([`crate::peer_bindings::announce_due`]).
    binding_announced_at: Option<Instant>,
    binding_announce_wanted: bool,
    /// When the guard's learned sources were last written (audit v12, NET-601;
    /// [`crate::peer_bindings::SOURCES_PERSIST_EVERY`]).
    sources_persisted_at: Instant,
    /// The policy over every peer's `sync_bucket` (see [`admit_sync_request`]).
    sync_limiter: admission::PeerLimiter,
    /// This validator's signed not-held answers, re-served to repeated by-hash requests (SW-2).
    not_held_signed: NotHeldCache,
    /// The meters of peers that have left, restored when they return (CN-2).
    peer_memory: PeerMemory,
    /// The node-wide budget on `Blocks` requests served, over every peer (CN-2).
    sync_serve_budget: SyncServeBudget,
    /// The blocking-worker slots `Blocks` answers are built in, off this loop
    /// ([`MAX_SYNC_SERVES_IN_FLIGHT`], [`spawn_sync_serve`]).
    sync_serving: Arc<tokio::sync::Semaphore>,
    /// The tip the pending verifications are running against, refreshed lazily: a full ledger clone
    /// per consensus message would cost one per vote, so it is taken only when a transaction is
    /// waiting and the tip's `(height, root)` has moved since the last one.
    snapshot: Option<(u64, Word8, Arc<Ledger>)>,
    /// Verifications on blocking workers right now, capped at `verify_limits.in_flight`.
    verify_in_flight: usize,
    /// Transactions waiting for one of those slots, capped at `verify_limits.queue` by
    /// [`GossipOutcome::for_transaction`], each with its bytes charged against `admission`.
    verify_queue: VecDeque<(Transaction, VerifySource, AdmissionCharge)>,
    /// The verification concurrency and queue bounds, sized to the host once at startup
    /// (spec 2026-10-05 §6; `--verify-workers` overrides).
    verify_limits: VerifyLimits,
    /// Issue #157: the byte budget the verify queue shares with the RPC's request bodies
    /// (`RpcState::admission`, the same semaphore).
    admission: AdmissionBudget,
    /// The sender every verification task answers on; its receiver is an arm of the loop's
    /// `select!`.
    verdicts_tx: mpsc::Sender<Verdict>,
    /// The sender every off-loop proposal apply answers on (spec 2026-10-11 off-loop apply
    /// §4.2); its receiver is an arm of the loop's `select!`, handled by [`Node::on_applied`].
    applied_tx: mpsc::Sender<Applied>,
    /// The proposals being applied on a blocking worker right now, at most [`OFFLOOP_APPLIES`]:
    /// each is delivered to the replica by [`Node::on_applied`] when its [`Applied`] comes back,
    /// and until then counts as held for dedupe and by-hash fetches (§4.3).
    in_flight: HashSet<Hash>,
    /// Proposals whose parent is in flight or itself waiting, by that parent's hash (§4.4), at
    /// most [`WAITING_BLOCKS`] in all: released through [`Node::take_proposals`] once the parent
    /// has been delivered, whatever the replica made of it.
    waiting: HashMap<Hash, Vec<Block>>,
    /// The hashes of the blocks in `waiting`, so [`Node::applying`] is a lookup.
    waiting_hashes: HashSet<Hash>,
    /// The `(view, proposer)` of each block in `in_flight`, with its hash (final review I2): a
    /// second, different block for a key already in flight — a leader equivocating — waits
    /// behind the first rather than taking a worker of its own, and is refused as an
    /// equivocation once the first is in. Kept in step with `in_flight` on every exit.
    in_flight_keys: HashMap<(u64, randprotocol_core::Address), Hash>,
    /// [`NodeConfig::apply_inline`]: deliver every proposal straight to the replica, on the loop.
    apply_inline: bool,
    /// Dandelion++ (issue #145): the stem successors, the per-edge routes and the stempool of
    /// verified stem transactions that nothing outside this loop sees until they are fluffed.
    dandelion: Dandelion,
    /// What it did, for [`NodeHandle::dandelion`].
    dandelion_stats: Arc<DandelionStats>,
}

/// Incoming proposals applied on blocking workers at once (spec 2026-10-11 off-loop apply §4.1).
/// One more is delivered on the loop as before, so a burst costs no more than it used to.
const OFFLOOP_APPLIES: usize = 4;

/// Audit v13, CON-701: how often the host-sized state-proof tier cap is re-measured — and, audit
/// v14, how long after its start a node holds the startup cap
/// ([`crate::mempool::STATE_PROOF_TIER_CAP_AT_START`]) before the first re-reading may raise it.
const STATE_PROOF_TIER_CAP_REFRESH: Duration = Duration::from_secs(60);

/// CON-701: the memory-left reading of the default state-proof tier cap.
type TierCapReader = Arc<dyn Fn() -> u8 + Send + Sync>;

/// Audit v14, CON-701: engine shapes waiting for a re-reading that admits their tier.
type DeferredPerpWarm = Arc<std::sync::Mutex<Vec<randprotocol_core::confidential::ProofShape>>>;

/// Audit v14, CON-701: the state-proof tier cap a node starts with. `--max-state-proof-tier`
/// (`flag`) wins outright. Otherwise it is the memory-left reading held down to
/// [`crate::mempool::STATE_PROOF_TIER_CAP_AT_START`]: a process that has not loaded its working
/// set yet reads far more headroom than it will have, so the reading may lower the cap at
/// startup and may raise it only from the first re-reading on.
fn startup_tier_cap(flag: Option<u8>, measure: &dyn Fn() -> u8) -> u8 {
    flag.unwrap_or_else(|| crate::mempool::startup_state_proof_tier_cap(measure()))
}

/// Audit v14, CON-701: `shapes` split at `cap` — those the node may build a key for now, and
/// those above it, in their order.
fn split_at_tier_cap(
    shapes: Vec<randprotocol_core::confidential::ProofShape>,
    cap: u8,
) -> (Vec<randprotocol_core::confidential::ProofShape>, Vec<randprotocol_core::confidential::ProofShape>) {
    shapes.into_iter().partition(|s| s.tier <= cap)
}
/// CON-60 (c): how many committed blocks back the startup warm looks for state proofs whose
/// shapes it builds and pins (beside the shapes the node recorded).
pub const PERP_WARM_SCAN_BLOCKS: u64 = 4096;
/// CON-60 (c): the most state-proof shapes the startup warm builds, newest first.
pub const PERP_WARM_SHAPES: usize = 8;

/// Proposals held back behind an in-flight parent, over every parent (§4.4). Past it a proposal
/// is delivered on the loop, where the replica orphans it until its parent lands.
const WAITING_BLOCKS: usize = 8;

/// Of [`WAITING_BLOCKS`], the most one proposer's blocks may hold (final review I1): a key that
/// passes the replica's orphan checks still cannot take every place an honest child needs.
/// Past it a proposal is delivered on the loop, as over the overall cap.
const WAITING_PER_PROPOSER: usize = 2;

/// An off-loop proposal apply's outcome (spec 2026-10-11 off-loop apply §4.1–4.2):
/// `apply_block_for_sync` on a clone of `parent`'s post-state, with the replica's sidecar,
/// executor. `result` is `None` when the apply panicked; the block is then
/// delivered plainly and applied on the loop, which panics or refuses exactly as it always did.
struct Applied {
    block: Block,
    parent: Hash,
    result: Option<Result<(Ledger, Vec<randprotocol_core::CallReceipt>), randprotocol_core::BlockError>>,
    /// How long the apply itself took, on its worker.
    took: Duration,
}

const MAX_FETCH_ATTEMPTS: usize = 8;

/// How many compact proposals may wait for their bodies at once (final review I2, spec
/// 2026-10-08 §0): the replica's own view and the next, or — for a replica a view behind — the
/// next two, so a lagging validator can fetch its successor's block while the one before it is
/// still arriving.
const PARK_SLOTS: usize = 2;

/// Where [`park_slot`] puts a compact proposal that is missing bodies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParkSlot {
    /// Not parked, for the reason given.
    No(&'static str),
    /// A slot is free.
    Free,
    /// Both slots are taken: the park at this view, the lowest, makes room.
    Replace(u64),
}

/// The park rule (final review I2, spec 2026-10-08 §0, overriding the one-park band of review
/// round 1). The band is the replica's view to one past the highest parked view (or past the
/// replica's view when that is higher), so a replica one view behind can park its successor's
/// block beside the one it is still fetching. A view already parked keeps its park (a second
/// proposal for it is a redelivery or, from another leader, not this view's). With a slot free
/// the proposal parks; with both taken it replaces the lowest-view park — never one that is its
/// own parent, whose block it needs. Every parked proposal passed the pre-screen, so each
/// slot is held by a view's scheduled leader: a junk park for the next view leaves the other
/// slot to the honest current view.
///
/// And it replaces the lowest only when its justify certifies that park's view or a later one,
/// and that justify verifies in full (spec 2026-10-08 §0, compact follow-ups). Otherwise two
/// adjacent Byzantine leaders — one parking junk in the next view, the next building on an
/// older parent — could evict the honest current-view park. The view is trusted only after
/// `justify_ok` (quorum stake and vote signatures, [`HotStuff::justify_verifies`]): the
/// pre-screen checks a certificate's shape alone, so a header carrying an empty QC naming a
/// later view would pass it. `justify_ok` runs only on the replace path, so it costs at most one
/// certificate verification per pre-screened (view, leader) that gets that far.
///
/// The price, accepted: an honest successor does not always extend past the park. When the
/// leader of `v + 1` withholds QC(`v`), the honest leader of `v + 2` proposes with a justify
/// under `v`, and a replica still at `v` holding parks for `v` and `v + 1` does not park it
/// (before this rule it replaced the `v` park). That `v` park is moot then; the `v + 2` block
/// still arrives by its parent's fetch or by sync, and the parks are dropped once the replica's
/// view moves on.
fn park_slot(
    parked: &BTreeMap<u64, compact::Parked>,
    replica_view: u64,
    header: &randprotocol_core::BlockHeader,
    justify_ok: impl FnOnce(&randprotocol_core::types::block::QuorumCertificate) -> bool,
) -> ParkSlot {
    let top = parked.keys().next_back().copied().unwrap_or(replica_view).max(replica_view).saturating_add(1);
    if header.view < replica_view || header.view > top {
        return ParkSlot::No("outside the park band");
    }
    if parked.contains_key(&header.view) {
        return ParkSlot::No("its view is parked already");
    }
    if parked.len() < PARK_SLOTS {
        return ParkSlot::Free;
    }
    match parked.first_key_value() {
        Some((_, p)) if p.compact.hash() == header.parent => ParkSlot::No("both slots are taken, the lowest by its parent"),
        Some((&low, _)) if header.justify.view >= low => {
            if justify_ok(&header.justify) {
                ParkSlot::Replace(low)
            } else {
                ParkSlot::No("the justify does not verify")
            }
        }
        Some(_) => ParkSlot::No("both slots are taken and the new header does not extend past the lowest"),
        None => ParkSlot::Free,
    }
}

/// The first compact header recorded for one (view, proposer) ([`Node::first_compact`]; final
/// review C1, spec 2026-10-08 §0). The header and its signature are kept, not only the hash, so
/// a second header from the same leader for the same view is slashing evidence without the
/// replica having seen either block (audit v6, STAKE-1): both signatures were verified by the
/// pre-screen, which is all `SlashEquivocation` needs.
struct FirstCompact {
    /// The header as the leader signed it, with its signature.
    signed: randprotocol_core::types::actions::SignedHeader,
    /// `signed.hash()`, kept so a redelivery is compared without hashing the header again.
    hash: Hash,
    /// Whether this leader's equivocation for this view has already been handed to
    /// [`Node::pool_equivocation`]: one piece of evidence per (view, proposer) slashes the
    /// offence, so a third header, or the second again, costs no further pool admission.
    evidence_sent: bool,
}

/// The most (view, proposer) entries [`Node::first_compact`] keeps (final review C1; spec
/// 2026-10-08 §0, compact follow-ups). Entries below the committed view are pruned on every
/// insert, so in steady state it holds a handful; the cap bounds a chain that certifies without
/// committing for a long stretch. Each entry holds a signed header, whose size is dominated by
/// its justify QC — ~100 KB at 26 validators — so 64 entries are ~6 MB at worst, against
/// ~100 MB at the former 1 024. Entries come only from headers whose signature the pre-screen
/// verified, so from scheduled leaders, and are pruned below the committed view: an entry
/// inside the eight-view proposal window (`PROPOSAL_VIEW_WINDOW`) is dropped only after ~64
/// views without a commit.
const FIRST_COMPACT_MAX: usize = 64;

/// What the node knows about one peer.
///
/// Connectedness is tracked apart from the status, because the two arrive from different places and
/// a peer can have one without the other. A `Status` reaches us over gossipsub, whose `from` is the
/// message's *author* — so a validator several hops away, with no connection to us at all, lands in
/// this map. Sending it a sync request makes `request_response` open a connection first, and on
/// chain 8 that dial went to whatever identify had advertised and failed, taking the request with
/// it. Only [`Peer::connected`] peers are asked for blocks.
#[derive(Clone, Debug, Default)]
struct Peer {
    /// The last status this peer published, if we have seen one.
    status: Option<Status>,
    /// We currently hold an open connection to it.
    connected: bool,
    /// This peer's gossip-submission allowance. Metered only when the peer is the *forwarder* of a
    /// transaction (`GossipId.propagation_source`); a peer we know of only as the author of relayed
    /// gossip never spends from it. Leaves with the entry on `PeerDisconnected`, which is why
    /// `PeerLimiter` keeps no map — into [`PeerMemory`], with every other meter here, and back
    /// onto the entry if the peer returns (CN-2).
    tx_bucket: admission::TokenBucket,
    /// The same, for the `Status` messages this peer forwards (`on_status_gossip`): a status is
    /// three fields and costs nothing to check, so the bucket is generous ([`STATUS_GOSSIP_BURST`],
    /// [`STATUS_GOSSIP_PER_SEC`]), but a forwarder cannot make this loop record one for every id
    /// it can mint at wire speed.
    status_bucket: admission::TokenBucket,
    /// The same, for the consensus messages this peer forwards ([`on_consensus_gossip`]).
    consensus_bucket: admission::TokenBucket,
    /// Those messages' bytes (CN-4): the count alone let one forwarder push 64 messages a second
    /// of up to gossip's 16 MiB transmit size each ([`classify_consensus_gossip`]).
    consensus_byte_bucket: admission::TokenBucket,
    /// The same, for the sync requests this peer sends us ([`admit_sync_request`]).
    sync_bucket: admission::TokenBucket,
    /// The same, for the peer bindings this peer forwards (audit v6, NET-1): each new one costs a
    /// signature verify.
    binding_bucket: admission::TokenBucket,
    /// The same, for the transactions this peer stems to us that we do not already hold
    /// (Dandelion++, issue #145): each costs a verification. Its own bucket, so a peer's stems and
    /// its gossip do not share one allowance ([`crate::dandelion::STEM_PEER_BURST`]).
    stem_bucket: admission::TokenBucket,
    /// Not asked for a batch before this instant (SYNC-2): set by [`back_off_sync_peer`] when the
    /// peer answered our live batch request with nothing we could use, or when that request failed
    /// or was abandoned (CN-1, [`on_sync_batch_failed`]).
    sync_backoff_until: Option<Instant>,
    /// The length of the last back-off, doubled per consecutive miss up to [`SYNC_BACKOFF_MAX`];
    /// zero after a batch from this peer applied. Outlives the back-off itself: `pick_sync_peer`
    /// ranks on it before the claimed height (CN-1).
    sync_backoff: Duration,
    /// Not asked for a batch before this instant because it answered our last one `Busy`
    /// (audit v6, SYNC-3): its node-wide budget was spent by others, which says nothing about
    /// whether it holds the blocks, so this is a pause of [`SYNC_BUSY_PAUSE`] — never a
    /// back-off, and the peer's rank in `pick_sync_peer` does not move.
    sync_busy_until: Option<Instant>,
}

/// `Status` messages one forwarding peer may deliver back to back, and the rate it recovers them
/// at. A node publishes one status per connection it makes and per commit it sees, so sixteen and
/// four a second is far above any honest peer's share (the transaction bucket's numbers).
pub const STATUS_GOSSIP_BURST: u32 = 16;
pub const STATUS_GOSSIP_PER_SEC: f64 = 4.0;

/// Consensus messages one forwarding peer may deliver back to back, and the rate it recovers them
/// at (SW-1(d)/SW-3). Sized from the honest load, which all of it may reach this node through one
/// forwarder (a node with a single connection): per view one proposal, up to one vote per
/// validator and, on a timeout, up to one NewView per validator — 37 messages on an
/// 18-validator set — and gossipsub delivers each message id at most once per forwarder. At the
/// measured ~1.4 s a block that is ≤ ~26 a second; 64 a second is two and a half times it, and a
/// burst of 256 is some seven whole views arriving at once (a leader's catch-up, a view-change
/// storm after a stall). A validator set several times larger would need these raised.
pub const CONSENSUS_GOSSIP_BURST: u32 = 256;
pub const CONSENSUS_GOSSIP_PER_SEC: f64 = 64.0;

/// The consensus gossip arm's decision (SW-1(d)/SW-3): metered against the forwarder
/// (`GossipId.propagation_source`) and accepted — so forwarded — within its budget, exactly as
/// before; over it, `Ignore`d, neither forwarded nor handled. Never `Reject`: an honest relay in a
/// burst looks the same. A forwarder with no entry is metered on a fresh one, as a transaction's
/// is (`on_gossiped_tx`), not refused: gossip can race its `PeerConnected`, a rejected sync batch
/// drops a still-connected peer's entry, and a validator's votes must not be lost to bookkeeping.
/// Only a connected peer is ever a `propagation_source`, so this cannot grow the map past the
/// swarm's connection cap.
fn on_consensus_gossip(
    peers: &mut HashMap<PeerId, Peer>,
    limiter: &admission::PeerLimiter,
    forwarder: PeerId,
    now: Instant,
) -> GossipOutcome {
    // Spent in place: `TokenBucket` is `Copy`.
    let bucket = &mut peers.entry(forwarder).or_default().consensus_bucket;
    if !limiter.allow(bucket, now) {
        return GossipOutcome::Report(admission::Acceptance::Ignore);
    }
    GossipOutcome::for_consensus()
}

/// The per-view allowance of consensus bytes one forwarder carries beyond a full block's
/// transactions (CN-4): a proposal's header — its proposer key and signature, 3.7 KB, and its
/// justify, one ~3.8 KB vote per validator of the set (68 KB at 18, 380 KB at 100) — plus the
/// view's votes (18 × 3.8 KB) and, on a timeout, one NewView per validator each carrying a
/// high QC (18 × ~72 KB ≈ 1.3 MB). 2 MiB covers all of it for an 18-validator set with room,
/// and a set of about 25 before the NewView storm alone reaches it.
pub const CONSENSUS_GOSSIP_VIEW_OVERHEAD_BYTES: usize = 2 << 20;
/// The byte burst, in views' worth ([`consensus_view_bytes`]): eight, the count burst's "some
/// seven whole views arriving at once" plus one — a leader's catch-up, or a view-change storm,
/// delivering full blocks back to back through this node's one forwarder.
pub const CONSENSUS_GOSSIP_BURST_VIEWS: u32 = 8;
/// The byte refill, in views' worth a second: two. An honest view carries at most one proposal
/// and the fleet runs ≥ 1 s a block (~1.4 s measured), so a forwarder's honest share is at most
/// one view a second even when every block is full and every view also times out — which two
/// cannot both be at once. Twice that is the headroom.
pub const CONSENSUS_GOSSIP_VIEWS_PER_SEC: f64 = 2.0;

/// One view's worth of honest consensus bytes on a chain whose blocks carry up to
/// `max_block_bytes` of transactions: a full block plus [`CONSENSUS_GOSSIP_VIEW_OVERHEAD_BYTES`].
pub fn consensus_view_bytes(max_block_bytes: usize) -> usize {
    max_block_bytes.saturating_add(CONSENSUS_GOSSIP_VIEW_OVERHEAD_BYTES)
}

/// The byte policy over every forwarder's `consensus_byte_bucket` (CN-4). On a default 4 MiB
/// chain that is 48 MiB of burst and 12 MiB a second; before, the count bucket alone admitted
/// 256 × 16 MiB = 4 GiB of burst and 64 × 16 MiB = 1 GiB a second per connection. The burst is
/// eight views, so it always exceeds the largest honest message (one proposal, under one view)
/// and gossip's transmit size (`max(16 MiB, max_block_bytes + 1 MiB)`): nothing an honest peer
/// can send is unpassable.
pub fn consensus_byte_limiter(max_block_bytes: usize) -> admission::PeerLimiter {
    let view = consensus_view_bytes(max_block_bytes);
    let burst = (view as u64).saturating_mul(CONSENSUS_GOSSIP_BURST_VIEWS as u64).min(u32::MAX as u64) as u32;
    admission::PeerLimiter::new(burst, view as f64 * CONSENSUS_GOSSIP_VIEWS_PER_SEC)
}

/// What the consensus gossip arm does with one delivered message (CN-4): the one report
/// gossipsub gets for it, and whether the replica is handed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsensusGossipVerdict {
    pub report: admission::Acceptance,
    pub handle: bool,
}

/// The consensus gossip arm's whole decision, in order (CN-4):
///
/// 1. The forwarder's message count ([`on_consensus_gossip`], SW-1(d)/SW-3) and then its bytes
///    ([`consensus_byte_limiter`]): over either, `Ignore`d — not forwarded, not handled, never
///    `Reject`ed, since an honest relay in a burst looks the same. The size is the message's
///    encoded size, a walk of the decoded value with no allocation.
/// 2. [`HotStuff::precheck_gossip`]: lengths, counts, a known signer and one signature verify.
///    `Accept` forwards and hands it to the replica, as every metered message was before.
///    `Reject` — malformed or forged whatever this node's state — is neither forwarded nor
///    handled. `Ignore` — stale, too far ahead, a signer in no set this replica knows — is not
///    forwarded but is still handed to the replica, which is the authority: a node that has not
///    derived the next epoch's set yet must still take the first proposal of that epoch; it
///    just does not vouch for it to the mesh.
///
/// The precheck costs one Dilithium2 verify (~0.1 ms) before the report, which is what the
/// report used to be free of; that is what it takes to stop relaying forged messages, and a
/// proposal's execution — the reason the report goes out before handling — is still after it.
#[allow(clippy::too_many_arguments)]
fn classify_consensus_gossip(
    peers: &mut HashMap<PeerId, Peer>,
    limiter: &admission::PeerLimiter,
    byte_limiter: &admission::PeerLimiter,
    hs: &HotStuff,
    forwarder: PeerId,
    msg: &ConsensusMessage,
    now: Instant,
) -> ConsensusGossipVerdict {
    use admission::Acceptance;
    use randprotocol_core::consensus::GossipPrecheck;
    let ignored = ConsensusGossipVerdict { report: Acceptance::Ignore, handle: false };
    if on_consensus_gossip(peers, limiter, forwarder, now) != GossipOutcome::for_consensus() {
        return ignored;
    }
    let bytes = bincode::serialized_size(msg).unwrap_or(u64::MAX) as f64;
    // Spent in place: `TokenBucket` is `Copy`. The entry exists: `on_consensus_gossip` made it.
    let bucket = &mut peers.entry(forwarder).or_default().consensus_byte_bucket;
    if !byte_limiter.allow_n(bucket, bytes, now) {
        tracing::debug!(%forwarder, bytes, "consensus gossip over the forwarder's byte budget; ignored");
        return ignored;
    }
    match hs.precheck_gossip(msg) {
        GossipPrecheck::Accept => ConsensusGossipVerdict { report: Acceptance::Accept, handle: true },
        GossipPrecheck::Ignore(why) => {
            tracing::debug!(%forwarder, "consensus gossip not forwarded: {why}");
            ConsensusGossipVerdict { report: Acceptance::Ignore, handle: true }
        }
        GossipPrecheck::Reject(why) => {
            tracing::debug!(%forwarder, "consensus gossip rejected: {why}");
            ConsensusGossipVerdict { report: Acceptance::Reject, handle: false }
        }
    }
}

/// Inbound sync requests one peer may send back to back, and the rate it recovers them at (SW-2).
/// A `Blocks` answer is up to ~6 MiB read and assembled on the consensus loop
/// ([`serve_sync_budget`]) and a by-hash miss may cost a signature, for a request of a few dozen
/// bytes. An honest syncer keeps one batch request in flight and applies it before the next, and
/// fetches by hash only for a proposal's missing parent; eight at once and two a second after
/// is a full batch every half second from each peer — past that it is told "nothing" and, under
/// SYNC-2, moves on to another peer for a few seconds, spreading a catch-up across the fleet.
pub const SYNC_REQUEST_BURST: u32 = 8;
pub const SYNC_REQUEST_PER_SEC: f64 = 2.0;

/// What [`admit_sync_request`] decided, and so what the asker hears.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SyncAdmission {
    Serve,
    /// Over the peer's own bucket ([`refused_sync_response`]): `Busy` to a batch, an unsigned
    /// `Block(None)` to a by-hash fetch. Never a miss for the asker — the peer it asked did
    /// nothing wrong; the asker spent its own allowance.
    OverPeerLimit,
    /// Over the node-wide budget (audit v6, SYNC-3): `SyncResponse::Busy`, which the asker
    /// counts as nothing and takes elsewhere — someone else spent the budget.
    NodeBusy,
    /// A `Transactions` request naming more than [`network::TX_FETCH_BATCH`] hashes: `Busy`,
    /// with the peer's own token spent and no node-wide one (spec 2026-10-08 §6).
    Oversize,
}

impl SyncAdmission {
    #[cfg(test)]
    fn serve(self) -> bool {
        self == SyncAdmission::Serve
    }
}

/// Whether to serve `peer`'s sync request now (SW-2): metered on its own `sync_bucket`. `peer` is
/// the request's connection, never a claimed identity, and only a connected peer can send one,
/// so an entry made here is bounded by the swarm's connection cap. The bucket outlives the
/// connection (CN-2, [`PeerMemory`]), and a `Blocks` request within it is charged to the node's
/// own budget too ([`SyncServeBudget`]) — to the validators' share first when `validator` says
/// the peer is one (audit v6, SYNC-3: `PeerBindings::is_validator_peer`), so a handful of
/// strangers spending the general share cannot starve a lagging validator's batch.
///
/// A `Transactions` request is charged like `Blocks` (spec 2026-10-08 §6): it can name a whole
/// block's bodies. One naming more than [`network::TX_FETCH_BATCH`] hashes is `Oversize` before
/// the node-wide budget is touched — an honest asker's batches are bounded, so it will not be
/// served and must not spend a token another peer's served request needs.
#[allow(clippy::too_many_arguments)]
fn admit_sync_request(
    peers: &mut HashMap<PeerId, Peer>,
    memory: &mut PeerMemory,
    limiter: &admission::PeerLimiter,
    global: &mut SyncServeBudget,
    peer: PeerId,
    validator: bool,
    req: &SyncRequest,
    now: Instant,
) -> SyncAdmission {
    // Spent in place: `TokenBucket` is `Copy`. The peer's own bucket first, restored if it has
    // been here before (CN-2), so a request its own limit refuses spends nothing node-wide.
    if !limiter.allow(&mut peer_entry(peers, memory, peer).sync_bucket, now) {
        return SyncAdmission::OverPeerLimit;
    }
    match req {
        SyncRequest::Transactions(h) if h.len() > network::TX_FETCH_BATCH => SyncAdmission::Oversize,
        SyncRequest::Blocks { .. } | SyncRequest::Transactions(_) if global.allow(validator, now) => SyncAdmission::Serve,
        SyncRequest::Blocks { .. } | SyncRequest::Transactions(_) => SyncAdmission::NodeBusy,
        // One block, per-peer metered; see [`SYNC_SERVE_BURST`] for why it is not charged here.
        SyncRequest::BlockByHash(_) => SyncAdmission::Serve,
    }
}

/// How long a peer that answered our batch `Busy` sits out of the pick (audit v6, SYNC-3): long
/// enough that two busy peers are not asked in alternation at round-trip speed — which would
/// spend their per-peer buckets and earn the empty answers a back-off *is* for — and short
/// against the node-wide budget's refill (eight a second).
pub const SYNC_BUSY_PAUSE: Duration = Duration::from_secs(1);

/// Our live batch request was answered `Busy` (audit v6, SYNC-3): paused for
/// [`SYNC_BUSY_PAUSE`], with its back-off and its miss count untouched — the budget it ran out of
/// was spent by others, and backing it off 5–120 s as if it had nothing is what let a few
/// identities push a lagging validator off its best peers.
fn on_sync_busy(peers: &mut HashMap<PeerId, Peer>, peer: PeerId, now: Instant) {
    if let Some(p) = peers.get_mut(&peer) {
        p.sync_busy_until = Some(now + SYNC_BUSY_PAUSE);
    }
}

/// The answer to a request over its peer's limit: `Busy` to a batch, and an unsigned
/// `Block(None)` to a by-hash fetch, which is a fetch attempt and never lock-release evidence.
/// Every request is still answered, so the asker is not left waiting out a wire timeout.
///
/// A batch is answered `Busy`, not empty (audit v6, PROC-8, the fourth shape of the
/// `restart_cycles_keep_all_nodes_in_sync` failure, CI run on `e55ad51`): a node that restarts
/// hears certificates for blocks it lacks before any peer's `Status` reaches it, so it does not
/// yet know it is behind and fetches them by hash — a dozen requests in milliseconds, past this
/// bucket. Its first batch request was then answered empty, which the asker counts as a miss
/// and backs the peer off for 5 s, 10 s, 20 s: 42 s without a batch while the chain moved on.
/// `Busy` costs the asker [`SYNC_BUSY_PAUSE`] on this peer and sends it to another, which is
/// what an over-limit request should cost — the bucket still bounds what it is served.
fn refused_sync_response(req: &SyncRequest) -> SyncResponse {
    match req {
        SyncRequest::Blocks { .. } | SyncRequest::Transactions(_) => SyncResponse::Busy,
        SyncRequest::BlockByHash(_) => SyncResponse::Block(None),
    }
}

/// The first back-off of a peer that answered a batch request with nothing usable, and the cap
/// its doubling stops at (SYNC-2).
pub const SYNC_BACKOFF_BASE: Duration = Duration::from_secs(5);
pub const SYNC_BACKOFF_MAX: Duration = Duration::from_secs(120);

/// A peer answered our live batch request with nothing we could apply (SYNC-2), or never answered
/// it at all (CN-1, [`on_sync_batch_failed`]): not asked again
/// for [`SYNC_BACKOFF_BASE`], doubling per consecutive miss to [`SYNC_BACKOFF_MAX`]. Its claimed
/// height is what made `pick_sync_peer` choose it, and nothing else would stop the same claim
/// winning the next tick's `max_by_key` — an honest peer that pruned the height, or one briefly
/// refusing (a metered sync request, SW-2), costs a few seconds of preference and nothing more.
/// Held on the peer's entry and remembered past a disconnect ([`PeerMemory`], CN-2), so a
/// reconnect restores it rather than starting it over.
fn back_off_sync_peer(peer: &mut Peer, now: Instant) {
    peer.sync_backoff =
        if peer.sync_backoff.is_zero() { SYNC_BACKOFF_BASE } else { (peer.sync_backoff * 2).min(SYNC_BACKOFF_MAX) };
    peer.sync_backoff_until = Some(now + peer.sync_backoff);
}

/// Our live batch request to `peer` failed — a wire or codec error, libp2p's own timeout — or was
/// abandoned past the wire timeout by [`Node::sync_from`] (CN-1, 2026-09-27): a miss exactly as
/// SYNC-2's empty answer is, so the same back-off. Before, only an *answered* miss backed a peer
/// off, and a peer that simply never answers is cheaper to run than one that answers empty: two
/// of them claiming the top height alternated for ever, the failure path skipping only the one
/// that had just failed, and the honest peer was never asked. The back-off alone would not have
/// been enough — a silent peer holds each request for the wire's whole timeout (30 s), far past
/// the first 5 s back-off, so the other sybil's had always expired again by its turn — which is
/// why `pick_sync_peer` also ranks a peer's unbroken misses ahead of its claim. A peer with no
/// entry (disconnected meanwhile, or dropped for a rejected batch) has nothing to back off.
fn on_sync_batch_failed(peers: &mut HashMap<PeerId, Peer>, peer: PeerId, now: Instant) {
    if let Some(p) = peers.get_mut(&peer) {
        back_off_sync_peer(p, now);
    }
}

/// A batch from this peer applied: it is asked again at once, and a later miss starts at the base.
fn clear_sync_backoff(peer: &mut Peer) {
    peer.sync_backoff = Duration::ZERO;
    peer.sync_backoff_until = None;
}

/// Departed peers whose meters are remembered (CN-2): a reconnecting id gets its buckets and its
/// sync back-off back instead of a fresh set. Only peers that have *left* are held here — a
/// connected one's meters are on its [`Peer`], and those are bounded by the swarm's inbound cap
/// (DS-2, 256) — so this is the one place the bound is set. 4096 records of a few dozen bytes
/// each, under half a megabyte.
///
/// What eviction buys an attacker, oldest first: to push one id's record out it has to bring
/// 4096 other ids through a connection each (DS-2 meters those: 64 pending, 2 per peer) and
/// back out again, and at the end of it the evicted id has one fresh burst — which each of the
/// 4096 new ids had anyway. A fresh id always costs a connection and always starts full; what
/// bounds the sum over every id is the node-wide budget ([`SyncServeBudget`]), not this map.
pub const PEER_MEMORY_ENTRIES: usize = 4096;

/// A peer's rate-limiter state — everything on [`Peer`] that metering or the sync picker
/// accumulates about it — lifted off the entry when the peer leaves (CN-2). The status and
/// connectedness are not carried: a returning peer has to say where it is again.
#[derive(Clone, Copy, Debug)]
struct PeerMeters {
    tx_bucket: admission::TokenBucket,
    status_bucket: admission::TokenBucket,
    consensus_bucket: admission::TokenBucket,
    sync_bucket: admission::TokenBucket,
    binding_bucket: admission::TokenBucket,
    stem_bucket: admission::TokenBucket,
    sync_backoff_until: Option<Instant>,
    sync_backoff: Duration,
}

impl PeerMeters {
    fn of(p: &Peer) -> PeerMeters {
        PeerMeters {
            tx_bucket: p.tx_bucket,
            status_bucket: p.status_bucket,
            consensus_bucket: p.consensus_bucket,
            sync_bucket: p.sync_bucket,
            binding_bucket: p.binding_bucket,
            stem_bucket: p.stem_bucket,
            sync_backoff_until: p.sync_backoff_until,
            sync_backoff: p.sync_backoff,
        }
    }

    fn restore(self, p: &mut Peer) {
        p.tx_bucket = self.tx_bucket;
        p.status_bucket = self.status_bucket;
        p.consensus_bucket = self.consensus_bucket;
        p.sync_bucket = self.sync_bucket;
        p.binding_bucket = self.binding_bucket;
        p.stem_bucket = self.stem_bucket;
        p.sync_backoff_until = self.sync_backoff_until;
        p.sync_backoff = self.sync_backoff;
    }
}

/// The departed peers' [`PeerMeters`], oldest evicted first ([`PEER_MEMORY_ENTRIES`]). A record
/// is *taken* when its peer returns, so each id sits either here or on its entry, never both.
/// Nothing here expires on time and nothing needs to: a remembered bucket refills from its
/// last use when it is next spent (`PeerLimiter::allow`), and a back-off's instant simply passes.
#[derive(Default)]
struct PeerMemory {
    by_id: HashMap<PeerId, PeerMeters>,
    order: VecDeque<PeerId>,
}

impl PeerMemory {
    fn remember(&mut self, id: PeerId, p: &Peer) {
        if self.by_id.insert(id, PeerMeters::of(p)).is_some() {
            // A record already held (a peer that came back without its entry being restored, and
            // left again): refreshed, and moved to the young end. A linear scan of at most
            // [`PEER_MEMORY_ENTRIES`] per departure.
            self.order.retain(|x| *x != id);
        } else if self.order.len() >= PEER_MEMORY_ENTRIES {
            if let Some(old) = self.order.pop_front() {
                self.by_id.remove(&old);
            }
        }
        self.order.push_back(id);
    }

    fn recall(&mut self, id: &PeerId) -> Option<PeerMeters> {
        let m = self.by_id.remove(id)?;
        self.order.retain(|x| x != id);
        Some(m)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.by_id.len()
    }
}

/// `id`'s entry, restored from `memory` when this node holds none (CN-2): the entry a request or
/// a connection creates for a peer that was here before carries its old meters, not a fresh set.
fn peer_entry<'a>(peers: &'a mut HashMap<PeerId, Peer>, memory: &mut PeerMemory, id: PeerId) -> &'a mut Peer {
    peers.entry(id).or_insert_with(|| {
        let mut p = Peer::default();
        if let Some(m) = memory.recall(&id) {
            m.restore(&mut p);
        }
        p
    })
}

/// `id`'s connection closed, or its entry is dropped for a batch we could not use: the entry goes,
/// its meters are remembered (CN-2). `held_our_batch` — it left while our live batch request was
/// on it — is a miss exactly as a silent peer's is (CN-1), so it is backed off first: before
/// this, walking out on a request was the one way to decline one that cost a sybil nothing, the
/// in-flight slot being cleared without a failure ever reaching [`on_sync_batch_failed`].
fn disconnect_peer(peers: &mut HashMap<PeerId, Peer>, memory: &mut PeerMemory, id: PeerId, held_our_batch: bool, now: Instant) {
    if let Some(mut p) = peers.remove(&id) {
        if held_our_batch {
            back_off_sync_peer(&mut p, now);
        }
        memory.remember(id, &p);
    }
}

/// `Blocks` requests this node serves back to back across *every* peer, and the rate it recovers
/// them at (CN-2). The per-peer bucket ([`SYNC_REQUEST_BURST`]) bounds one connection, and 256 of
/// them (DS-2's inbound cap) at 2 a second was ~512 batch requests a second, each up to a
/// [`serve_sync_budget`] read (~6 MiB). Eight a second is four honest syncers each keeping one
/// full-rate batch in flight — an honest syncer asks for the next only after applying the last,
/// which takes longer than half a second for a full batch — and caps what one node reads and
/// sends for sync at eight budgets a second.
///
/// Over it the answer is `SyncResponse::Busy` (audit v6, SYNC-3; it used to be the per-peer
/// limit's empty batch, which the asker backed off for 5–120 s as if this node had nothing), and
/// an honest syncer asks another peer without holding it against this one. The price of any node-wide
/// budget is that it can be spent by someone else: four ids at their own full rate keep this
/// node's sync service busy — the service, not the consensus loop, which is the point
/// ([`spawn_sync_serve`]) — and a lagging node goes to another peer, every node having its own.
/// A by-hash request is left out on purpose: it is one block, metered per peer, and a signed
/// not-held is kept for re-serving (SW-2); a global cap on it would let a few ids deny every
/// validator's not-held at once — the evidence a lock release (CON-4) waits for.
pub const SYNC_SERVE_BURST: u32 = 32;
pub const SYNC_SERVE_PER_SEC: f64 = 8.0;

/// The node-wide `Blocks` budget ([`SYNC_SERVE_BURST`]): one bucket, like the faucet's, since it
/// meters the node and not a peer — and a second of the same size for validator peers only
/// (audit v6, SYNC-3). A validator draws on its own share first and on the general one after,
/// a stranger on the general one alone, so the general share spent by strangers leaves a
/// validator a full budget; the most this node serves is twice the old figure, and only while
/// validators are asking.
struct SyncServeBudget {
    limiter: admission::PeerLimiter,
    bucket: admission::TokenBucket,
    validators: admission::TokenBucket,
}

impl SyncServeBudget {
    fn new() -> SyncServeBudget {
        SyncServeBudget {
            limiter: admission::PeerLimiter::new(SYNC_SERVE_BURST, SYNC_SERVE_PER_SEC),
            bucket: admission::TokenBucket::default(),
            validators: admission::TokenBucket::default(),
        }
    }

    fn allow(&mut self, validator: bool, now: Instant) -> bool {
        // Spent in place: `TokenBucket` is `Copy`. `allow` spends nothing when it refuses, so a
        // validator refused by its own share is not charged for trying.
        (validator && self.limiter.allow(&mut self.validators, now)) || self.limiter.allow(&mut self.bucket, now)
    }
}

/// `Blocks` answers being read and assembled at once, on blocking workers (CN-2). Four, the
/// admission verifiers' number, against a pool the node shares with them, the RPC's blocking
/// reads and the prune pass; each holds at most a reader limit's worth of blocks
/// (`sync_response_wire_limit`) from the read until its answer is handed to the swarm, so the
/// memory this can pin is bounded too. With every slot taken the request is answered `Busy`, as
/// an over-budget one is.
pub const MAX_SYNC_SERVES_IN_FLIGHT: usize = 4;

/// Run `work` — a `Blocks` answer's storage reads and batch assembly — on a blocking worker under
/// one of `slots`, and hand its result to `reply` (the network task's `send_sync_response`, which
/// is how a `ResponseChannel` is answered from off the swarm: a command to it, like every other).
/// Hands `reply` back, having started nothing, when every slot is taken: the caller answers the
/// request with it (CN-2) — dropped instead, it would drop the `ResponseChannel` inside it and
/// the asker would wait for a failure rather than read an empty batch.
///
/// Before, the read ran inside `on_network_event` on the loop that handles votes and proposals —
/// up to a hundred blocks from RocksDB and their sealed forms, and the coverage closure past
/// that, per request — so an inbound sync load was a consensus-loop load. A panicking read
/// answers an empty batch, which is what a refused request gets.
fn spawn_sync_serve<R, Fut>(
    slots: &Arc<tokio::sync::Semaphore>,
    work: impl FnOnce() -> SyncResponse + Send + 'static,
    reply: R,
) -> Result<(), R>
where
    R: FnOnce(SyncResponse) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let Ok(permit) = slots.clone().try_acquire_owned() else {
        return Err(reply);
    };
    tokio::spawn(async move {
        let response = tokio::task::spawn_blocking(work).await.unwrap_or_else(|e| {
            tracing::warn!("serving a sync batch failed: {e}");
            SyncResponse::Blocks(vec![])
        });
        reply(response).await;
        // Held until the answer is with the swarm, so the slots bound the batches held in memory
        // as well as the reads.
        drop(permit);
    });
    Ok(())
}

/// A `Blocks` request's answer, read from `storage` (SW-2's budget, spec §7's coverage closure):
/// what `serve_sync` built on the loop, now a free function so it can run on a blocking worker
/// ([`spawn_sync_serve`]).
fn serve_blocks(storage: &Storage, wire: &network::WireLimits, from_height: u64, max: u32) -> SyncResponse {
    let max = max.min(SYNC_BATCH);
    // Lazy: a batch that fills up on bytes must not have read the rest from RocksDB.
    let heights = from_height..from_height.saturating_add(max as u64);
    let blocks = heights.map_while(|h| storage.committed_block(h).ok().flatten()).map(|cb| sealed_form_of(storage, &cb));
    let mut batch = fill_sync_batch(blocks, serve_sync_budget(wire));
    close_batch_coverage(storage, &mut batch, wire);
    SyncResponse::Blocks(batch)
}

/// Drop the by-hash fetches sent more than `timeout` ago (audit v5): a request libp2p neither
/// answered nor reported by then is gone, and left in place it would block every further
/// attempt for its hash. Returns the hashes dropped. Each was counted as an attempt when sent.
fn expire_stale_fetches<K: std::hash::Hash + Eq + Clone>(
    inflight: &mut HashMap<K, (Hash, Instant)>,
    timeout: Duration,
    now: Instant,
) -> Vec<Hash> {
    let stale: Vec<K> =
        inflight.iter().filter(|(_, (_, sent))| now.duration_since(*sent) > timeout).map(|(k, _)| k.clone()).collect();
    stale.iter().filter_map(|k| inflight.remove(k)).map(|(h, _)| h).collect()
}

/// Whether a by-hash fetch should wait for batch sync instead (audit v6, PROC-8's third failure
/// mode, seen three times in four CI runs at `restart_cycles_keep_all_nodes_in_sync`). A node
/// that is behind hears a certificate — through every NewView and every proposal's justify — for
/// each block it lacks, and fetched each one by hash: dozens of requests in a second to the same
/// three peers, past their per-peer sync allowance (`SYNC_REQUEST_BURST`, `SYNC_REQUEST_PER_SEC`).
/// The peers then answered its *batch* request with an empty batch too, which is a miss, and the
/// node backed every peer off for 5–120 s while the chain moved on without it. Batch sync brings
/// those same blocks in order, so while the node knows it is more than a block behind it does not
/// also fetch by hash; the fetch resumes once it has caught up (a parent for a live proposal, the
/// locked block, a leader's high-QC block).
///
/// "Behind" is measured on what the node *holds* (audit v7 addendum, SYNC-6, #127): its pending
/// tip, never below its committed head, as [`orphan_wants_batch_sync`] measures it. A batch
/// commits all but the last two blocks it carries, so a node synced to its peers' head H has
/// committed H − 2 and holds H − 1 and H pending; measured from the committed height it read as
/// behind and kept deferring the one fetch no batch serves, an uncommitted block's.
fn fetch_deferred_to_batch_sync(best_peer_height: u64, held_height: u64) -> bool {
    best_peer_height > held_height.saturating_add(1)
}

/// How long one block's by-hash fetch may wait on [`fetch_deferred_to_batch_sync`] (audit v7
/// addendum, SYNC-5 / CON-6, #120). The deferral reads the largest Status any peer claims, and a
/// Status is unsigned: without a bound, one connection claiming a height it does not have held
/// every by-hash fetch back — the locked block's (CON-1b) and the attempts behind the ghost-QC
/// fall-back (CON-6) — for as long as it kept claiming. An honest batch sync brings a block well
/// inside this (a round trip and an apply); a block still missing after it is fetched anyway.
pub const FETCH_DEFER_GRACE: Duration = Duration::from_secs(10);

/// Whether a by-hash fetch of a block first deferred at `first_deferred` (`None`: not yet) still
/// waits for batch sync at `now`; `held_height` as in [`fetch_deferred_to_batch_sync`].
fn fetch_deferred(best_peer_height: u64, held_height: u64, first_deferred: Option<Instant>, now: Instant) -> bool {
    fetch_deferred_to_batch_sync(best_peer_height, held_height)
        && first_deferred.is_none_or(|t| now.duration_since(t) < FETCH_DEFER_GRACE)
}

/// The most blocks [`Node::fetch_deferred_since`] remembers; past it the record starts over (a
/// fresh grace for each — bounded memory over a perfect bound).
const MAX_FETCH_DEFERRALS: usize = 4096;

/// Whether a by-hash fetch for `h` is still outstanding, after [`expire_stale_fetches`].
fn fetch_blocked<K>(inflight: &HashMap<K, (Hash, Instant)>, h: &Hash) -> bool {
    inflight.values().any(|(x, _)| x == h)
}

/// The history-pruning cutoff: blocks stamped before it lose their history. Measured from the
/// earlier of the head's timestamp and this node's clock (PR-2): block timestamps are only
/// bounded per step (`MAX_TIMESTAMP_STEP_MS`), so faulty leaders can ratchet the chain's clock
/// ahead of real time, and measured from the head alone that would over-prune. A node whose own
/// clock is behind prunes less, never more — the safe direction for retention.
fn prune_cutoff_ms(head_ms: u64, now_ms: u64, keep: Duration) -> u64 {
    head_ms.min(now_ms).saturating_sub(u64::try_from(keep.as_millis()).unwrap_or(u64::MAX))
}

/// Whether this history-pruning pass should kick off a background compaction (final-review fix
/// #1): every 64th pass that deleted anything, and only when the previous compaction (if any)
/// has finished. Flips `compacting` to `true` itself, atomically with the check, so two callers
/// racing on the same 64th pass cannot both start one — there is only ever one caller in
/// practice (the node loop is single-threaded here), but the compare-exchange is what makes the
/// flag's meaning exact rather than advisory.
fn should_compact(prune_passes: u64, compacting: &AtomicBool) -> bool {
    prune_passes.is_multiple_of(64) && compacting.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok()
}

/// Committed blocks between two small-file tidy passes ([`Storage::tidy_small_files`]): about
/// 45 minutes at chain 21's pace, so an archive's ~1 400 new small files a day per quiet family
/// never pile up, and a backlog drains [`crate::storage::TIDY_PASS_BYTES`] per pass.
const TIDY_EVERY_BLOCKS: u64 = 1024;

/// Whether this commit should start a small-file tidy pass (2026-10-28): every
/// [`TIDY_EVERY_BLOCKS`] heights, and only when no compaction — tidy or history — is running.
/// Flips `compacting` like [`should_compact`], so the two never run at once.
fn should_tidy(head: u64, compacting: &AtomicBool) -> bool {
    head.is_multiple_of(TIDY_EVERY_BLOCKS) && compacting.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok()
}

/// The background compaction's body: run `compact`, then mark the compaction finished — on a
/// panic too (PR-3), through a drop guard, since a flag left set would make `should_compact`
/// refuse every later compaction until a restart.
fn run_compaction(compacting: &AtomicBool, compact: impl FnOnce()) {
    struct Done<'a>(&'a AtomicBool);
    impl Drop for Done<'_> {
        fn drop(&mut self) {
            self.0.store(false, Ordering::Release);
        }
    }
    let _done = Done(compacting);
    compact();
}

/// The wire cost of one committed block in a sync batch.
///
/// Measured with the codec's own CBOR serializer ([`network::codec::cbor_size`]) rather than with
/// bincode, so the budget is in the units the wire actually charges — and over the whole
/// [`CommittedBlock`], which is what goes out. The budget this feeds used to count
/// `cb.block.encode()` alone and so missed the QC that certifies the block: on an 18-validator
/// chain, half the payload. `deposits` is `#[serde(skip)]`, so it costs nothing here, matching the
/// wire.
fn committed_block_wire_size(cb: &CommittedBlock) -> u64 {
    // A block that cannot be sized is charged more than any budget or reader limit, which ends the
    // batch rather than letting an unmeasured block through.
    network::codec::cbor_size(cb).map(|n| n as u64).unwrap_or(u64::MAX)
}

/// The two decisions to make about an arriving `Blocks` response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BatchDecision {
    /// These blocks continue our chain: apply them.
    apply: bool,
    /// They arrived after their own request had been given up on. Applied anyway — the blocks are
    /// good — but counted, because a give-up firing on live requests is worth seeing.
    late: bool,
    /// Free the in-flight slot. Only ever when this response *is* the request the slot holds: on the
    /// late path the slot holds the replacement we sent when we gave up, and that one is still on
    /// the wire.
    clear_inflight: bool,
    /// The live request's own answer, and nothing we can apply (SYNC-2): an empty batch or one
    /// that starts elsewhere, from a peer `pick_sync_peer` chose because it claimed to be ahead.
    miss: bool,
}

/// The node's committed history and the set's disagree. Carried as a typed error so the sync
/// path, which reports most failures as "sync batch rejected" and moves to another peer, lets this
/// one through and stops the node (review M2).
#[derive(Debug, thiserror::Error)]
#[error("consensus safety violation: committed {committed:?}, attempted {attempted:?}")]
pub struct FatalSafety {
    pub committed: Hash,
    pub attempted: Hash,
}

/// A batch is judged by what it holds, not by which request asked for it.
///
/// The node used to drop any response whose id was not the current one, which threw away good
/// blocks every time its own give-up had already re-requested the same range — so only a batch that
/// arrived inside the give-up window counted, and catch-up moved one batch per 30-40 s with nothing
/// in the log to say why. A batch whose first block is exactly our next height continues our chain
/// whoever asked for it and however late; applying it twice is impossible, because the second copy
/// no longer starts there. `None` is an empty batch: the peer has nothing past our height.
/// `my_height` is the highest block this node *holds* — its pending tip, not its committed head —
/// because a node whose tree is ahead of its commits asks for blocks above the tree (review C2),
/// and a batch that starts there is the continuation it asked for.
fn batch_decision(first_height: Option<u64>, my_height: u64, is_current: bool) -> BatchDecision {
    let apply = first_height == Some(my_height + 1);
    BatchDecision { apply, late: apply && !is_current, clear_inflight: is_current, miss: is_current && !apply }
}

/// Take committed blocks from `blocks` while they fit in `budget` bytes of wire.
///
/// The first block is always taken, however large it is: a block fatter than the whole budget must
/// still be servable, or a node stuck behind it has no way past it. Every later block is charged
/// its CBOR size before it is admitted, and the batch ends as soon as one would take the total
/// over.
///
/// `blocks` is consumed lazily, so a batch that fills on bytes never reads the rest from storage.
fn fill_sync_batch(blocks: impl IntoIterator<Item = CommittedBlock>, budget: u64) -> Vec<CommittedBlock> {
    let mut out: Vec<CommittedBlock> = Vec::new();
    // Seeded with the enclosing framing — the `SyncResponse` variant tag and the array header —
    // rather than starting at zero, so the running total is an over-estimate of the response and
    // never an under-estimate of it. A few bytes against a 6 MiB budget, but the direction of the
    // error is the point.
    let mut bytes = SYNC_RESPONSE_FRAMING_BYTES;
    for cb in blocks {
        bytes = bytes.saturating_add(committed_block_wire_size(&cb));
        if !out.is_empty() && bytes > budget {
            break;
        }
        out.push(cb);
    }
    out
}

/// How many bytes of blocks one sync response may carry, on the chain `limits` were computed for
/// (`max_block_bytes + 2 MiB`, call limits spec §8).
///
/// Half the reader limit the codec enforces, by construction: the budget is the server's promise
/// and the limit is the client's check, and keeping the first at half the second leaves room for
/// framing and for a peer on a slightly different build.
pub(crate) fn serve_sync_budget(limits: &network::WireLimits) -> u64 {
    debug_assert!(limits.sync_max_wire_bytes * 2 <= limits.sync_response_wire_limit);
    limits.sync_max_wire_bytes
}

/// The coverage-closure half of serving (spec §7): a batch that ends between a pruned block
/// and its covering aggregate is unusable to the syncer — its coverage check fails and the
/// batch comes back as the raw-form fallback, identically from every pruned peer, however
/// often it is re-asked. Both cuts produce that shape: a count halved on wire failures (the
/// capstone stall's: window at 33, cover at 46, batch cut to four) and a byte budget spent on
/// raw proofs before the cover's height. Neither the requester nor the filler knows where the
/// covers sit — but this store does: every pruned entry it serves carries a seal mark naming
/// the aggregate's committing height (the mark landed with the aggregate's block, or the
/// record would still be raw). So a batch that leaves a served pruned entry's cover beyond
/// its end extends — past the count asked for and past the soft byte budget — until every
/// cover is in. The extension's only ceiling is the reader's own wire limit: a batch that
/// cannot close inside it serves as far as it can, and the syncer's fallback is then the
/// genuine archive case it exists for.
fn close_batch_coverage(storage: &Storage, batch: &mut Vec<CommittedBlock>, limits: &network::WireLimits) {
    let farthest_cover = |batch: &[CommittedBlock]| -> Option<u64> {
        batch
            .iter()
            .flat_map(|cb| &cb.pruned)
            .filter_map(|p| storage.sealed_by(&p.tx_hash).ok().flatten())
            .map(|(_, height)| height)
            .max()
    };
    let Some(mut farthest) = farthest_cover(batch) else { return };
    let Some(mut end) = batch.last().map(|cb| cb.block.height()) else { return };
    if farthest <= end {
        return;
    }
    let mut bytes: u64 =
        SYNC_RESPONSE_FRAMING_BYTES + batch.iter().map(committed_block_wire_size).sum::<u64>();
    while farthest > end {
        let h = end + 1;
        // A mark never names a height past this store's head, so a miss here is a torn
        // store — serve what the batch holds and let the syncer's fallback say so.
        let Ok(Some(cb)) = storage.committed_block(h) else { return };
        let cb = sealed_form_of(storage, &cb);
        bytes = bytes.saturating_add(committed_block_wire_size(&cb));
        if bytes > limits.sync_response_wire_limit {
            return;
        }
        // The extension can cross another pruned window whose own covers sit farther out.
        for p in &cb.pruned {
            if let Ok(Some((_, height))) = storage.sealed_by(&p.tx_hash) {
                farthest = farthest.max(height);
            }
        }
        batch.push(cb);
        end = h;
    }
}

/// The chains this build refuses to run, by genesis hash, each with the reason it gives. Every
/// chain up to 13 pins the retired 2-in-2-out guest, which this build does not carry, so the
/// `hc_bundle` check already refuses it; the chains below pin a guest this build still carries (a
/// new genesis may name v1 or v2), so they are named here:
///
/// - **Chains 14 and 15** committed proofs under constraint set 6. Every verifier key moved with
///   constraint set 7 (v0.6.1) and again with constraint set 8 ([`BUILD_CONSTRAINT_SET`], the gas
///   meter): a node on either chain would refuse the chain's own history at its startup replay.
/// - **Chain 16** (v0.6.1/v0.6.2) committed proofs under constraint set 7, and runs on the bundle
///   wire and transaction ids before split authorisation. This build appends
///   `auth_commit`/`auth_proof` to every `Bundle` (bincode is positional, so none of chain 16's
///   bundles decode) and hashes every transaction under `rand-txid-3`, so it would fail at chain
///   16's first bundle.
/// - **Chain 17** (v0.6.3, live since 2026-09-29 03:03 UTC) commits proofs under constraint set 7
///   and pins bundle guest v3 and `hc_auth`, both of which this build still carries — so only its
///   hash refuses it: this binary installed on a chain-17 host would otherwise start, refuse the
///   chain's own history at its startup replay, and a `verify --repair` would truncate it.
/// - **Chains 18, 19 and 20** (v0.6.5–v0.7.x) commit proofs under constraint set 8. Constraint set
///   9 (the MODQ chip, private multisig phase 4) moved every verifier key and the proof encoding
///   (`Proof::modq_log_height`), so this build verifies none of their proofs.
/// - **Chain 21** (v0.8.0–v0.8.6) commits proofs under constraint set 9. Constraint set 11 (circuits
///   76a48dc: the Grain Poseidon2 round constants, a proof-declared poseidon2 height, the
///   per-instance quotient layout at rate 1/4, the cell-count gas weights) moved every Poseidon2
///   output — every guest `hc`, note commitment, nullifier, Merkle root and verifier key — and the
///   proof encoding (`Proof::poseidon2_log_height`), so this build verifies none of chain 21's
///   proofs and cannot even rebuild its genesis notes. Set 10 (ZKV-5) ran on no chain.
pub const CHAINS_THIS_BUILD_CANNOT_RUN: [(u64, &str, &str); 8] = [
    (14, "1cff3b7da248d93ab547aef5c05bb7d0d22da510b592dab9cf7374807de7c7ff", CONSTRAINT_SET_6_REASON),
    (15, "cc30e0854fb25b3abcee96bb7bc206dcd6e37862f6dfe80a05b3e474c2d1b6b8", CONSTRAINT_SET_6_REASON),
    (16, "20925ae63cfa6e6c96f3ff369486ead8ea04821fec026a55df9e2893f3d53005", SPLIT_AUTH_REASON),
    (17, "d1afefc3dd68f73e3799aa0803b692d0e6a5c7c27d228bdeb3d06cdf4027e7ff", CONSTRAINT_SET_7_REASON),
    (18, "a7cb020cc99a33c83fc38cfa0ec1db357f67fbf8b6dab13ab1d9812280b4da76", CONSTRAINT_SET_8_REASON),
    (19, "a3defc937d561d4beb1df9a08c9cb87a3dc32dadbfc2d1814ab6f627b0a2228a", CONSTRAINT_SET_8_REASON),
    (20, "6210cf071a390d7ac61d8cbea5dd9d139d1a493a862b54a45a498f36af2d5135", CONSTRAINT_SET_8_REASON),
    (21, "ca76c2766ed6090ac6ba5dad86b724dd5d2b80c0edfaed287cd8b129e663ca9a", CONSTRAINT_SET_9_REASON),
];

/// The constraint set this build proves and verifies under: 11 — the Grain Poseidon2 constants,
/// the proof-declared poseidon2 height, the per-instance quotient layout at rate 1/4 and the
/// cell-count gas weights (circuits 76a48dc; chain 22 onward). Set 9, the MODQ chip, ran chain 21;
/// set 8, the gas meter, chains 18-20; set 10 (ZKV-5) ran on no chain.
///
/// A literal on purpose, held to the vendored zkVM's `CONSTRAINT_SET` by the assertion below
/// (issue #166): a re-vendor that moves the zkVM's set stops the build here until this number is
/// moved by hand. Moving it is a chain cut — every chain `constraint_set::CHAIN_CONSTRAINT_SETS`
/// lists under the old set (the running one included) is refused from then on, so it goes in with
/// the new chain's row there and never in a roll onto an existing chain.
pub const BUILD_CONSTRAINT_SET: u32 = 11;

const _: () = assert!(
    BUILD_CONSTRAINT_SET == randprotocol_zkvm::machine::CONSTRAINT_SET,
    "node::BUILD_CONSTRAINT_SET is not the vendored zkVM's machine::CONSTRAINT_SET: the re-vendor moved the \
     constraint set, which is a chain cut — see BUILD_CONSTRAINT_SET's comment before changing either number"
);

const CONSTRAINT_SET_6_REASON: &str = "its proofs were made under constraint set 6; this build is constraint \
     set 11 (v0.8.7 and later) and verifies none of them, so its startup replay would refuse the chain's own \
     history and a `verify --repair` would truncate it — on an archive node, the only full copy. Run the \
     chain's own release (v0.6 or earlier), never this one";

const SPLIT_AUTH_REASON: &str = "its proofs were made under constraint set 7 and this build is constraint set 11, \
     and this build changes the bundle wire and every transaction id (rand-txid-3, split authorisation): a \
     `verify --repair` would truncate the chain's history — on an archive node, the only full copy. Use the \
     v0.6.1/v0.6.2 release for chain 16";

const CONSTRAINT_SET_7_REASON: &str = "its proofs were made under constraint set 7; this build is constraint \
     set 11 (v0.8.7 and later) and verifies none of them, so its startup replay would refuse the chain's own \
     history and a `verify --repair` would truncate it. Use the v0.6.3 release for chain 17";

const CONSTRAINT_SET_8_REASON: &str = "its proofs were made under constraint set 8; this build is constraint \
     set 11 (v0.8.7 and later) and verifies none of them, so its startup replay would refuse the \
     chain's own history and a `verify --repair` would truncate it. Use the v0.7.x release for chains 18-20";

const CONSTRAINT_SET_9_REASON: &str = "its proofs were made under constraint set 9 (the MODQ chip); this build is \
     constraint set 11 (the Grain Poseidon2 constants, v0.8.7 and later), under which every guest hc, note \
     commitment, nullifier and verifier key moved, so it verifies none of them and its startup replay would \
     refuse the chain's own history and a `verify --repair` would truncate it. Use the v0.8.6 release (or a \
     later v0.8.x built for constraint set 9) for chain 21";

/// Refuse a genesis in [`CHAINS_THIS_BUILD_CANNOT_RUN`]: `run` (through
/// [`check_build_runs_genesis`]) and `verify` both call it before touching the datadir's blocks,
/// so this binary installed on a host of any of chains 14-20 neither starts nor `verify --repair`s
/// that chain's history away — on an archive (obs1, rand-archive-2) that history is the only full
/// copy there is.
pub fn refuse_chains_this_build_cannot_run(gs: &GenesisState) -> Result<()> {
    let hash = gs.hash().to_hex();
    if let Some((chain, _, why)) = CHAINS_THIS_BUILD_CANNOT_RUN.iter().find(|(_, h, _)| *h == hash) {
        anyhow::bail!("genesis {hash} is chain {chain}: {why}");
    }
    Ok(())
}

/// What this build can run, checked against the genesis before anything is opened.
///
/// - Every shielded-pool proof on the chain is against one guest, pinned by the genesis. A node
///   built from a different commit would verify nothing and vote against every bundle, which
///   looks like a consensus bug rather than the build mismatch it is — so say so here.
/// - **Block aggregation is gated off on the hidden-asset bundle** (chain 14,
///   `docs/superpowers/specs/2026-09-19-hidden-asset-bundle-design.md` §5): every admitted shape
///   in an `aggregation` section, the rVM recursion fixtures and the `aggregate` daemon were
///   measured for the retired 2-in-2-out guest, whose proof shape (program and input heights) the
///   hidden guest does not share. Aggregation is inactive on every live chain; it has to be
///   re-measured against the hidden guest before a genesis may carry it again. Refused with a
///   clear error rather than started into a chain whose aggregates could never cover a bundle.
///
/// `built_hc_bundles` is every bundle guest this build carries (`ZkExecutor::known_hc_bundles`):
/// since the branch-free guest (INT-2 / GV-1) there are two, and the genesis picks one by its
/// `hc_bundle` — chains 14 and 15 name v1, a later cut names v2. Verification needs nothing more
/// (the program is digested in-circuit and both guests declare the same heights), so either is
/// runnable; a genesis naming anything else is refused as before.
pub fn check_build_runs_genesis(gs: &GenesisState, built_hc_bundles: &[randprotocol_core::notes::Word8]) -> Result<()> {
    refuse_chains_this_build_cannot_run(gs)?;
    // Issue #166: the list above is written by hand, a row and a reason a chain; this is the
    // same refusal derived from each listed chain's constraint set, so a build whose set moved
    // refuses the chains before it — the running one first — without a row being added.
    crate::constraint_set::refuse_a_listed_chain_of_another_set(gs)?;
    if !built_hc_bundles.contains(&gs.hc_bundle) {
        anyhow::bail!(
            "every bundle guest this build carries ({}) differs from the genesis hc_bundle ({}); \
             rebuild from the chain's pinned commit",
            built_hc_bundles.iter().map(randprotocol_core::notes::word8_to_hex).collect::<Vec<_>>().join(", "),
            randprotocol_core::notes::word8_to_hex(&gs.hc_bundle)
        );
    }
    // Kept, and widened (the 2026-09-27 recursion-VM report's recommendation 5): a second reason
    // now holds aggregation off. RVM-1 let a prover choose the high lane of every extension value
    // the rVM stores to memory — thousands of free field elements in the aggregate verifier — and
    // the same day's zk scan found the reduce chip's clock, row-kind, run-end and address-range
    // gaps. The fixed rVM (circuits 971b96b, vendored here) closes them, but no forged aggregate
    // has yet been built end to end against it; `docs/aggregation.md`, "Before enabling
    // aggregation", lists what has to happen first. Any genesis carrying an `aggregation` section
    // is refused until then, whichever reason is the last to clear.
    // Split authorisation (genesis `hc_auth`, delegated proving Phase 2): the auth guest and
    // bundle guest v3 come as a pair. The ledger recomputes the v3 digest exactly when `hc_auth`
    // is set, and only v3 publishes it, so a v3 `hc_bundle` without `hc_auth` (or `hc_auth` with a
    // v1/v2 guest) is a chain on which no bundle can ever be admitted; and an `hc_auth` this
    // build does not carry is a guest no wallet built from it can prove. Core cannot name guests,
    // so this is where the pairing is enforced.
    let v3 = ZkExecutor::hc_hidden_bundle_v3();
    match gs.ledger.hc_auth() {
        Some(h) if h != ZkExecutor::hc_auth() => anyhow::bail!(
            "the genesis hc_auth ({}) is not this build's auth guest ({}); rebuild from the chain's pinned commit",
            randprotocol_core::notes::word8_to_hex(&h),
            randprotocol_core::notes::word8_to_hex(&ZkExecutor::hc_auth())
        ),
        Some(_) if gs.hc_bundle != v3 => anyhow::bail!(
            "the genesis names hc_auth (split authorisation) but its hc_bundle ({}) is not bundle guest v3 ({}): \
             the auth guest needs v3, the only bundle guest that publishes the auth commitment",
            randprotocol_core::notes::word8_to_hex(&gs.hc_bundle),
            randprotocol_core::notes::word8_to_hex(&v3)
        ),
        None if gs.hc_bundle == v3 => anyhow::bail!(
            "the genesis pins bundle guest v3 but names no hc_auth: v3 needs hc_auth (split \
             authorisation) — without it the ledger recomputes the v1 digest and admits no bundle"
        ),
        _ => {}
    }
    // Private multisig (spec §2.3): `hc_auth_multisig` must be this build's multisig auth guest —
    // another is a guest no wallet built from it can prove, and the executor dispatches the
    // msauth path on exactly this digest. Core checks the rest (it needs `hc_auth`, it differs
    // from it); `hc_auth` being this build's auth guest and bundle guest v3 is checked above.
    if let Some(h) = gs.ledger.hc_auth_multisig() {
        if h != ZkExecutor::hc_auth_multisig() {
            anyhow::bail!(
                "the genesis hc_auth_multisig ({}) is not this build's multisig auth guest ({}); rebuild from the chain's pinned commit",
                randprotocol_core::notes::word8_to_hex(&h),
                randprotocol_core::notes::word8_to_hex(&ZkExecutor::hc_auth_multisig())
            );
        }
    }
    if gs.ledger.aggregation().is_some() {
        anyhow::bail!(
            "this genesis enables block aggregation, which is not supported on the hidden-asset \
             bundle yet: its admitted shapes and the recursion fixtures were measured for the \
             retired 2-in-2-out guest and must be re-measured before aggregation is activated; \
             and aggregation also stays blocked until the fixed recursion VM (RVM-1, the STOREE \
             high lane, and the other rVM findings of the 2026-09-27 release) has shipped and an \
             end-to-end forged-aggregate exercise has been run against it (docs/aggregation.md, \
             \"Before enabling aggregation\")"
        );
    }
    Ok(())
}

/// What [`start_with`] adds to the RPC beyond [`NodeConfig`] (audit v6, VK-2 / RPC-4).
#[derive(Clone, Default)]
pub struct RpcOptions {
    /// A second, **public** listener (`--public-rpc`): a fixed method set, no batches, no
    /// WebSocket, one meter for every caller together, and no caller counted as loopback. This
    /// is what a reverse proxy or an SSH forward should be pointed at; the operator's listener
    /// (`--rpc`) stays on loopback with everything on it.
    pub public_addr: Option<SocketAddr>,
    /// A bearer token the viewing-key methods require on the operator's listener
    /// (`--rpc-viewing-token-file`). `None` keeps the loopback rule.
    pub viewing_token: Option<Arc<str>>,
    /// Issue #157: the admission byte budget in bytes (`--admission-budget-mb`), shared by the
    /// RPC's request bodies and the verify queue (gossip and RPC); `None` sizes it to the host
    /// ([`AdmissionBudget::default_for`]). Here rather than in [`NodeConfig`] so the many literal
    /// `NodeConfig`s stay untouched.
    pub admission_budget: Option<usize>,
    /// `--disable-scan-leaves` (audit v12, RPC-201): `rand_getScanLeaves` refused on both
    /// listeners. Off by default until the next minor, so wallets before v0.8.3 keep scanning.
    pub disable_scan_leaves: bool,
}

/// What [`start_with`] adds to the network beyond [`NodeConfig`] (audit v6, NET-1): its own
/// struct, beside [`RpcOptions`], so the many places that build a `NodeConfig` literally are
/// untouched.
#[derive(Clone, Debug, Default)]
pub struct NetOptions {
    /// Peers admitted past the inbound connection cap for the life of the process, and served
    /// from the validators' share of the sync budget (`--reserved-peer`). The bootstraps' peer
    /// ids are reserved the same way without being listed; validators' identities learned over
    /// gossip are added as they arrive.
    pub reserved_peers: Vec<PeerId>,
    /// gossipsub's strict validation (`--strict-gossip`, audit v6, CH-7): see
    /// [`network::EdgeConfig::strict_gossip`].
    pub strict_gossip: bool,
    /// Gossip transactions on the anonymous lane only (`--anonymous-tx-only`, issue #146): see
    /// [`network::EdgeConfig::anonymous_tx_only`].
    pub anonymous_tx_only: bool,
    /// Publish this node's transactions signed on the legacy topic too (`--legacy-tx-publish`;
    /// audit v12, PRIV-601): [`network::EdgeConfig::legacy_tx_publish`]. Off by default.
    pub legacy_tx_publish: bool,
    /// Dandelion++'s stem relay for transactions (`--dandelion`, `--dandelion-fluff-prob`,
    /// `--dandelion-embargo-ms`, issue #145). On by default: only peers that advertise the stem
    /// protocol are ever sent a stem, so it rolls onto a mixed fleet node by node.
    pub dandelion: DandelionConfig,
}

pub async fn start(cfg: NodeConfig) -> Result<NodeHandle> {
    start_with(cfg, RpcOptions::default(), NetOptions::default()).await
}

/// The startup warning lines for level 3 (issue #214): nothing while the level-3 height is
/// unscheduled; otherwise one line saying how many legacy keys hold level-3 roles (before or
/// past the height) and one per key.
pub fn pq_legacy_key_warnings(r: &randprotocol_core::pq_policy::LegacyKeyReport) -> Vec<String> {
    let Some(level3) = r.level3_height else { return Vec::new() };
    let (hybrid, legacy): (Vec<_>, Vec<_>) = r.keys.iter().partition(|k| k.needs == "hybrid");
    let mut out = Vec::new();
    if !legacy.is_empty() {
        let when = if r.level3_active { format!("past the level-3 height {level3}") } else { format!("before the level-3 height {level3}") };
        out.push(format!(
            "pq level 3: {} legacy key(s) still hold validator/guardian/pause/custody roles at height {} ({when}); new keys in these roles must be ml-dsa-65 or ml-dsa-87 — rotate these (`rand-node pq-legacy-keys`)",
            legacy.len(),
            r.height
        ));
        out.extend(legacy.iter().map(|k| format!("pq level 3: legacy {:?} key {} ({}){}", k.role, k.holder, k.scheme, k.pending_marker())));
    }
    // Issue #216: listed only once a custody-hybrid height is scheduled.
    if let (Some(at), false) = (r.hybrid_height, hybrid.is_empty()) {
        let when = if r.hybrid_active { format!("past the custody-hybrid height {at}") } else { format!("before the custody-hybrid height {at}") };
        out.push(format!(
            "pq custody hybrid: {} guardian/pause/custody key(s) are not the hybrid at height {} ({when}); new keys in these roles must be hybrid-ml-dsa-65-slh-dsa-128s — rotate these (`rand-node pq-legacy-keys`)",
            hybrid.len(),
            r.height
        ));
        out.extend(hybrid.iter().map(|k| format!("pq custody hybrid: {:?} key {} ({}){}", k.role, k.holder, k.scheme, k.pending_marker())));
    }
    out
}

pub async fn start_with(cfg: NodeConfig, rpc_options: RpcOptions, net_options: NetOptions) -> Result<NodeHandle> {
    // The public listener is its own socket (audit v6): the same address as the operator's
    // would make one of them unreachable, and a wildcard operator port beside it would put the
    // full method set back on the path the public listener exists to close.
    if let Some(public) = rpc_options.public_addr {
        if public == cfg.rpc_addr || (public.port() == cfg.rpc_addr.port() && (public.ip().is_unspecified() || cfg.rpc_addr.ip().is_unspecified())) {
            anyhow::bail!("--public-rpc {public} collides with --rpc {}: the public listener needs its own port", cfg.rpc_addr);
        }
    }
    let key = cfg.keypair().context("bad key seed")?;
    let (gs, executor) = load_genesis(&cfg.datadir)?;
    // Every verifier the node runs, on every path, through one digest-keyed cache
    // (docs/compute-optimization.md §3.3): admission fills it, apply reads it.
    let bare_executor = executor.clone();
    let executor: Arc<dyn ConfidentialExecutor> = Arc::new(crate::verify_cache::CachingExecutor::new(executor));
    check_build_runs_genesis(&gs, &ZkExecutor::known_hc_bundles())?;
    // Issue #166: the datadir's constraint set against this build's, from the marker file alone —
    // a refusal here has opened nothing and written nothing.
    let binding = crate::constraint_set::bind(&cfg.datadir, &gs)?;
    // The precomputed msauth verifier key (plan Task 2b, spec §3.6), before any other key: on a
    // chain naming `hc_auth_multisig` a missing or unpinned blob refuses the start here, loudly;
    // the build happens only under `--build-msauth-key`, first in the warm thread below.
    let msauth_source = crate::msauth_key::startup(&gs, &cfg.msauth, bare_executor.as_ref())
        .map_err(|e| anyhow!("{e:#}; refusing to start"))?;
    let msauth_builder = bare_executor.clone();
    // CON-601: the pinned perps state-proof keys, loaded (never built) before anything verifies:
    // on a chain whose genesis lists `perps.state_proof_keys`, a missing or unpinned file refuses
    // the start here.
    let perps_keys = crate::perps_key::startup(&gs, &cfg.perps_keys, bare_executor.as_ref())
        .map_err(|e| anyhow!("{e:#}; refusing to start"))?;
    // `--build-msauth-key` on a validator: built here, before anything starts, and a key whose
    // digest is not the pin refuses the start (`msauth_key::built_key_verdict`). A development
    // (non-validator) node builds it in the warm thread below and logs a mismatch.
    let build_in_warm_thread = msauth_source == crate::msauth_key::MsauthKeySource::Built && !cfg.validator;
    if msauth_source == crate::msauth_key::MsauthKeySource::Built && cfg.validator {
        let b = bare_executor.clone();
        let built = tokio::task::spawn_blocking(move || b.build_msauth_key()).await.context("the msauth key build panicked")?;
        crate::msauth_key::built_key_verdict(built, true)?;
    }
    // Before RocksDB opens its ~1000 table files (issue #41): a node started under the default
    // soft limit of 1024 ran out of descriptors and its RPC refused every connection.
    match crate::rlimit::raise_nofile_limit() {
        Ok((soft, hard)) => tracing::info!(soft, hard, "open-files limit"),
        Err(e) => tracing::warn!("could not raise the open-files limit: {e}"),
    }
    // The disk guard (audit v4 OPS-3): a node that opens RocksDB on a full disk crash-loops
    // with the RPC never up; refusing here names the directory and the flag instead.
    let disk_free_bytes =
        crate::disk::free_bytes(&cfg.datadir).map_err(|e| anyhow!("free space of {}: {e}", cfg.datadir.display()))?;
    if disk_free_bytes < cfg.min_free_disk_bytes {
        return Err(anyhow!(
            "{} has {} MB free, under the {} MB minimum; free space or pass --min-free-disk-mb (audit v4 OPS-3)",
            cfg.datadir.display(),
            disk_free_bytes / (1 << 20),
            cfg.min_free_disk_bytes / (1 << 20)
        ));
    }
    // Tree aggregation (circuits spec §4): every `aggregation_tree` pin — each listed level's
    // step program and key, and `vk_leaf` — must be what this build rebuilds from the section's
    // heights, or the node refuses to start (stricter than admission's per-depth 7b). It builds
    // the section's programs and keys once (minutes at production) and the warm thread reuses
    // them. After the rlimit and disk guards (a full disk refuses in seconds, not after the
    // build), and on a blocking thread (review m5): startup still waits for the verdict.
    if let Some(t) = gs.ledger.aggregation_tree().cloned() {
        let ex = executor.clone();
        let (levels, leaf_size, max_depth) = (t.steps.len(), t.leaf_size, t.max_depth);
        tokio::task::spawn_blocking(move || crate::agg_executor::check_tree_pins(ex.as_ref(), &t).map_err(|e| e.to_string()))
            .await
            .map_err(|e| anyhow::anyhow!("aggregation_tree pins: the check panicked ({e}); refusing to start"))?
            .map_err(|e| anyhow::anyhow!("aggregation_tree pins: {e}; refusing to start"))?;
        tracing::info!("aggregation_tree pins: ok ({levels} listed levels, L = {leaf_size}, max_depth {max_depth})");
    }
    prune_window_check(cfg.prune_history, gs.ledger.aggregation().map(|a| a.window), cfg.block_interval)
        .map_err(|e| anyhow::anyhow!(e))?;
    // The marker goes down before the database does, so no datadir holds blocks of this build
    // without it — when this build is entitled to write it (`Binding::Unmarked`).
    if binding == Binding::Unmarked {
        crate::constraint_set::write_marker(&cfg.datadir)?;
    }
    let storage = Arc::new(Storage::open(&cfg.datadir)?);
    storage.init_genesis(&gs)?;
    refuse_a_halted_store(&storage)?;
    // The stored ledger a walk loaded goes to `resume_consensus_from` below: one load per startup.
    // The walk takes the bare executor: a replay would only fill the cache with history no later
    // lookup hits.
    let StartupCheck { stored, verify: startup_verify, .. } =
        startup_check_bound(&storage, &gs, cfg.verify, bare_executor.as_ref(), &Truncation::for_binding(binding, &cfg.datadir))?;
    // A datadir nothing bound (a database, no marker, an unlisted genesis) that this build has
    // now verified end to end — a clean walk, or this same build's checkpoint — is this build's:
    // record it. `--verify-chain off` verified nothing and leaves it unbound.
    if binding == Binding::Unknown && startup_verify != StartupVerify::Off {
        crate::constraint_set::write_marker(&cfg.datadir)?;
    }

    // "Is a validator" is "has a signer", not "is in the genesis set" (spec §8): a validator that
    // bonds in after genesis must already hold its key when its first epoch arrives, and a node
    // that refused the key at startup would have nothing to vote with. `HotStuff::resume` keeps a
    // signer that is in no current set and observes until an epoch admits it; what the RPC
    // reports as *in the current set* is `active_validator`.
    let signer = if cfg.validator { Some(cfg.keypair()?) } else { None };
    let mut hs = resume_consensus_from(&storage, &gs, signer, cfg.base_timeout, cfg.max_timeout, executor.clone(), stored)?;
    // Level 3 (issue #214): once a level-3 height is set, the legacy keys still holding a
    // validator, guardian, pause-key or custody-signer role are said here, every start. Nothing
    // refuses them (that would halt the chain); they are what must rotate. Silent while the
    // height is unscheduled — every chain today.
    for line in pq_legacy_key_warnings(&hs.committed_ledger().pq_legacy_keys()) {
        tracing::warn!("{line}");
    }
    // The covered source (spec §3.2): on a chain that aggregates, proposals and candidates
    // carrying an `Aggregate` apply through the covered-carrying path, answered from the store.
    // Set once, before the loop's first proposal; a chain without the section never consults it.
    if gs.ledger.aggregation().is_some() {
        hs.set_covered_source(Arc::new(StoreCovered {
            storage: storage.clone(),
            profile: core_profile(&gs.fri_profile),
        }));
    }
    // The randomness beacon (genesis `beacon`): a validator proposes with the reveal its seed
    // file gives for the commitment the chain holds. A missing or unusable file does not stop
    // the node — it votes, and misses its own slots until `rand-node beacon recommit` — but it
    // is said here, once, loudly. Observers and chains without the section never open the file.
    let beacon_seeds = match (gs.ledger.beacon().is_some(), cfg.validator) {
        (true, true) => {
            let me = key.address();
            let seeds = Arc::new(crate::beacon::SeedSource::open(&cfg.datadir, gs.chain_id, me));
            let head = hs.committed_ledger();
            match head.beacon().and_then(|b| b.due_commitment(&me, head.height().saturating_add(1))) {
                Some(c) => match seeds.reveal_and_remaining(&c) {
                    Some((_, left)) => tracing::info!("beacon: the seed file opens this validator's commitment; {left} reveals left"),
                    None => tracing::error!(
                        "beacon: no seed in {} opens this validator's commitment {}: it will MISS ITS SLOTS until a new commitment is registered (`rand-node beacon recommit`)",
                        crate::beacon::seed_path(&cfg.datadir).display(),
                        hex::encode(c)
                    ),
                },
                None => tracing::warn!("beacon: this validator has no commitment in force: it will miss its slots until one is (`rand-node beacon recommit`, then the commit delay)"),
            }
            hs.set_reveal_source(seeds.clone());
            Some(seeds)
        }
        _ => None,
    };

    // Network. The sync and gossip byte limits follow the genesis block cap (call limits
    // spec §8), computed once here and handed to the swarm and the serve path.
    let identity = key.derive_subkey(b"rand-p2p-identity");
    let wire = network::WireLimits::for_ledger(&gs.ledger);
    // The consensus byte budget is sized off the same genesis cap (CN-4).
    let max_block_bytes = gs.ledger.max_block_bytes();
    // The validators' identities this node verified before it stopped (audit v6, NET-1), read
    // before the swarm starts so they are reserved before the first connection is accepted. The
    // operator's `--reserved-peer` list and the bootstraps are pinned beside them.
    let pinned: std::collections::HashSet<PeerId> = cfg
        .bootstrap
        .iter()
        .filter_map(|a| a.iter().find_map(|p| match p { libp2p::multiaddr::Protocol::P2p(id) => Some(id), _ => None }))
        .chain(net_options.reserved_peers.iter().copied())
        .collect();
    let rows = storage.peer_bindings().unwrap_or_else(|e| {
        tracing::warn!("persisted peer bindings unreadable, starting without them: {e}");
        Default::default()
    });
    let peer_bindings = crate::peer_bindings::PeerBindings::load(gs.hash(), pinned, rows);
    if !peer_bindings.is_empty() {
        tracing::info!(bound = peer_bindings.len(), "validator peer bindings restored from the last run");
    }
    // And the hosts those validators were seen at (audit v12, NET-601), so their reconnects take
    // reserved pending slots before any of them has connected in this run.
    let bound_sources = peer_bindings.restored_sources(
        storage.reserved_sources().unwrap_or_else(|e| {
            tracing::warn!("persisted reserved sources unreadable, starting without them: {e}");
            Default::default()
        }),
        now_ms(),
    );
    if !bound_sources.is_empty() {
        tracing::info!(peers = bound_sources.len(), "validators' reserved sources restored from the last run");
    }
    let dandelion_stats = Arc::new(DandelionStats::default());
    let (net, mut events) = network::start_with(
        NetworkConfig {
            chain_id: gs.chain_id,
            listen: cfg.listen.clone(),
            bootstrap: cfg.bootstrap.clone(),
            enable_mdns: cfg.enable_mdns,
            limits: wire,
        },
        identity,
        network::EdgeConfig {
            reserved: net_options.reserved_peers.clone(),
            bound: peer_bindings.bound_peers(),
            bound_sources,
            strict_gossip: net_options.strict_gossip,
            anonymous_tx_only: net_options.anonymous_tx_only,
            legacy_tx_publish: net_options.legacy_tx_publish,
            dandelion: net_options.dandelion.enabled,
        },
    )
    .await?;

    // Collect listen addrs briefly so callers (tests, logs) know where we are.
    let mut listen_addrs = Vec::new();
    let mut early = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while listen_addrs.len() < cfg.listen.len() && Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(200), events.recv()).await {
            Ok(Some(NetworkEvent::Listening(a))) => listen_addrs.push(a),
            Ok(Some(e)) => early.push(e),
            Ok(None) => anyhow::bail!("network closed"),
            Err(_) => {}
        }
    }
    for a in &listen_addrs {
        tracing::info!("listening on {a}/p2p/{}", net.local_peer_id);
    }

    // RPC.
    let status = Arc::new(RwLock::new(NodeStatus {
        is_validator: hs.is_validator(),
        active_validator: hs.current_set().contains(&key.address()),
        // #153: "this node can mint here", not just "the genesis turns the faucet on".
        faucet: admission::faucet_refusal_at(&gs, hs.tip_ledger(), hs.is_validator(), &key.address()).is_none(),
        confidential: gs.confidential,
        testnet: gs.testnet,
        fri_profile: gs.fri_profile.clone(),
        address: Some(key.address().to_base58()),
        peer_id: net.local_peer_id.to_string(),
        prune_floor: 0,
        prune_history_secs: cfg.prune_history.map(|d| d.as_secs()),
        reserved_peers: peer_bindings.reserved_count(),
        msauth_key: msauth_source,
        perps_keys,
        ..Default::default()
    }));
    let (cmd_tx, cmd_rx) = mpsc::channel(256);
    // The receiver is dropped: every subscriber makes its own at upgrade, and a channel with no
    // receiver simply drops what is sent, which is the normal case for a node nobody watches.
    let (heads, _) = broadcast::channel(rpc::HEAD_CHANNEL);
    let (commits, _) = broadcast::channel(rpc::HEAD_CHANNEL);
    let (refusals, _) = broadcast::channel(rpc::HEAD_CHANNEL);
    let ws_conns = Arc::new(AtomicUsize::new(0));
    // Viewing keys imported over RPC (`rand_importViewingKey`), in memory only. Shared with the
    // node loop purely so `rand_status` can say how many keys this process is holding.
    let viewing = Arc::new(RwLock::new(crate::viewing::Registry::default()));
    let viewing_count = viewing.read().unwrap_or_else(|e| e.into_inner()).count();
    // The RPC's limits, computed once from the genesis ledger. A chain's own `gas` section
    // (Phase 1) is consensus state, and `with_gas_policy` refuses to let a node's
    // `--gas-price`/`--byte-price` flags override it — warn once here, since the flags are
    // otherwise silently ignored (spec 2026-09-28 §8).
    if cfg.gas_policy.is_some() && gs.ledger.gas().is_some() {
        tracing::warn!("this chain's genesis carries its own gas section; --gas-price/--byte-price are ignored");
    }
    let rpc_limits = rpc::ChainLimits::of(&gs.ledger).with_gas_policy(cfg.gas_policy);
    // Issue #157: one byte budget over admission memory — the RPC's request bodies and the verify
    // queue — sized from the host's RAM unless `--admission-budget-mb` says otherwise, and never
    // under one largest submission.
    let admission = {
        let floor = AdmissionBudget::floor_for(rpc_limits.rpc_max_body_bytes(), rpc_limits.max_block_bytes);
        let bytes = match rpc_options.admission_budget {
            Some(b) if b < floor => anyhow::bail!(
                "--admission-budget-mb {} is under one largest transaction on this chain ({} MiB: three times the {}-byte request-body cap, what a body is held as, plus the {}-byte block cap)",
                b >> 20,
                floor.div_ceil(1 << 20),
                rpc_limits.rpc_max_body_bytes(),
                rpc_limits.max_block_bytes
            ),
            Some(b) => b,
            None => AdmissionBudget::default_for(randprotocol_prover::memory::total_bytes(), floor),
        };
        AdmissionBudget::new(bytes)
    };
    tracing::info!("admission budget: {} MiB (request bodies and the verify queue)", admission.limit() >> 20);
    let rpc_state = RpcState {
            admission: admission.clone(),
            limiter: Arc::new(crate::rpc::RpcLimiter::default()),
            viewing_open: cfg.viewing_open,
            public: false,
            public_meter: Arc::new(crate::rpc::PublicMeter::default()),
            read_slots: Arc::new(crate::rpc::ReadSlots::default()),
            viewing_token: rpc_options.viewing_token.clone(),
            storage: storage.clone(),
            status: status.clone(),
            node: cmd_tx,
            chain_id: gs.chain_id,
            // The RPC's limits follow the genesis (call limits spec §8), like the wire's above.
            limits: rpc_limits.clone(),
            max_body_bytes: rpc_limits.rpc_max_body_bytes(),
            executor: executor.clone(),
            heads: heads.clone(),
            commits: commits.clone(),
            refusals: refusals.clone(),
            ws_conns: ws_conns.clone(),
            viewing,
            scan_leaves: !rpc_options.disable_scan_leaves,
            perps_engine_v2: gs.ledger.perps_engine_v2().copied(),
            hardening2_from: gs.ledger.hardening2_from(),
    };
    let public_rpc = match rpc_options.public_addr {
        Some(addr) => Some(rpc::serve(addr, rpc_state.for_public_listener()).await.with_context(|| format!("binding --public-rpc {addr}"))?),
        None => None,
    };
    let (rpc_addr, rpc_task) = rpc::serve(cfg.rpc_addr, rpc_state).await?;
    tracing::info!("rpc listening on http://{rpc_addr}");
    match &public_rpc {
        Some((addr, _)) => tracing::info!(
            "public rpc listening on http://{addr}: {} methods, no batches, no websocket, one meter for all callers",
            rpc::PUBLIC_METHODS.len()
        ),
        // Said plainly, because the operator's listener trusts loopback and a proxy or an SSH
        // forward arrives on loopback (audit v6, VK-2 / RPC-4).
        None if !cfg.rpc_addr.ip().is_loopback() => tracing::warn!(
            "--rpc {rpc_addr} is not loopback and serves every method; put a public endpoint on --public-rpc instead"
        ),
        None => {}
    }
    tracing::info!(
        "node {} height {} view {} validator={}",
        key.address(),
        hs.committed_height(),
        hs.view(),
        hs.is_validator()
    );

    // CON-601: the highest state-proof tier this node builds a verifier key for outside a block
    // — its pool and its startup warm. Node policy: a block carrying a proof above it still
    // applies and builds the key (chain 22's genesis engine pin is the consensus fix). Audit v13,
    // CON-701: by default sized from the memory left — the host's RAM or its cgroup's ceiling,
    // less the node's resident size — and re-measured on the status tick. Audit v14, CON-701:
    // that reading is held down to 16 here, where the process has not grown yet, until the
    // first re-reading ([`startup_tier_cap`]).
    let tier_cap_reader: TierCapReader = Arc::new(crate::mempool::host_state_proof_tier_cap);
    let state_proof_tier_cap = startup_tier_cap(cfg.state_proof_tier_cap, tier_cap_reader.as_ref());
    // The engine shapes the warm leaves out under the held cap, for the re-reading to pick up;
    // none under the flag, which no re-reading moves.
    let deferred_perp_warm = DeferredPerpWarm::default();
    let warm_deferred = cfg.state_proof_tier_cap.is_none().then(|| deferred_perp_warm.clone());
    if let Some(p) = hs.committed_ledger().perps() {
        if p.config.max_tier > state_proof_tier_cap {
            tracing::warn!(
                "state proofs: this chain allows tier {} but this node verifies none above tier {state_proof_tier_cap} for its pool \
                 (a tier-{} key build needs ~{} MiB; --max-state-proof-tier); a block carrying one still builds its key",
                p.config.max_tier,
                p.config.max_tier,
                crate::mempool::state_proof_key_build_peak_bytes(p.config.max_tier) >> 20
            );
        } else {
            tracing::info!("state proofs: up to the chain's tier {} verified for the pool", p.config.max_tier);
        }
    }

    // Warm verifier keys off the consensus thread: the bundle guest's always (every block can
    // carry bundles, so the first one must not pay for the key), every program already on
    // chain, and — on a chain with an aggregation section — the aggregate program and its rVM
    // verifier keys per admitted shape, one per admitted tier and canonical reduce height for
    // N = 1..=max_covers (spec §2.3's startup obligation; the ~30–70 s production key-builds
    // happen here, not inside the first aggregate's admission).
    {
        let programs: Vec<_> = hs.committed_ledger().programs().values().cloned().collect();
        let agg_shapes: Vec<_> = hs
            .committed_ledger()
            .aggregation()
            .map(|c| c.admitted_shapes.iter().map(|a| (a.shape, c.max_covers)).collect())
            .unwrap_or_default();
        let agg_tree = hs.committed_ledger().aggregation_tree().cloned();
        // Under genesis `hardening_v6` a call proves over other shapes (the call binding, INT-4),
        // so its keys are the hardened ones.
        let hardened = hs.committed_ledger().hardening_v6();
        // Split authorisation (genesis `hc_auth`): every bundle on such a chain carries an auth
        // proof too, so its key is warmed beside the bundle's; a chain without it never needs one.
        let split_auth = hs.committed_ledger().hc_auth().is_some();
        // Private multisig (genesis `hc_auth_multisig`): its key first, since admission defers
        // every multisig auth proof until it is ready.
        let multisig = hs.committed_ledger().hc_auth_multisig().is_some();
        // CON-60 (c): on a perps chain, the state-proof shapes this node recorded and those of
        // the state proofs in its last `PERP_WARM_SCAN_BLOCKS` blocks — the honest prover's — are
        // built and pinned, so a proof of them never waits on a key build or on the pool's cold
        // budget, even right after a roll.
        let perps_chain = hs.committed_ledger().perps().is_some();
        // A store handle only on a perps chain, dropped right after the shape scan: the warm
        // that follows can take minutes, and a handle held through it keeps the database open
        // after the node has stopped (re-review).
        let perp_store = perps_chain.then(|| storage.clone());
        let ex = executor.clone();
        tokio::task::spawn_blocking(move || {
            // Read here, off the startup path: the scan walks up to PERP_WARM_SCAN_BLOCKS blocks.
            let perp_shapes: Vec<randprotocol_core::confidential::ProofShape> = if let Some(perp_store) = perp_store {
                // Newest first: the recorded shapes (stored oldest first), then the recent
                // blocks', at most `PERP_WARM_SHAPES` — each build at tier 18 is minutes and GBs.
                let mut v = perp_store.perp_proof_shapes().unwrap_or_default();
                v.reverse();
                v.truncate(PERP_WARM_SHAPES);
                let more = PERP_WARM_SHAPES - v.len();
                let recent = if more == 0 {
                    Vec::new()
                } else {
                    perp_store.recent_perp_proof_shapes(PERP_WARM_SCAN_BLOCKS, PERP_WARM_SHAPES, ex.as_ref()).unwrap_or_default()
                };
                for s in recent {
                    if !v.contains(&s) {
                        v.push(s);
                    }
                }
                v.truncate(PERP_WARM_SHAPES);
                drop(perp_store);
                v
            } else {
                Vec::new()
            };
            // `--build-msauth-key` with no key file on a non-validator (development only): the
            // build, first (a validator built it before starting). A loaded key needs nothing
            // here; on the bare executor, since the caching wrapper's default would do nothing.
            if build_in_warm_thread {
                let _ = crate::msauth_key::built_key_verdict(msauth_builder.build_msauth_key(), false);
            }
            if multisig {
                ex.warm_auth_multisig();
                tracing::info!("multisig auth verifier key warmed");
            }
            ex.warm_bundle();
            tracing::info!("bundle verifier key warmed");
            // Then the engine's keys (after the bundle's, which every block needs) — none above
            // the node's tier cap (CON-601): a key build there is past this host's memory, and a
            // node that died warming one would die again at every restart.
            // Audit v14, CON-701: that is the cap held at startup, so a shape above it waits for
            // the re-reading that admits its tier rather than being built on a fresh process's
            // reading.
            let (perp_shapes, above) = split_at_tier_cap(perp_shapes, state_proof_tier_cap);
            if let Some(deferred) = warm_deferred {
                if !above.is_empty() {
                    tracing::info!(
                        "{} state-proof verifier keys above tier {state_proof_tier_cap} wait for the first re-reading of the memory left (CON-701)",
                        above.len()
                    );
                }
                *deferred.lock().unwrap_or_else(|e| e.into_inner()) = above;
            }
            for shape in &perp_shapes {
                ex.warm_perp(shape);
            }
            if !perp_shapes.is_empty() {
                tracing::info!("{} state-proof verifier keys warmed", perp_shapes.len());
            }
            if split_auth {
                ex.warm_auth();
                tracing::info!("auth verifier key warmed");
            }
            for rec in programs {
                if hardened {
                    ex.warm_hardened(&rec);
                } else {
                    ex.warm(&rec);
                }
            }
            tracing::info!("verifier keys warmed");
            for (shape, max_covers) in &agg_shapes {
                ex.warm_aggregation(shape, *max_covers);
            }
            if let Some(t) = &agg_tree {
                ex.warm_tree(t);
            }
        });
    }

    let address = key.address();
    let verify_limits = cfg
        .verify_workers
        .map(VerifyLimits::fixed)
        .transpose()
        .map_err(anyhow::Error::msg)?
        .unwrap_or_else(VerifyLimits::for_host);
    tracing::info!("verify workers: {} in flight, {} queued", verify_limits.in_flight, verify_limits.queue);
    // At most `verify_limits.in_flight` verdicts can be outstanding — a worker only exists because
    // the loop counted it in — so the channel never has to hold more than that.
    let (verdicts_tx, verdicts_rx) = mpsc::channel(verify_limits.in_flight);
    // Likewise at most `OFFLOOP_APPLIES` proposal applies are outstanding.
    let (applied_tx, applied_rx) = mpsc::channel(OFFLOOP_APPLIES);
    // RESCAN-LEDGER-1: this pool admits faucet mints from the genesis's minters only.
    let mut mempool = Mempool::new(10_000);
    mempool.set_faucet_minters(admission::faucet_minters(&gs));
    mempool.set_state_proof_tier_cap(state_proof_tier_cap);
    let pool_tier_cap = mempool.state_proof_tier_cap();
    mempool.set_multisig_account_cap(cfg.multisig_account_cap);
    if let Some(p) = cfg.gas_policy {
        mempool.set_gas_policy(p);
    }
    let binding_signer = if cfg.validator { Some(cfg.keypair()?) } else { None };
    let apply_inline = cfg.apply_inline;
    if apply_inline {
        tracing::info!("incoming proposals are applied on the consensus loop (--apply-proposals-inline)");
    }
    let node = Node {
        cfg,
        gs,
        address,
        executor: executor.clone(),
        storage: storage.clone(),
        hs,
        mempool,
        net: net.clone(),
        status: status.clone(),
        viewing_count,
        heads,
        commits,
        refusals,
        ws_conns,
        peers: HashMap::new(),
        wire,
        timeout: None,
        propose_at: None,
        last_block_at: Instant::now(),
        sync_inflight: None,
        sync_batch: SYNC_BATCH,
        sync_from_committed: false,
        sync_failures: 0,
        sync_late_batches: 0,
        compact_fetched: 0,
        fetch_inflight: HashMap::new(),
        fetch_attempts: HashMap::new(),
        recent_txs: compact::RecentTxs::new(compact::RECENT_TXS_MAX, compact::recent_txs_bytes(max_block_bytes)),
        overflow_txs: compact::OverflowTxs::new(compact::RECENT_TXS_MAX, max_block_bytes),
        parked: BTreeMap::new(),
        first_compact: BTreeMap::new(),
        fetch_deferred_since: HashMap::new(),
        prune_passes: 0,
        compacting: Arc::new(AtomicBool::new(false)),
        no_peer_warned_at: None,
        highest_proposal_seen: 0,
        disk_free_bytes,
        disk_trend: crate::disk::DiskTrend::default(),
        disk_warned_at: None,
        tier_cap_checked_at: Some(Instant::now()),
        tier_cap_reader,
        deferred_perp_warm,
        refused: admission::RefusedCache::new(admission::REFUSED_CACHE_ENTRIES),
        proof_refused: admission::ProofRefusedCache::new(admission::PROOF_REFUSED_ENTRIES),
        limiter: admission::PeerLimiter::new(admission::PEER_TX_BURST, admission::PEER_TX_PER_SEC),
        status_limiter: admission::PeerLimiter::new(STATUS_GOSSIP_BURST, STATUS_GOSSIP_PER_SEC),
        consensus_limiter: admission::PeerLimiter::new(CONSENSUS_GOSSIP_BURST, CONSENSUS_GOSSIP_PER_SEC),
        consensus_byte_limiter: consensus_byte_limiter(max_block_bytes),
        beacon_seeds,
        binding_limiter: admission::PeerLimiter::new(
            crate::peer_bindings::BINDING_GOSSIP_BURST,
            crate::peer_bindings::BINDING_GOSSIP_PER_SEC,
        ),
        stem_limiter: admission::PeerLimiter::new(crate::dandelion::STEM_PEER_BURST, crate::dandelion::STEM_PEER_PER_SEC),
        peer_bindings,
        binding_signer,
        binding_announced_at: None,
        binding_announce_wanted: false,
        sources_persisted_at: Instant::now(),
        sync_limiter: admission::PeerLimiter::new(SYNC_REQUEST_BURST, SYNC_REQUEST_PER_SEC),
        not_held_signed: NotHeldCache::default(),
        peer_memory: PeerMemory::default(),
        sync_serve_budget: SyncServeBudget::new(),
        sync_serving: Arc::new(tokio::sync::Semaphore::new(MAX_SYNC_SERVES_IN_FLIGHT)),
        faucet_limiter: admission::PeerLimiter::new(admission::FAUCET_MINT_BURST, admission::FAUCET_MINT_PER_SEC),
        faucet_bucket: admission::TokenBucket::default(),
        snapshot: None,
        verify_in_flight: 0,
        verify_limits,
        admission,
        verify_queue: VecDeque::new(),
        verdicts_tx,
        applied_tx,
        in_flight: HashSet::new(),
        waiting: HashMap::new(),
        waiting_hashes: HashSet::new(),
        in_flight_keys: HashMap::new(),
        apply_inline,
        dandelion: Dandelion::new(net_options.dandelion.clone()),
        dandelion_stats: dandelion_stats.clone(),
    };
    // A fatal error in the loop ends the node, but most embedders (every cluster test, and any
    // caller that keeps the handle without awaiting it) never look at the `JoinHandle`, so
    // without this the node simply goes quiet and looks like a consensus or networking stall.
    // The `Result` is still returned for whoever does await it.
    let task = tokio::spawn(async move {
        let outcome = node.run(events, cmd_rx, verdicts_rx, applied_rx, early).await;
        match &outcome {
            Ok(()) => tracing::info!("node loop stopped"),
            Err(e) => tracing::error!("node loop exited: {e:#}"),
        }
        outcome
    });
    let (public_rpc_addr, public_rpc_task) = public_rpc.map_or((None, None), |(a, t)| (Some(a), Some(t)));
    Ok(NodeHandle {
        rpc_addr,
        public_rpc_addr,
        network: net,
        listen_addrs,
        status,
        storage,
        address,
        task,
        rpc_task,
        public_rpc_task,
        startup: startup_verify,
        dandelion: dandelion_stats,
        state_proof_tier_cap: pool_tier_cap,
    })
}

async fn sleep_until(t: Option<Instant>) {
    match t {
        Some(d) => tokio::time::sleep_until(tokio::time::Instant::from_std(d)).await,
        None => std::future::pending().await,
    }
}

impl Node {
    async fn run(
        mut self,
        mut events: mpsc::Receiver<NetworkEvent>,
        mut cmds: mpsc::Receiver<NodeCommand>,
        mut verdicts: mpsc::Receiver<Verdict>,
        mut applied: mpsc::Receiver<Applied>,
        early: Vec<NetworkEvent>,
    ) -> Result<()> {
        let actions = self.hs.start();
        self.handle_actions(actions).await?;
        for e in early {
            self.on_network_event(e).await?;
        }
        let mut status_tick = tokio::time::interval(Duration::from_secs(3));
        let mut sync_tick = tokio::time::interval(Duration::from_secs(2));
        loop {
            self.publish_status();
            tokio::select! {
                ev = events.recv() => match ev {
                    Some(ev) => self.on_network_event(ev).await?,
                    None => { tracing::warn!("network closed; shutting down"); return Ok(()); }
                },
                cmd = cmds.recv() => match cmd {
                    Some(cmd) => self.on_command(cmd).await?,
                    None => { tracing::info!("rpc closed; shutting down"); return Ok(()); }
                },
                // A proof verification that finished on a blocking worker. The whole point of this
                // arm: the ~20 ms it cost was not spent here.
                v = verdicts.recv() => match v {
                    Some(v) => self.on_verdict(v).await?,
                    // This node holds a sender for as long as it lives, so the channel cannot close
                    // under it; stopping beats spinning on a closed receiver if it ever does.
                    None => { tracing::warn!("verify channel closed; shutting down"); return Ok(()); }
                },
                // A proposal applied on a blocking worker (spec 2026-10-11 off-loop apply §4.2):
                // only the replica's insert is left for this loop.
                a = applied.recv() => match a {
                    Some(a) => self.on_applied(a).await?,
                    // As for verdicts: this node holds a sender for as long as it lives.
                    None => { tracing::warn!("apply channel closed; shutting down"); return Ok(()); }
                },
                _ = sleep_until(self.timeout.map(|t| t.1)) => {
                    if let Some((view, _)) = self.timeout.take() {
                        let acts = self.hs.on_timeout(view);
                        self.handle_actions(acts).await?;
                    }
                },
                _ = sleep_until(self.propose_at.map(|t| t.1)) => {
                    if let Some((view, _)) = self.propose_at.take() {
                        self.propose(view).await?;
                    }
                },
                _ = status_tick.tick() => self.on_status_tick().await,
                _ = sync_tick.tick() => self.maybe_sync().await,
                // Dandelion++'s fail-safe (issue #145): a stem transaction not seen on gossip by
                // its embargo is fluffed here.
                _ = sleep_until(self.dandelion.stempool.next_deadline()) => self.on_embargo().await,
            }
        }
    }

    /// The status tick's work, every 3 s.
    async fn on_status_tick(&mut self) {
        self.check_disk();
        self.refresh_state_proof_tier_cap();
        self.broadcast_status().await;
        self.announce_binding().await;
        self.persist_reserved_sources().await;
        self.expire_parked_requests().await;
    }

    /// Audit v13, CON-701: re-measure the host-sized state-proof tier cap once a minute, since the
    /// node grows to its working size after the start: a cap sized on a fresh process would hold
    /// a tier-18 build on a host whose node later sits at 5 GB under `MemoryHigh`. Nothing to do
    /// under `--max-state-proof-tier`.
    fn refresh_state_proof_tier_cap(&mut self) {
        if self.cfg.state_proof_tier_cap.is_some() || self.tier_cap_checked_at.is_some_and(|t| t.elapsed() < STATE_PROOF_TIER_CAP_REFRESH) {
            return;
        }
        self.tier_cap_checked_at = Some(Instant::now());
        let cap = (self.tier_cap_reader)();
        let was = self.mempool.state_proof_tier_cap();
        if cap != was {
            tracing::info!(
                "state proofs: tier cap {was} -> {cap} for the pool (memory left for a key build; CON-701, --max-state-proof-tier overrides)"
            );
            self.mempool.set_state_proof_tier_cap(cap);
        }
        self.warm_deferred_perp_shapes(cap);
    }

    /// Audit v14, CON-701: warm, off the loop, the engine shapes the startup warm left out under
    /// the held cap and `cap` now admits; the rest keep waiting.
    fn warm_deferred_perp_shapes(&mut self, cap: u8) {
        let ready = {
            let mut deferred = self.deferred_perp_warm.lock().unwrap_or_else(|e| e.into_inner());
            let (ready, wait) = split_at_tier_cap(std::mem::take(&mut *deferred), cap);
            *deferred = wait;
            ready
        };
        if ready.is_empty() {
            return;
        }
        let ex = self.executor.clone();
        tokio::task::spawn_blocking(move || {
            for shape in &ready {
                ex.warm_perp(shape);
            }
            tracing::info!("{} state-proof verifier keys warmed after the first re-reading of the memory left", ready.len());
        });
    }

    /// Free space under `DISK_LOW_FACTOR` times the startup minimum (audit v4 OPS-3).
    fn disk_low(&self) -> bool {
        self.disk_free_bytes < self.cfg.min_free_disk_bytes.saturating_mul(crate::disk::DISK_LOW_FACTOR)
    }

    /// Re-measure the data directory's free space; once per status tick, and warned about once
    /// per tick while low. A measurement that fails keeps the last one rather than reading zero.
    fn check_disk(&mut self) {
        match crate::disk::free_bytes(&self.cfg.datadir) {
            Ok(free) => self.disk_free_bytes = free,
            Err(e) => tracing::warn!("free space of {}: {e}", self.cfg.datadir.display()),
        }
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.disk_trend.observe(now_secs, self.disk_free_bytes);
        if self.disk_low() {
            tracing::warn!(
                "{} has {} MB free, under {} MB: disk_low (audit v4 OPS-3)",
                self.cfg.datadir.display(),
                self.disk_free_bytes / (1 << 20),
                self.cfg.min_free_disk_bytes.saturating_mul(crate::disk::DISK_LOW_FACTOR) / (1 << 20)
            );
        } else if self.disk_warn() && self.disk_warned_at.is_none_or(|t| t.elapsed() >= Duration::from_secs(3600)) {
            // OPS-601: an unpruned archive grows >= 5 GB/day; this is the days-ahead warning,
            // once an hour (disk_low above warns every tick).
            self.disk_warned_at = Some(Instant::now());
            let rate = self.disk_trend.bytes_per_day();
            tracing::warn!(
                free_mb = self.disk_free_bytes / (1 << 20),
                warn_mb = self.cfg.min_free_disk_bytes.saturating_mul(crate::disk::DISK_WARN_FACTOR) / (1 << 20),
                mb_per_day = rate.map(|r| r / (1 << 20)),
                days_to_disk_low = self.disk_days_left(),
                "{} is running low on disk: disk_warn (OPS-601; prune with --prune-history or resize, docs/node-hardware.md)",
                self.cfg.datadir.display(),
            );
        }
    }

    /// Free space under `DISK_WARN_FACTOR` times the startup minimum (audit v12, OPS-601).
    fn disk_warn(&self) -> bool {
        crate::disk::disk_warn(self.disk_free_bytes, self.cfg.min_free_disk_bytes)
    }

    /// Days until `disk_low` at the measured growth (OPS-601).
    fn disk_days_left(&self) -> Option<f64> {
        let floor = self.cfg.min_free_disk_bytes.saturating_mul(crate::disk::DISK_LOW_FACTOR);
        self.disk_trend.days_until(self.disk_free_bytes, floor)
    }

    /// `Storage::prune_floor`, defaulting to 0 (an archive's floor) and logging when the meta
    /// row is actually unreadable rather than merely absent, so a status advertising 0 for that
    /// reason is not silently confused with an honest archive.
    fn prune_floor_or_zero(&self) -> u64 {
        self.storage.prune_floor().unwrap_or_else(|e| {
            tracing::warn!("prune floor unreadable: {e}; advertising 0");
            0
        })
    }

    fn publish_status(&self) {
        let mut s = self.status.write().unwrap_or_else(|e| e.into_inner());
        s.height = self.hs.committed_height();
        s.disk_free_bytes = self.disk_free_bytes;
        s.disk_low = self.disk_low();
        s.disk_warn = self.disk_warn();
        s.disk_bytes_per_day = self.disk_trend.bytes_per_day();
        s.disk_days_left = self.disk_days_left();
        s.prune_floor = self.prune_floor_or_zero();
        s.prune_history_secs = self.cfg.prune_history.map(|d| d.as_secs());
        s.head_hash = self.hs.committed_hash().to_hex();
        s.view = self.hs.view();
        s.high_qc_view = self.hs.high_qc().view;
        // `peer_count` is every entry in the map, because dashboards threshold on it; since
        // `record_status` stopped creating entries for the authors of relayed gossip, the map
        // holds only peers this node is or was connected to. `connected_peers` is the number that
        // matters for sync: only a peer we hold an open connection to can be asked for blocks.
        s.peer_count = self.peers.len();
        s.connected_peers = self.peers.values().filter(|p| p.connected).count();
        s.reserved_peers = self.peer_bindings.reserved_count();
        s.mempool_size = self.mempool.len();
        // Whether this node's key is in the set running the epoch the next block belongs to.
        // Distinct from `is_validator`, which only says the node holds a key at all.
        s.active_validator = self.hs.current_set().contains(&self.address);
        let ledger = self.hs.committed_ledger();
        // #153's predicate, re-read each commit: from the chain's open-mint height on (chain 22)
        // a validator bonded after genesis can mint too, so the startup value would go stale.
        s.faucet = admission::faucet_refusal_at(&self.gs, ledger, self.hs.is_validator(), &self.address).is_none();
        s.programs = ledger.programs().len() as u64;
        // The aggregation section (spec §8): the register's size straight from the ledger, and
        // the work-list count over the window the chain runs with — both zeroed without the
        // section. The count re-reads the window's blocks each commit; at the chain's scale
        // that is a few hundred transactions.
        s.aggregation.registered = ledger.aggregators().len();
        s.aggregation.unsealed = match ledger.aggregation() {
            Some(cfg) => {
                crate::rpc::unsealed_bundles(
                    &self.storage,
                    ledger.unsealed_fees(),
                    self.hs.committed_height(),
                    cfg.window,
                    self.hs.committed_height().saturating_sub(cfg.window),
                    usize::MAX,
                )
                .0
                .len()
            }
            None => 0,
        };
        s.aggregation.verify_queue = self.verify_queue.len();
        if let Some(cfg) = ledger.aggregation() {
            s.aggregation.max_covers = cfg.max_covers;
            s.aggregation.window = cfg.window;
            s.aggregation.subsidy_base = cfg.subsidy_base;
            s.aggregation.halving_blocks = cfg.halving_blocks;
            s.aggregation.sealed_blocks = ledger.supply().sealed_blocks;
        }
        s.aggregation.tree = ledger.aggregation_tree().map(rpc::TreeStatus::of);
        // Spec 2026-09-28 §7.1, §8: the tip's live gas prices, `null` without a `gas` section —
        // what `rand_status` reports and what `rand_getLimits` reads for a `dynamic` chain's
        // current prices, since `ChainLimits::of`'s snapshot is only ever taken at startup.
        s.gas_prices = ledger.gas().is_some().then(|| ledger.gas_prices().into());
        // The pool's public size, straight from the committed ledger rather than a second read
        // of storage: this runs on the node loop after every commit.
        s.notes = ledger.next_index();
        s.nullifiers = ledger.nullifiers().len() as u64;
        s.tree_root = randprotocol_core::notes::word8_to_hex(&ledger.root());
        s.hc_bundle = randprotocol_core::notes::word8_to_hex(&ledger.hc_bundle());
        s.hc_auth = ledger.hc_auth().map(|h| randprotocol_core::notes::word8_to_hex(&h));
        s.hc_auth_multisig = ledger.hc_auth_multisig().map(|h| randprotocol_core::notes::word8_to_hex(&h));
        s.binding_domain = ledger.binding_domain().version();
        let target = self.peers.values().filter_map(|p| p.status.as_ref()).map(|p| p.height).max().unwrap_or(0);
        s.sync_target = target.max(s.height);
        s.syncing = self.sync_inflight.is_some();
        // Without these, a node that is `syncing: true` with a rising target and no warning in the
        // log looks healthy while making no progress at all — which is exactly how chain 8's
        // catch-up stall presented.
        s.sync_inflight_age_ms = self.sync_inflight.map(|(_, _, at, _)| at.elapsed().as_millis() as u64);
        s.sync_failures = self.sync_failures;
        s.sync_late_batches = self.sync_late_batches;
        s.compact_fetched = self.compact_fetched;
        s.ws_clients = self.ws_conns.load(SeqCst);
        // Admission's two numbers, beside the sync ones and never mixed with them: a verification
        // that was shed or refused is not a sync failure, and the two sets answer different
        // questions for an operator.
        s.refused_cache = self.refused.len();
        s.verify_queue = self.verify_queue.len();
        s.admission_bytes = self.admission.in_use();
        s.admission_budget_bytes = self.admission.limit();
        // Read without touching the registry's lock: this runs on the node loop every pass, and a
        // scan holds its own key's lock for as long as it takes (audit v3, VK-1).
        s.viewing_keys = self.viewing_count.load(std::sync::atomic::Ordering::Relaxed);
    }

    /// The tip ledger the pending verifications run against, cloned at most once per tip change.
    ///
    /// Taken lazily — only when a transaction is actually waiting — because a clone per consensus
    /// message would be a clone per vote. On an idle chain there is none at all, and on a busy one
    /// at most one per block.
    fn snapshot(&mut self) -> Arc<Ledger> {
        let key = {
            let tip = self.hs.tip_ledger();
            (tip.height(), tip.root())
        };
        if self.snapshot.as_ref().map(|(h, r, _)| (*h, *r)) != Some(key) {
            self.snapshot = Some((key.0, key.1, Arc::new(self.hs.tip_ledger().clone())));
        }
        self.snapshot.as_ref().expect("just set").2.clone()
    }

    /// Start verifications from the queue while there is a free slot.
    ///
    /// Nothing here blocks: `spawn_blocking` puts the proof work on a worker thread and the loop
    /// goes straight back to the `select!`. The verdict returns on its own arm.
    fn pump_verify(&mut self) {
        while self.verify_in_flight < self.verify_limits.in_flight {
            let Some((tx, source, charge)) = self.verify_queue.pop_front() else { break };
            let ledger = self.snapshot();
            let storage = self.storage.clone();
            let profile = core_profile(&self.gs.fri_profile);
            let executor = self.executor.clone();
            let out = self.verdicts_tx.clone();
            self.verify_in_flight += 1;
            tokio::task::spawn_blocking(move || {
                // I1: what a state proof's verdict is keyed by — this snapshot's proved root and
                // the segment it builds — taken on the ledger the proof is verified against.
                // CON-60 (review): a state proof whose key is not built verifies only with the
                // key-build gate in hand; while another build has it, the answer is
                // `StateProofBusy` at once, so verify slots never queue behind a build.
                let verdict = pool_verify_without_waiting(&tx, executor.as_ref(), || {
                    let proof_key = admission::state_proof_key(&tx, &ledger, executor.as_ref());
                    // This verify runs through `self.executor`, the `CachingExecutor`: it is what
                    // fills the verify cache that propose and apply then answer from.
                    (guard_verify(|| validate_for_pool(&tx, &ledger, &storage, profile, executor.as_ref())), proof_key)
                });
                let (result, proof_key, busy) = match verdict {
                    Some((result, proof_key)) => (result, proof_key, false),
                    None => (Ok(()), None, true),
                };
                // The loop is the only receiver and outlives every task it spawned, so a send
                // failure means the node is already shutting down.
                let _ = out.blocking_send(Verdict { tx, result, source, proof_key, busy, charge });
            });
        }
    }

    /// One finished verification: the second half of the exactly-once report, and the only way a
    /// gossiped transaction reaches the pool.
    async fn on_verdict(&mut self, v: Verdict) -> Result<()> {
        self.verify_in_flight = self.verify_in_flight.saturating_sub(1);
        if v.busy {
            // CON-60 (review): not verified — the key-build gate was taken. Retryable: nothing
            // cached, no peer penalised, nothing pooled or kept.
            self.mempool.verify_done(&v.tx);
            match v.source {
                VerifySource::Gossip(id) => self.net.report_validation(id, admission::Acceptance::Ignore.into()).await,
                VerifySource::Rpc(reply) => {
                    let _ = reply.send(Err(MempoolError::StateProofBusy));
                }
                // The predecessor's embargo covers it.
                VerifySource::Stem(_) => {}
            }
            self.pump_verify();
            return Ok(());
        }
        let hash = v.tx.hash();
        let acceptance = admission::acceptance_for(&v.result, hash, &mut self.refused);
        if let (Some(key), Err(e)) = (v.proof_key, &v.result) {
            self.proof_refused.insert(hash, key, e.clone());
        }
        // N-1: the verdict is in; a queued order leaves the queue index before it is pooled.
        self.mempool.verify_done(&v.tx);
        // CON-60 (b): a verified state proof's shape keeps its key (pinned) and is recorded for
        // the next start's warm. A refusal changes nothing: it delays no other proof.
        if v.result.is_ok() {
            self.keep_state_proof_key(&v.tx);
        }
        self.note_refusal(hash);
        match v.source {
            // A verified transaction is pooled against the *current* tip, not the snapshot it was
            // verified on: `insert_verified` re-runs `precheck` there, so a nullifier spent or an
            // anchor scrolled out in the meantime is caught on the state it is actually being
            // pooled on. `acceptance`, not the pool's answer, is reported: a transaction that
            // verified and then lost a pool conflict is still a valid message, and another node's
            // pool may have room for it.
            VerifySource::Gossip(id) => {
                if v.result.is_ok() {
                    // One this node held on the stem was fluffed elsewhere: its embargo is off
                    // (PRIV-603: taken here, on the verdict, not when the copy arrived). Only on an
                    // `Ok` verdict (audit v13, PRIV-701): a copy that fails — a marker-form copy
                    // (GOSSIP-2) has the held one's id and fails `PrunedFormOutsideSync` — says
                    // nothing about the held transaction, which keeps its stem and its embargo.
                    if !self.dandelion.stempool.is_empty() {
                        self.dandelion.stempool.take(&hash);
                    }
                    let _ = self.mempool.insert_verified(v.tx, self.hs.tip_ledger(), self.executor.as_ref());
                }
                self.net.report_validation(id, acceptance.into()).await
            }
            // This node's own RPC and a peer's stem take Dandelion++'s stem (issue #145).
            VerifySource::Rpc(reply) => {
                let answer = match v.result {
                    Ok(()) => self.route_verified(v.tx, Edge::Local).await,
                    Err(e) => Err(MempoolError::Invalid(e)),
                };
                let _ = reply.send(answer);
            }
            VerifySource::Stem(from) => {
                if v.result.is_ok() {
                    let _ = self.route_verified(v.tx, Edge::Peer(from)).await;
                }
            }
        }
        self.pump_verify();
        Ok(())
    }

    /// Dandelion++ (issue #145): where a transaction that verified on a stem edge — this node's
    /// own RPC (`Local`) or a peer's stem — goes. Stemmed: held in the stempool under an embargo
    /// and sent to the edge's successor; nothing is pooled or published. Fluffed (the q coin at
    /// a relay, no stem-capable peer, a full stempool): pooled and published on gossip, as every
    /// accepted transaction was before. The answer is the RPC caller's: `Ok` once it is held or
    /// pooled.
    async fn route_verified(&mut self, tx: Transaction, from: Edge) -> Result<Hash, MempoolError> {
        let hash = tx.hash();
        let now = Instant::now();
        // It came back while it was being verified: the stem looped here.
        if self.dandelion.stempool.contains(&hash) {
            self.on_stem_loop(hash, from).await;
            return Ok(hash);
        }
        let mut decision = self.dandelion.decide(from, now);
        if from == Edge::Local && decision == Decision::Fluff(FluffReason::Full) && self.make_stem_room(&tx).await {
            decision = self.dandelion.decide(from, now);
        }
        match decision {
            Decision::Fluff(why) => self.fluff(tx, why).await,
            Decision::Stem(peer) => {
                // What `insert_verified` would re-check against the tip, so a stem never carries a
                // transaction this node would not pool.
                guard_precheck(|| self.mempool.precheck(&tx, self.hs.tip_ledger(), self.executor.as_ref()))?;
                if !self.dandelion.hold(hash, tx.clone(), from, now)
                    && !(from == Edge::Local && self.make_stem_room(&tx).await && self.dandelion.hold(hash, tx.clone(), from, now))
                {
                    return self.fluff(tx, FluffReason::Full).await;
                }
                self.dandelion.stempool.sent(&hash, peer);
                DandelionStats::bump(&self.dandelion_stats.stem_sent);
                tracing::debug!(%hash, %peer, local = from == Edge::Local, "stem");
                self.net.stem(peer, tx).await;
                Ok(hash)
            }
        }
    }

    /// Audit v13, PRIV-605: room in a full stempool for this node's own submission `tx`, made by
    /// fluffing the oldest transactions held for peers
    /// ([`crate::dandelion::Stempool::evict_relayed_for`]) — the same `Full` fluff a relayed one
    /// arriving at a full stempool gets. Before, the submission itself was fluffed, so its
    /// submitter was the first to publish it. `false`: nothing was taken (every entry is the
    /// node's own, or no room could be made).
    async fn make_stem_room(&mut self, tx: &Transaction) -> bool {
        let evicted = self.dandelion.stempool.evict_relayed_for(tx.encoded_len());
        let made = !evicted.is_empty();
        for (hash, old) in evicted {
            tracing::debug!(%hash, "stempool full: fluffing the oldest relayed entry for this node's own submission");
            let _ = self.fluff(old, FluffReason::Full).await;
        }
        made
    }

    /// Pool a verified transaction and publish it on gossip: the end of its stem, or no stem at
    /// all. Published only when pooled, so a transaction gone stale (spent, committed) on the way
    /// is dropped here instead of sent.
    async fn fluff(&mut self, tx: Transaction, why: FluffReason) -> Result<Hash, MempoolError> {
        let pooled = self.mempool.insert_verified(tx.clone(), self.hs.tip_ledger(), self.executor.as_ref());
        if let Ok(hash) = &pooled {
            self.dandelion_stats.count_fluff(why);
            tracing::debug!(%hash, ?why, "fluff");
            self.net.broadcast(GossipMessage::Transaction(tx)).await;
        }
        pooled
    }

    /// A stem copy of a transaction this node already holds in its stempool (issue #145): the
    /// stem looped. Decided as a fresh arrival on that edge, without verifying it again
    /// ([`Dandelion::on_loop`]). `from` is `Local` only when this node's own RPC submitted a
    /// transaction a peer had already stemmed here: nothing more to do.
    async fn on_stem_loop(&mut self, hash: Hash, from: Edge) {
        let Edge::Peer(sender) = from else { return };
        match self.dandelion.on_loop(&hash, sender, Instant::now()) {
            LoopAction::Restem(peer) => {
                let Some(tx) = self.dandelion.stempool.tx(&hash).cloned() else { return };
                self.dandelion.stempool.sent(&hash, peer);
                DandelionStats::bump(&self.dandelion_stats.loop_restem);
                DandelionStats::bump(&self.dandelion_stats.stem_sent);
                self.net.stem(peer, tx).await;
            }
            LoopAction::Fluff(why) => {
                if let Some(tx) = self.dandelion.stempool.take(&hash) {
                    let _ = self.fluff(tx, why).await;
                }
            }
            LoopAction::Absorb => DandelionStats::bump(&self.dandelion_stats.loop_absorbed),
        }
    }

    /// The embargo fail-safe (issue #145): a stem transaction whose timer ran out without it
    /// coming back over gossip. The first time, it is stemmed to a successor that has not had it,
    /// around whichever node downstream went silent; when that timer runs out as well, or there
    /// is no such successor, this node fluffs it ([`Dandelion::on_embargo`]; audit v12, PRIV-604).
    async fn on_embargo(&mut self) {
        for action in self.dandelion.on_embargo(Instant::now()) {
            match action {
                EmbargoAction::Restem { hash, peer, tx } => {
                    tracing::debug!(%hash, %peer, "embargo expired; stemming around the silent successor");
                    DandelionStats::bump(&self.dandelion_stats.embargo_restem);
                    DandelionStats::bump(&self.dandelion_stats.stem_sent);
                    self.net.stem(peer, tx).await;
                }
                EmbargoAction::Fluff { hash, tx } => {
                    tracing::debug!(%hash, "embargo expired; fluffing");
                    let _ = self.fluff(tx, FluffReason::Embargo).await;
                }
            }
        }
    }

    /// A transaction a peer stemmed to this node (issue #145). One already in the stempool is a
    /// loop: sent on without a verification ([`Node::on_stem_loop`]), and not metered, since a
    /// node forwards one transaction at most [`crate::dandelion::MAX_STEM_FORWARDS`] times. Any
    /// other is pre-screened as a gossiped one is — the peer's stem allowance, the refused cache,
    /// the verification queue — and verified on the same queue; one already pooled was fluffed and
    /// needs nothing. The hash comes before the meter here, unlike gossip's: the request codec has
    /// already decoded the whole transaction, which costs more.
    async fn on_stem_tx(&mut self, from: PeerId, tx: Transaction) {
        DandelionStats::bump(&self.dandelion_stats.stem_received);
        if !self.dandelion.cfg.enabled {
            return;
        }
        let hash = tx.hash();
        if self.dandelion.stempool.contains(&hash) {
            return self.on_stem_loop(hash, Edge::Peer(from)).await;
        }
        let outcome = {
            let bucket = &mut self.peers.entry(from).or_default().stem_bucket;
            GossipOutcome::for_transaction(
                &tx,
                Some(bucket),
                &mut self.refused,
                &self.stem_limiter,
                self.verify_queue.len(),
                self.verify_limits.queue,
                Instant::now(),
            )
        };
        if outcome != GossipOutcome::Verify {
            tracing::debug!(%hash, %from, ?outcome, "stem dropped before verification");
            return;
        }
        if self.mempool.contains(&hash) || self.cached_proof_refusal(&tx).is_some() {
            return;
        }
        if let Err(e) = guard_precheck(|| self.mempool.precheck(&tx, self.hs.tip_ledger(), self.executor.as_ref())) {
            let _ = admission::acceptance_for_pool(&e, hash, &mut self.refused);
            self.note_refusal(hash);
            return;
        }
        // Issue #157 × #145: a stemmed transaction waits on the same verify queue as a gossiped
        // or submitted one, so it is charged against the same admission budget, and the charge
        // comes back when its verdict has been handled (`Verdict::charge`). Past the budget it is
        // dropped as gossip sheds one — nothing cached, the peer not penalised — and the
        // predecessor's embargo fluffs it if no other copy gets through.
        let charge = match self.admission.try_charge(admission::charge_of(&tx)) {
            Ok(c) => c,
            Err(busy) => {
                tracing::debug!(%hash, %from, %busy, "admission budget full; stemmed transaction dropped");
                return;
            }
        };
        self.mempool.state_proof_queued(&tx, self.hs.tip_ledger(), self.executor.as_ref());
        self.mempool.verify_queued(&tx);
        self.verify_queue.push_back((tx, VerifySource::Stem(from), charge));
        self.pump_verify();
    }

    /// A stem send failed (issue #145): the successor is dropped for the epoch, and the
    /// transaction goes to the edge's new successor if there is one; otherwise its embargo fluffs it.
    async fn on_stem_failed(&mut self, peer: PeerId, hash: Hash) {
        self.dandelion.router.remove_peer(&peer, &mut self.dandelion.rng);
        self.dandelion_stats.stem_peers.store(self.dandelion.router.capable(), Ordering::Relaxed);
        let Some((origin, sent)) = self.dandelion.stempool.route_of(&hash).map(|(o, s)| (o, s.to_vec())) else { return };
        let next = self.dandelion.router.route(origin, Instant::now(), &mut self.dandelion.rng);
        if let Some(next) = next.filter(|n| !sent.contains(n)) {
            let Some(tx) = self.dandelion.stempool.tx(&hash).cloned() else { return };
            self.dandelion.stempool.sent(&hash, next);
            DandelionStats::bump(&self.dandelion_stats.stem_sent);
            self.net.stem(next, tx).await;
        }
    }

    /// Hand one decision to gossipsub. Every path that delivers a gossip message ends here or in
    /// [`Node::on_verdict`], exactly once, which is what `validate_messages()` demands.
    async fn report(&self, id: GossipId, outcome: GossipOutcome) {
        let a = match outcome {
            GossipOutcome::Report(a) => a,
            // Only `for_transaction` answers `Verify`, and its caller queues the transaction rather
            // than reporting it. Accepting is the safe reading if that ever changes: a message
            // forwarded once too often beats a message this node silently stops relaying.
            GossipOutcome::Verify => admission::Acceptance::Accept,
            // A forwarder over its allowance is shed like a full queue: never penalised.
            GossipOutcome::Limited => admission::Acceptance::Ignore,
        };
        self.net.report_validation(id, a.into()).await;
    }

    /// One gossiped transaction. Reported exactly once: here when the decision is final, or on its
    /// verdict when it goes to a worker.
    async fn on_gossiped_tx(&mut self, tx: Transaction, id: GossipId) -> Result<()> {
        let outcome = {
            // The *forwarder's* bucket, not the author's, and spent in place — `TokenBucket` is
            // `Copy`, so metering a local copy of it would leave every call seeing a full bucket.
            let bucket = &mut self.peers.entry(id.propagation_source).or_default().tx_bucket;
            GossipOutcome::for_transaction(
                &tx,
                Some(bucket),
                &mut self.refused,
                &self.limiter,
                self.verify_queue.len(),
                self.verify_limits.queue,
                Instant::now(),
            )
        };
        if outcome == GossipOutcome::Limited {
            // The per-forwarder limiter's refusal (`Peer::tx_bucket`, PEER_TX_BURST at
            // PEER_TX_PER_SEC; audit v6, GOSSIP-1) — only this one, not a refused-cache hit nor a
            // full verification queue. Reported as before, once, `Ignore`; the body is then kept
            // in the overflow cache, unhashed, so a compact proposal naming it rebuilds without a
            // fetch (spec 2026-10-08 §0, compact follow-ups). Never verified or pooled, not served directly.
            self.report(id, outcome).await;
            return self.on_limited_tx(tx).await;
        }
        if outcome != GossipOutcome::Verify {
            self.report(id, outcome).await;
            return Ok(());
        }
        // Dandelion++ (issue #145): a transaction this node holds on the stem may come back here,
        // fluffed by another node. It is judged exactly as one this node never saw — the same
        // pre-screen, the same verify queue, reported (and so relayed) only on its verdict — and
        // only the verdict takes it out of the stempool (`on_verdict`). Answering a held one at
        // once let a peer that published a copy time this node's relay and find the stem path
        // (audit v12, PRIV-603). The cost is a second verification per holder.
        // I1: a state proof this node already refused over the segment the tip builds for it is
        // not verified again. Not a byte verdict (the segment is state), so an `Ignore`.
        if self.cached_proof_refusal(&tx).is_some() {
            self.report(id, GossipOutcome::Report(admission::Acceptance::Ignore)).await;
            return Ok(());
        }
        // Remembered before its verdict (spec 2026-10-08 §5.4): the leader may propose it while it
        // waits for a worker, and a compact proposal naming it then rebuilds without a fetch.
        // After the pre-screen, so bytes the refused cache already answered are not kept.
        let hash = self.recent_txs.remember(tx.clone());
        // A body an open park is waiting for fills its slot (final review fold-in), whatever
        // the pool makes of it below: the rebuilt block is verified in full, as from the cache.
        let for_park = self.parked.values().any(|p| p.wants(&hash)).then(|| tx.clone());
        // Everything the pool can answer for free, before a ~20 ms proof is scheduled for it. A
        // duplicate or a conflict never reaches the queue.
        if let Err(e) = guard_precheck(|| self.mempool.precheck(&tx, self.hs.tip_ledger(), self.executor.as_ref())) {
            let a = admission::acceptance_for_pool(&e, hash, &mut self.refused);
            self.note_refusal(hash);
            self.report(id, GossipOutcome::Report(a)).await;
        } else if let Ok(charge) = self.admission.try_charge(admission::charge_of(&tx)) {
            self.mempool.state_proof_queued(&tx, self.hs.tip_ledger(), self.executor.as_ref());
            self.mempool.verify_queued(&tx);
            self.verify_queue.push_back((tx, VerifySource::Gossip(id), charge));
            self.pump_verify();
        } else {
            // Issue #157: the admission budget is spent. Shed like a full queue — `Ignore`, so the
            // forwarder is not penalised and a later copy is judged afresh — rather than queueing
            // bytes this host may not have. A park waiting for it is still filled below.
            tracing::debug!(%hash, in_use = self.admission.in_use(), "admission budget full; gossiped transaction shed");
            self.report(id, GossipOutcome::Report(admission::Acceptance::Ignore)).await;
        }
        match for_park {
            Some(tx) => self.fill_parks(tx).await,
            None => Ok(()),
        }
    }

    /// A body the forwarder's limiter refused (spec 2026-10-08 §0, compact follow-ups): it fills
    /// an open park waiting for it, and is held in the overflow cache for a later rebuild. The
    /// id is computed only while a park is open — a pre-screened proposal of a view's scheduled
    /// leader, at most [`PARK_SLOTS`] — so with none open the limiter's refusal still costs no
    /// hash (audit v6, GOSSIP-1). A park it completes goes through the full precheck and the
    /// replica, as from any other source.
    async fn on_limited_tx(&mut self, tx: Transaction) -> Result<()> {
        let for_park = !self.parked.is_empty() && !compact::is_marker_form(&tx) && {
            let h = tx.hash();
            self.parked.values().any(|p| p.wants(&h))
        };
        if for_park {
            self.fill_parks(tx.clone()).await?;
        }
        self.overflow_txs.hold(tx);
        Ok(())
    }

    /// Place a gossiped body in every open park that is waiting for it, and hand on a park it
    /// completes (final review fold-in): a body that reaches this node on the transaction topic
    /// while its proposal is parked need not also be fetched. Not counted in `compact_fetched`,
    /// which counts what a peer supplied by hash.
    async fn fill_parks(&mut self, tx: Transaction) -> Result<()> {
        let mut complete = Vec::new();
        for (view, p) in self.parked.iter_mut() {
            if p.accept(vec![tx.clone()]) > 0 && p.complete() {
                complete.push(*view);
            }
        }
        for view in complete {
            self.complete_park(view).await?;
        }
        Ok(())
    }

    /// CON-60 (b): `tx`, a state proof that verified here or committed, keeps its shape's key
    /// (`ConfidentialExecutor::keep_perp_key` pins it when built; it never builds) and its shape
    /// is recorded for the startup warm. Nothing for any other transaction.
    fn keep_state_proof_key(&self, tx: &Transaction) {
        let randprotocol_core::types::Action::PerpStateProof { proof, .. } = &tx.action else { return };
        let Some(shape) = self.executor.perp_proof_shape(proof) else { return };
        self.executor.keep_perp_key(&shape);
        // The DB read and write off the node loop.
        let storage = self.storage.clone();
        tokio::task::spawn_blocking(move || {
            if let Err(e) = storage.note_perp_proof_shape(shape) {
                tracing::warn!("recording a state-proof shape: {e}");
            }
        });
    }

    /// The `ProofRefused` this node already gave `tx`, a state proof, over the segment the tip
    /// builds for it now (I1); `None` for any other transaction and on a miss. Hashes the
    /// transaction only when it is a state proof the tip would verify.
    fn cached_proof_refusal(&self, tx: &Transaction) -> Option<randprotocol_core::TxError> {
        let key = admission::state_proof_key(tx, self.hs.tip_ledger(), self.executor.as_ref())?;
        self.proof_refused.get(&tx.hash(), &key).cloned()
    }

    /// An RPC submission takes the same queue as a gossiped transaction, with the caller's oneshot
    /// in place of a message id. Not metered: that port is the operator's own, and it is already
    /// bounded by `RpcState::max_body_bytes`.
    async fn submit_tx(&mut self, tx: Transaction, reply: oneshot::Sender<Result<Hash, MempoolError>>) {
        let hash = tx.hash();
        // Dandelion++ (issue #145): one already on the stem from here is not stemmed again — but
        // it is not answered early either (audit v12, PRIV-603). It takes the pre-screen and the
        // verify queue like any submission, and its verdict finds it held (`route_verified`) and
        // answers `Ok`, the answer a first submission gets, after the same wait.
        let outcome = GossipOutcome::for_transaction(
            &tx,
            None,
            &mut self.refused,
            &self.limiter,
            self.verify_queue.len(),
            self.verify_limits.queue,
            Instant::now(),
        );
        if let GossipOutcome::Report(a) = outcome {
            self.note_refusal(hash);
            let _ = reply.send(Err(admission::rpc_refusal(a, &hash, &self.refused)));
            return;
        }
        if let Some(e) = self.cached_proof_refusal(&tx) {
            let _ = reply.send(Err(MempoolError::Invalid(e)));
            return;
        }
        // A pre-screen refusal is the caller's answer directly, so every error message a submitter
        // can hear is the one `Mempool::insert` always produced (`docs/rpc.md` quotes them). The
        // acceptance is discarded here — only its caching side effect matters, so a resubmission of
        // a permanently bad transaction is answered for free.
        if let Err(e) = guard_precheck(|| self.mempool.precheck(&tx, self.hs.tip_ledger(), self.executor.as_ref())) {
            let _ = admission::acceptance_for_pool(&e, hash, &mut self.refused);
            self.note_refusal(hash);
            let _ = reply.send(Err(e));
            return;
        }
        // Issue #157: the decoded transaction's bytes, beside the request body the RPC already
        // charged. Refused now (`-32005`, retry) rather than queued past the budget.
        let charge = match self.admission.try_charge(admission::charge_of(&tx)) {
            Ok(c) => c,
            Err(busy) => {
                let _ = reply.send(Err(MempoolError::AdmissionBusy(busy)));
                return;
            }
        };
        self.mempool.state_proof_queued(&tx, self.hs.tip_ledger(), self.executor.as_ref());
        self.mempool.verify_queued(&tx);
        self.verify_queue.push_back((tx, VerifySource::Rpc(reply), charge));
        self.pump_verify();
    }

    /// Announce this validator's peer binding when it is due (audit v6, NET-1;
    /// [`crate::peer_bindings::announce_due`]): hung off the status tick, so a connect is answered
    /// within one tick — by when gossipsub has learned the new peer's subscriptions, which a
    /// publish at the connect itself would be too early for. Signed afresh each time with the
    /// current clock, so every announcement is a new message and supersedes the last.
    async fn announce_binding(&mut self) {
        let Some(key) = &self.binding_signer else { return };
        let now = Instant::now();
        if !crate::peer_bindings::announce_due(self.binding_announced_at, self.binding_announce_wanted, now) {
            return;
        }
        let binding = network::PeerBinding::sign(key, &self.gs.hash(), &self.net.local_peer_id, now_ms());
        self.binding_announced_at = Some(now);
        self.binding_announce_wanted = false;
        self.net.broadcast(GossipMessage::PeerBinding(binding)).await;
    }

    /// Write the guard's learned sources for the validators' peers (audit v12, NET-601), every
    /// [`crate::peer_bindings::SOURCES_PERSIST_EVERY`], so a restart — the whole fleet's at once
    /// included — reserves every validator's host from the start. The swarm is asked with a
    /// deadline: the loop never waits on a busy network task for a cache.
    async fn persist_reserved_sources(&mut self) {
        let now = Instant::now();
        if now.saturating_duration_since(self.sources_persisted_at) < crate::peer_bindings::SOURCES_PERSIST_EVERY {
            return;
        }
        self.sources_persisted_at = now;
        let Ok(learned) = tokio::time::timeout(Duration::from_secs(1), self.net.learned_sources()).await else {
            tracing::debug!("learned sources: the network task did not answer in time");
            return;
        };
        let rows = self.peer_bindings.source_rows(&learned, now_ms());
        if let Err(e) = self.storage.put_reserved_sources(&rows) {
            tracing::warn!("persisting reserved sources: {e}");
        }
    }

    /// Do what a binding offer asked for (audit v6, NET-1): reserve, un-reserve, persist.
    async fn apply_binding_change(&mut self, change: crate::peer_bindings::BindingChange) {
        for p in change.unreserve {
            self.net.unreserve_peer(p).await;
            self.dandelion.router.set_trusted(&p, false);
        }
        if let Some(p) = change.reserve {
            tracing::info!(peer = %p, "validator peer binding recorded; peer reserved");
            self.net.reserve_peer(p).await;
            // A stem successor candidate from now on (PRIV-602).
            self.dandelion.router.set_trusted(&p, true);
        }
        if change.persist {
            if let Err(e) = self.storage.put_peer_bindings(&self.peer_bindings.rows()) {
                tracing::warn!("persisting peer bindings: {e}");
            }
        }
    }

    async fn broadcast_status(&self) {
        self.net
            .broadcast(GossipMessage::Status(Status {
                height: self.hs.committed_height(),
                head_hash: self.hs.committed_hash(),
                view: self.hs.view(),
                floor: self.prune_floor_or_zero(),
            }))
            .await;
    }

    async fn propose(&mut self, view: u64) -> Result<()> {
        let txs = self.mempool.block_candidates(self.hs.tip_ledger());
        match self.hs.propose(view, txs, now_ms()) {
            Ok(acts) => {
                self.last_block_at = Instant::now();
                self.handle_actions(acts).await
            }
            Err(ConsensusError::NotReady) => Ok(()),
            Err(ConsensusError::UnknownParent(h)) => {
                let acts = self.fetch_block(h).await;
                self.handle_actions(acts).await
            }
            Err(e) => {
                tracing::warn!("propose failed: {e}");
                Ok(())
            }
        }
    }

    async fn handle_actions(&mut self, actions: Vec<Action>) -> Result<()> {
        let mut queue: std::collections::VecDeque<Action> = actions.into();
        // One `on_message` can emit several `Commit` actions — a node catching up resolves a
        // run of orphans and commits in steps — but the replica has finished processing before
        // it hands the actions back, so `hs.committed_ledger()` is already the state after the
        // *last* of them. Persisting each batch separately would therefore pair early blocks
        // with a ledger that describes later ones. They are contiguous by construction, so the
        // fix is to write them as one commit, once, against the ledger that does describe them.
        let mut to_commit: Vec<CommittedBlock> = Vec::new();
        // Emitted immediately before the `Commit` carrying the epoch's first block, and written
        // in the same batch as it: a set persisted separately could be lost to a crash between
        // the two writes, and that epoch's QCs would be unverifiable on the next replay.
        let mut to_record: Vec<(u64, ValidatorSet)> = Vec::new();
        // The certified chain above the head (audit v5, CON-4), written in order — before the
        // safety state that follows it in the batch, so the set on disk always holds the block
        // the persisted high QC names — except after a `Commit`: the replica emits the post-
        // commit set after `Commit`, and written before the commit lands it would, on a crash
        // between the two, lose the block just committed. That one is deferred to after the
        // commit below; a later set in the batch replaces an earlier one whole.
        let mut pending: Option<Vec<Block>> = None;
        while let Some(a) = queue.pop_front() {
            match a {
                Action::PersistSafety(s) => self.storage.save_safety(&s)?,
                Action::PersistPending(blocks) if to_commit.is_empty() => self.storage.save_pending_blocks(&blocks)?,
                Action::PersistPending(blocks) => pending = Some(blocks),
                // Nothing is persisted and nothing else in the batch runs: this node's committed
                // history and the set's disagree, so every finality answer it could give from here
                // is suspect. Stop; startup's `verify_chain` decides what the restart does with the
                // store (audit v3).
                Action::SafetyViolation { committed, attempted } => {
                    tracing::error!(?committed, ?attempted, "conflicting finality: stopping this node");
                    // Written down before the stop (audit v6, CON-5): the unit restarts a stopped
                    // node, and without a record it came back and served again. With it, the next
                    // start refuses until an operator has read it and cleared it.
                    let halt = crate::storage::SafetyHalt { committed, attempted, height: self.hs.committed_height(), at_ms: now_ms() };
                    if let Err(e) = self.storage.save_safety_halt(&halt) {
                        tracing::error!("the safety halt could not be recorded: {e}");
                    }
                    // Tagged, because the sync path turns an ordinary error into "sync batch
                    // rejected" and carries on (review M2): this one must not be swallowed there.
                    return Err(anyhow::Error::new(FatalSafety { committed, attempted }));
                }
                Action::Broadcast(ConsensusMessage::Proposal(b)) | Action::SendTo(_, ConsensusMessage::Proposal(b)) => {
                    // Spec 2026-10-08 §4: the body stays here (the pool until commit, the tree,
                    // the recent cache) and the wire carries the hashes; validators that lack a
                    // body fetch it by hash. The cache hashes each body once as it files it and
                    // hands the hashes back; the compact form is built from that list, so the
                    // wire and the cache never disagree about a body's id (CON-102).
                    let Block { header, transactions, signature } = b;
                    // The randomness beacon (genesis `beacon`): the block's first transaction is
                    // the proposer's reveal, which no peer can hold, so it rides with the hashes
                    // rather than cost every validator a fetch. Only on a chain with the section:
                    // every other chain's frames are what they were.
                    let reveal = transactions
                        .first()
                        .filter(|t| self.gs.ledger.beacon().is_some() && matches!(t.action, randprotocol_core::Action::BeaconReveal { .. }))
                        .cloned();
                    let hashes = self.recent_txs.remember_all(transactions);
                    let compact = CompactBlock::with_hashes(header, signature, hashes);
                    let msg = match reveal {
                        Some(tx) => GossipMessage::CompactProposalPrefilled { compact, prefilled: vec![tx] },
                        None => GossipMessage::CompactProposal(compact),
                    };
                    self.net.broadcast(msg).await;
                }
                Action::Broadcast(m) | Action::SendTo(_, m) => {
                    self.net.broadcast(GossipMessage::Consensus(m)).await;
                }
                Action::Commit(blocks) => to_commit.extend(blocks),
                Action::RecordEpochSet(epoch, set) => {
                    tracing::info!("epoch {epoch} starts with {} validators", set.len());
                    to_record.push((epoch, set));
                }
                Action::ScheduleTimeout { view, duration } => {
                    self.timeout = Some((view, Instant::now() + duration));
                    // The replica has moved past the parked proposal's view, so its block can no
                    // longer be voted for: stop fetching for it (spec 2026-10-08 §5.3).
                    self.parked.retain(|v, _| *v >= view);
                }
                Action::ReadyToPropose { view } => {
                    let at = (self.last_block_at + self.cfg.block_interval).max(Instant::now());
                    self.propose_at = Some((view, at));
                }
                Action::FetchBlock(h) => queue.extend(self.fetch_block(h).await),
                // Audit v6, STAKE-1: the replica saw a leader sign two headers for one view, on
                // a chain that slashes. Pool the evidence as a `SlashEquivocation` — through the
                // pool's own admission, so it is refused here exactly as a peer's copy would be
                // (a jailed offender, an old header) — and gossip it: the next honest leader
                // includes it.
                Action::Equivocation { first, second } => self.pool_equivocation(first, second).await,
            }
        }
        self.commit(to_commit, to_record).await?;
        if let Some(blocks) = pending {
            self.storage.save_pending_blocks(&blocks)?;
        }
        Ok(())
    }

    async fn commit(&mut self, blocks: Vec<CommittedBlock>, epoch_sets: Vec<(u64, ValidatorSet)>) -> Result<()> {
        if blocks.is_empty() {
            self.storage.commit(&[], self.hs.committed_ledger(), &epoch_sets, self.executor.as_ref())?;
            return Ok(());
        }
        let ledger = self.hs.committed_ledger().clone();
        self.storage.commit(&blocks, &ledger, &epoch_sets, self.executor.as_ref())?;
        let mut newly_sealed: Vec<Hash> = Vec::new();
        for cb in &blocks {
            let included: Vec<Hash> = cb.block.transactions.iter().map(|tx| tx.hash()).collect();
            self.mempool.remove(&included);
            for tx in &cb.block.transactions {
                if let randprotocol_core::types::Action::Aggregate { covers, .. } = &tx.action {
                    newly_sealed.extend_from_slice(covers);
                }
                self.keep_state_proof_key(tx);
            }
            tracing::info!(
                "committed block {} view {} txs {} hash {:?}",
                cb.block.height(),
                cb.block.view(),
                cb.block.transactions.len(),
                cb.block.hash()
            );
        }
        // Spec §3.4's pool rule: a pooled aggregate whose cover set just sealed is dead — its
        // excess would pay out nothing new — so it leaves the pool here rather than at the
        // window's end.
        if !newly_sealed.is_empty() {
            let doomed: Vec<Hash> = self
                .mempool
                .pooled_aggregate_covers()
                .into_iter()
                .filter(|(_, covers)| covers.iter().any(|c| newly_sealed.contains(c)))
                .map(|(hash, _)| hash)
                .collect();
            self.mempool.remove(&doomed);
        }
        // The pruning pass (spec §6.2 — policy, never consensus): sealed bundles whose window
        // has passed become their pruned record. Every 16 blocks is often enough that the pass
        // lags the gate by at most that; `--keep-raw-proofs` archives instead.
        let head = self.hs.committed_height();
        if !self.cfg.keep_raw_proofs && head.is_multiple_of(16) {
            if let Some(agg) = self.hs.committed_ledger().aggregation().cloned() {
                let profile = core_profile(&self.gs.fri_profile);
                let storage = self.storage.clone();
                let pruned = tokio::task::spawn_blocking(move || storage.prune_sealed(head, agg.window, profile))
                    .await
                    .map_err(|e| anyhow::anyhow!("pruning task: {e}"))??;
                if pruned > 0 {
                    tracing::info!("pruned {pruned} sealed bundle records at head {head}");
                }
            }
        }
        // The history-retention pass (history pruning spec §1): every 16 blocks, the blocks
        // older than the window measured on the chain's own clock lose their history. Never
        // inside the aggregation window, never the head or its parent, never genesis.
        if let Some(keep) = self.cfg.prune_history {
            if head.is_multiple_of(16) {
                let head_ms = self.storage.head_block()?.header.timestamp_ms;
                let cutoff_ms = prune_cutoff_ms(head_ms, now_ms(), keep);
                let window = self.hs.committed_ledger().aggregation().map(|a| a.window).unwrap_or(0);
                let keep_from = head.saturating_sub(window.max(2));
                let storage = self.storage.clone();
                let pruned = tokio::task::spawn_blocking(move || storage.prune_history(cutoff_ms, keep_from, crate::storage::PRUNE_PASS_MAX))
                    .await
                    .map_err(|e| anyhow::anyhow!("history pruning task: {e}"))??;
                if pruned > 0 {
                    self.prune_passes += 1;
                    tracing::info!("pruned {pruned} blocks below height {} at head {head}", self.storage.prune_floor()?);
                    if should_compact(self.prune_passes, &self.compacting) {
                        // Off the node loop entirely (final-review fix #1): a range compaction
                        // over days of blocks can run far longer than the delete pass above, and
                        // this call is fire-and-forget, not awaited, so it cannot stall a commit.
                        let storage = self.storage.clone();
                        let compacting = self.compacting.clone();
                        tokio::task::spawn_blocking(move || {
                            run_compaction(&compacting, || {
                                if let Err(e) = storage.compact_pruned_history() {
                                    tracing::warn!("history compaction failed: {e}");
                                }
                            })
                        });
                    } else if self.prune_passes.is_multiple_of(64) {
                        tracing::debug!("history compaction already running; skipping this pass");
                    }
                }
            }
        }
        // The small-file tidy pass, on every node (an archive most of all, which never prunes and
        // so never reaches the history compaction above): fire-and-forget off the node loop.
        if should_tidy(head, &self.compacting) {
            let storage = self.storage.clone();
            let compacting = self.compacting.clone();
            tokio::task::spawn_blocking(move || {
                run_compaction(&compacting, || match storage.tidy_small_files(crate::storage::TIDY_PASS_BYTES) {
                    Ok(0) => {}
                    Ok(bytes) => tracing::info!("tidied {} MiB of small table files at head {head}", bytes >> 20),
                    Err(e) => tracing::warn!("small-file tidy failed: {e}"),
                })
            });
        }
        self.mempool.prune(self.hs.tip_ledger());
        self.publish_heads(&blocks);
        self.warm_new_programs(&blocks);
        self.fetch_attempts.clear();
        self.fetch_deferred_since.clear();
        Ok(())
    }

    /// One `newHeads` notification per committed block, in order — a light wallet tracking heads
    /// must not silently skip heights, so a commit of three blocks is three notifications and not
    /// one for the tip. `send` fails only when nobody is subscribed, which is the normal case.
    /// Each head is followed by its block's [`rpc::CommitSummary`] on the `commits` channel, for
    /// the `receipts` and `transaction` topics, under the same rules.
    ///
    /// Called after `storage.commit` has returned, on both paths a block becomes committed by: a
    /// subscriber must never be told about a head this node could still lose. On the sync path
    /// that is before the replica is resumed, so a batch's heads go out in their own order and
    /// never behind a head the restarted replica commits.
    ///
    /// `view` is the *block's* view, which is what certified it. `rand_getHead` reports the
    /// node's current view instead — the same field, and for the tip usually the same number, but
    /// a notification is a statement about one block rather than about this node's clock.
    fn publish_heads(&self, blocks: &[CommittedBlock]) {
        for cb in blocks {
            let _ = self.heads.send(rpc::HeadSummary {
                height: cb.block.height(),
                hash: cb.block.hash().to_hex(),
                view: cb.block.view(),
            });
            let _ = self.commits.send(rpc::CommitSummary {
                height: cb.block.height(),
                hash: cb.block.hash(),
                tx_hashes: cb.block.transactions.iter().map(|t| t.hash()).collect(),
                receipts: cb.receipts.clone(),
            });
        }
    }

    /// Tell `transaction` subscribers that `hash` was refused, if it was refused for good — that
    /// is, if the refusal is now in the refused cache. Called right after each decision that can
    /// put it there, so the set announced is exactly the set `rand_getTransactionStatus` reports
    /// as `rejected`, with the same reason: a `Duplicate`, a pool conflict or a full queue is a
    /// "not now" about this node, never enters the cache, and is not announced. A resubmission of
    /// an already-refused hash is announced again, which costs nothing — a `transaction`
    /// subscription removes itself after one delivery.
    fn note_refusal(&self, hash: Hash) {
        if let Some(e) = self.refused.get(&hash) {
            let _ = self.refusals.send((hash, e.to_string()));
        }
    }

    /// Precompute verifier keys for programs deployed in `blocks`, off the node loop.
    ///
    /// One blocking task per deploy-carrying commit, but never more than one key build at a time:
    /// `ZkExecutor::warm` holds the executor's warm lock across its whole body (CPUV-1), so a
    /// burst of deploys queues here — each task parked on the lock holds a blocking-pool thread
    /// and no key memory — instead of building side by side (six at once measured 1.58 GB on a
    /// 2 GB droplet). The startup warm and `warm_bundle` take the same lock, and the bundle key
    /// lives in a `Machine` of its own, so nothing warmed here can evict it.
    fn warm_new_programs(&self, blocks: &[CommittedBlock]) {
        let ledger = self.hs.committed_ledger();
        let records: Vec<_> = blocks
            .iter()
            .flat_map(|cb| cb.block.transactions.iter())
            .filter_map(|tx| match &tx.action {
                randprotocol_core::Action::Deploy { base_pc, words, public } => {
                    ledger.program(&randprotocol_core::program::program_id_with_public(*base_pc, words, public)).cloned()
                }
                _ => None,
            })
            .collect();
        if records.is_empty() {
            return;
        }
        let hardened = ledger.hardening_v6();
        // RPL-2: an `Invoke` needs nothing more warmed. Its segment is held to the hardened
        // call's public table (`program_state::segment_fits`) and every other pin is the
        // hardened call's, so the keys `warm_hardened` builds are the keys it verifies under —
        // and the `program_state` section requires `hardening_v6`.
        let ex = self.executor.clone();
        tokio::task::spawn_blocking(move || {
            for rec in records {
                let t = Instant::now();
                if hardened {
                    ex.warm_hardened(&rec);
                } else {
                    ex.warm(&rec);
                }
                tracing::info!("verifier key ready for program {} ({:.1?})", rec.id, t.elapsed());
            }
        });
    }

    async fn on_command(&mut self, cmd: NodeCommand) -> Result<()> {
        match cmd {
            NodeCommand::SubmitTx { tx, reply } => self.submit_tx(tx, reply).await,
            NodeCommand::Peers { reply } => {
                let _ = reply.send(self.net.peers().await);
            }
            NodeCommand::Mint { to, amount, reply } => {
                let _ = reply.send(self.mint(to, amount).await);
            }
            NodeCommand::Epoch { reply } => {
                let tip = self.hs.tip_ledger();
                let _ = reply.send(rpc::EpochInfo {
                    epoch: tip.epoch(),
                    epoch_blocks: tip.epoch_blocks(),
                    current: self.hs.current_set().iter().map(|v| v.address()).collect(),
                    // What the register would produce if this epoch ended now; an empty
                    // derivation is reported as empty rather than as the carry-forward
                    // consensus would apply, because that is what the register says.
                    next: tip.derive_next_set(tip.epoch() + 1).iter().map(|v| v.address()).collect(),
                });
            }
            NodeCommand::MempoolInfo { reply } => {
                let _ = reply.send(self.mempool.info(Instant::now()));
            }
            NodeCommand::TxStatus { hashes, reply } => {
                let out = hashes
                    .iter()
                    .map(|h| {
                        if self.mempool.contains(h) {
                            rpc::PoolStatus::Pending
                        } else if let Some(e) = self.refused.get(h) {
                            rpc::PoolStatus::Rejected(e.to_string())
                        } else {
                            rpc::PoolStatus::Unknown
                        }
                    })
                    .collect();
                let _ = reply.send(out);
            }
            NodeCommand::Finality { hash, reply } => {
                // The tree holds only the committed head plus uncommitted blocks (older
                // committed blocks are pruned), so a hash in it is the committed head exactly
                // when it equals `committed_hash`; otherwise it is certified (a QC names it) or
                // merely proposed.
                let f = if let Some(b) = self.hs.block(&hash) {
                    let height = b.height();
                    if hash == self.hs.committed_hash() {
                        rpc::Finality::Committed { height, hash }
                    } else if let Some(qc_view) = self.hs.certified(&hash) {
                        rpc::Finality::Certified { height, hash, qc_view }
                    } else {
                        rpc::Finality::Proposed { height, hash }
                    }
                } else {
                    rpc::Finality::Unknown
                };
                let _ = reply.send(f);
            }
            NodeCommand::Proposer { views, reply } => {
                let epoch = self.hs.tip_ledger().epoch();
                let _ = reply.send((epoch, views.iter().map(|v| self.hs.leader(*v)).collect()));
            }
            NodeCommand::PqLegacyKeys { reply } => {
                let _ = reply.send(self.hs.tip_ledger().pq_legacy_keys());
            }
        }
        Ok(())
    }

    /// Testnet faucet: this node signs a `Mint` with its own key and submits it like any other
    /// transaction, so every node applies it through consensus.
    ///
    /// A mint is only admissible with a *validator's* signature (spec §6), so an observer cannot
    /// serve this at all — it has no key the ledger would accept, and forwarding to a peer would
    /// silently hand someone else's faucet the request. It says so instead.
    ///
    /// The note is sealed to `to` under a throwaway sender key: a faucet has no identity worth
    /// preserving and no reason to keep an outgoing-viewing record, so the `to_sender` half of
    /// the envelope is addressed to a key that is dropped on the next line and never recoverable.
    /// Only `to` can open the note, which is the whole intent.
    ///
    /// #153: and only a key among the chain's faucet minters (`admission::faucet_refusal`, the
    /// predicate `rand_status.faucet` reports) — refused here, naming the minter set, before
    /// anything is built, rather than by the pool after.
    async fn mint(&mut self, to: ShieldedAddress, amount: u64) -> std::result::Result<Hash, String> {
        let key = self.cfg.keypair().expect("seed validated at startup");
        if let Some(why) = admission::faucet_refusal_at(&self.gs, self.hs.tip_ledger(), self.hs.is_validator(), &key.address()) {
            return Err(why);
        }
        if amount > FAUCET_MAX_UNITS {
            return Err(format!("mint of {amount} exceeds the faucet cap of {FAUCET_MAX_UNITS}"));
        }
        // Last of the cheap refusals, and the only one that is about this node rather than the
        // request: a mint is fee-less and costs a pooled transaction, so the faucet is metered
        // (node I4, `admission::FAUCET_MINT_BURST`/`FAUCET_MINT_PER_SEC` — 8 back to back,
        // refilling at 1/s). Per process: the RPC port has no peer identity to key a bucket on.
        if !self.faucet_limiter.allow(&mut self.faucet_bucket, Instant::now()) {
            return Err(format!(
                "faucet is rate limited on this node ({} mints back to back, refilling at {}/s); try again shortly",
                admission::FAUCET_MINT_BURST,
                admission::FAUCET_MINT_PER_SEC
            ));
        }
        let height = self.hs.tip_ledger().height();
        // Issue #217: an ML-KEM-1024 or hybrid address is sealable, but the chain admits its
        // envelope only from the KEM activation — say so instead of pooling a refused mint.
        // Judged at the next block's height, as the pool's admission judges the mint
        // (`Ledger::validate_for_admission`).
        faucet_kem_allowed(&self.hs.tip_ledger().pq_policy(), &to, height.saturating_add(1))?;
        let envelope_bytes = self.hs.tip_ledger().envelope_bytes();
        let domain = *self.hs.tip_ledger().binding_domain();
        let tx = faucet_mint_tx(&domain, self.gs.chain_id, envelope_bytes, &to, amount, height, &key, self.executor.as_ref())?;
        let hash = self
            .mempool
            .insert(tx.clone(), self.hs.tip_ledger(), self.executor.as_ref())
            .map_err(|e| e.to_string())?;
        self.net.broadcast(GossipMessage::Transaction(tx)).await;
        Ok(hash)
    }

    /// Audit v6, STAKE-1: turn a captured equivocation into the transaction that slashes it and
    /// pool it, exactly as the faucet pools a mint — the pool's `insert` runs the ledger's own
    /// validation (the section, the window, the offender's stake and jail, both signatures), so
    /// a pair the chain would refuse is dropped here with the reason, and a valid one is
    /// gossiped for the next leader. Every replica that saw both proposals builds the same
    /// transaction (`SignedHeader::ordered`), so the pool and gossip see one id per offence.
    async fn pool_equivocation(
        &mut self,
        first: Box<randprotocol_core::types::actions::SignedHeader>,
        second: Box<randprotocol_core::types::actions::SignedHeader>,
    ) {
        let (offender, view) = (first.header.proposer.address(), first.header.view);
        let tx = Transaction {
            chain_id: self.gs.chain_id,
            bundle: None,
            action: randprotocol_core::types::Action::SlashEquivocation { first, second },
        };
        match self.mempool.insert(tx.clone(), self.hs.tip_ledger(), self.executor.as_ref()) {
            Ok(hash) => {
                tracing::warn!(%offender, view, %hash, "leader equivocation evidence pooled as a SlashEquivocation");
                self.net.broadcast(GossipMessage::Transaction(tx)).await;
            }
            Err(MempoolError::Duplicate) => {}
            Err(e) => tracing::warn!(%offender, view, "leader equivocation evidence not pooled: {e}"),
        }
    }

    async fn on_network_event(&mut self, ev: NetworkEvent) -> Result<()> {
        match ev {
            NetworkEvent::Listening(a) => tracing::info!("listening on {a}"),
            NetworkEvent::PeerConnected(p) => {
                connect_peer(&mut self.peers, &mut self.peer_memory, p, self.wire.max_established_incoming as usize);
                self.broadcast_status().await;
                // Announced at the next status tick, rate-limited (audit v6, NET-1).
                self.binding_announce_wanted = true;
            }
            NetworkEvent::PeerDisconnected(p) => {
                self.dandelion.router.remove_peer(&p, &mut self.dandelion.rng);
                self.dandelion_stats.stem_peers.store(self.dandelion.router.capable(), Ordering::Relaxed);
                let held_our_batch = self.sync_inflight.map(|s| s.0) == Some(p);
                disconnect_peer(&mut self.peers, &mut self.peer_memory, p, held_our_batch, Instant::now());
                if held_our_batch {
                    self.sync_inflight = None;
                    // The peer we were waiting on is gone: go to another one now rather than
                    // sitting out the rest of the give-up window.
                    self.maybe_sync().await;
                }
            }
            // Every arm here reports exactly once, and this is the whole list: a consensus or status
            // message immediately, a transaction either immediately or on its verdict. An
            // undecodable message never gets this far — the network task reports that one itself.
            NetworkEvent::Gossip { from, msg, id } => match msg {
                GossipMessage::Consensus(m) => {
                    // Metered per forwarder by count and bytes (SW-1(d)/SW-3, CN-4), then prechecked
                    // (CN-4): only a message this node would vouch for is accepted, so forwarded
                    // (`classify_consensus_gossip`). Still reported before handling, because a
                    // proposal's execution stays on this loop and the report must not queue behind
                    // it (moving the accept after handling would change when votes and proposals
                    // reach the rest of the fleet); the precheck is one signature verify.
                    let verdict = classify_consensus_gossip(
                        &mut self.peers,
                        &self.consensus_limiter,
                        &self.consensus_byte_limiter,
                        &self.hs,
                        id.propagation_source,
                        &m,
                        Instant::now(),
                    );
                    self.report(id, GossipOutcome::Report(verdict.report)).await;
                    if verdict.handle {
                        if let ConsensusMessage::Proposal(b) = &m {
                            self.highest_proposal_seen = self.highest_proposal_seen.max(b.height());
                        }
                        self.on_consensus(m).await?
                    }
                }
                GossipMessage::Transaction(tx) => self.on_gossiped_tx(tx, id).await?,
                // Reported once, on the pre-screen's verdict, inside (spec 2026-10-08 §5).
                GossipMessage::CompactProposal(c) => self.on_compact_proposal(c, id).await?,
                // The beacon's form: the same path, with the bodies the leader sent along.
                GossipMessage::CompactProposalPrefilled { compact, prefilled } => self.on_compact_proposal_prefilled(compact, prefilled, id).await?,
                GossipMessage::Status(s) => {
                    let ahead = s.height > self.hs.committed_height() + 1;
                    let outcome = on_status_gossip(
                        &mut self.peers,
                        &self.status_limiter,
                        from,
                        id.propagation_source,
                        s,
                        Instant::now(),
                    );
                    let recorded = outcome == GossipOutcome::for_consensus();
                    tracing::debug!(%from, forwarder = %id.propagation_source, recorded, "status gossip");
                    self.report(id, outcome).await;
                    if recorded && ahead && self.sync_inflight.is_none() {
                        self.maybe_sync().await;
                    }
                }
                // Metered per forwarder, then shape, signer, freshness and signature (audit v6,
                // NET-1): one report on every path, then whatever the record asks for.
                GossipMessage::PeerBinding(b) => {
                    let hs = &self.hs;
                    let verdict = crate::peer_bindings::on_binding_gossip(
                        &mut self.peer_bindings,
                        &mut self.peers.entry(id.propagation_source).or_default().binding_bucket,
                        &self.binding_limiter,
                        |a| hs.knows_validator(a),
                        &hs.tip_ledger().pq_policy(),
                        hs.tip_ledger().height().saturating_add(1),
                        &b,
                        Instant::now(),
                        now_ms(),
                    );
                    self.report(id, GossipOutcome::Report(verdict.report)).await;
                    if let Some(change) = verdict.change {
                        self.apply_binding_change(change).await;
                    }
                }
            },
            NetworkEvent::SyncRequest { peer, request, channel } => {
                let admission = admit_sync_request(
                    &mut self.peers,
                    &mut self.peer_memory,
                    &self.sync_limiter,
                    &mut self.sync_serve_budget,
                    peer,
                    self.peer_bindings.is_validator_peer(&peer),
                    &request,
                    Instant::now(),
                );
                let response = if admission == SyncAdmission::Serve {
                    tracing::debug!("serving sync request from {peer}");
                    match request {
                        // Read and assembled off this loop (CN-2), answered from the worker
                        // through the network task's command channel.
                        SyncRequest::Blocks { from_height, max } => {
                            let (storage, wire, net) = (self.storage.clone(), self.wire, self.net.clone());
                            let (work, reply) = (
                                move || serve_blocks(&storage, &wire, from_height, max),
                                move |r| async move { net.send_sync_response(channel, r).await },
                            );
                            if let Err(reply) = spawn_sync_serve(&self.sync_serving, work, reply) {
                                // Every slot taken: this node is busy, as over the node-wide
                                // budget (SYNC-3), through the reply the refusal handed back (it
                                // owns the channel).
                                tracing::debug!(%peer, "sync request past the serving slots; answered busy");
                                reply(SyncResponse::Busy).await;
                            }
                            return Ok(());
                        }
                        // One block and a kept signature: cheap enough to stay here, and it needs
                        // the replica's tree.
                        SyncRequest::BlockByHash(_) => self.serve_sync(request),
                        // At most TX_FETCH_BATCH map reads, on the loop as `BlockByHash` is (plan
                        // amendment 3).
                        SyncRequest::Transactions(h) => self.serve_transactions(&h),
                    }
                } else if admission == SyncAdmission::NodeBusy {
                    tracing::debug!(%peer, "sync request over the node-wide budget; answered busy");
                    SyncResponse::Busy
                } else if admission == SyncAdmission::Oversize {
                    tracing::debug!(%peer, "transactions request over the batch size; answered busy");
                    SyncResponse::Busy
                } else {
                    tracing::debug!(%peer, "sync request over the peer's own limit; answered busy or Block(None)");
                    refused_sync_response(&request)
                };
                self.net.send_sync_response(channel, response).await;
            }
            NetworkEvent::SyncResponse { peer, request_id, response } => {
                self.on_sync_response(peer, request_id, response).await?;
            }
            // Dandelion++ (issue #145).
            NetworkEvent::StemPeer { peer, host } => {
                if self.dandelion.cfg.enabled {
                    // Trusted by its binding (or the operator's flags), never by how it connected
                    // (audit v12, PRIV-602).
                    let trusted = self.peer_bindings.is_validator_peer(&peer);
                    self.dandelion.router.add_peer(peer, trusted, host, &mut self.dandelion.rng);
                    self.dandelion_stats.stem_peers.store(self.dandelion.router.capable(), Ordering::Relaxed);
                }
            }
            NetworkEvent::StemTx { from, tx } => self.on_stem_tx(from, tx).await,
            NetworkEvent::StemFailed { peer, hash } => self.on_stem_failed(peer, hash).await,
            NetworkEvent::SyncFailed { peer, request_id, error } => {
                let was_batch = self.sync_inflight.map(|s| s.1) == Some(request_id);
                if was_batch {
                    let elapsed = self.sync_inflight.map(|(_, _, at, _)| at.elapsed().as_millis() as u64).unwrap_or(0);
                    self.sync_failures += 1;
                    self.sync_inflight = None;
                    // The peer missed (CN-1): backed off, and — below — skipped for the retry.
                    on_sync_batch_failed(&mut self.peers, peer, Instant::now());
                    // The halving stays on every failure, a silent peer's included (CN-1 looked at
                    // halving only on a size-shaped error): a batch too big for a slow link also
                    // ends in a timeout, and a peer choosing its failure can make any error it
                    // likes, so the error's shape proves nothing. What bounds the cost is the
                    // doubling back on each batch that applies, below in `on_sync_response`: with
                    // the silent peers backed off and outranked, two misses cost an honest peer
                    // two doublings, not a batch stuck at one block.
                    // Halve the batch, down to a single block. A batch too big for the wire fails
                    // identically every time it is retried at the same size — which is how a node
                    // that fell behind chain 8's first 1.3 MB transfer proof stopped dead at that
                    // height across restarts, asking four peers in turn for the same 100 blocks
                    // and getting `Eof { name: "bytes", .. }` back from each. At `warn` because at
                    // `debug` an operator on the default `RUST_LOG=info` saw nothing at all.
                    self.sync_batch = (self.sync_batch / 2).max(SYNC_BATCH_MIN);
                    tracing::warn!(
                        %peer, ?request_id, elapsed_ms = elapsed, failures = self.sync_failures,
                        next_batch = self.sync_batch,
                        "sync batch request failed: {error}"
                    );
                } else {
                    tracing::info!(%peer, ?request_id, "sync request failed: {error}");
                }
                self.retry_fetch(request_id).await?;
                self.retry_parked_request(peer, request_id, false).await;
                if was_batch {
                    // Straight to another peer rather than waiting out the 2 s tick.
                    self.sync_from(Some(peer)).await;
                }
            }
        }
        Ok(())
    }

    /// A consensus message for the replica. A proposal is applied off the loop
    /// ([`Node::take_proposals`], spec 2026-10-11 off-loop apply §4.1) unless `apply_inline`;
    /// everything else, and every proposal under the kill switch, is delivered as it arrives.
    async fn on_consensus(&mut self, m: ConsensusMessage) -> Result<()> {
        match m {
            ConsensusMessage::Proposal(block) if !self.apply_inline => self.take_proposals(vec![block]).await,
            m => self.deliver(m).await,
        }
    }

    /// Hand `m` to the replica now, on the loop: the path every message took before the
    /// off-loop apply, and still the path of every message but an off-loop proposal.
    async fn deliver(&mut self, m: ConsensusMessage) -> Result<()> {
        let is_proposal = matches!(m, ConsensusMessage::Proposal(_));
        let result = self.hs.on_message(m, now_ms());
        self.after_consensus(is_proposal, result).await
    }

    /// What follows the replica's handling of a message, whether it was delivered on the loop
    /// or completed an off-loop apply ([`Node::on_applied`]): the one place either outcome is
    /// acted on.
    async fn after_consensus(&mut self, is_proposal: bool, result: Result<Vec<Action>, ConsensusError>) -> Result<()> {
        // Audit v6, STAKE-1: an equivocation is refused with an error, which carries no actions,
        // so the evidence the replica kept is collected here, on every outcome.
        let evidence = self.hs.take_equivocations();
        if !evidence.is_empty() {
            self.handle_actions(evidence).await?;
        }
        match result {
            Ok(acts) => {
                if is_proposal {
                    // Pace proposals from the last block seen, whoever proposed it.
                    self.last_block_at = Instant::now();
                }
                self.handle_actions(acts).await
            }
            Err(ConsensusError::NotLeader) | Err(ConsensusError::Stale(_)) => Ok(()),
            Err(ConsensusError::UnknownParent(h)) => {
                // Far behind: batch-sync committed blocks instead of walking parents one by one.
                let behind = orphan_wants_batch_sync(
                    self.best_peer_height(),
                    self.hs.committed_height(),
                    self.hs.pending_tip_height(),
                );
                if behind {
                    tracing::debug!("proposal with unknown parent {h:?}; batch syncing");
                    self.maybe_sync().await;
                } else {
                    tracing::debug!("proposal with unknown parent {h:?}; fetching");
                    let acts = self.fetch_block(h).await;
                    self.handle_actions(acts).await?;
                }
                Ok(())
            }
            Err(e) => {
                tracing::warn!("rejected consensus message: {e}");
                Ok(())
            }
        }
    }

    /// Route each proposal in `blocks` (spec 2026-10-11 off-loop apply §4.1, §4.4), and every
    /// proposal that was waiting behind one of them once it has been delivered, until none is
    /// left. Each one ends up on exactly one path: dropped as a copy of one in flight or waiting,
    /// queued behind its parent, applied on a worker, or delivered here.
    async fn take_proposals(&mut self, blocks: Vec<Block>) -> Result<()> {
        let mut queue = VecDeque::from(blocks);
        while let Some(block) = queue.pop_front() {
            let hash = block.hash();
            if self.route_proposal(block).await? {
                // Its children's parent is in the tree now, or will never be: either way they
                // no longer wait.
                queue.extend(self.release(&hash));
            }
        }
        Ok(())
    }

    /// One proposal's path (§4.1); `true` when it was delivered to the replica here, on the loop.
    async fn route_proposal(&mut self, block: Block) -> Result<bool> {
        let hash = block.hash();
        if self.applying(&hash) {
            // A copy of a proposal already on its way to the replica: dropped, silently.
            return Ok(false);
        }
        // A block the replica holds goes straight to it, which drops it at once, as before.
        if !self.hs.has_block(&hash) {
            // The replica's own pre-execute refusals first, reading only: a block one of them
            // refuses is delivered on the loop, where it is refused (or orphaned) exactly as
            // before. So no such block costs a worker's apply, and a block that shares an honest
            // block's hash without being it — a forged signature, GOSSIP-2's repeated tail —
            // never takes the honest block's place in flight or waiting.
            match self.hs.precheck_proposal(&block) {
                Ok(()) => match self.in_flight_keys.get(&(block.view(), block.proposer())).copied() {
                    // The same leader's other block for this view is being applied (final review
                    // I2): this one waits behind it — no worker of its own — and, once the first
                    // is in, its precheck is an `Equivocation`, so it is delivered and refused on
                    // the loop, its evidence kept. Over a waiting cap it is delivered now.
                    Some(first) if self.waiting_room(&block) => {
                        tracing::debug!("proposal {hash:?} waits behind {first:?}, its leader's other block for the view");
                        self.wait_behind(first, block);
                        return Ok(false);
                    }
                    Some(_) => {}
                    None if self.in_flight.len() < OFFLOOP_APPLIES => match self.hs.covered_sidecar(&block) {
                        Ok(sidecar) => {
                            self.spawn_apply(block, sidecar);
                            return Ok(false);
                        }
                        // The replica refuses it the same way, on the loop.
                        Err(e) => tracing::debug!("proposal {hash:?}: no sidecar for an off-loop apply ({e}); delivered"),
                    },
                    None => {}
                },
                // Past the replica's orphan checks too (`precheck_proposal` runs them on an unheld
                // parent), so its proposer leads its view.
                Err(ConsensusError::UnknownParent(parent)) if self.applying(&parent) && self.waiting_room(&block) => {
                    tracing::debug!("proposal {hash:?} waits for its parent {parent:?}, being applied");
                    self.wait_behind(parent, block);
                    return Ok(false);
                }
                // Over a cap, or refused: on the loop, as before.
                _ => {}
            }
        }
        self.deliver(ConsensusMessage::Proposal(block)).await?;
        Ok(true)
    }

    /// Whether `waiting` has a place for `block`: under [`WAITING_BLOCKS`] in all and under
    /// [`WAITING_PER_PROPOSER`] for its proposer. Without one, the caller delivers it on the loop.
    fn waiting_room(&self, block: &Block) -> bool {
        let proposer = block.proposer();
        self.waiting_hashes.len() < WAITING_BLOCKS && self.waiting.values().flatten().filter(|b| b.proposer() == proposer).count() < WAITING_PER_PROPOSER
    }

    /// Queue `block` in `waiting` behind `behind` — its parent, or its leader's other block for
    /// the view — after [`Node::waiting_room`] found it a place.
    fn wait_behind(&mut self, behind: Hash, block: Block) {
        self.waiting_hashes.insert(block.hash());
        self.waiting.entry(behind).or_default().push(block);
    }

    /// Take the proposals waiting behind `parent` out of `waiting`.
    fn release(&mut self, parent: &Hash) -> Vec<Block> {
        let children = self.waiting.remove(parent).unwrap_or_default();
        for c in &children {
            self.waiting_hashes.remove(&c.hash());
        }
        children
    }

    /// Apply `block` on a blocking worker (§4.1): a clone of its parent's post-state, taken
    /// here as the replica's own apply takes it, through this node's executor (the caching one
    /// the replica holds). Its [`Applied`] comes back to [`Node::on_applied`],
    /// panic or not; only a closed channel — the node shutting down — loses it.
    fn spawn_apply(&mut self, block: Block, sidecar: BTreeMap<usize, Vec<randprotocol_core::types::CoveredBundle>>) {
        let parent = block.parent();
        let ledger = self.hs.ledger_after(&parent).expect("the caller found the parent in the tree").clone();
        let (executor, out) = (self.executor.clone(), self.applied_tx.clone());
        self.in_flight.insert(block.hash());
        self.in_flight_keys.insert((block.view(), block.proposer()), block.hash());
        tokio::task::spawn_blocking(move || {
            let started = Instant::now();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut ledger = ledger;
                ledger.apply_block_for_sync(&block, &sidecar, &[], executor.as_ref()).map(|receipts| (ledger, receipts))
            }))
            .map_err(|payload| {
                let what = payload
                    .downcast_ref::<&str>()
                    .map(|s| s.to_string())
                    .or_else(|| payload.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "a non-string panic".into());
                tracing::warn!("the off-loop apply of proposal {:?} panicked: {what}; it is delivered on the loop", block.hash());
            })
            .ok();
            // A send that fails is the node shutting down; the result has nowhere to go.
            let _ = out.blocking_send(Applied { block, parent, result, took: started.elapsed() });
        });
    }

    /// An off-loop apply came back (§4.2): the replica runs every check of `on_proposal` on the
    /// loop and inserts the result — or, after a panic, applies the block itself — and the
    /// outcome is handled as any delivered proposal's is. The proposals waiting behind this one
    /// are then routed, whatever became of it.
    async fn on_applied(&mut self, a: Applied) -> Result<()> {
        let Applied { block, parent, result, took } = a;
        let hash = block.hash();
        // Every exit — an apply that succeeded, was refused or panicked — comes back here.
        self.in_flight.remove(&hash);
        let key = (block.view(), block.proposer());
        if self.in_flight_keys.get(&key) == Some(&hash) {
            self.in_flight_keys.remove(&key);
        }
        let result = match result {
            Some(result) => {
                tracing::debug!("proposal {hash:?} applied off the loop in {} ms", took.as_millis());
                self.hs.on_proposal_with(block, now_ms(), Some(PreApplied { parent, result }))
            }
            None => self.hs.on_message(ConsensusMessage::Proposal(block), now_ms()),
        };
        self.after_consensus(true, result).await?;
        let children = self.release(&hash);
        self.take_proposals(children).await
    }

    /// Whether `h` is a proposal on its way to the replica: applying on a worker, or waiting
    /// for its parent's apply. Counted as held by dedupe and by every by-hash fetch (§4.3).
    fn applying(&self, h: &Hash) -> bool {
        self.in_flight.contains(h) || self.waiting_hashes.contains(h)
    }

    /// The replica holds `h`, or it is on its way there ([`Node::applying`]).
    fn holds_block(&self, h: &Hash) -> bool {
        self.hs.has_block(h) || self.applying(h)
    }

    fn serve_sync(&mut self, req: SyncRequest) -> SyncResponse {
        match req {
            // The loop sends a `Blocks` request to a blocking worker (CN-2, `spawn_sync_serve`);
            // this arm is the same answer, for any caller that is already off the loop's path.
            SyncRequest::Blocks { from_height, max } => serve_blocks(&self.storage, &self.wire, from_height, max),
            SyncRequest::BlockByHash(h) => {
                // A by-hash fetch is a single block with no aggregate context beside it: serve
                // the stored block untouched, marker forms and all, and let the fetcher's
                // acceptance decide (the batch path's sealed form is built in `Blocks`). A block
                // this node does not hold gets a validator's signed not-held (audit v4, CON-4).
                block_by_hash_response(&self.hs, &self.storage, &h, &mut self.not_held_signed)
            }
            SyncRequest::Transactions(h) => self.serve_transactions(&h),
        }
    }

    /// The bodies of `hashes` this node holds (spec 2026-10-08 §6 as amended), in the order
    /// asked: from the pool, then the recent cache. Not from the overflow cache, the rebuild's
    /// third source: its bodies are a forwarder's over-allowance relay, never verified, and are
    /// not served directly — one used in a rebuild enters the recent cache with the block, as a
    /// fetched body does (spec 2026-10-08 §0, compact follow-ups). Not from committed storage: a
    /// block being fetched for cannot carry a committed transaction again, and storage may hold
    /// its marker form. A marker-form body ([`compact::is_marker_form`]) is
    /// never sent, whatever holds it; the asker would refuse it anyway. On the loop, as
    /// `BlockByHash` is: at most TX_FETCH_BATCH map reads (plan amendment 3). Over the batch
    /// size it is `Busy`, never a partial answer — the asker's batches are bounded, so an
    /// oversize request is not an honest one ([`admit_sync_request`] refuses it first; this is
    /// the same rule for any other caller). The answer stops at `max_block_bytes +
    /// max_aggregate_bytes` of the tip ledger (spec §3.2, final review I4) — a block's bodies
    /// plus one transaction's slack, under the response wire limit — so a request naming 512
    /// large bodies is answered with the prefix that fits, and the asker takes the rest elsewhere.
    fn serve_transactions(&self, hashes: &[Hash]) -> SyncResponse {
        if hashes.len() > network::TX_FETCH_BATCH {
            return SyncResponse::Busy;
        }
        let ledger = self.hs.tip_ledger();
        let limit = ledger.max_block_bytes().saturating_add(ledger.max_aggregate_bytes());
        let real = |t: &&Transaction| !compact::is_marker_form(t);
        let lookup = |h: &Hash| self.mempool.get(h).filter(real).or_else(|| self.recent_txs.get(h).filter(real));
        SyncResponse::Transactions(compact::bounded_answer(hashes, lookup, limit))
    }

    /// Ask a peer for a block by hash. Peers are tried in turn: first those that have
    /// advertised a status at or above our height (they are on our chain and current),
    /// then any other; a peer that answers "not found" or fails is not asked again for
    /// the same hash. Gives up after `MAX_FETCH_ATTEMPTS`.
    async fn fetch_block(&mut self, h: Hash) -> Vec<Action> {
        // A request libp2p neither answers nor reports would otherwise block the hash for
        // good: on node A (2026-09-24) one `NotHeld` and one timeout were followed by no third
        // attempt for thirty minutes, so no leader ever reached the eight failures the fallback
        // needs. Past the wire's own timeout the request is gone rather than merely slow — the
        // same rule `sync_from` applies to a batch request. It was counted as an attempt when
        // it was sent, and its peer stays on the asked list.
        for stale in expire_stale_fetches(&mut self.fetch_inflight, self.wire.sync_request_timeout, Instant::now()) {
            tracing::debug!("by-hash fetch of {stale:?} got no answer within the wire timeout; abandoned");
        }
        if self.holds_block(&h) || fetch_blocked(&self.fetch_inflight, &h) {
            return Vec::new();
        }
        let (best, held) = (self.best_peer_height(), self.hs.pending_tip_height().max(self.hs.committed_height()));
        if fetch_deferred_to_batch_sync(best, held) {
            let now = Instant::now();
            if self.fetch_deferred_since.len() >= MAX_FETCH_DEFERRALS && !self.fetch_deferred_since.contains_key(&h) {
                self.fetch_deferred_since.clear();
            }
            let first = *self.fetch_deferred_since.entry(h).or_insert(now);
            if fetch_deferred(best, held, Some(first), now) {
                tracing::debug!("not fetching block {h:?} by hash while {} blocks behind: batch sync brings it", best - held);
                return Vec::new();
            }
            tracing::debug!("block {h:?} not brought by batch sync within {FETCH_DEFER_GRACE:?}; fetching it by hash");
        }
        let entry = self.fetch_attempts.entry(h).or_insert((0, Vec::new()));
        if entry.0 >= MAX_FETCH_ATTEMPTS {
            return self.unobtainable(h);
        }
        let asked = entry.1.clone();
        let Some(peer) = self.fetch_candidates(&asked, None).first().copied() else {
            tracing::debug!("no peer left to fetch block {h:?} from");
            return self.unobtainable(h);
        };
        if let Some(id) = self.net.send_sync_request(peer, SyncRequest::BlockByHash(h)).await {
            self.fetch_inflight.insert(id, (h, Instant::now()));
            let e = self.fetch_attempts.get_mut(&h).expect("inserted above");
            e.0 += 1;
            e.1.push(peer);
        }
        Vec::new()
    }

    /// Peers to ask for something by hash, best first: `prefer` (a compact proposal's leader's
    /// bound peer or its forwarder, spec 2026-10-08 §5.3) when it is connected and not yet
    /// asked; then connected peers not yet asked whose status is at or past our committed
    /// height — on our chain and current; then every other connected peer not yet asked, even
    /// one that has not told us its height. A fetch goes over a connection for the same reason
    /// a batch request does (see [`Peer`]). One policy for blocks and for transaction bodies.
    fn fetch_candidates(&self, asked: &[PeerId], prefer: Option<PeerId>) -> Vec<PeerId> {
        let open = |p: &PeerId| self.peers.get(p).is_some_and(|peer| peer.connected) && !asked.contains(p);
        let my_height = self.hs.committed_height();
        let current = |p: &PeerId| self.peers.get(p).and_then(|peer| peer.status.as_ref()).is_some_and(|s| s.height >= my_height);
        let mut out: Vec<PeerId> = prefer.filter(|p| open(p)).into_iter().collect();
        let others: Vec<PeerId> = self.peers.keys().filter(|p| open(p) && Some(**p) != prefer).copied().collect();
        out.extend(others.iter().filter(|p| current(p)));
        out.extend(others.iter().filter(|p| !current(p)));
        out
    }

    /// A compact proposal (spec 2026-10-08 §5): metered like any consensus message — by count,
    /// then by its own encoded bytes — then prechecked on its header and hash list
    /// ([`HotStuff::precheck_compact`]) and reported once on that verdict, never on the
    /// rebuild's (plan amendment 4): what passes is provably the scheduled leader's proposal,
    /// so it is forwarded before its bodies are found. Then rebuilt from the pool, the recent
    /// cache and the overflow cache of limiter-dropped bodies, in that order (spec 2026-10-08
    /// §0), never from a marker-form body ([`compact::is_marker_form`]); what is missing is
    /// fetched by hash (§5.3), with the proposal parked meanwhile. A block the replica already
    /// holds is neither rebuilt nor fetched.
    ///
    /// Committed storage is not a source (spec amendment, review fix round 1): a new block cannot
    /// carry a committed transaction again, and storage may hold its marker form. Where a
    /// proposal missing bodies may park is [`park_slot`]'s rule (final review I2): two slots, a
    /// band from the replica's view to one past the highest parked view, a parked view kept
    /// against a second proposal for it, and a park never displaced by its own child nor by a
    /// header whose justify certifies a view under it (spec 2026-10-08 §0). The rule
    /// is decided before the rebuild, so a proposal that would not be parked is rebuilt only when
    /// every body is already here.
    ///
    /// A proposal the pre-screen `Ignore`s is reported `Ignore` and dropped: not rebuilt, not
    /// parked, not fetched for, not counted in `highest_proposal_seen` (spec 2026-10-08 §0, the
    /// final review's I3 ruling reverted). The pre-screen reaches every `Ignore` verdict — at or
    /// under the committed height, a view too far ahead, a proposer that leads the view in no
    /// set this replica knows — before it checks the signature, so a rebuild on `Ignore` would
    /// let any connected peer, holding no key, make this node clone and hash up to a block's
    /// bodies on the consensus loop for each distinct ~64 KB header naming bodies it holds. The
    /// replica gains nothing in the first two cases, which it refuses anyway (`Stale`,
    /// `ViewTooFarAhead`); the third is the one where a hand-on could help, but its signature
    /// cannot be checked against a set this replica lacks, so handing it on would re-open the
    /// amplification. Such a block reaches the replica by sync once the set is known.
    async fn on_compact_proposal(&mut self, c: CompactBlock, id: GossipId) -> Result<()> {
        self.on_compact_proposal_prefilled(c, Vec::new(), id).await
    }

    /// [`Node::on_compact_proposal`] with the bodies the leader sent along
    /// (`GossipMessage::CompactProposalPrefilled`, the randomness beacon). A prefilled body is
    /// kept only on a beacon chain, only after the header's signature and the hash list passed
    /// the pre-screen, and only if it is a `BeaconReveal` whose hash is the first of that list —
    /// the one transaction a beacon block's peers cannot hold. Everything else in the list is
    /// dropped unread; its bytes are charged to the forwarder's budget with the frame's.
    async fn on_compact_proposal_prefilled(&mut self, c: CompactBlock, prefilled: Vec<Transaction>, id: GossipId) -> Result<()> {
        use admission::Acceptance;
        use randprotocol_core::consensus::GossipPrecheck;
        let now = Instant::now();
        let forwarder = id.propagation_source;
        if on_consensus_gossip(&mut self.peers, &self.consensus_limiter, forwarder, now) != GossipOutcome::for_consensus() {
            self.report(id, GossipOutcome::Report(Acceptance::Ignore)).await;
            return Ok(());
        }
        let bytes = bincode::serialized_size(&c).unwrap_or(u64::MAX).saturating_add(bincode::serialized_size(&prefilled).unwrap_or(u64::MAX)) as f64;
        // Spent in place: `TokenBucket` is `Copy`. The entry exists: `on_consensus_gossip` made it.
        let bucket = &mut self.peers.entry(forwarder).or_default().consensus_byte_bucket;
        if !self.consensus_byte_limiter.allow_n(bucket, bytes, now) {
            tracing::debug!(%forwarder, bytes, "compact proposal over the forwarder's byte budget; ignored");
            self.report(id, GossipOutcome::Report(Acceptance::Ignore)).await;
            return Ok(());
        }
        let verdict = self.hs.precheck_compact(&c.header, &c.signature, &c.tx_hashes);
        match verdict {
            GossipPrecheck::Accept => {}
            GossipPrecheck::Ignore(why) => {
                tracing::debug!(%forwarder, "compact proposal not forwarded: {why}");
                self.report(id, GossipOutcome::Report(Acceptance::Ignore)).await;
                return Ok(());
            }
            GossipPrecheck::Reject(why) => {
                tracing::debug!(%forwarder, "compact proposal rejected: {why}");
                self.report(id, GossipOutcome::Report(Acceptance::Reject)).await;
                return Ok(());
            }
        }
        // Final review C1: one header per (view, proposer). A different header from the same
        // leader for the same view, after one passed the pre-screen, is an equivocation: not
        // forwarded, not rebuilt, not parked. Only a header that passed in full (its signature
        // verified) reaches this point, so a forged one can neither be recorded nor pre-empt the
        // leader's — and both headers of a pair are the leader's own, which makes them evidence.
        let key = (c.header.view, c.header.proposer.address());
        let hash = c.hash();
        if self.first_compact.get(&key).is_some_and(|first| first.hash != hash) {
            tracing::warn!(%forwarder, view = key.0, first = ?self.first_compact[&key].hash, second = ?hash, "a second compact proposal from the view's leader; ignored, not rebuilt");
            self.report(id, GossipOutcome::Report(Acceptance::Ignore)).await;
            let second = randprotocol_core::types::actions::SignedHeader { header: c.header, signature: c.signature };
            if let Some(evidence) = self.compact_equivocation(key, second) {
                self.handle_actions(vec![evidence]).await?;
            }
            return Ok(());
        }
        self.note_first_compact(key, &c, hash);
        self.report(id, GossipOutcome::Report(Acceptance::Accept)).await;
        // The leader's reveal, filed where the rebuild below looks (the recent cache). The
        // pre-screen verified the leader's signature over the header and held the hash list to
        // the header's root, so a body whose hash is the list's first is the block's own.
        if self.gs.ledger.beacon().is_some() {
            if let Some(tx) = prefilled.into_iter().next() {
                if matches!(tx.action, randprotocol_core::Action::BeaconReveal { .. }) && tx.bundle.is_none() && c.tx_hashes.first() == Some(&tx.hash()) {
                    self.recent_txs.remember_all([tx]);
                }
            }
        }
        // Every proposal that passed the pre-screen, parked or not, rebuilt or not (final review
        // I2), as the full path counts every proposal it hands on; only these, since an
        // `Ignore`d header's signature was never verified.
        self.highest_proposal_seen = self.highest_proposal_seen.max(c.header.height);
        if self.holds_block(&hash) {
            return Ok(());
        }
        let view = c.header.view;
        // Overflow bodies are hashed only now, and only when the pool and the recent cache miss
        // one: a proposal that passed the pre-screen, so at most one block's bytes per such
        // proposal (`compact::OverflowTxs`).
        let real = |t: &&Transaction| !compact::is_marker_form(t);
        if self.overflow_txs.has_pending() {
            let (pool, recent) = (&self.mempool, &self.recent_txs);
            if c.tx_hashes.iter().any(|h| pool.get(h).filter(real).or_else(|| recent.get(h).filter(real)).is_none()) {
                self.overflow_txs.settle();
            }
        }
        let (pool, recent, overflow) = (&self.mempool, &self.recent_txs, &self.overflow_txs);
        // The pool, then the recent cache, then the overflow cache (spec 2026-10-08 §0).
        let body = |h: &Hash| pool.get(h).filter(real).or_else(|| recent.get(h).filter(real)).or_else(|| overflow.get(h).filter(real));
        let slot = if c.tx_hashes.iter().all(|h| body(h).is_some()) {
            None
        } else {
            match park_slot(&self.parked, self.hs.view(), &c.header, |qc| self.hs.justify_verifies(qc)) {
                ParkSlot::No(why) => {
                    tracing::debug!("compact proposal view {view}: bodies missing and not parked: {why} (replica view {})", self.hs.view());
                    return Ok(());
                }
                slot => Some(slot),
            }
        };
        let total = c.tx_hashes.len();
        let mut held = 0usize;
        let rebuilt = compact::rebuild(c, |h| {
            let found = body(h).cloned();
            held += usize::from(found.is_some());
            found
        });
        match rebuilt {
            compact::Rebuilt::Block(block) => {
                tracing::info!("compact proposal height {} view {}: {total} transactions, {held} held, 0 to fetch", block.height(), block.view());
                // A park of this very block (its bodies since arrived another way) is moot.
                self.parked.retain(|_, p| p.compact.hash() != hash);
                self.handle_rebuilt(block).await
            }
            // `slot` is a park by construction: the rebuild found what the check above found.
            compact::Rebuilt::Missing { compact, have, missing } => {
                tracing::info!("compact proposal height {} view {view}: {total} transactions, {held} held, {} to fetch", compact.header.height, missing.len());
                if let Some(ParkSlot::Replace(old)) = slot {
                    tracing::debug!("compact proposal view {view} replaces the park of view {old}");
                    self.parked.remove(&old);
                }
                self.parked.insert(view, compact::Parked::new(compact, have, forwarder, now));
                self.request_parked_bodies(view, false).await;
                Ok(())
            }
        }
    }

    /// Record the first pre-screened header for `key`, `c`'s, whose hash is `hash` (final review
    /// C1): entries under the committed view go first, then the oldest views while the map is
    /// at [`FIRST_COMPACT_MAX`]. A key already recorded keeps its first header, and the header is
    /// cloned only when it is the first.
    fn note_first_compact(&mut self, key: (u64, randprotocol_core::Address), c: &CompactBlock, hash: Hash) {
        let floor = self.hs.committed_qc_view();
        if self.first_compact.first_key_value().is_some_and(|((v, _), _)| *v < floor) {
            self.first_compact = self.first_compact.split_off(&(floor, randprotocol_core::Address::default()));
        }
        while self.first_compact.len() >= FIRST_COMPACT_MAX && !self.first_compact.contains_key(&key) {
            self.first_compact.pop_first();
        }
        self.first_compact.entry(key).or_insert_with(|| FirstCompact {
            signed: randprotocol_core::types::actions::SignedHeader { header: c.header.clone(), signature: c.signature.clone() },
            hash,
            evidence_sent: false,
        });
    }

    /// The equivocation evidence a second compact header for `key` makes (open-findings fix 2;
    /// audit v6, STAKE-1): `Action::Equivocation` over the recorded first header and `second`,
    /// in `SignedHeader::ordered`'s canonical order, as the replica builds it in `on_proposal`
    /// (`HotStuff`'s one-block-per-(view, leader) check) — so a pair the replica also sees, one
    /// of the blocks having come in full, is one transaction id and the pool's `Duplicate`.
    /// Gated as the replica gates it: only on a chain whose committed ledger has
    /// `staking.slashing`, elsewhere the pair would be held for nothing. The replica's other
    /// gate, `MAX_EVIDENCE_HELD`, bounds evidence held between two drains; this evidence is
    /// handed to [`Node::pool_equivocation`] the moment it is built, so at most one is ever
    /// held, and at most one is built per (view, proposer) — a third header from the same
    /// leader, or the second redelivered, builds none. Both signatures were verified by the
    /// pre-screen; the pool's admission checks them again with the ledger's rules.
    fn compact_equivocation(
        &mut self,
        key: (u64, randprotocol_core::Address),
        second: randprotocol_core::types::actions::SignedHeader,
    ) -> Option<Action> {
        let slashes = self.hs.committed_ledger().staking().is_some_and(|s| s.slashing.is_some());
        let first = self.first_compact.get_mut(&key)?;
        if !slashes || first.evidence_sent {
            return None;
        }
        first.evidence_sent = true;
        let (first, second) = randprotocol_core::types::actions::SignedHeader::ordered(first.signed.clone(), second);
        Some(Action::Equivocation { first, second })
    }

    /// A block rebuilt from a compact proposal goes through the full proposal precheck — the
    /// byte cap needs the bodies — and then to the replica exactly as a gossiped full proposal
    /// does (spec 2026-10-08 §5.2). Its delivery was reported on the compact pre-screen, so a
    /// refusal here is only logged; `Ignore` is handed on as the full path hands it on, the
    /// replica being the authority.
    ///
    /// Its bodies are remembered only once the precheck has *accepted* the block (audit v10,
    /// NODE-101) — the leader's signature verified over a header whose root the list carries —
    /// since the next leader's proposal often repeats them. A block the precheck ignores (stale,
    /// far ahead, a proposer in no known set) is handed on as the full path hands it on, but its
    /// list was never checked against a signed root, so nothing of it is cached: a remembered
    /// body is a rebuild source for later blocks, and only bodies a leader committed to are.
    async fn handle_rebuilt(&mut self, block: Block) -> Result<()> {
        use randprotocol_core::consensus::GossipPrecheck;
        let m = ConsensusMessage::Proposal(block);
        match self.hs.precheck_gossip(&m) {
            GossipPrecheck::Reject(why) => {
                tracing::warn!("rebuilt proposal refused: {why}");
                return Ok(());
            }
            GossipPrecheck::Ignore(why) => tracing::debug!("rebuilt proposal handed on unremembered: {why}"),
            GossipPrecheck::Accept => {
                if let ConsensusMessage::Proposal(b) = &m {
                    self.recent_txs.remember_block(b);
                }
            }
        }
        self.on_consensus(m).await
    }

    /// Drop every park whose block the replica now holds, however it came — a full proposal, a
    /// by-hash fetch of a parent, a batch (final review fold-in): there is nothing left to fetch
    /// for it.
    fn drop_held_parks(&mut self) {
        let held: Vec<u64> = self.parked.iter().filter(|(_, p)| self.holds_block(&p.compact.hash())).map(|(v, _)| *v).collect();
        self.parked.retain(|view, _| {
            let held = held.contains(view);
            if held {
                tracing::debug!(view, "parked proposal's block is held; the park is dropped");
            }
            !held
        });
    }

    /// The view of the park that sent `request_id`, if any park did.
    fn park_of_request(&self, request_id: libp2p::request_response::OutboundRequestId) -> Option<u64> {
        self.parked.iter().find(|(_, p)| p.inflight.iter().any(|f| f.id == request_id)).map(|(v, _)| *v)
    }

    /// Ask the next peer for the missing bodies of the park at `view` (spec 2026-10-08 §5.3), in
    /// batches of at most [`crate::network::TX_FETCH_BATCH`] hashes not already in flight: the
    /// leader's bound peer first (the forwarder when the leader is unbound), then
    /// [`Node::fetch_candidates`]'s order, and peers that answered `Busy` only after every other
    /// candidate and only when `retry_busy` (the status tick), so a busy peer is not asked again
    /// at round-trip speed. Attempts are distinct peers asked, a `Busy` answer not counted
    /// (final review I7), under the same [`MAX_FETCH_ATTEMPTS`] cap as a block fetch. With no
    /// peer left to ask, nothing in flight and no busy peer to come back to, the park is dropped
    /// and the view times out as it does on a parent nobody can supply.
    async fn request_parked_bodies(&mut self, view: u64, retry_busy: bool) {
        self.drop_held_parks();
        let Some(p) = self.parked.get(&view) else { return };
        let batches = p.next_batches();
        if batches.is_empty() {
            return;
        }
        if p.attempts() >= MAX_FETCH_ATTEMPTS {
            tracing::warn!("compact proposal view {view}: no peer supplied its bodies in {} attempts; dropped", p.attempts());
            self.parked.remove(&view);
            return;
        }
        // The leader's peer when its binding is known, else the forwarder: the one peer known to
        // have had the proposal (§5.3).
        let first = self.peer_bindings.get(&p.compact.header.proposer.address()).map_or(p.from, |b| b.peer);
        let skip: Vec<PeerId> = p.asked.iter().chain(&p.busy).copied().collect();
        let fresh = self.fetch_candidates(&skip, Some(first)).first().copied();
        let connected = |q: &PeerId| self.peers.get(q).is_some_and(|peer| peer.connected);
        let again = if retry_busy { p.busy.iter().find(|q| connected(q)).copied() } else { None };
        let Some(peer) = fresh.or(again) else {
            if p.inflight.is_empty() && !p.busy.iter().any(connected) {
                tracing::warn!("compact proposal view {view}: no peer left to ask for its bodies; dropped");
                self.parked.remove(&view);
            }
            return;
        };
        if let Some(p) = self.parked.get_mut(&view) {
            p.note_asked(peer);
        }
        for batch in batches {
            if let Some(id) = self.net.send_sync_request(peer, SyncRequest::Transactions(batch.clone())).await {
                if let Some(p) = self.parked.get_mut(&view) {
                    p.inflight.push(compact::InFlight { id, peer, hashes: batch, sent: Instant::now() });
                }
            }
        }
    }

    /// A peer's answer to one of a park's transaction fetches (spec 2026-10-08 §5.3). An
    /// answer to a request no park has in flight — no park, or a request already expired or
    /// answered — is ignored. Otherwise the request leaves `inflight` and its bodies are placed
    /// by [`compact::Parked::accept`], which keeps only bodies whose hash fills a missing
    /// position; what the peer did not send, or sent wrong, counts as not held. A complete park
    /// is handled as a rebuilt proposal — unless the replica already holds the block (it came
    /// another way, as a full proposal or a fetched parent), in which case the park is dropped.
    /// An incomplete park with nothing left in flight asks the next peer for the rest.
    async fn on_transactions_response(
        &mut self,
        peer: PeerId,
        request_id: libp2p::request_response::OutboundRequestId,
        txs: Vec<Transaction>,
    ) -> Result<()> {
        let Some(view) = self.park_of_request(request_id) else {
            tracing::debug!(%peer, "transactions for a request no park has in flight; ignored");
            return Ok(());
        };
        let p = self.parked.get_mut(&view).expect("found above");
        let i = p.inflight.iter().position(|f| f.id == request_id).expect("found above");
        let asked = p.inflight.remove(i).hashes;
        let returned = txs.len();
        // No honest answer holds more bodies than its request named: what is past that is not
        // hashed at all (final review fold-in).
        let mut txs = txs;
        txs.truncate(asked.len());
        let placed = p.accept(txs);
        self.compact_fetched += placed as u64;
        tracing::debug!(%peer, asked = asked.len(), returned, placed, view, "transactions for a parked proposal");
        if p.complete() {
            return self.complete_park(view).await;
        }
        if p.inflight.is_empty() {
            self.request_parked_bodies(view, false).await;
        }
        Ok(())
    }

    /// Take the complete park at `view` and hand its block on, unless the replica already holds
    /// it (it came another way), in which case the park is only dropped.
    async fn complete_park(&mut self, view: u64) -> Result<()> {
        let Some(block) = self.parked.remove(&view).and_then(compact::Parked::into_block) else { return Ok(()) };
        if self.holds_block(&block.hash()) {
            tracing::debug!("parked proposal view {view} completed for a block already held; dropped");
            return Ok(());
        }
        self.handle_rebuilt(block).await
    }

    /// One of a park's transaction fetches failed or was answered `Busy`: it leaves `inflight`
    /// and its hashes are asked of the next peer (spec 2026-10-08 §5.3). A failure keeps the
    /// peer counted as an attempt; a `Busy` answer does not (final review I7) — the peer goes to
    /// the back of the line ([`compact::Parked::note_busy`]). Anything else's request id is left
    /// alone.
    async fn retry_parked_request(&mut self, peer: PeerId, request_id: libp2p::request_response::OutboundRequestId, busy: bool) {
        let Some(view) = self.park_of_request(request_id) else { return };
        if let Some(p) = self.parked.get_mut(&view) {
            p.inflight.retain(|f| f.id != request_id);
            if busy {
                p.note_busy(peer);
            }
        }
        self.request_parked_bodies(view, false).await;
    }

    /// Drop every park's fetches older than the wire's timeout and ask again for whatever is not
    /// in flight (spec 2026-10-08 §5.3): a request libp2p neither answers nor reports would
    /// otherwise hold its hashes for good, as for a by-hash block fetch (audit v5). Driven from
    /// the status tick, so a park is never stranded longer than the timeout plus a tick.
    async fn expire_parked_requests(&mut self) {
        self.drop_held_parks();
        let (timeout, now) = (self.wire.sync_request_timeout, Instant::now());
        let views: Vec<u64> = self.parked.keys().copied().collect();
        for view in views {
            let Some(p) = self.parked.get_mut(&view) else { continue };
            let expired = p.expire(timeout, now);
            if expired > 0 {
                tracing::debug!(view, expired, "parked proposal's transaction fetches got no answer within the wire timeout; asking again");
            }
            self.request_parked_bodies(view, true).await;
        }
    }

    /// No peer can supply block `h`. If consensus is waiting on it as the high QC's block,
    /// let the replica fall back to the committed head so it can propose again. The lock is not
    /// released here (audit v4, CON-4): failed fetches are attempts, not evidence — that comes
    /// only from the signed `NotHeld` answers counted in `on_sync_response`.
    fn unobtainable(&mut self, h: Hash) -> Vec<Action> {
        self.hs.fallback_high_qc(&h)
    }

    /// A by-hash fetch came back empty or failed: try the next peer.
    async fn retry_fetch(&mut self, request_id: libp2p::request_response::OutboundRequestId) -> Result<()> {
        if let Some((h, _)) = self.fetch_inflight.remove(&request_id) {
            if !self.holds_block(&h) {
                let acts = self.fetch_block(h).await;
                self.handle_actions(acts).await?;
            }
        }
        Ok(())
    }

    fn best_peer_height(&self) -> u64 {
        chain_height_known(
            self.peers.values().filter_map(|p| p.status.as_ref()).map(|s| s.height).max(),
            self.highest_proposal_seen,
        )
    }

    async fn maybe_sync(&mut self) {
        self.sync_from(None).await
    }

    /// Ask the best peer ahead of us for the next batch of committed blocks.
    ///
    /// `skip` is a peer not to choose — the one whose request just failed, so a failure moves to
    /// another peer instead of re-picking the same one by the same `max_by_key`. On chain 8 the
    /// picker chose the same unreachable peer six times in two seconds.
    ///
    /// Only *connected* peers are candidates; see [`Peer`].
    async fn sync_from(&mut self, skip: Option<PeerId>) {
        if let Some((peer, id, started, _asked)) = self.sync_inflight {
            if started.elapsed() < self.wire.sync_request_timeout {
                return;
            }
            // Past the wire's own timeout, so the request is gone rather than merely slow.
            tracing::warn!(
                %peer, ?id, elapsed_ms = started.elapsed().as_millis() as u64,
                "sync request abandoned after the wire timeout; trying another peer"
            );
            self.sync_failures += 1;
            self.sync_inflight = None;
            // A peer that held our request for the whole timeout is a miss (CN-1): backed off,
            // which also keeps it out of the pick just below.
            on_sync_batch_failed(&mut self.peers, peer, Instant::now());
        }
        // Ask above what we *hold*, not above what we have committed (review C2). A batch whose
        // blocks the three-chain rule cannot commit — three blocks over the byte budget is enough,
        // about eighteen bundle proofs on chain 14 — leaves those blocks in the tree as pending.
        // Asking from the committed head again would fetch the same blocks forever: the node would
        // hot-loop and never rejoin, and a rolling update that restarts nodes a few hundred blocks
        // back would take the chain down one node at a time. The blocks above are the proof the
        // pending ones are waiting for, so that is what to ask for.
        let my_height = if std::mem::take(&mut self.sync_from_committed) {
            self.hs.committed_height()
        } else {
            self.hs.pending_tip_height().max(self.hs.committed_height())
        };
        let mut skipped: Vec<PeerId> = skip.into_iter().collect();
        // The starvation shape the sealed-sync stall showed under load: the chain is known to
        // be ahead (some peer's status says so) and nothing is outstanding, yet the obvious
        // candidate is unusable — no connected-and-fresh peer, or the send cannot go out. Both
        // are give-ups, never stalls: fall to the next candidate — a possibly-stale answer
        // costs one round trip, and it keeps the cycle alive where a silent stall costs the chain.
        for _ in 0..3 {
            let Some(peer) = pick_sync_peer(&self.peers, my_height, self.best_peer_height(), &skipped, Instant::now()) else {
                // No candidate at all — not merely a send failure — is the silent case: every
                // peer that could serve our next height has pruned past it (final-review fix
                // #2). Rate-limited to once a minute so a node stuck here does not spam its log
                // on every sync tick.
                if self.best_peer_height() > my_height + 1 {
                    let now = Instant::now();
                    if self.no_peer_warned_at.is_none_or(|at| now.duration_since(at) >= Duration::from_secs(60)) {
                        self.no_peer_warned_at = Some(now);
                        tracing::warn!(
                            height = my_height,
                            target = self.best_peer_height(),
                            peers = ?no_peer_summary(&self.peers),
                            "no peer holds height {}: every candidate has pruned it, or is backed off after a miss and asked again when that expires — a node behind every peer's retention must sync from the archive",
                            my_height + 1
                        );
                    }
                }
                return;
            };
            let req = SyncRequest::Blocks { from_height: my_height + 1, max: self.sync_batch };
            if let Some(id) = self.net.send_sync_request(peer, req).await {
                self.sync_inflight = Some((peer, id, Instant::now(), my_height));
                return;
            }
            tracing::warn!(%peer, "sync request could not be sent; trying another peer");
            self.sync_failures += 1;
            skipped.push(peer);
        }
        if self.best_peer_height() > my_height + 1 {
            tracing::warn!(
                height = my_height,
                target = self.best_peer_height(),
                peers = ?self.peers.iter().map(|(p, peer)| format!("{p} connected={} status={:?}", peer.connected, peer.status.as_ref().map(|s| s.height))).collect::<Vec<_>>(),
                floors = ?self.peers.values().filter_map(|p| p.status.as_ref().map(|s| s.floor)).collect::<Vec<_>>(),
                "sync wanted but no candidate can serve our next height (a peer that pruned it, or none connected) — a node behind every peer's retention must sync from the archive"
            );
        }
    }

    async fn on_sync_response(
        &mut self,
        peer: PeerId,
        request_id: libp2p::request_response::OutboundRequestId,
        response: SyncResponse,
    ) -> Result<()> {
        match response {
            SyncResponse::Block(Some(b)) => match self.fetch_inflight.get(&request_id).map(|(h, _)| *h) {
                // An answer to a by-hash fetch is the block asked for or nothing: any other is
                // dropped, and the next peer asked, as for `Block(None)` (off-loop apply fix
                // round 1).
                Some(h) if b.hash() != h => {
                    tracing::debug!("peer {peer} answered the fetch of {h:?} with another block, {:?}; dropped", b.hash());
                    self.retry_fetch(request_id).await?;
                }
                asked => {
                    if let Some(h) = asked {
                        self.fetch_inflight.remove(&request_id);
                        self.fetch_attempts.remove(&h);
                        self.fetch_deferred_since.remove(&h);
                    }
                    self.on_consensus(ConsensusMessage::Proposal(b)).await?;
                }
            },
            SyncResponse::Transactions(txs) => self.on_transactions_response(peer, request_id, txs).await?,
            SyncResponse::Block(None) => {
                tracing::debug!("peer {peer} does not have a requested block; trying another");
                self.retry_fetch(request_id).await?;
            }
            SyncResponse::NotHeld(n) => {
                // Signed evidence (audit v4, CON-4), counted only for the hash this request asked
                // for; the replica verifies the signer against its current set. Then on to the
                // next peer, as for `Block(None)`.
                match self.fetch_inflight.get(&request_id).map(|(h, _)| *h) {
                    Some(h) if n.hash == h => {
                        // Counted, reported by the replica once a quorum has said so, and never
                        // acted on (audit v6, CON-4): the lock is the operator's to release.
                        self.hs.record_not_held(&n);
                    }
                    _ => tracing::debug!("peer {peer} attested not-held for a hash this node did not ask it for; ignored"),
                }
                tracing::debug!("peer {peer} attests it does not hold a requested block; trying another");
                self.retry_fetch(request_id).await?;
            }
            SyncResponse::Busy => {
                // The peer's node-wide budget is spent (audit v6, SYNC-3): no miss, no back-off,
                // no batch halving — ask another peer now, and this one again after a pause.
                if self.sync_inflight.map(|s| s.1) == Some(request_id) {
                    self.sync_inflight = None;
                    on_sync_busy(&mut self.peers, peer, Instant::now());
                    tracing::debug!(%peer, "sync peer busy; asking another");
                    self.sync_from(Some(peer)).await;
                } else {
                    // A batch or a park's transaction fetch is answered busy; a by-hash fetch
                    // that somehow is moves on like a `Block(None)`.
                    self.retry_fetch(request_id).await?;
                    self.retry_parked_request(peer, request_id, true).await;
                }
            }
            SyncResponse::Blocks(blocks) => {
                let current = self.sync_inflight.map(|s| s.1) == Some(request_id);
                let elapsed = self.sync_inflight.map(|(_, _, at, _)| at.elapsed().as_millis() as u64);
                // The height this node actually asked from (review round 2, N1). Falling back to
                // the tree's current shape is only right when no request is outstanding: after the
                // committed-head fallback fired they differ, and judging by the tree ignored the
                // answer to the request we had just sent.
                let my_height = self
                    .sync_inflight
                    .map(|(_, _, _, asked)| asked)
                    .unwrap_or_else(|| self.hs.pending_tip_height().max(self.hs.committed_height()));
                let d = batch_decision(blocks.first().map(|b| b.block.height()), my_height, current);
                if d.clear_inflight {
                    self.sync_inflight = None;
                }
                if !d.apply {
                    tracing::info!(
                        %peer, ?request_id, current_request = current, ?elapsed,
                        first = ?blocks.first().map(|b| b.block.height()),
                        my_height, blocks = blocks.len(),
                        "ignoring a sync batch that does not start at our next height"
                    );
                    if d.miss {
                        // The peer we chose for its claimed height had nothing to give (SYNC-2):
                        // back it off, or the next tick re-picks it on the same claim, and ask the
                        // next candidate now.
                        if let Some(p) = self.peers.get_mut(&peer) {
                            back_off_sync_peer(p, Instant::now());
                            tracing::info!(%peer, backoff_s = p.sync_backoff.as_secs(), "sync peer backed off after an unusable answer");
                        }
                        self.sync_from(Some(peer)).await;
                    }
                    return Ok(());
                }
                if d.late {
                    self.sync_late_batches += 1;
                    tracing::info!(
                        %peer, ?request_id, late_batches = self.sync_late_batches, blocks = blocks.len(),
                        "applying a sync batch that arrived after its request was abandoned"
                    );
                }
                let n = blocks.len();
                if let Err(e) = self.apply_synced(blocks).await {
                    // The raw-form fallback (spec §7): pruned history without its covering
                    // aggregate is a request to try another peer, not a failure — serving
                    // pruned history is policy, not malice, so the peer wears no strike and is
                    // not dropped; the next batch is asked of someone else.
                    if e.downcast_ref::<RawFallback>().is_some() {
                        tracing::info!(%peer, "{e}; asking another peer for the raw form");
                        self.sync_from(Some(peer)).await;
                        return Ok(());
                    }
                    // Conflicting finality stops this node; it is not a bad peer (review M2).
                    if e.downcast_ref::<FatalSafety>().is_some() {
                        return Err(e);
                    }
                    // Blocks we asked for and could not use: a peer on a different chain, or a
                    // damaged batch. It cost us a round trip either way.
                    self.sync_failures += 1;
                    tracing::warn!(%peer, failures = self.sync_failures, "sync batch rejected: {e}");
                    // Its meters are remembered, not dropped with the entry (CN-2): a rejected
                    // batch must not buy its sender a fresh set.
                    disconnect_peer(&mut self.peers, &mut self.peer_memory, peer, false, Instant::now());
                    return Ok(());
                }
                // A batch got through, so the wire carries this size: ask for more next time, but
                // *double* rather than snapping straight back to full. Against a peer still on the
                // old build — whose block-only budget puts a 13.57 MiB response on the wire for a
                // 100-block request — snapping back would oscillate full/rejected/halved/full for
                // as long as we sync from it, paying a rejected multi-megabyte download every
                // other round trip. Doubling settles at the largest size that peer can actually
                // deliver.
                //
                // The server caps by bytes as well, so a batch can be shorter than we asked for
                // without meaning the chain has run out — follow up on any batch that moved us
                // while a peer is still ahead.
                self.sync_batch = (self.sync_batch * 2).min(SYNC_BATCH);
                if let Some(p) = self.peers.get_mut(&peer) {
                    clear_sync_backoff(p);
                }
                if n > 0 && self.best_peer_height() > self.hs.committed_height() {
                    self.maybe_sync().await;
                }
            }
        }
        Ok(())
    }

    /// Verify and persist committed blocks received from a peer, then rebuild
    /// the consensus replica on the new head.
    ///
    /// Sync crosses epoch boundaries like consensus does and by the same rule (spec §8): at the
    /// first block of an epoch the set is derived from the register as of its parent, checked
    /// against any set already known for that epoch, and recorded — because every QC here is
    /// verified against the set of *its own* block's epoch, and because a node that synced past
    /// a boundary without recording the set would have nothing to verify that epoch with after a
    /// restart. Every block verified here is a block this node holds, so nothing in this path
    /// relies on the replica's weaker "a QC for a block we do not have is counted in the current
    /// set" fallback.
    async fn apply_synced(&mut self, blocks: Vec<CommittedBlock>) -> Result<()> {
        if blocks.is_empty() {
            return Ok(());
        }
        // Audit v3, CON-1a: a QC says a block was *certified*, not that it was committed. Blocks
        // are certified and then abandoned at every view change, so accepting each block on its
        // own QC — which is all this path used to check — let any peer, validator or not, hand a
        // syncing node a certified fork to finalise. Status messages are unsigned, so claiming the
        // height that wins the sync costs nothing.
        //
        // The same three-chain rule the live path uses decides here (`committed_prefix`). The last
        // blocks of a batch carry no proof of their own commitment — the blocks that would prove
        // them are the ones the server has not committed yet — so they are handed to the live path
        // below as ordinary pending blocks instead, and commit when the chain's next blocks
        // arrive.
        // A batch that starts above our committed head extends blocks we hold but have not
        // committed — what `sync_from` asks for once the tree is ahead (review C2). Those parents
        // live in the replica's tree, not in storage, so the whole batch goes to the live path.
        if blocks[0].block.height() != self.hs.committed_height() + 1 {
            return self.offer_pending(blocks).await;
        }
        // The views that are the *evidence* must themselves be verified, or the evidence is the
        // attacker's (review C1): a peer serving one real certified block followed by two blocks
        // it invented at view+1 and view+2 would otherwise have the real one finalised, because
        // the invented pair sits in the tail this function never checks. So the whole batch is
        // verified below — every QC, leader, epoch set and execution — and the prefix is computed
        // over that verified run. A batch with a junk tail fails verification whole and commits
        // nothing.
        let prefix = randprotocol_core::consensus::commit_rule::committed_prefix(
            &blocks.iter().map(|cb| cb.block.view()).collect::<Vec<_>>(),
        );
        let mut ledger: Ledger = self.hs.committed_ledger().clone();
        let mut head_hash = self.hs.committed_hash();
        let mut head_height = self.hs.committed_height();
        let epoch_blocks = self.gs.epoch_blocks.max(1);
        let mut sets = self.hs.epoch_sets().clone();
        let mut recorded: Vec<(u64, ValidatorSet)> = Vec::new();
        let mut accepted = Vec::new();
        // The ledger and the epoch sets as they stood at the end of the committed prefix; the loop
        // below keeps verifying past it (see the prefix comment above).
        let mut committed_ledger: Option<Ledger> = None;
        let mut committed_recorded: Vec<(u64, ValidatorSet)> = Vec::new();
        let mut committed_sets: Option<randprotocol_core::consensus::EpochSets> = None;
        let profile = core_profile(&self.gs.fri_profile);
        // The sealed form's coverage map (spec §7): every cover every aggregate in this batch
        // names — checked before each pruned bundle's skip, and the batch is atomic if one
        // fails.
        let mut batch_covers: BTreeSet<Hash> = BTreeSet::new();
        for cb in &blocks {
            for tx in &cb.block.transactions {
                if let randprotocol_core::types::Action::Aggregate { covers, .. } = &tx.action {
                    batch_covers.extend(covers.iter().copied());
                }
            }
        }
        let mut recent: HashMap<Hash, randprotocol_core::types::CoveredBundle> = HashMap::new();
        for cb in blocks {
            let b = &cb.block;
            if b.height() != head_height + 1 || b.parent() != head_hash {
                anyhow::bail!("non-contiguous block {}", b.height());
            }
            if cb.qc.block_hash != b.hash() || cb.qc.view != b.view() {
                anyhow::bail!("qc does not certify block {}", b.height());
            }
            let epoch = b.height() / epoch_blocks;
            if b.height() % epoch_blocks == 0 && b.height() > 0 {
                // `ledger` is the state after this block's parent, which is the last block of
                // the previous epoch: exactly what the set is derived from.
                let mut derived = ledger.derive_next_set(epoch);
                if derived.is_empty() {
                    // The same carry-forward consensus does when every validator has unbonded
                    // below the minimum: an epoch with no leader is a halt nothing can end.
                    let Some(previous) = sets.get(epoch - 1) else {
                        anyhow::bail!("epoch {} derives an empty set and epoch {} is unknown", epoch, epoch - 1);
                    };
                    derived = previous.clone();
                }
                match sets.get(epoch) {
                    Some(known) if *known == derived => {}
                    Some(_) => anyhow::bail!("block {} starts epoch {epoch} with a set we do not derive", b.height()),
                    None => {
                        sets.insert(epoch, derived.clone());
                        recorded.push((epoch, derived));
                    }
                }
            }
            let Some(set) = sets.get(epoch) else {
                anyhow::bail!("no validator set for epoch {epoch} (block {})", b.height());
            };
            if !cb.qc.verify(&self.gs.signing_domain(), set) {
                anyhow::bail!("invalid qc for block {} in epoch {epoch}", b.height());
            }
            if b.proposer() != set.leader(b.view()) {
                anyhow::bail!("wrong leader for block {} in epoch {epoch}", b.height());
            }
            // The sealed form's acceptance (spec §7): a pruned bundle is accepted only if its
            // block is finalised — the QC above — and a covering aggregate names its raw hash,
            // applied already (a local mark) or carried later in this very batch (whose commit
            // is atomic: if the aggregate then fails any admission step, the whole batch —
            // this block's tentative skip included — is discarded, exactly as an invalid raw
            // block fails today). Anything else is the raw-form fallback: another peer may
            // hold the raw proofs, and serving pruned history is policy, not malice.
            check_sealed_coverage(&self.storage, &batch_covers, &cb)?;
            check_pruned_shapes(ledger.aggregation(), b.height(), &cb.pruned)?;
            // The covered-carrying sidecar for any aggregate in the block: the records the
            // batch has produced so far, then the store's (spec §3.2's data — the pruned form
            // reads exactly as the raw one).
            let mut sidecar = BTreeMap::new();
            for (index, tx) in b.transactions.iter().enumerate() {
                if let randprotocol_core::types::Action::Aggregate { covers, .. } = &tx.action {
                    let mut records = Vec::with_capacity(covers.len());
                    for cover in covers {
                        let record = match recent.get(cover) {
                            Some(r) => r.clone(),
                            None => self
                                .storage
                                .covered_record(cover, profile)?
                                .ok_or_else(|| anyhow::anyhow!("cover {cover} of block {} names no stored bundle", b.height()))?,
                        };
                        records.push(record);
                    }
                    sidecar.insert(index, records);
                }
            }
            let receipts = ledger.apply_block_for_sync(b, &sidecar, &cb.pruned, self.executor.as_ref())?;
            if receipts != cb.receipts {
                anyhow::bail!("receipts for block {} do not match our execution", b.height());
            }
            // The records this block makes available to later aggregates in the batch: raw
            // bundles by their proofs, marker-form ones by the side table.
            for tx in &b.transactions {
                match tx.bundle.as_ref().and_then(|bd| randprotocol_core::notes::pruned_proof_hash(&bd.proof)) {
                    Some(proof_hash) => {
                        let p = cb.pruned.iter().find(|p| p.proof_hash == proof_hash).expect("checked above");
                        // The ledger refused any other length above (`MalformedPrunedRecord`);
                        // a peer's list is still never unwrapped on trust.
                        let Some(pv) = p.public_values_array() else {
                            return Err(anyhow!("pruned record for tx {} carries {} public values", p.tx_hash, p.public_values.len()));
                        };
                        recent.insert(p.tx_hash, randprotocol_core::types::CoveredBundle { public_values: pv, shape: p.shape });
                    }
                    None => {
                        // A record it refuses (a modq table, a short public-value run) is left
                        // out: a later cover of it then reads the store, which refuses it too.
                        if let Some(record) = tx.bundle.as_ref().and_then(|bd| sync_raw_cover(&bd.proof, profile)) {
                            recent.insert(tx.hash(), record);
                        }
                    }
                }
            }
            head_hash = b.hash();
            head_height = b.height();
            // The notes this block made the ledger create, from our own execution rather than
            // from the peer's copy (which the wire does not carry).
            let deposits = ledger.take_deposits();
            let aggregates = ledger.take_paid_aggregates();
            // RPL-3: and its perp input words, ours too, which `commit` stores beside it.
            let perp_words = ledger.take_perp_block_words();
            accepted.push(CommittedBlock { receipts, deposits, aggregates, perp_words, ..cb });
            // The state that belongs with the committed prefix. Verification runs past it — the
            // blocks above are this prefix's own proof — but only what the three-chain rule
            // commits is written, so the ledger written beside it is the one that describes it.
            if accepted.len() == prefix {
                committed_ledger = Some(ledger.clone());
                committed_recorded = recorded.clone();
                // The epoch sets too (review round 2, N2). A set derived while verifying the
                // *tail* must not reach `resume`: the replica would then already hold it, so when
                // that epoch's first block later commits through the live path it emits no
                // `RecordEpochSet` and the set is never written to RocksDB. Silent until the next
                // restart, where `verify_chain` finds no stored set for that epoch, truncates to
                // before the boundary and resyncs.
                committed_sets = Some(sets.clone());
            }
        }
        // Everything verified. Now split: the prefix commits, the rest goes to the live path.
        let pending = accepted.split_off(prefix);
        if !pending.is_empty() {
            tracing::debug!(
                "sync batch: {} block(s) commit by the three-chain rule, {} verified and held for the live path",
                accepted.len(),
                pending.len()
            );
        }
        if accepted.is_empty() {
            // Nothing in this batch proves a commit. The blocks are verified, so hand them to the
            // replica: each enters the tree and commits through the live rule once a three-chain
            // forms over it.
            return self.offer_pending(pending).await;
        }
        let ledger = committed_ledger.expect("the prefix is non-empty, so its ledger was taken");
        let recorded = committed_recorded;
        let sets = committed_sets.expect("the prefix is non-empty, so its epoch sets were taken");
        self.storage.commit(&accepted, &ledger, &recorded, self.executor.as_ref())?;
        for cb in &accepted {
            tracing::info!("synced block {} ({} txs)", cb.block.height(), cb.block.transactions.len());
            let included: Vec<Hash> = cb.block.transactions.iter().map(|tx| tx.hash()).collect();
            self.mempool.remove(&included);
        }
        self.publish_heads(&accepted);
        let head = accepted.last().expect("non-empty");
        let mut ccfg = ConsensusConfig::new(self.gs.chain_id, self.gs.validators.clone(), self.gs.hash());
        ccfg.epoch_blocks = self.gs.epoch_blocks;
        ccfg.domain = self.gs.signing_domain();
        ccfg.base_timeout = self.cfg.base_timeout;
        ccfg.max_timeout = self.cfg.max_timeout;
        let signer = if self.hs.is_validator() { Some(self.cfg.keypair()?) } else { None };
        let safety = self.hs.safety_state();
        // The certified chain the replica being replaced holds (audit v5, CON-4): what extends
        // the new head is put back, the rest — at or under it, or off the synced branch — is
        // dropped by `resume`; the set on disk is then rewritten to what the new replica holds.
        let held = self.hs.certified_chain_blocks();
        self.hs = HotStuff::resume(
            ccfg,
            signer,
            head.block.clone(),
            head.qc.clone(),
            ledger,
            Some(safety),
            held,
            sets,
            self.executor.clone(),
        );
        self.storage.save_pending_blocks(&self.hs.certified_chain_blocks())?;
        // The covered source does not ride the resume: `HotStuff::resume` is a fresh replica,
        // and without this a synced node would refuse every aggregate-carrying block at the
        // sidecar forever (the capstone's AggregateNeedsCovered).
        if self.gs.ledger.aggregation().is_some() {
            self.hs.set_covered_source(Arc::new(StoreCovered {
                storage: self.storage.clone(),
                profile: core_profile(&self.gs.fri_profile),
            }));
        }
        // Nor does the beacon's reveal source: without it a validator that synced would never
        // propose again on a beacon chain.
        if let Some(seeds) = &self.beacon_seeds {
            self.hs.set_reveal_source(seeds.clone());
        }
        self.timeout = None;
        self.propose_at = None;
        let acts = self.hs.start();
        self.handle_actions(acts).await?;
        self.mempool.prune(self.hs.tip_ledger());
        // The tail the three-chain rule does not prove (audit v3, CON-1a).
        self.offer_pending(pending).await?;
        Ok(())
    }

    /// Blocks a sync batch carried that the commit rule does not commit yet: hand them to the
    /// replica exactly as if they had been gossiped. `on_proposal` re-verifies each one — leader,
    /// justify, execution — and commits it once a three-chain forms over it, so nothing here can
    /// finalise a branch on a peer's say-so. Errors are ordinary: a block whose parent we do not
    /// hold, or one from an abandoned branch, is not a failure of the sync.
    async fn offer_pending(&mut self, pending: Vec<CommittedBlock>) -> Result<()> {
        for cb in pending {
            let height = cb.block.height();
            match self.hs.on_proposal(cb.block, now_ms()) {
                Ok(acts) => self.handle_actions(acts).await?,
                Err(randprotocol_core::consensus::ConsensusError::UnknownParent(parent)) => {
                    // The blocks we hold above the committed head are not this block's ancestors:
                    // the branch in our tree is a dead end (its leader was replaced at a view
                    // change). Asking above that branch would fetch blocks we can never link, so
                    // the next request goes back to the committed head (review C2).
                    tracing::debug!(
                        "synced block {height} has unknown parent {parent:?}; fetching it and syncing from the committed head again"
                    );
                    self.sync_from_committed = true;
                    let acts = self.fetch_block(parent).await;
                    self.handle_actions(acts).await?;
                    break;
                }
                // A block at or below the committed head is one we already have: the rest of the
                // batch may still be new, so keep going (review round 3, R2). Any other refusal is
                // about this branch, and the blocks above it descend from the block just refused.
                Err(randprotocol_core::consensus::ConsensusError::Stale(_)) => continue,
                Err(e) => {
                    tracing::debug!("synced block {height} not taken by the replica: {e}");
                    break;
                }
            }
        }
        Ok(())
    }
}

/// Issue #217: whether the chain admits a mint to `to` in the block at `height` as far as its
/// KEM scheme goes (`PqPolicy::kem_allowed`; the chain's `pq_policy::PQ_KEM_ACTIVATIONS` row).
/// The faucet asks for the tip's next block. An address of no scheme passes here and is refused, as
/// before, when it is sealed.
pub fn faucet_kem_allowed(
    policy: &randprotocol_core::pq_policy::PqPolicy,
    to: &ShieldedAddress,
    height: u64,
) -> std::result::Result<(), String> {
    match to.kem_scheme() {
        Some(s) if !policy.kem_allowed(s, height) => Err(format!(
            "a {s} address is not admitted on this chain before the KEM activation height (pq_policy::PQ_KEM_ACTIVATIONS)"
        )),
        _ => Ok(()),
    }
}

/// The faucet mint's transaction: a note for `to` sealed in the chain's own envelope format
/// (`EnvelopeFormat::for_chain(envelope_bytes)`, spec 2026-09-26 §2.4), signed by `minter`.
///
/// Factored out of [`Node::mint`] as the pure half — no network, no mempool, no rate limiter —
/// so it is unit-testable against a bare ledger rather than the whole running node. No memo: a
/// faucet has no sender's intent to write one for. Public for the integration tests, which need a
/// transaction that verifies without a proof (`tests/dandelion.rs`).
#[allow(clippy::too_many_arguments)]
pub fn faucet_mint_tx(
    domain: &randprotocol_core::BindingDomain,
    chain_id: u64,
    envelope_bytes: Option<usize>,
    to: &ShieldedAddress,
    amount: u64,
    height: u64,
    minter: &Keypair,
    executor: &dyn ConfidentialExecutor,
) -> std::result::Result<Transaction, String> {
    let format =
        randprotocol_core::notes::EnvelopeFormat::for_chain(envelope_bytes.and_then(|n| u32::try_from(n).ok()));
    let note = Note::new(to.pk, [0; 8], amount, 0, height as u32);
    let throwaway = SpendKey::random().viewing_key();
    let envelope = randprotocol_zkvm::address::seal_note_as(format, &throwaway, to, &note, &TxKey::random(), "")?;
    // BIND-1: signed under the chain's binding domain — with the genesis hash under genesis
    // `binding_domain: 1` — which is what the ledger verifies the mint against.
    let tx = Transaction::mint_in(domain, chain_id, note.pk, note.time, note.r, envelope, amount, minter, executor);
    debug_assert_eq!(tx.commitments(), vec![note.commitment()], "the sealed note is the one admission derives");
    Ok(tx)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Issue #214: the startup warning says nothing while the level-3 height is unscheduled, and
    /// once it is set names every legacy key, before the height and past it.
    #[test]
    fn the_level3_startup_warning_names_legacy_keys_once_scheduled() {
        use randprotocol_core::pq_policy::{LegacyKeyReport, Level3Role, PqPolicy};
        let legacy = || vec![(Level3Role::Validator, "v1".to_string(), Keypair::from_seed([1; 32]).unwrap().public_key().clone())];
        assert!(pq_legacy_key_warnings(&LegacyKeyReport::new(&PqPolicy::unscheduled(), 9, &[], legacy())).is_empty());
        let scheduled = PqPolicy::with_activation(Some(0)).with_level3(Some(10));
        let before = pq_legacy_key_warnings(&LegacyKeyReport::new(&scheduled, 9, &[], legacy()));
        assert_eq!(before.len(), 2);
        assert!(before[0].contains("1 legacy key(s)") && before[0].contains("before the level-3 height 10"), "{before:?}");
        assert_eq!(before[1], "pq level 3: legacy Validator key v1 (dilithium2)");
        let past = pq_legacy_key_warnings(&LegacyKeyReport::new(&scheduled, 10, &[], legacy()));
        assert!(past[0].contains("past the level-3 height 10"));
        assert!(pq_legacy_key_warnings(&LegacyKeyReport::new(&scheduled, 10, &[], vec![])).is_empty(), "nothing left to rotate");
        // Issue #216: a custody-hybrid height adds its own lines for custody keys that are level 3
        // but not the hybrid; the legacy lines are unchanged.
        let hybrid = scheduled.with_hybrid(Some(20));
        let mut keys = legacy();
        let ml65 = Keypair::from_seed_with(randprotocol_core::crypto::SigScheme::MlDsa65, [2; 32]).unwrap();
        keys.push((Level3Role::Guardian, "guardian 0".to_string(), ml65.public_key().clone()));
        let w = pq_legacy_key_warnings(&LegacyKeyReport::new(&hybrid, 20, &[], keys));
        assert_eq!(w.len(), 4, "{w:?}");
        assert_eq!(w[1], "pq level 3: legacy Validator key v1 (dilithium2)");
        assert!(w[2].contains("1 guardian/pause/custody key(s) are not the hybrid") && w[2].contains("past the custody-hybrid height 20"), "{w:?}");
        assert_eq!(w[3], "pq custody hybrid: Guardian key guardian 0 (ml-dsa-65)");
    }

    /// Constraint set 9 (the MODQ chip) moved every verifier key and the proof encoding, so a
    /// set-9-or-later build verifies none of chain 18's, 19's or 20's proofs and must refuse their
    /// genesis before touching a datadir; constraint set 11 (Grain Poseidon2 constants) refuses
    /// chain 21 the same way (`this_build_refuses_chain_21`).
    #[test]
    fn this_build_refuses_chains_18_to_20() {
        assert_eq!(BUILD_CONSTRAINT_SET, 11);
        // Issue #166: the build's number is the vendored zkVM's (also a compile-time assertion
        // beside the constant, so a mismatch does not get as far as this test).
        assert_eq!(BUILD_CONSTRAINT_SET, randprotocol_zkvm::machine::CONSTRAINT_SET);
        for (chain, hash) in [
            (18, "a7cb020cc99a33c83fc38cfa0ec1db357f67fbf8b6dab13ab1d9812280b4da76"),
            (19, "a3defc937d561d4beb1df9a08c9cb87a3dc32dadbfc2d1814ab6f627b0a2228a"),
            (20, "6210cf071a390d7ac61d8cbea5dd9d139d1a493a862b54a45a498f36af2d5135"),
        ] {
            let row = CHAINS_THIS_BUILD_CANNOT_RUN.iter().find(|(c, _, _)| *c == chain).unwrap_or_else(|| panic!("chain {chain} not listed"));
            assert_eq!(row.1, hash, "chain {chain}");
            assert!(row.2.contains("constraint set 8") && row.2.contains("v0.7"), "chain {chain}: {}", row.2);
        }
    }
    /// Constraint set 11 (Grain Poseidon2 constants): chain 21 (set 9) is listed, and its genesis
    /// file — whose note commitments are set 9's Poseidon2 — is refused by chain id before any
    /// datadir is touched, since under set 11 it does not even build.
    #[test]
    fn this_build_refuses_chain_21() {
        let row = CHAINS_THIS_BUILD_CANNOT_RUN.iter().find(|(c, _, _)| *c == 21).expect("chain 21 listed");
        assert_eq!(row.1, "ca76c2766ed6090ac6ba5dad86b724dd5d2b80c0edfaed287cd8b129e663ca9a");
        assert!(row.2.contains("constraint set 9") && row.2.contains("v0.8.6"), "{}", row.2);
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/genesis-chain21.json");
        let file = randprotocol_core::genesis::Genesis::from_json(&std::fs::read_to_string(path).unwrap()).unwrap();
        let executor = executor_for_profile(&file.fri_profile).unwrap();
        let Err(e) = crate::constraint_set::build_genesis(&file, executor.as_ref()) else {
            panic!("chain 21's file built under constraint set 11")
        };
        let e = e.to_string();
        assert!(e.contains("chain 21") && e.contains("constraint set 9") && e.contains("does not even build"), "{e}");
    }
    use crate::storage::fixtures::{alloc_note, bundle_fee, bundle_tx, genesis_of, key, make_block_voted};
    use randprotocol_core::confidential::StubExecutor;
    use randprotocol_core::consensus::{EpochSets, HotStuff};
    use randprotocol_core::gas;
    use randprotocol_core::genesis::GenesisState;
    use randprotocol_core::{Block, BlockHeader, QuorumCertificate, Vote};
    use crate::storage::VerifiedHead;
    use randprotocol_core::confidential::ConfidentialError;
    use randprotocol_core::ledger::aggregation::{TreeConfig, TreeDigests};
    use randprotocol_core::notes::BundleDigestInput;
    use randprotocol_core::program::{CallOutcome, ProgramRecord};
    use randprotocol_core::types::TX_BINDING_WORDS;

    /// A one-validator chain with two-block epochs, committed past its first boundary: blocks 1
    /// (epoch 0) and 2 (the first block of epoch 1, whose set is recorded with it).
    fn chain_past_a_boundary() -> (tempfile::TempDir, Storage, GenesisState, Ledger) {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let gs = genesis_of(7, &[&key(1)], vec![alloc_note(20, 5 * randprotocol_core::UNITS_PER_RAND)], 2);
        storage.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();

        ledger.set_height(1);
        let tx = bundle_tx(&ledger, [[1; 8], [2; 8]], [[3; 8], [4; 8]], bundle_fee());
        let b1 = make_block_voted(&gs.block, &mut ledger, vec![tx], &key(1), &[&key(1)]);
        storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();

        let epoch1 = ledger.derive_next_set(1);
        ledger.set_height(2);
        let tx = bundle_tx(&ledger, [[5; 8], [6; 8]], [[7; 8], [8; 8]], bundle_fee());
        let b2 = make_block_voted(&b1, &mut ledger, vec![tx], &key(1), &[&key(1)]);
        storage.commit(std::slice::from_ref(&b2), &ledger, &[(1, epoch1)], &StubExecutor).unwrap();
        (dir, storage, gs, ledger)
    }

    const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn startup(storage: &Storage, gs: &GenesisState, mode: VerifyMode) -> StartupCheck {
        startup_check(storage, gs, mode, &StubExecutor).unwrap()
    }

    #[test]
    fn a_restart_of_the_same_build_skips_the_walk_and_loads_once() {
        let (_d, storage, gs, _) = chain_past_a_boundary();
        storage.set_checkpoint_build_for_testing(Some(SHA_A));
        let first = startup(&storage, &gs, VerifyMode::Quick);
        assert_eq!(first.verify, StartupVerify::Walked(WalkReason::NoCheckpoint));
        let head = storage.head().unwrap().height;
        let loads = storage.ledger_loads();
        let again = startup(&storage, &gs, VerifyMode::Quick);
        assert_eq!(again.verify, StartupVerify::Skipped { height: head });
        // CON-102: the skip loads the snapshot once, to hash it against the tip's state root,
        // and hands the load on.
        assert!(again.stored.is_some(), "the skip hands the snapshot it checked over");
        assert_eq!(storage.ledger_loads(), loads + 1, "the skip loads the snapshot once");
        let executor: Arc<dyn ConfidentialExecutor> = Arc::new(StubExecutor);
        let hs = resume_consensus_from(&storage, &gs, Some(key(1)), Duration::from_secs(1), Duration::from_secs(8), executor, again.stored).unwrap();
        assert_eq!(storage.ledger_loads(), loads + 1, "one load for the whole startup");
        assert_eq!(hs.committed_ledger().state_root(), storage.head_block().unwrap().header.state_root);
    }

    #[test]
    fn a_walking_startup_loads_the_ledger_once_and_hands_it_over() {
        let (_d, storage, gs, _) = chain_past_a_boundary();
        let loads = storage.ledger_loads();
        let check = startup(&storage, &gs, VerifyMode::Quick);
        assert!(matches!(check.verify, StartupVerify::Walked(_)));
        let executor: Arc<dyn ConfidentialExecutor> = Arc::new(StubExecutor);
        let handed = reload_ledger_from(&storage, &gs, executor.as_ref(), check.stored).unwrap();
        assert_eq!(storage.ledger_loads(), loads + 1, "the walk's load is reused");
        let fresh = reload_ledger(&storage, &gs, executor.as_ref()).unwrap();
        assert!(handed == fresh, "the handed-over ledger is the one a fresh reload builds");
        assert_eq!(handed.state_root(), fresh.state_root());
    }

    #[test]
    fn another_build_walks_and_takes_the_checkpoint_over() {
        let (_d, storage, gs, _) = chain_past_a_boundary();
        storage.set_checkpoint_build_for_testing(Some(SHA_A));
        startup(&storage, &gs, VerifyMode::Quick);
        storage.set_checkpoint_build_for_testing(Some(SHA_B));
        let c = startup(&storage, &gs, VerifyMode::Quick);
        assert_eq!(c.verify, StartupVerify::Walked(WalkReason::OtherBuild(SHA_A.into())));
        assert_eq!(storage.verified_head().unwrap().unwrap().build_sha, SHA_B);
        assert!(matches!(startup(&storage, &gs, VerifyMode::Quick).verify, StartupVerify::Skipped { .. }));
    }

    #[test]
    fn an_untrusted_build_always_walks_and_writes_nothing() {
        let (_d, storage, gs, _) = chain_past_a_boundary();
        for _ in 0..2 {
            assert_eq!(startup(&storage, &gs, VerifyMode::Quick).verify, StartupVerify::Walked(WalkReason::UntrustedBuild));
        }
        assert_eq!(storage.verified_head().unwrap(), None);
    }

    #[test]
    fn a_checkpoint_below_the_head_walks() {
        let (_d, storage, gs, _) = chain_past_a_boundary();
        storage.set_checkpoint_build_for_testing(Some(SHA_A));
        startup(&storage, &gs, VerifyMode::Quick);
        let head = storage.head_block().unwrap();
        // A row for a lower height, as a crash-free but non-carrying commit would leave.
        let stale = VerifiedHead { height: head.height() - 1, block_hash: head.parent(), state_root: head.header.state_root, build_sha: SHA_A.into() };
        storage.put_verified_head_for_testing(&stale).unwrap();
        let c = startup(&storage, &gs, VerifyMode::Quick);
        assert_eq!(c.verify, StartupVerify::Walked(WalkReason::HeadMoved { checkpoint: head.height() - 1, head: head.height() }));
        let row = storage.verified_head().unwrap().expect("the walk rewrote the checkpoint");
        assert_eq!((row.height, row.block_hash, row.build_sha.as_str()), (head.height(), head.hash(), SHA_A));
    }

    #[test]
    fn a_walk_without_a_marker_write_walks_again() {
        let (_d, storage, gs, _) = chain_past_a_boundary();
        storage.set_checkpoint_build_for_testing(Some(SHA_A));
        startup(&storage, &gs, VerifyMode::Quick);
        storage.delete_meta_for_testing("verified_head").unwrap(); // the crash between walk and write
        assert_eq!(startup(&storage, &gs, VerifyMode::Quick).verify, StartupVerify::Walked(WalkReason::NoCheckpoint));
        let head = storage.head().unwrap();
        let row = storage.verified_head().unwrap().expect("the walk rewrote the checkpoint");
        assert_eq!((row.height, row.block_hash, row.build_sha.as_str()), (head.height, head.hash, SHA_A));
    }

    #[test]
    fn replay_ignores_a_valid_checkpoint() {
        let (_d, storage, gs, _) = chain_past_a_boundary();
        storage.set_checkpoint_build_for_testing(Some(SHA_A));
        startup(&storage, &gs, VerifyMode::Quick);
        for mode in [VerifyMode::Replay, VerifyMode::Full] {
            assert_eq!(startup(&storage, &gs, mode).verify, StartupVerify::Walked(WalkReason::Forced(mode)));
        }
    }

    #[test]
    fn off_leaves_the_marker_alone() {
        let (_d, storage, gs, _) = chain_past_a_boundary();
        storage.set_checkpoint_build_for_testing(Some(SHA_A));
        startup(&storage, &gs, VerifyMode::Quick);
        let before = storage.verified_head().unwrap();
        assert_eq!(startup(&storage, &gs, VerifyMode::Off).verify, StartupVerify::Off);
        assert_eq!(storage.verified_head().unwrap(), before);
    }

    #[test]
    fn a_garbled_head_block_under_a_valid_checkpoint_walks_and_repairs() {
        let (_d, storage, gs, _) = chain_past_a_boundary();
        storage.set_checkpoint_build_for_testing(Some(SHA_A));
        startup(&storage, &gs, VerifyMode::Quick);
        let old = storage.head().unwrap().height;
        storage.overwrite_block_bytes_for_testing(old, b"garbage").unwrap();
        let c = startup_check(&storage, &gs, VerifyMode::Quick, &StubExecutor).expect("the walk repairs, startup goes on");
        assert!(matches!(c.verify, StartupVerify::Walked(WalkReason::HeadUnreadable(_))), "{:?}", c.verify);
        assert!(c.resume < old, "the damaged head was truncated");
        let head = storage.head().unwrap();
        assert_eq!(head.height, c.resume);
        let row = storage.verified_head().unwrap().expect("the repaired head is marked");
        assert_eq!((row.height, row.block_hash, row.build_sha.as_str()), (head.height, head.hash, SHA_A));
    }

    #[test]
    fn a_repaired_walk_marks_the_truncated_head() {
        let (_d, storage, gs, _) = chain_past_a_boundary();
        storage.set_checkpoint_build_for_testing(Some(SHA_A));
        startup(&storage, &gs, VerifyMode::Quick);
        assert!(storage.verified_head().unwrap().is_some());
        storage.overwrite_block_bytes_for_testing(1, b"garbage").unwrap();
        let c = startup_check(&storage, &gs, VerifyMode::Replay, &StubExecutor).expect("an archive repairs");
        assert_eq!(c.verify, StartupVerify::Walked(WalkReason::Forced(VerifyMode::Replay)));
        let head = storage.head().unwrap();
        assert_eq!(head.height, c.resume);
        assert!(head.height < 1, "truncated below the damaged block");
        let row = storage.verified_head().unwrap().expect("the truncated head is marked");
        assert_eq!((row.height, row.block_hash, row.build_sha.as_str()), (head.height, head.hash, SHA_A));
    }

    #[test]
    fn a_failed_walk_writes_no_checkpoint() {
        let (_dir, st, gs, _blocks) = crate::storage::fixtures::timed_chain(12);
        st.prune_history(u64::MAX, 10, crate::storage::PRUNE_PASS_MAX).unwrap();
        st.db_for_test().delete_cf(st.cf_for_test("blocks"), crate::storage::height_key_for_test(10)).unwrap();
        st.set_checkpoint_build_for_testing(Some(SHA_A));
        assert_eq!(st.verified_head().unwrap(), None);
        assert!(startup_check(&st, &gs, VerifyMode::Quick, &StubExecutor).is_err(), "a pruned store cannot repair");
        assert_eq!(st.verified_head().unwrap(), None, "a failed walk writes nothing");
    }

    /// Audit v10, CON-102: the checkpoint row's `state_root` is the header's, copied; it vouches
    /// for nothing about the snapshot blob. A same-build start whose row matches the head still
    /// hashes the loaded snapshot against the tip's root and refuses to start on a mismatch, at
    /// the checkpoint itself (OPS-5's comparison, before: only at `resume_consensus_from`). The
    /// row is left: the walk is not what repairs a snapshot, and the message says what is.
    #[test]
    fn a_valid_checkpoint_does_not_start_on_an_altered_snapshot() {
        let (_d, storage, gs, _) = chain_past_a_boundary();
        storage.set_checkpoint_build_for_testing(Some(SHA_A));
        startup(&storage, &gs, VerifyMode::Quick);
        assert!(matches!(startup(&storage, &gs, VerifyMode::Quick).verify, StartupVerify::Skipped { .. }), "the control: an honest snapshot skips");
        storage.plant_nullifier_for_testing(&[0xdead_beef; 8]).unwrap();
        let row = storage.verified_head().unwrap().expect("the row stands");
        assert_eq!(row.state_root, storage.head_block().unwrap().header.state_root, "the row is the header's root, copied");
        let e = startup_check(&storage, &gs, VerifyMode::Quick, &StubExecutor).err().expect("the altered snapshot refuses to start");
        let chain: Vec<String> = e.chain().map(|c| c.to_string()).collect();
        assert!(chain[0].contains("startup checkpoint") && chain[0].contains("snapshot"), "{chain:?}");
        assert!(chain.iter().any(|c| c.contains("ledger snapshot") && c.contains("state root")), "{chain:?}");
        assert_eq!(storage.verified_head().unwrap(), Some(row), "the row is not what is wrong; it stays");
    }

    /// The randomness beacon is genesis-gated, and chain 21 has no `beacon` section: its genesis
    /// hash, its genesis header's bytes, its genesis state root, the state root after each of
    /// three empty blocks closed on it (two seconds apart, proposed by the file's first
    /// validator), and block 1's header bytes and hash are what they were on the commit before the
    /// beacon existed (`9d9e8473`), where these values were taken. A change here is a consensus
    /// change for chain 21.
    #[test]
    #[ignore = "chain 21 is constraint set 9: its genesis file does not build under this set-11 build \
                (this_build_refuses_chain_21); the v0.8.6 line runs this pin"]
    fn chain_21_is_byte_for_byte_what_it_was_before_the_beacon() {
        use randprotocol_core::types::{Block, BlockHeader, QuorumCertificate};
        const PINS: [&str; 8] = [
            "ca76c2766ed6090ac6ba5dad86b724dd5d2b80c0edfaed287cd8b129e663ca9a",
            "333167abef3a544ed3de9a691ebd4935b1df6b86c7b34ddc1e7f245196b8dcaa",
            "14923881fad5e24f137a97b41e2a289eac3c801b0d1523786521a64f8b26ef36",
            "f31b751a1ee75b9457a6172f0e626558b90bbc313d0a3e49796d7b5b70b5ffde",
            "ea2c7e63f090c584c6a6840d6877a8c404bb30426009e18e210ce0be6a221e89",
            "da825617704cdb223b70bfbf12e79697c87597e3f2696d39d7305a0a50c3d65a",
            "0e5f9ea65088814d98e82fdfdf3a81ceb22dc912707bde2b776f9fb3cc4b6088",
            "689e75b53d55c1e97402126453c16d259b341f6ef50d35b9c63c4fab13738ba3",
        ];
        let digest = |bytes: &[u8]| hex::encode(blake3::hash(bytes).as_bytes());
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/genesis-chain21.json");
        let file = randprotocol_core::genesis::Genesis::from_json(&std::fs::read_to_string(path).unwrap()).unwrap();
        let executor = executor_for_profile(&file.fri_profile).unwrap();
        let gs = file.build(executor.as_ref()).unwrap();
        let proposer = file.validators[0].public_key.clone();
        let mut got = vec![gs.hash().to_hex(), digest(&bincode::serialize(&gs.block.header).unwrap()), gs.ledger.state_root().to_hex()];
        // No beacon on chain 21: no state, and an empty block is a block.
        assert!(file.beacon.is_none() && gs.ledger.beacon().is_none());
        let mut ledger = gs.ledger.clone();
        let mut roots = Vec::new();
        for h in 1..=3u64 {
            ledger.set_height(h);
            ledger.set_timestamp_ms(file.timestamp_ms + 2_000 * h);
            assert!(ledger.apply_transactions(&[], &proposer.address(), executor.as_ref()).unwrap().is_empty());
            ledger.close_block(h, &proposer.address(), 0, 0, executor.as_ref());
            roots.push(ledger.state_root());
            got.push(ledger.state_root().to_hex());
        }
        let header = BlockHeader {
            height: 1,
            view: 1,
            parent: gs.hash(),
            proposer,
            timestamp_ms: file.timestamp_ms + 2_000,
            tx_root: Block::tx_root(&[]),
            state_root: roots[0],
            justify: QuorumCertificate { view: 0, block_hash: gs.hash(), votes: Vec::new() },
        };
        got.push(digest(&bincode::serialize(&header).unwrap()));
        got.push(header.hash().to_hex());
        assert_eq!(got, PINS.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    }

    /// Audit v10, CON-102 regression on chain 21's own genesis (`deploy/genesis-chain21.json`:
    /// staking with `admission_by_vote`, gas, fees, perps, multisig — genesis parameters that are
    /// in the state root and that the raw `load_ledger` does not carry): the first start walks
    /// and writes the checkpoint, the second skips and starts (the snapshot comparison is on the
    /// reloaded ledger, not the raw load), and a tampered snapshot is still refused.
    #[test]
    #[ignore = "chain 21 is constraint set 9: its genesis file does not build under this set-11 build \
                (this_build_refuses_chain_21); the v0.8.6 line runs this pin"]
    fn chain_21_restarts_from_its_checkpoint_and_refuses_a_tampered_snapshot() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/genesis-chain21.json");
        let file = randprotocol_core::genesis::Genesis::from_json(&std::fs::read_to_string(path).unwrap()).unwrap();
        let executor = executor_for_profile(&file.fri_profile).unwrap();
        let gs = file.build(executor.as_ref()).unwrap();
        assert_eq!(gs.hash().to_hex(), "ca76c2766ed6090ac6ba5dad86b724dd5d2b80c0edfaed287cd8b129e663ca9a");
        // Issue #168: chain 21 has no reference-block window — no ring, and no `InvokeAt`.
        assert_eq!(gs.ledger.reference_block_window(), 0);
        assert!(gs.ledger.block_facts().is_empty());
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        storage.init_genesis(&gs).unwrap();
        assert_ne!(
            storage.load_ledger(executor.as_ref()).unwrap().state_root(),
            gs.block.header.state_root,
            "the raw load is not the head's state on chain 21: what the skip must not compare"
        );
        storage.set_checkpoint_build_for_testing(Some(SHA_A));
        let first = startup_check(&storage, &gs, VerifyMode::Quick, executor.as_ref()).unwrap();
        assert_eq!(first.verify, StartupVerify::Walked(WalkReason::NoCheckpoint));
        for restart in 0..2 {
            let again = startup_check(&storage, &gs, VerifyMode::Quick, executor.as_ref()).unwrap();
            assert_eq!(again.verify, StartupVerify::Skipped { height: 0 }, "restart {restart} starts from the checkpoint");
            assert_eq!(again.stored.as_ref().unwrap().state_root(), gs.block.header.state_root);
        }
        storage.plant_nullifier_for_testing(&[0xdead_beef; 8]).unwrap();
        let e = startup_check(&storage, &gs, VerifyMode::Quick, executor.as_ref()).err().expect("a tampered snapshot is refused");
        assert!(e.chain().any(|c| c.to_string().contains("ledger snapshot")), "{e:#}");
    }

    /// Issue #166: on a datadir nothing binds to this build's constraint set — a database, no
    /// marker, an unlisted genesis — a walk that finds a problem is an error and the store keeps
    /// every block: a block that does not verify there may be an intact block of another
    /// constraint set. The same store under `Truncation::Allowed` is repaired as before.
    #[test]
    fn an_unbound_datadir_is_not_truncated_by_the_walk_or_the_repair() {
        let (d, storage, gs, _) = chain_past_a_boundary();
        let head = storage.head().unwrap();
        assert_eq!(head.height, 2);
        storage.overwrite_block_bytes_for_testing(1, b"garbage").unwrap();
        let unbound = Truncation::for_binding(crate::constraint_set::bind(d.path(), &gs).unwrap(), d.path());
        assert_eq!(unbound, Truncation::Refused { datadir: d.path().to_path_buf() }, "a database, no marker, an unlisted genesis");
        // `run`'s walk, and `verify --repair`'s (which ignores the checkpoint).
        for mode in [VerifyMode::Quick, repair_mode(VerifyMode::Quick), VerifyMode::Full] {
            let e = match startup_check_bound(&storage, &gs, mode, &StubExecutor, &unbound) {
                Ok(c) => panic!("{mode:?} truncated to {}", c.resume),
                Err(e) => e.to_string(),
            };
            assert!(e.contains("Not truncating") && e.contains(&format!("constraint set {BUILD_CONSTRAINT_SET}")), "{mode:?}: {e}");
            assert!(e.contains(&d.path().join(crate::constraint_set::MARKER_FILE).display().to_string()), "names the marker: {e}");
            assert_eq!(storage.head().unwrap(), head, "{mode:?} kept the head");
            assert!(storage.block_by_height(2).unwrap().is_some(), "{mode:?} kept block 2");
            assert!(storage.verified_head().unwrap().is_none(), "a failed walk leaves no checkpoint");
        }
        assert!(check_and_repair_chain_bound(&storage, &gs, VerifyMode::Replay, &StubExecutor, &unbound).is_err());
        // The operator records the set (the message says how): the same damage is now damage.
        crate::constraint_set::write_marker(d.path()).unwrap();
        let bound = Truncation::for_binding(crate::constraint_set::bind(d.path(), &gs).unwrap(), d.path());
        assert_eq!(bound, Truncation::Allowed);
        let resume = check_and_repair_chain_bound(&storage, &gs, VerifyMode::Replay, &StubExecutor, &bound).unwrap();
        assert!(resume < 1, "truncated below the damaged block");
        assert_eq!(storage.head().unwrap().height, resume);
    }

    #[test]
    fn repair_mode_ignores_the_checkpoint() {
        assert_eq!(repair_mode(VerifyMode::Quick), VerifyMode::Replay);
        for mode in [VerifyMode::Off, VerifyMode::Replay, VerifyMode::Full] {
            assert_eq!(repair_mode(mode), mode);
        }
    }

    /// `rand-node verify --repair --mode quick` on a store whose same-build checkpoint matches
    /// the head: the repair must walk and truncate, not skip (final review #1).
    #[test]
    fn verify_repair_in_quick_mode_truncates_under_a_valid_checkpoint() {
        let (_d, storage, gs, _) = chain_past_a_boundary();
        storage.set_checkpoint_build_for_testing(Some(SHA_A));
        startup(&storage, &gs, VerifyMode::Quick);
        assert!(storage.verified_head().unwrap().is_some());
        storage.overwrite_block_bytes_for_testing(1, b"garbage").unwrap();
        let resume = check_and_repair_chain(&storage, &gs, repair_mode(VerifyMode::Quick), &StubExecutor).unwrap();
        assert_eq!(resume, 0, "truncated below the damaged block");
        assert_eq!(storage.head().unwrap().height, 0);
    }

    #[test]
    fn check_and_repair_in_replay_truncates_under_a_valid_checkpoint() {
        let (_d, storage, gs, _) = chain_past_a_boundary();
        storage.set_checkpoint_build_for_testing(Some(SHA_A));
        startup(&storage, &gs, VerifyMode::Quick);
        storage.overwrite_block_bytes_for_testing(1, b"garbage").unwrap();
        assert_eq!(check_and_repair_chain(&storage, &gs, VerifyMode::Replay, &StubExecutor).unwrap(), 0);
        assert_eq!(storage.head().unwrap().height, 0);
    }

    /// A pruned node's failed walk is fatal; the checkpoint it had must not survive it, or the
    /// next `quick` start would skip straight past the damage (final review #2).
    #[test]
    fn a_failed_walk_clears_an_existing_checkpoint() {
        let (_dir, st, gs, _blocks) = crate::storage::fixtures::timed_chain(12);
        st.prune_history(u64::MAX, 10, crate::storage::PRUNE_PASS_MAX).unwrap();
        st.set_checkpoint_build_for_testing(Some(SHA_A));
        startup(&st, &gs, VerifyMode::Quick);
        assert!(st.verified_head().unwrap().is_some(), "the clean walk marked the head");
        st.db_for_test().delete_cf(st.cf_for_test("blocks"), crate::storage::height_key_for_test(10)).unwrap();
        assert!(startup_check(&st, &gs, VerifyMode::Replay, &StubExecutor).is_err(), "a pruned store cannot repair");
        assert_eq!(st.verified_head().unwrap(), None, "the failed walk cleared the checkpoint");
        assert!(
            startup_check(&st, &gs, VerifyMode::Quick, &StubExecutor).is_err(),
            "the next quick start walks again and fails again"
        );
    }

    /// `rand-node verify` (without `--repair`) that finds a problem clears the checkpoint, and
    /// leaves the store otherwise untouched (final review #2).
    #[test]
    fn a_verify_that_finds_a_problem_clears_the_checkpoint() {
        let (_d, storage, gs, _) = chain_past_a_boundary();
        storage.set_checkpoint_build_for_testing(Some(SHA_A));
        startup(&storage, &gs, VerifyMode::Quick);
        let clean = verify_store(&storage, &gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert!(clean.problem.is_none());
        assert!(storage.verified_head().unwrap().is_some(), "a clean verify leaves the row");
        let head = storage.head().unwrap().height;
        storage.overwrite_block_bytes_for_testing(1, b"garbage").unwrap();
        let check = verify_store(&storage, &gs, VerifyMode::Quick, &StubExecutor).unwrap();
        assert!(check.problem.is_some());
        assert_eq!(storage.verified_head().unwrap(), None, "CORRUPT clears the checkpoint");
        assert_eq!(storage.head().unwrap().height, head, "no repair without --repair");
        assert!(matches!(startup(&storage, &gs, VerifyMode::Quick).verify, StartupVerify::Walked(WalkReason::NoCheckpoint)));
    }

    /// A tip whose body was altered but still decodes keeps its header, so its hash matches the
    /// checkpoint; the skip must still notice (final review #5).
    #[test]
    fn an_altered_tip_body_under_a_valid_checkpoint_walks_and_repairs() {
        let (_d, storage, gs, _) = chain_past_a_boundary();
        storage.set_checkpoint_build_for_testing(Some(SHA_A));
        startup(&storage, &gs, VerifyMode::Quick);
        let tip = storage.head_block().unwrap();
        assert!(!tip.transactions.is_empty());
        let mut altered = tip.clone();
        altered.transactions.clear();
        storage.overwrite_block_bytes_for_testing(tip.height(), &altered.encode()).unwrap();
        let head = storage.head().unwrap();
        assert_eq!((head.height, head.hash), (tip.height(), tip.hash()), "the head still reads and matches the row");
        let c = startup_check(&storage, &gs, VerifyMode::Quick, &StubExecutor).expect("the walk repairs, startup goes on");
        match &c.verify {
            StartupVerify::Walked(WalkReason::HeadUnreadable(why)) => assert!(why.contains("tx root"), "{why}"),
            other => panic!("expected a walk, got {other:?}"),
        }
        assert!(c.resume < tip.height(), "the altered tip was truncated");
        let row = storage.verified_head().unwrap().expect("the repaired head is marked");
        assert_eq!(row.height, c.resume);
    }

    #[test]
    fn a_tip_with_a_forged_signature_under_a_valid_checkpoint_walks_and_repairs() {
        let (_d, storage, gs, _) = chain_past_a_boundary();
        storage.set_checkpoint_build_for_testing(Some(SHA_A));
        startup(&storage, &gs, VerifyMode::Quick);
        let tip = storage.head_block().unwrap();
        let forged = Block::sign(&gs.signing_domain(), tip.header.clone(), tip.transactions.clone(), &key(2));
        assert_eq!(forged.hash(), tip.hash());
        storage.overwrite_block_bytes_for_testing(tip.height(), &forged.encode()).unwrap();
        let c = startup_check(&storage, &gs, VerifyMode::Quick, &StubExecutor).expect("the walk repairs, startup goes on");
        match &c.verify {
            StartupVerify::Walked(WalkReason::HeadUnreadable(why)) => assert!(why.contains("signature"), "{why}"),
            other => panic!("expected a walk, got {other:?}"),
        }
        assert!(c.resume < tip.height(), "the forged tip was truncated");
    }

    #[test]
    fn a_genesis_only_store_skips_on_the_second_start() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let gs = genesis_of(7, &[&key(1)], vec![alloc_note(20, 5 * randprotocol_core::UNITS_PER_RAND)], 2);
        storage.init_genesis(&gs).unwrap();
        storage.set_checkpoint_build_for_testing(Some(SHA_A));
        assert_eq!(startup(&storage, &gs, VerifyMode::Quick).verify, StartupVerify::Walked(WalkReason::NoCheckpoint));
        assert_eq!(startup(&storage, &gs, VerifyMode::Quick).verify, StartupVerify::Skipped { height: 0 }, "the unsigned genesis tip passes");
    }

    /// The checkpoint a startup wrote moves up with a same-build commit, and the next startup
    /// skips at the new height.
    #[test]
    fn a_commit_carries_the_checkpoint_and_the_next_start_skips() {
        let (_d, storage, gs, mut ledger) = chain_past_a_boundary();
        storage.set_checkpoint_build_for_testing(Some(SHA_A));
        assert_eq!(startup(&storage, &gs, VerifyMode::Quick).verify, StartupVerify::Walked(WalkReason::NoCheckpoint));
        let parent = storage.head_block().unwrap();
        let b3 = make_block_voted(&parent, &mut ledger, Vec::new(), &key(1), &[&key(1)]);
        storage.commit(std::slice::from_ref(&b3), &ledger, &[], &StubExecutor).unwrap();
        let row = storage.verified_head().unwrap().expect("carried");
        assert_eq!((row.height, row.block_hash), (b3.block.height(), b3.block.hash()));
        assert_eq!(startup(&storage, &gs, VerifyMode::Quick).verify, StartupVerify::Skipped { height: b3.block.height() });
    }

    /// The next block of the epoch the chain is in, as a peer would propose it: certified parent,
    /// increasing view, and the state root the ledger really produces.
    fn next_block(head: &Block, ledger: &Ledger, k: &randprotocol_core::Keypair) -> Block {
        block_on(head, ledger, k, head.view() + 1, Vec::new())
    }

    /// `next_block` at a chosen `view`, carrying `txs`: the state root is the one the ledger
    /// produces by applying them, so the replica accepts the block as proposed.
    fn block_on(head: &Block, ledger: &Ledger, k: &randprotocol_core::Keypair, view: u64, txs: Vec<Transaction>) -> Block {
        let height = head.height() + 1;
        let mut after = ledger.clone();
        after.set_height(height);
        after.set_timestamp_ms(height);
        after.apply_transactions(&txs, &k.address(), &StubExecutor).unwrap();
        after.record_anchor(height);
        let header = BlockHeader {
            height,
            view,
            parent: head.hash(),
            proposer: k.public_key().clone(),
            timestamp_ms: height,
            tx_root: Block::tx_root(&txs),
            state_root: after.state_root(),
            justify: QuorumCertificate {
                view: head.view(),
                block_hash: head.hash(),
                votes: vec![Vote::sign(&randprotocol_core::consensus::SigningDomain::v0(Hash::ZERO), head.view(), head.hash(), k)],
            },
        };
        Block::sign(&randprotocol_core::consensus::SigningDomain::v0(Hash::ZERO), header, txs, k)
    }

    /// A by-hash fetch that libp2p neither answers nor reports (audit v5, node A on 2026-09-24:
    /// after one `NotHeld` and one timeout, no third attempt for thirty minutes) must not hold
    /// the hash un-fetchable forever: an inflight entry older than the wire timeout is dropped
    /// — it was counted as an attempt when it was sent — and no longer blocks a new attempt; a
    /// fresh one still does.
    #[test]
    fn an_inflight_fetch_older_than_the_timeout_does_not_block_a_new_attempt() {
        let timeout = Duration::from_secs(20);
        let now = Instant::now();
        let stale = Hash::digest(b"asked long ago");
        let fresh = Hash::digest(b"asked just now");
        let mut inflight: HashMap<u64, (Hash, Instant)> = HashMap::new();
        inflight.insert(1, (stale, now - timeout - Duration::from_secs(1)));
        inflight.insert(2, (fresh, now - Duration::from_secs(1)));
        assert_eq!(expire_stale_fetches(&mut inflight, timeout, now), vec![stale]);
        assert!(!fetch_blocked(&inflight, &stale), "a stale fetch no longer blocks a new attempt");
        assert!(fetch_blocked(&inflight, &fresh), "a fresh one still does");
        assert_eq!(inflight.len(), 1);
        // Exactly at the timeout the request is still the wire's to answer.
        inflight.insert(3, (stale, now - timeout));
        assert_eq!(expire_stale_fetches(&mut inflight, timeout, now), Vec::<Hash>::new());
        assert!(fetch_blocked(&inflight, &stale));
    }

    /// The sync peer selection (the stall shape's unit test): the freshest connected peer
    /// ahead wins; the fallback asks any connected peer when the chain is known ahead but no
    /// connected-and-fresh pair exists; and a statusless connected peer is still askable.
    /// The 2026-09-24 stall's last piece: six validators sat at committed 248947 holding
    /// 248948–248953 pending, and every proposal they saw extended an uncommitted 248954. With
    /// "behind" measured on the committed height they batch-synced for blocks they already held
    /// instead of fetching the one they lacked by hash, so they could never vote and the
    /// twelve at the tip were one short of a quorum. "Behind" is measured on what the replica
    /// holds, exactly as `sync_from` asks above what it holds (review C2).
    #[test]
    fn an_orphan_is_fetched_by_hash_once_the_replica_holds_every_committed_block() {
        // Holds nothing above its head and the chain is far ahead: batch-sync.
        assert!(orphan_wants_batch_sync(248_953, 248_947, 248_947));
        // Holds the committed tail as pending: the missing parent is uncommitted, fetch it.
        assert!(!orphan_wants_batch_sync(248_953, 248_947, 248_953));
        // At the tip either way: fetch.
        assert!(!orphan_wants_batch_sync(248_953, 248_953, 248_953));
        // A gap of two is a fetch, three is a batch (the rule's existing margin).
        assert!(!orphan_wants_batch_sync(10, 8, 8));
        assert!(orphan_wants_batch_sync(11, 8, 8));
    }

    /// The peer map is bounded by the swarm's inbound cap as belt and braces (deep scan
    /// 2026-09-24): at the bound a new connection evicts the entries that are not connected
    /// before it is recorded, so hearsay entries can never hold the map above it — while a
    /// connected peer is always recorded, because the swarm is what bounds those and a
    /// validator must never be refused.
    #[test]
    fn the_peer_map_never_grows_past_the_cap_on_disconnected_entries() {
        let pid = |seed: u8| {
            let kp = libp2p::identity::Keypair::ed25519_from_bytes([seed; 32]).unwrap();
            PeerId::from(kp.public())
        };
        let entry = |connected: bool| Peer { connected, ..Default::default() };
        const CAP: usize = 3;
        let mut peers: HashMap<PeerId, Peer> = [(pid(1), entry(false)), (pid(2), entry(false)), (pid(3), entry(false))].into_iter().collect();
        connect_peer(&mut peers, &mut PeerMemory::default(), pid(4), CAP);
        assert!(peers.len() <= CAP, "{} entries, over the cap of {CAP}", peers.len());
        assert!(peers[&pid(4)].connected, "the new peer is recorded");
        // Connected entries are never evicted, and a connected peer is never refused: at the
        // bound with every entry connected the map grows, as the swarm's cap is what holds it.
        let mut peers: HashMap<PeerId, Peer> = [(pid(1), entry(true)), (pid(2), entry(true)), (pid(3), entry(true))].into_iter().collect();
        connect_peer(&mut peers, &mut PeerMemory::default(), pid(4), CAP);
        assert_eq!(peers.len(), 4);
        assert!(peers.values().all(|p| p.connected));
        // Under the bound nothing is evicted, whatever its state.
        let mut peers: HashMap<PeerId, Peer> = [(pid(1), entry(false))].into_iter().collect();
        connect_peer(&mut peers, &mut PeerMemory::default(), pid(2), CAP);
        assert_eq!(peers.len(), 2);
        // A known peer reconnecting is an update, not growth.
        connect_peer(&mut peers, &mut PeerMemory::default(), pid(1), CAP);
        assert_eq!(peers.len(), 2);
        assert!(peers[&pid(1)].connected);
    }

    /// A gossiped `Status` is keyed by its *author*, which gossipsub delivers multi-hop, and a
    /// peer id is free to mint: recording one for an author this node is not connected to made
    /// an entry nothing ever removes — a way past the swarm's connection cap (deep scan
    /// 2026-09-24, medium). Only an existing entry is updated.
    #[test]
    fn a_status_from_an_author_this_node_is_not_connected_to_creates_no_peer_entry() {
        let pid = |seed: u8| {
            let kp = libp2p::identity::Keypair::ed25519_from_bytes([seed; 32]).unwrap();
            PeerId::from(kp.public())
        };
        let status = |height: u64| Status { height, head_hash: Hash::ZERO, view: height, floor: 0 };
        let forwarder = pid(1);
        let author = pid(2);
        let mut peers: HashMap<PeerId, Peer> =
            [(forwarder, Peer { connected: true, ..Default::default() })].into_iter().collect();
        for i in 0..64u8 {
            record_status(&mut peers, pid(10 + i), status(9));
        }
        record_status(&mut peers, author, status(9));
        assert_eq!(peers.len(), 1, "an author this node is not connected to must not get an entry ({} entries)", peers.len());
        assert!(!peers.contains_key(&author));
    }

    /// The other half: a connected forwarder's own status (one hop, `from == propagation_source`)
    /// still lands, and keeps landing, on its entry — that is what `pick_sync_peer` reads.
    #[test]
    fn a_connected_forwarders_own_status_still_updates() {
        let pid = |seed: u8| {
            let kp = libp2p::identity::Keypair::ed25519_from_bytes([seed; 32]).unwrap();
            PeerId::from(kp.public())
        };
        let status = |height: u64| Status { height, head_hash: Hash::ZERO, view: height, floor: 0 };
        let forwarder = pid(1);
        let mut peers: HashMap<PeerId, Peer> =
            [(forwarder, Peer { connected: true, ..Default::default() })].into_iter().collect();
        record_status(&mut peers, forwarder, status(9));
        assert_eq!(peers[&forwarder].status.as_ref().map(|s| s.height), Some(9));
        record_status(&mut peers, forwarder, status(10));
        assert_eq!(peers[&forwarder].status.as_ref().map(|s| s.height), Some(10));
        assert_eq!(peers.len(), 1);
    }

    /// A `Status` is metered against its *forwarder*, the way a transaction is (deep scan
    /// 2026-09-24): the burst is admitted, the next one within the window is `Ignore`d and not
    /// recorded, a second's refill re-admits four, and another forwarder spends its own bucket.
    #[test]
    fn status_gossip_is_metered_per_forwarder() {
        use crate::admission::{Acceptance, PeerLimiter};
        let pid = |seed: u8| {
            let kp = libp2p::identity::Keypair::ed25519_from_bytes([seed; 32]).unwrap();
            PeerId::from(kp.public())
        };
        let status = |height: u64| Status { height, head_hash: Hash::ZERO, view: height, floor: 0 };
        let limiter = PeerLimiter::new(STATUS_GOSSIP_BURST, STATUS_GOSSIP_PER_SEC);
        let (f1, f2) = (pid(1), pid(2));
        let mut peers: HashMap<PeerId, Peer> = [f1, f2]
            .into_iter()
            .map(|p| (p, Peer { connected: true, ..Default::default() }))
            .collect();
        let now = Instant::now();
        for i in 0..STATUS_GOSSIP_BURST as u64 {
            let o = on_status_gossip(&mut peers, &limiter, f1, f1, status(i), now);
            assert_eq!(o, GossipOutcome::for_consensus(), "status {i} of the burst: {o:?}");
        }
        let over = on_status_gossip(&mut peers, &limiter, f1, f1, status(99), now);
        assert_eq!(over, GossipOutcome::Report(Acceptance::Ignore), "the {}th status within the window: {over:?}", STATUS_GOSSIP_BURST + 1);
        assert_eq!(peers[&f1].status.as_ref().map(|s| s.height), Some(15), "an ignored status is not recorded");
        // One second on: four more, then over again.
        let later = now + Duration::from_secs(1);
        for i in 0..4 {
            assert_eq!(on_status_gossip(&mut peers, &limiter, f1, f1, status(20 + i), later), GossipOutcome::for_consensus(), "refilled {i}");
        }
        assert_eq!(on_status_gossip(&mut peers, &limiter, f1, f1, status(30), later), GossipOutcome::Report(Acceptance::Ignore));
        // The other forwarder's bucket is its own: f2's own status lands while f1 is over. A
        // relay of f1's status spends f2's allowance but is not read (SYNC-1: a status is read
        // only from its author).
        assert_eq!(on_status_gossip(&mut peers, &limiter, f2, f2, status(40), later), GossipOutcome::for_consensus());
        assert_eq!(peers[&f2].status.as_ref().map(|s| s.height), Some(40));
        assert_eq!(on_status_gossip(&mut peers, &limiter, f1, f2, status(41), later), GossipOutcome::Report(Acceptance::Ignore));
        assert_eq!(peers[&f1].status.as_ref().map(|s| s.height), Some(23));
        // A forwarder this node holds no entry for cannot be metered, and is ignored.
        assert_eq!(on_status_gossip(&mut peers, &limiter, f1, pid(3), status(50), later), GossipOutcome::Report(Acceptance::Ignore));
        assert_eq!(peers.len(), 2);
    }

    /// SW-1(d)/SW-3 (network scan 2026-09-26): consensus gossip was accepted — and so forwarded
    /// fleet-wide — before it was handled, with no per-peer limit, so one peer could push junk
    /// proposals and votes through every node at wire speed. Metered now against the forwarder
    /// like a transaction or a status: the burst passes, the next within the window is `Ignore`d
    /// (not forwarded, not handled, not `Reject`ed — an honest relay in a burst looks the same),
    /// the refill re-admits, and another forwarder spends its own bucket.
    #[test]
    fn consensus_gossip_is_metered_per_forwarder() {
        use crate::admission::{Acceptance, PeerLimiter};
        let pid = |seed: u8| PeerId::from(libp2p::identity::Keypair::ed25519_from_bytes([seed; 32]).unwrap().public());
        let limiter = PeerLimiter::new(CONSENSUS_GOSSIP_BURST, CONSENSUS_GOSSIP_PER_SEC);
        let (f1, f2) = (pid(1), pid(2));
        let mut peers: HashMap<PeerId, Peer> =
            [f1, f2].into_iter().map(|p| (p, Peer { connected: true, ..Default::default() })).collect();
        let now = Instant::now();
        for i in 0..CONSENSUS_GOSSIP_BURST {
            assert_eq!(on_consensus_gossip(&mut peers, &limiter, f1, now), GossipOutcome::for_consensus(), "message {i} of the burst");
        }
        assert_eq!(on_consensus_gossip(&mut peers, &limiter, f1, now), GossipOutcome::Report(Acceptance::Ignore), "over the burst");
        assert_eq!(on_consensus_gossip(&mut peers, &limiter, f2, now), GossipOutcome::for_consensus(), "f2's bucket is its own");
        let later = now + Duration::from_secs(1);
        for i in 0..CONSENSUS_GOSSIP_PER_SEC as u32 {
            assert_eq!(on_consensus_gossip(&mut peers, &limiter, f1, later), GossipOutcome::for_consensus(), "refilled {i}");
        }
        assert_eq!(on_consensus_gossip(&mut peers, &limiter, f1, later), GossipOutcome::Report(Acceptance::Ignore));
        // A forwarder with no entry yet (gossip racing its `PeerConnected`, or an entry dropped after
        // a rejected sync batch) is metered on a fresh one, as a transaction's is — never refused
        // outright: a validator's votes must not be lost to bookkeeping.
        assert_eq!(on_consensus_gossip(&mut peers, &limiter, pid(3), now), GossipOutcome::for_consensus());
    }

    /// A four-validator replica (keys 1..=4) at genesis, as the node's gossip arm sees it.
    fn gossip_replica() -> HotStuff {
        let (k1, k2, k3, k4) = (key(1), key(2), key(3), key(4));
        let gs = genesis_of(7, &[&k1, &k2, &k3, &k4], vec![], 1000);
        let mut ccfg = ConsensusConfig::new(7, gs.validators.clone(), gs.hash());
        ccfg.domain = gs.signing_domain();
        HotStuff::new(ccfg, Some(key(1)), gs.block.clone(), gs.ledger.clone(), Arc::new(StubExecutor))
    }

    /// An honest proposal for the replica's view by that view's leader, extending genesis and
    /// carrying `txs` (their root filled in).
    fn gossip_proposal(hs: &HotStuff, txs: Vec<Transaction>) -> ConsensusMessage {
        let genesis = hs.committed_hash();
        let leader = (1..=4u8).map(key).find(|k| k.address() == hs.leader(hs.view())).unwrap();
        let header = BlockHeader {
            height: 1,
            view: hs.view(),
            parent: genesis,
            proposer: leader.public_key().clone(),
            timestamp_ms: 0,
            tx_root: Block::tx_root(&txs),
            state_root: Hash::ZERO,
            justify: QuorumCertificate::genesis(genesis),
        };
        ConsensusMessage::Proposal(Block::sign(hs.domain(), header, txs, &leader))
    }

    /// CN-4 (scan 2026-09-27, medium): the consensus arm accepted — so gossipsub forwarded
    /// fleet-wide — every decodable proposal, vote and new view before anything looked at it. A
    /// vote from a key no set holds is not forwarded now, one forged under a validator's key is
    /// rejected and never handed to the replica, and honest messages are accepted exactly as
    /// before. A message this replica merely cannot place (too far ahead) is not forwarded but
    /// still handled: the replica decides, and nobody is penalised.
    #[test]
    fn consensus_gossip_is_prechecked_before_it_is_forwarded() {
        use crate::admission::{Acceptance, PeerLimiter};
        let hs = gossip_replica();
        let pid = PeerId::from(libp2p::identity::Keypair::ed25519_from_bytes([1; 32]).unwrap().public());
        let mut peers: HashMap<PeerId, Peer> = HashMap::new();
        let limiter = PeerLimiter::new(CONSENSUS_GOSSIP_BURST, CONSENSUS_GOSSIP_PER_SEC);
        let bytes = consensus_byte_limiter(gas::MAX_BLOCK_BYTES);
        let now = Instant::now();
        let mut judge = |m: &ConsensusMessage| classify_consensus_gossip(&mut peers, &limiter, &bytes, &hs, pid, m, now);
        let accepted = ConsensusGossipVerdict { report: Acceptance::Accept, handle: true };
        let rejected = ConsensusGossipVerdict { report: Acceptance::Reject, handle: false };
        let not_forwarded = ConsensusGossipVerdict { report: Acceptance::Ignore, handle: true };

        let view = hs.view();
        let vote = |k: u8, v: u64| ConsensusMessage::Vote(Vote::sign(hs.domain(), v, Hash([7; 32]), &key(k)));
        assert_eq!(judge(&vote(2, view)), accepted, "an honest vote");
        let nv = randprotocol_core::consensus::NewView::sign(hs.domain(), view, hs.high_qc().clone(), &key(3));
        assert_eq!(judge(&ConsensusMessage::NewView(nv)), accepted, "an honest new view");
        assert_eq!(judge(&gossip_proposal(&hs, vec![])), accepted, "an honest proposal");

        assert_eq!(judge(&vote(9, view)), not_forwarded, "a non-validator's vote");
        let ConsensusMessage::Vote(mut forged) = vote(2, view) else { unreachable!() };
        forged.block_hash = Hash([8; 32]);
        assert_eq!(judge(&ConsensusMessage::Vote(forged)), rejected, "a validator key's vote over another block");
        let ConsensusMessage::Proposal(mut forged) = gossip_proposal(&hs, vec![]) else { unreachable!() };
        forged.header.timestamp_ms = 1;
        assert_eq!(judge(&ConsensusMessage::Proposal(forged)), rejected, "a leader's proposal re-headed");
        let far = view + randprotocol_core::consensus::PROPOSAL_VIEW_WINDOW + 1;
        assert_eq!(judge(&vote(2, far)), not_forwarded, "an honest vote past the proposal window");
    }

    /// CN-4: the count bucket let a forwarder deliver 64 messages a second of up to gossip's
    /// 16 MiB transmit size each — ~1 GiB a second per connection. The byte bucket stops a flood
    /// of maximum-size messages after its burst (ignored, not handled), while a minute of honest
    /// traffic — a burst of seven full blocks, then a full block, four votes and four new views
    /// every second — never trips it.
    #[test]
    fn consensus_gossip_is_metered_by_bytes() {
        use crate::admission::{Acceptance, PeerLimiter};
        let hs = gossip_replica();
        let pid = |seed: u8| PeerId::from(libp2p::identity::Keypair::ed25519_from_bytes([seed; 32]).unwrap().public());
        let (honest, flooder) = (pid(1), pid(2));
        let mut peers: HashMap<PeerId, Peer> = HashMap::new();
        let limiter = PeerLimiter::new(CONSENSUS_GOSSIP_BURST, CONSENSUS_GOSSIP_PER_SEC);
        let bytes = consensus_byte_limiter(gas::MAX_BLOCK_BYTES);
        let t0 = Instant::now();
        let metered_out = ConsensusGossipVerdict { report: Acceptance::Ignore, handle: false };

        // A 16 MiB "signature" on a vote: the size gossip lets through.
        let ConsensusMessage::Vote(mut junk) = ConsensusMessage::Vote(Vote::sign(hs.domain(), hs.view(), Hash([7; 32]), &key(2)))
        else {
            unreachable!()
        };
        junk.signature = bincode::deserialize(&bincode::serialize(&vec![0u8; 16 << 20]).unwrap()).unwrap();
        let junk = ConsensusMessage::Vote(junk);
        let through = (0..CONSENSUS_GOSSIP_BURST)
            .filter(|_| classify_consensus_gossip(&mut peers, &limiter, &bytes, &hs, flooder, &junk, t0) != metered_out)
            .count();
        let most = (consensus_view_bytes(gas::MAX_BLOCK_BYTES) * CONSENSUS_GOSSIP_BURST_VIEWS as usize) / (16 << 20);
        assert!(through <= most, "{through} maximum-size messages got past the byte budget, at most {most} may");

        // Honest traffic, all accepted: a full block's worth of transactions under the cap.
        let full: Vec<Transaction> = (0..3u32)
            .map(|i| {
                let envelope = randprotocol_core::notes::Envelope {
                    kem_ct: vec![0; 1_300_000],
                    to_receiver: vec![],
                    to_sender: vec![],
                    body: vec![],
                };
                Transaction::mint(7, [1; 8], 0, [i; 8], envelope, 1, &key(1), &StubExecutor)
            })
            .collect();
        let proposal = gossip_proposal(&hs, full);
        let view = hs.view();
        let votes: Vec<ConsensusMessage> =
            (1..=4u8).map(|k| ConsensusMessage::Vote(Vote::sign(hs.domain(), view, Hash([7; 32]), &key(k)))).collect();
        let nvs: Vec<ConsensusMessage> = (1..=4u8)
            .map(|k| {
                ConsensusMessage::NewView(randprotocol_core::consensus::NewView::sign(hs.domain(), view, hs.high_qc().clone(), &key(k)))
            })
            .collect();
        let accepted = ConsensusGossipVerdict { report: Acceptance::Accept, handle: true };
        for i in 0..7 {
            assert_eq!(classify_consensus_gossip(&mut peers, &limiter, &bytes, &hs, honest, &proposal, t0), accepted, "burst block {i}");
        }
        for s in 1..=60u64 {
            let now = t0 + Duration::from_secs(s);
            for m in std::iter::once(&proposal).chain(&votes).chain(&nvs) {
                assert_eq!(classify_consensus_gossip(&mut peers, &limiter, &bytes, &hs, honest, m, now), accepted, "second {s}");
            }
        }
    }

    /// SYNC-1 (fullnode network scan 2026-09-26, high): gossipsub runs `Permissive`, so an
    /// unsigned message's author is whatever its sender wrote (`network`'s
    /// `a_forged_unsigned_status_reaches_the_node_under_the_claimed_author` pins that). One
    /// connected peer forwarding a `Status` "authored" by every honest peer, each with a floor
    /// past any height, used to hide all seventeen from `pick_sync_peer`. A status is now read
    /// only from its own author (`from == propagation_source`, the one identity a connection
    /// proves) — anything relayed is `Ignore`d and not forwarded — and a floor above its own
    /// height, which no node can hold, is `Reject`ed.
    #[test]
    fn a_forged_status_via_one_forwarder_hides_no_honest_peer_from_sync() {
        use crate::admission::{Acceptance, PeerLimiter};
        let pid = |seed: u8| PeerId::from(libp2p::identity::Keypair::ed25519_from_bytes([seed; 32]).unwrap().public());
        let honest = |h: u64| Peer { status: Some(Status { height: h, head_hash: Hash::ZERO, view: h, floor: 0 }), connected: true, ..Default::default() };
        let forged = Status { height: 500, head_hash: Hash::ZERO, view: 500, floor: u64::MAX };
        let attacker = pid(99);
        let mut peers: HashMap<PeerId, Peer> = (1..=17).map(|i| (pid(i), honest(500))).collect();
        peers.insert(attacker, Peer { connected: true, ..Default::default() });
        let limiter = PeerLimiter::new(STATUS_GOSSIP_BURST, STATUS_GOSSIP_PER_SEC);
        let now = Instant::now();
        for i in 1..=17u8 {
            let out = on_status_gossip(&mut peers, &limiter, pid(i), attacker, forged.clone(), now + Duration::from_secs(i as u64));
            assert_eq!(out, GossipOutcome::Report(Acceptance::Ignore), "a status relayed under peer {i}'s name is neither read nor forwarded");
        }
        let pick = pick_sync_peer(&peers, 43, 500, &[], Instant::now());
        assert!(pick.is_some() && pick != Some(attacker), "an honest peer still serves 44: {pick:?}");
        // The attacker's own status with an impossible floor is malformed, not merely unread.
        let out = on_status_gossip(&mut peers, &limiter, attacker, attacker, forged, now + Duration::from_secs(60));
        assert_eq!(out, GossipOutcome::Report(Acceptance::Reject));
        assert!(peers[&attacker].status.is_none(), "a malformed status is not recorded");
        // An honest peer's own status still lands.
        let own = Status { height: 501, head_hash: Hash::ZERO, view: 501, floor: 400 };
        assert_eq!(on_status_gossip(&mut peers, &limiter, pid(1), pid(1), own, now + Duration::from_secs(61)), GossipOutcome::for_consensus());
        assert_eq!(peers[&pid(1)].status.as_ref().map(|s| s.height), Some(501));
    }

    /// Audit v6, PROC-8 (CI on `e55ad51`, `restart_cycles_keep_all_nodes_in_sync`): a restarted
    /// node connected to one peer whose `Status` did not reach it for 40 s knew of no height
    /// above its own, so it fetched every proposal's parent by hash, spent that peer's allowance,
    /// and never batch-synced. Until a status arrives the proposals it handles say how far the
    /// chain has gone — three blocks under the newest, what the three-chain rule has committed at
    /// most — and once any status is known, statuses alone decide: one leader's header (its
    /// height is signed by it alone) never outbids the peers.
    #[test]
    fn with_no_status_heard_the_proposals_say_how_far_the_chain_has_committed() {
        assert_eq!(chain_height_known(None, 0), 0, "nothing heard: nothing known");
        assert_eq!(chain_height_known(None, 2), 0);
        assert_eq!(chain_height_known(None, 144), 141, "no status: a proposal at 144 means 141 is committed");
        assert_eq!(chain_height_known(Some(120), 144), 120, "a status heard: the peers decide, not one leader");
        assert_eq!(chain_height_known(Some(150), 144), 150);
        // And with it a fresh node far behind asks a connected peer that has told it nothing.
        let pid = PeerId::from(libp2p::identity::Keypair::ed25519_from_bytes([7; 32]).unwrap().public());
        let peers: HashMap<PeerId, Peer> = [(pid, Peer { connected: true, ..Default::default() })].into_iter().collect();
        assert_eq!(pick_sync_peer(&peers, 127, chain_height_known(None, 144), &[], Instant::now()), Some(pid));
        assert!(orphan_wants_batch_sync(chain_height_known(None, 144), 127, 130));
        assert!(fetch_deferred_to_batch_sync(chain_height_known(None, 144), 127));
    }

    #[test]
    fn pick_sync_peer_prefers_fresh_and_falls_back_to_any_connected() {
        let pid = |seed: u8| {
            let kp = libp2p::identity::Keypair::ed25519_from_bytes([seed; 32]).unwrap();
            PeerId::from(kp.public())
        };
        let p = |seed: u8, connected: bool, height: Option<u64>| {
            (
                pid(seed),
                Peer {
                    status: height.map(|height| Status { height, head_hash: Hash::ZERO, view: height, floor: 0 }),
                    connected,
                    ..Default::default()
                },
            )
        };
        let peers: HashMap<PeerId, Peer> = [p(1, true, Some(163)), p(2, true, Some(120)), p(3, false, Some(200))].into_iter().collect();
        // The freshest connected-and-ahead peer wins — never a disconnected one, however fresh.
        assert_eq!(pick_sync_peer(&peers, 43, 200, &[], Instant::now()), Some(pid(1)));
        // The stall shape: the fresh peer is disconnected and the connected one is statusless,
        // but the chain is known ahead — the fallback asks the connected peer anyway.
        let peers: HashMap<PeerId, Peer> = [p(1, false, Some(163)), p(2, true, None)].into_iter().collect();
        assert_eq!(pick_sync_peer(&peers, 43, 163, &[], Instant::now()), Some(pid(2)));
        // Nothing ahead at all: no fallback (a peer at our height is not worth asking).
        let peers: HashMap<PeerId, Peer> = [p(1, true, None)].into_iter().collect();
        assert_eq!(pick_sync_peer(&peers, 43, 43, &[], Instant::now()), None);
        // The skip list (a give-up) is honored before the fallback too.
        let skipped = [pid(2)];
        let peers: HashMap<PeerId, Peer> = [p(1, false, Some(163)), p(2, true, None), p(3, true, Some(50))].into_iter().collect();
        assert_eq!(pick_sync_peer(&peers, 43, 163, &skipped, Instant::now()), Some(pid(3)));
    }

    #[test]
    fn pick_sync_peer_never_picks_a_peer_that_pruned_our_next_height() {
        let pid = |seed: u8| {
            let kp = libp2p::identity::Keypair::ed25519_from_bytes([seed; 32]).unwrap();
            PeerId::from(kp.public())
        };
        let p = |seed: u8, height: u64, floor: u64| {
            (pid(seed), Peer { status: Some(Status { height, head_hash: Hash::ZERO, view: height, floor }), connected: true, ..Default::default() })
        };
        // We are at 43 and need 44. Peer 1 is far ahead but pruned everything below 100;
        // peer 2 is lower but still holds 44.
        let peers: HashMap<PeerId, Peer> = [p(1, 500, 100), p(2, 120, 0)].into_iter().collect();
        assert_eq!(pick_sync_peer(&peers, 43, 500, &[], Instant::now()), Some(pid(2)));
        // A floor exactly at our next height is fine.
        let peers: HashMap<PeerId, Peer> = [p(1, 500, 44)].into_iter().collect();
        assert_eq!(pick_sync_peer(&peers, 43, 500, &[], Instant::now()), Some(pid(1)));
        // Every candidate pruned it: no pick, even though the chain is ahead.
        let peers: HashMap<PeerId, Peer> = [p(1, 500, 100), p(2, 300, 60)].into_iter().collect();
        assert_eq!(pick_sync_peer(&peers, 43, 500, &[], Instant::now()), None);
    }

    #[test]
    fn no_peer_summary_lists_connected_peers_with_their_floor_and_height_and_omits_disconnected() {
        let pid = |seed: u8| {
            let kp = libp2p::identity::Keypair::ed25519_from_bytes([seed; 32]).unwrap();
            PeerId::from(kp.public())
        };
        let mut peers: HashMap<PeerId, Peer> = HashMap::new();
        peers.insert(pid(1), Peer { status: Some(Status { height: 500, head_hash: Hash::ZERO, view: 500, floor: 100 }), connected: true, ..Default::default() });
        peers.insert(pid(2), Peer { status: Some(Status { height: 300, head_hash: Hash::ZERO, view: 300, floor: 60 }), connected: true, ..Default::default() });
        // Connected but no status yet: omitted, nothing to report.
        peers.insert(pid(3), Peer { status: None, connected: true, ..Default::default() });
        // A fresh status from a peer we are not connected to: omitted too.
        peers.insert(pid(4), Peer { status: Some(Status { height: 900, head_hash: Hash::ZERO, view: 900, floor: 0 }), connected: false, ..Default::default() });
        let summary = no_peer_summary(&peers);
        assert_eq!(summary.len(), 2);
        assert!(summary.contains(&format!("{} floor=100 height=500", pid(1))));
        assert!(summary.contains(&format!("{} floor=60 height=300", pid(2))));
        assert!(!summary.iter().any(|s| s.contains(&pid(3).to_string())));
        assert!(!summary.iter().any(|s| s.contains(&pid(4).to_string())));
    }

    #[test]
    fn should_compact_fires_on_the_64th_pass_when_idle_and_flips_the_flag() {
        let compacting = AtomicBool::new(false);
        // Not the 64th pass: never fires, and the flag is left alone.
        for passes in [1, 63, 65, 128 - 1] {
            assert!(!should_compact(passes, &compacting));
            assert!(!compacting.load(Ordering::SeqCst));
        }
        // The 64th pass, idle: fires, and flips the flag to busy.
        assert!(should_compact(64, &compacting));
        assert!(compacting.load(Ordering::SeqCst));
        // The 128th pass, still busy from the previous one: does not fire, flag unchanged.
        assert!(!should_compact(128, &compacting));
        assert!(compacting.load(Ordering::SeqCst));
        // Once the background task clears it, the next 64th pass fires again.
        compacting.store(false, Ordering::SeqCst);
        assert!(should_compact(192, &compacting));
    }

    #[test]
    fn should_tidy_fires_every_tidy_interval_when_idle_and_shares_the_compaction_flag() {
        let compacting = AtomicBool::new(false);
        for head in [1, TIDY_EVERY_BLOCKS - 1, TIDY_EVERY_BLOCKS + 1] {
            assert!(!should_tidy(head, &compacting));
            assert!(!compacting.load(Ordering::SeqCst));
        }
        assert!(should_tidy(TIDY_EVERY_BLOCKS, &compacting));
        assert!(compacting.load(Ordering::SeqCst));
        // A history compaction (or the last tidy) still running: no second one on top of it.
        assert!(!should_tidy(2 * TIDY_EVERY_BLOCKS, &compacting));
        assert!(!should_compact(64, &compacting));
        compacting.store(false, Ordering::SeqCst);
        assert!(should_tidy(3 * TIDY_EVERY_BLOCKS, &compacting));
    }

    /// PR-2: the cutoff is measured from the earlier of the head's timestamp and this node's
    /// clock. A run of faulty leaders can ratchet block timestamps forward (up to
    /// `MAX_TIMESTAMP_STEP_MS` a block); measured from the head alone, a day of retention would
    /// then delete blocks that are, by the wall clock, minutes old.
    #[test]
    fn the_prune_cutoff_never_runs_ahead_of_the_local_clock() {
        let day = Duration::from_secs(86_400);
        let day_ms = 86_400_000u64;
        let now = 10 * day_ms;
        // An honest head, a little behind the clock: measured from the head.
        assert_eq!(prune_cutoff_ms(now - 1_500, now, day), now - 1_500 - day_ms);
        // A head ratcheted a whole day ahead of the clock: measured from the clock instead.
        assert_eq!(prune_cutoff_ms(now + day_ms, now, day), now - day_ms);
        // Early in a chain's life nothing is old enough: saturates at zero.
        assert_eq!(prune_cutoff_ms(1_000, now, day), 0);
        assert_eq!(prune_cutoff_ms(u64::MAX, 1_000, day), 0);
    }

    /// PR-3: a compaction that panics still clears the busy flag. Before, the flag was cleared
    /// by the statement after the compaction, which a panic skips — and `should_compact` then
    /// refused every later compaction until a restart, so pruned space never came back.
    #[test]
    fn a_panicking_compaction_still_clears_the_busy_flag() {
        let compacting = Arc::new(AtomicBool::new(false));
        assert!(should_compact(64, &compacting));
        let flag = compacting.clone();
        let joined = std::thread::spawn(move || run_compaction(&flag, || panic!("compaction blew up"))).join();
        assert!(joined.is_err(), "the compaction was meant to panic");
        assert!(!compacting.load(Ordering::SeqCst), "a panicked compaction left the flag set");
        assert!(should_compact(128, &compacting));
    }

    #[test]
    fn a_window_shorter_than_the_aggregation_window_refuses_to_start() {
        // 256-block window at 1 s blocks is 256 s; a 100 s history cannot hold it.
        let err = prune_window_check(Some(Duration::from_secs(100)), Some(256), Duration::from_secs(1)).unwrap_err();
        assert!(err.contains("shorter than the aggregation window"), "{err}");
        assert!(prune_window_check(Some(Duration::from_secs(300)), Some(256), Duration::from_secs(1)).is_ok());
        assert!(prune_window_check(None, Some(256), Duration::from_secs(1)).is_ok());
        assert!(prune_window_check(Some(Duration::from_secs(10)), None, Duration::from_secs(1)).is_ok());
        assert!(prune_window_check(Some(Duration::from_secs(256)), Some(256), Duration::from_secs(1)).is_ok());
    }

    #[test]
    fn a_pruned_store_missing_its_floor_block_is_fatal_not_truncated() {
        let (_dir, st, gs, _blocks) = crate::storage::fixtures::timed_chain(12);
        st.prune_history(u64::MAX, 10, crate::storage::PRUNE_PASS_MAX).unwrap();
        st.db_for_test().delete_cf(st.cf_for_test("blocks"), crate::storage::height_key_for_test(10)).unwrap();
        let err = check_and_repair_chain(&st, &gs, VerifyMode::Quick, &StubExecutor).unwrap_err().to_string();
        assert!(err.contains("re-sync from the archive"), "{err}");
        assert_eq!(st.head().unwrap().height, 12, "nothing was truncated");
    }

    /// The restart this task exists to fix: a node whose head is past an epoch boundary comes
    /// back up with the set that epoch runs with, and can take part in it. Resuming from the
    /// genesis set alone — what the node did before the sets were persisted — leaves it unable
    /// to place a block of its own epoch at all.
    #[test]
    fn a_node_resuming_past_an_epoch_boundary_accepts_a_block_of_the_current_epoch() {
        let (_d, storage, gs, ledger) = chain_past_a_boundary();
        let executor: Arc<dyn ConfidentialExecutor> = Arc::new(StubExecutor);
        let head = storage.head_block().unwrap();
        assert_eq!(head.height(), 2, "the head is the first block of epoch 1");
        let proposal = next_block(&head, &ledger, &key(1));

        let mut hs = resume_consensus(
            &storage,
            &gs,
            Some(key(1)),
            Duration::from_secs(1),
            Duration::from_secs(8),
            executor.clone(),
        )
        .unwrap();
        assert_eq!(hs.committed_height(), 2);
        assert_eq!(hs.epoch_sets().known().count(), 2, "epoch 0 from genesis, epoch 1 from the commit");
        hs.on_proposal(proposal.clone(), 3).expect("a block of the epoch the node resumed into");

        // The same node without the recorded sets: it has no set for epoch 1, so the block of
        // its own epoch is one it cannot even place.
        let mut ccfg = ConsensusConfig::new(gs.chain_id, gs.validators.clone(), gs.hash());
        ccfg.epoch_blocks = gs.epoch_blocks;
        let mut blind = HotStuff::resume(
            ccfg,
            Some(key(1)),
            head,
            storage.head_qc().unwrap(),
            reload_ledger(&storage, &gs, executor.as_ref()).unwrap(),
            None,
            Vec::new(),
            EpochSets::new(gs.validators.clone()),
            executor,
        );
        assert_eq!(blind.on_proposal(proposal, 3), Err(ConsensusError::UnknownEpochSet(1)));
    }

    /// Audit v6, CON-5 and CON-4 (D23), the operator's side. A node that stopped on conflicting
    /// finality wrote nothing down and the unit restarted it; now the halt is on disk and the
    /// start refuses until it is cleared. And the lock, which no quorum of words releases any
    /// more, is lowered offline — to the head's certificate, keeping the view and the votes.
    #[test]
    fn a_recorded_safety_halt_refuses_the_start_and_the_lock_is_released_only_offline() {
        let (_d, storage, gs, ledger) = chain_past_a_boundary();
        let executor: Arc<dyn ConfidentialExecutor> = Arc::new(StubExecutor);
        assert!(refuse_a_halted_store(&storage).is_ok(), "no halt, no refusal");
        let halt = crate::storage::SafetyHalt { committed: Hash([1; 32]), attempted: Hash([2; 32]), height: 9, at_ms: 5 };
        storage.save_safety_halt(&halt).unwrap();
        let refused = refuse_a_halted_store(&storage).unwrap_err().to_string();
        assert!(refused.contains("conflicting finality") && refused.contains("safety clear-halt"), "{refused}");
        assert_eq!(storage.clear_safety_halt().unwrap(), Some(halt));
        assert!(refuse_a_halted_store(&storage).is_ok(), "cleared by the operator");

        // A lock above the head whose block this store does not hold.
        let head = storage.head_block().unwrap();
        let head_qc = storage.head_qc().unwrap();
        let lost = next_block(&head, &ledger, &key(1));
        let qc = QuorumCertificate {
            view: lost.view(),
            block_hash: lost.hash(),
            votes: vec![Vote::sign(&randprotocol_core::consensus::SigningDomain::v0(Hash::ZERO), lost.view(), lost.hash(), &key(1))],
        };
        assert_eq!(storage.release_lock().unwrap(), None, "no safety state, nothing to release");
        let voted = vec![(lost.view(), lost.hash())];
        storage
            .save_safety(&randprotocol_core::consensus::SafetyState {
                view: lost.view() + 3,
                high_qc: head_qc.clone(),
                locked_qc: qc.clone(),
                last_voted_view: lost.view(),
                voted: voted.clone(),
                last_proposed_view: 0,
            })
            .unwrap();
        let resume = || {
            resume_consensus(&storage, &gs, Some(key(1)), Duration::from_secs(1), Duration::from_secs(8), executor.clone()).unwrap()
        };
        let hs = resume();
        assert_eq!(hs.locked_qc(), &qc, "the lock is restored as it was persisted");
        assert_eq!(hs.not_held(&lost.hash()), None, "and no not-held is signed for the block it names");
        assert_eq!(storage.release_lock().unwrap(), Some(qc), "the override returns what it gave up");
        let after = storage.load_safety().unwrap().unwrap();
        assert_eq!(after.locked_qc, head_qc, "lowered to the head's certificate");
        assert_eq!((after.view, after.last_voted_view, after.voted), (lost.view() + 3, lost.view(), voted), "the view and the votes stay");
        assert_eq!(storage.release_lock().unwrap(), None, "a second release finds nothing above the head");
        let hs = resume();
        assert_eq!(hs.locked_qc().view, hs.committed_qc_view());
        assert_eq!(hs.not_held(&lost.hash()), None, "a released lock does not un-cast the vote");
    }

    /// Audit v6, OPS-5 (the integrity half). A pruned validator verifies its retained blocks
    /// structurally and then loads the stored ledger snapshot without comparing it with anything
    /// ("ledger snapshot trusted"), and `--verify-chain off` loads it on any node; a damaged or
    /// altered snapshot was resumed on, voted with and attested from. The reloaded ledger's state
    /// root is now compared with the head block's before a replica is built on it.
    #[test]
    fn a_ledger_snapshot_that_is_not_the_head_blocks_state_is_refused_at_resume() {
        let (_d, storage, gs, ledger) = chain_past_a_boundary();
        let executor: Arc<dyn ConfidentialExecutor> = Arc::new(StubExecutor);
        let resume = || resume_consensus(&storage, &gs, Some(key(1)), Duration::from_secs(1), Duration::from_secs(8), executor.clone());
        let hs = resume().expect("the honest store resumes");
        assert_eq!(hs.committed_ledger().state_root(), storage.head_block().unwrap().header.state_root);
        assert_eq!(ledger.state_root(), storage.head_block().unwrap().header.state_root);
        // One nullifier no block spent: every later double-spend check would read it.
        storage.plant_nullifier_for_testing(&[0xdead_beef; 8]).unwrap();
        let err = resume().err().expect("the altered snapshot is refused").to_string();
        assert!(err.contains("ledger snapshot") && err.contains("state root") && err.contains("re-sync") && err.contains("--verify-chain replay"), "{err}");
    }

    /// The upgrade from v0.5.4 (audit v5, CON-4): a database holding the locked block under the
    /// old key and no pending set resumes with that block in the tree exactly as v0.5.4 did —
    /// once. The first startup folds it into the pending set and retires the old key, and the
    /// next startup reads the pending set alone.
    #[test]
    fn a_v054_locked_block_is_read_once_then_superseded_by_the_pending_set() {
        let (_d, storage, gs, ledger) = chain_past_a_boundary();
        let executor: Arc<dyn ConfidentialExecutor> = Arc::new(StubExecutor);
        let head = storage.head_block().unwrap();
        let locked = next_block(&head, &ledger, &key(1));
        let qc = QuorumCertificate {
            view: locked.view(),
            block_hash: locked.hash(),
            votes: vec![Vote::sign(&randprotocol_core::consensus::SigningDomain::v0(Hash::ZERO), locked.view(), locked.hash(), &key(1))],
        };
        // What v0.5.4 left behind: a lock above the head, the locked block under the old key,
        // and no pending set.
        storage
            .save_safety(&randprotocol_core::consensus::SafetyState {
                view: locked.view() + 1,
                high_qc: qc.clone(),
                locked_qc: qc.clone(),
                last_voted_view: locked.view(),
                voted: Vec::new(),
                last_proposed_view: 0,
            })
            .unwrap();
        storage.put_locked_block_v054_for_testing(&locked).unwrap();
        assert!(storage.pending_blocks().unwrap().is_empty());

        let resume = || {
            resume_consensus(&storage, &gs, Some(key(1)), Duration::from_secs(1), Duration::from_secs(8), executor.clone()).unwrap()
        };
        let hs = resume();
        assert!(hs.has_block(&locked.hash()), "the v0.5.4 locked block is back in the tree");
        assert_eq!(hs.high_qc(), &qc);
        assert_eq!(hs.locked_qc(), &qc);
        assert_eq!(storage.pending_blocks().unwrap(), vec![locked.clone()], "folded into the pending set");
        assert_eq!(storage.locked_block().unwrap(), None, "and the old key is retired");

        let again = resume();
        assert!(again.has_block(&locked.hash()), "the second startup reads the pending set alone");
        assert_eq!(storage.pending_blocks().unwrap(), vec![locked.clone()]);
    }

    /// A by-hash fetch for a block this node does not hold (audit v4, CON-4): a validator answers
    /// with a signed not-held over the genesis hash and the block hash, so the asker can count its
    /// stake toward releasing a lock; an observer, whose word carries no stake, answers
    /// `Block(None)` as before. A block it holds is served as before.
    #[test]
    fn a_validator_answers_an_unknown_hash_with_a_signed_not_held_and_an_observer_does_not() {
        let (_d, storage, gs, _ledger) = chain_past_a_boundary();
        let executor: Arc<dyn ConfidentialExecutor> = Arc::new(StubExecutor);
        let resume = |signer: Option<Keypair>| {
            resume_consensus(&storage, &gs, signer, Duration::from_secs(1), Duration::from_secs(8), executor.clone()).unwrap()
        };
        let validator = resume(Some(key(1)));
        let mut signed = NotHeldCache::default();
        let unknown = Hash::digest(b"nobody has this");
        match block_by_hash_response(&validator, &storage, &unknown, &mut signed) {
            SyncResponse::NotHeld(n) => {
                assert_eq!(n.hash, unknown);
                assert_eq!(n.signer, *key(1).public_key());
                assert!(n.verify(&gs.hash()));
                assert!(!n.verify(&Hash::ZERO), "bound to this chain");
            }
            other => panic!("a validator answers a signed not-held: {other:?}"),
        }
        let head = storage.head_block().unwrap();
        assert!(matches!(
            block_by_hash_response(&validator, &storage, &head.hash(), &mut signed),
            SyncResponse::Block(Some(b)) if b.hash() == head.hash()
        ));
        let observer = resume(None);
        assert!(matches!(block_by_hash_response(&observer, &storage, &unknown, &mut NotHeldCache::default()), SyncResponse::Block(None)));
    }

    /// SW-2 (network scan 2026-09-26, medium), the signing half: a by-hash request for a block
    /// this validator does not hold made it sign a fresh Dilithium2 not-held every time, so one
    /// peer repeating one ~40-byte request bought a signature per message. The signed answer is
    /// now kept per hash (FIFO, [`NOT_HELD_CACHE`] hashes) and re-served; an observer's `None` is
    /// nothing to keep.
    #[test]
    fn a_repeated_not_held_is_served_from_the_cache_not_re_signed() {
        let (_d, storage, gs, _ledger) = chain_past_a_boundary();
        let executor: Arc<dyn ConfidentialExecutor> = Arc::new(StubExecutor);
        let validator =
            resume_consensus(&storage, &gs, Some(key(1)), Duration::from_secs(1), Duration::from_secs(8), executor).unwrap();
        let unknown = Hash::digest(b"nobody has this");
        let mut cache = NotHeldCache::default();
        let mut signs = 0;
        let view = validator.view();
        let first = cache.get_or_sign(&unknown, view, || {
            signs += 1;
            validator.not_held(&unknown)
        });
        let again = cache.get_or_sign(&unknown, view, || {
            signs += 1;
            validator.not_held(&unknown)
        });
        assert_eq!(signs, 1, "the repeat is served from the cache");
        assert!(first.is_some() && first == again);
        // Wired into the by-hash answer: a repeat does not grow the cache or re-sign.
        let mut signed = NotHeldCache::default();
        let a = block_by_hash_response(&validator, &storage, &unknown, &mut signed);
        let b = block_by_hash_response(&validator, &storage, &unknown, &mut signed);
        assert_eq!(signed.len(), 1);
        match (a, b) {
            (SyncResponse::NotHeld(a), SyncResponse::NotHeld(b)) => assert_eq!(a, b, "the same signed answer, not a second signature"),
            other => panic!("{other:?}"),
        }
        // An observer's `None` is not kept.
        let mut none = NotHeldCache::default();
        assert_eq!(none.get_or_sign(&unknown, view, || None), None);
        assert_eq!(none.len(), 0);
        // Bounded, oldest first.
        let mut bounded = NotHeldCache::default();
        for i in 0..NOT_HELD_CACHE as u64 + 10 {
            let h = Hash::digest(&i.to_le_bytes());
            bounded.get_or_sign(&h, view, || validator.not_held(&h));
        }
        assert_eq!(bounded.len(), NOT_HELD_CACHE);
        let oldest = Hash::digest(&0u64.to_le_bytes());
        let mut resigned = false;
        bounded.get_or_sign(&oldest, view, || {
            resigned = true;
            validator.not_held(&oldest)
        });
        assert!(resigned, "the oldest entry was evicted");
    }

    /// CN-3 (scan 2026-09-27, medium), the serving half: a not-held now carries the signer's
    /// view, and an asker counts only a recent one that postdates its lock. A kept answer from an
    /// earlier view is therefore not re-served as the current word: once the view moves the next
    /// request is signed afresh at the new view, replacing the kept one (the cache does not grow),
    /// and repeats within that view are served from the cache again.
    #[test]
    fn a_kept_not_held_is_re_signed_once_the_view_moves() {
        let (_d, storage, gs, _ledger) = chain_past_a_boundary();
        let executor: Arc<dyn ConfidentialExecutor> = Arc::new(StubExecutor);
        let mut validator =
            resume_consensus(&storage, &gs, Some(key(1)), Duration::from_secs(1), Duration::from_secs(8), executor).unwrap();
        let unknown = Hash::digest(b"nobody has this");
        let mut signed = NotHeldCache::default();
        let at = |r: SyncResponse| match r {
            SyncResponse::NotHeld(n) => n,
            other => panic!("a validator answers a signed not-held: {other:?}"),
        };
        let v0 = validator.view();
        let first = at(block_by_hash_response(&validator, &storage, &unknown, &mut signed));
        assert_eq!(first.view, v0, "signed at the validator's own view");
        assert!(first.verify(&gs.hash()));
        validator.on_timeout(v0);
        assert!(validator.view() > v0);
        let moved = at(block_by_hash_response(&validator, &storage, &unknown, &mut signed));
        assert_eq!(moved.view, validator.view(), "the stale word is not served once the view moved");
        assert!(moved.verify(&gs.hash()));
        assert_eq!(signed.len(), 1, "replaced in place");
        let again = at(block_by_hash_response(&validator, &storage, &unknown, &mut signed));
        assert_eq!(again, moved, "within one view the kept answer is served");
    }

    /// SW-2, the metering half: a ~30-byte `Blocks` request makes this node read and assemble up
    /// to a ~6 MiB batch on the consensus loop, and nothing limited how often one peer could ask.
    /// Inbound sync requests are metered per requesting peer (the connection's own identity):
    /// [`SYNC_REQUEST_BURST`] back to back, [`SYNC_REQUEST_PER_SEC`] after; over it the answer is
    /// the protocol's own "nothing" — an empty batch or `Block(None)`, which an honest syncer
    /// already treats as "ask someone else" (SYNC-2's back-off) — so no request goes unanswered.
    #[test]
    fn inbound_sync_requests_are_metered_per_peer_and_answered_busy_over_the_limit() {
        use crate::admission::PeerLimiter;
        let pid = |seed: u8| PeerId::from(libp2p::identity::Keypair::ed25519_from_bytes([seed; 32]).unwrap().public());
        let limiter = PeerLimiter::new(SYNC_REQUEST_BURST, SYNC_REQUEST_PER_SEC);
        let (p1, p2) = (pid(1), pid(2));
        let mut peers: HashMap<PeerId, Peer> = HashMap::new();
        let (mut memory, mut global) = (PeerMemory::default(), SyncServeBudget::new());
        let req = SyncRequest::Blocks { from_height: 1, max: 100 };
        let mut admit_sync_request = |peers: &mut HashMap<PeerId, Peer>, limiter: &PeerLimiter, p: PeerId, t: Instant| {
            admit_sync_request(peers, &mut memory, limiter, &mut global, p, false, &req, t).serve()
        };
        let now = Instant::now();
        for i in 0..SYNC_REQUEST_BURST {
            assert!(admit_sync_request(&mut peers, &limiter, p1, now), "request {i} of the burst");
        }
        assert!(!admit_sync_request(&mut peers, &limiter, p1, now), "over the burst");
        assert!(admit_sync_request(&mut peers, &limiter, p2, now), "p2's bucket is its own");
        let later = now + Duration::from_secs(1);
        for i in 0..SYNC_REQUEST_PER_SEC as u32 {
            assert!(admit_sync_request(&mut peers, &limiter, p1, later), "refilled {i}");
        }
        assert!(!admit_sync_request(&mut peers, &limiter, p1, later));
        // A batch over the asker's own limit is answered `Busy`, never an empty batch (audit v6,
        // PROC-8): an empty batch is a miss, and the asker backed off a peer that had done nothing
        // wrong — for 5 s, then 10, 20 — after its own by-hash fetches at startup spent the bucket.
        assert!(
            matches!(refused_sync_response(&SyncRequest::Blocks { from_height: 1, max: 100 }), SyncResponse::Busy),
            "a batch over the peer's own limit must be answered busy, not empty"
        );
        assert!(matches!(refused_sync_response(&SyncRequest::BlockByHash(Hash::ZERO)), SyncResponse::Block(None)));
    }

    /// CN-2, the reconnect half: every per-peer meter lived on the `Peer` entry and
    /// `PeerDisconnected` removed it, so a reconnect bought a fresh burst of each — one peer id,
    /// ten reconnects, eighty sync requests served — and wiped the CN-1 back-off a sybil had
    /// earned. A peer that leaves is remembered (bounded, [`PEER_MEMORY_ENTRIES`]) and a reconnect
    /// restores its buckets and its back-off; one that leaves while holding our live batch
    /// request has missed it, exactly as a silent one has (CN-1).
    #[test]
    fn a_reconnect_restores_the_peers_meters_and_back_off_instead_of_resetting_them() {
        use crate::admission::PeerLimiter;
        let pid = |seed: u16| {
            let mut s = [7u8; 32];
            s[..2].copy_from_slice(&seed.to_le_bytes());
            PeerId::from(libp2p::identity::Keypair::ed25519_from_bytes(s).unwrap().public())
        };
        const CAP: usize = 256;
        let limiter = PeerLimiter::new(SYNC_REQUEST_BURST, SYNC_REQUEST_PER_SEC);
        let consensus = PeerLimiter::new(CONSENSUS_GOSSIP_BURST, CONSENSUS_GOSSIP_PER_SEC);
        let req = SyncRequest::Blocks { from_height: 1, max: 100 };
        let (mut peers, mut memory) = (HashMap::<PeerId, Peer>::new(), PeerMemory::default());
        let now = Instant::now();
        let p = pid(1);
        // Ten reconnects in the same instant: only the first burst is served.
        let mut served = 0;
        for _ in 0..10 {
            connect_peer(&mut peers, &mut memory, p, CAP);
            for _ in 0..SYNC_REQUEST_BURST {
                // A fresh global budget per request: this test is about the peer's own bucket.
                served += admit_sync_request(&mut peers, &mut memory, &limiter, &mut SyncServeBudget::new(), p, false, &req, now).serve() as u32;
            }
            for _ in 0..CONSENSUS_GOSSIP_BURST {
                on_consensus_gossip(&mut peers, &consensus, p, now);
            }
            disconnect_peer(&mut peers, &mut memory, p, false, now);
        }
        assert_eq!(served, SYNC_REQUEST_BURST, "ten reconnects must not buy ten bursts");
        connect_peer(&mut peers, &mut memory, p, CAP);
        assert_eq!(
            on_consensus_gossip(&mut peers, &consensus, p, now),
            GossipOutcome::Report(admission::Acceptance::Ignore),
            "the consensus bucket survives a reconnect"
        );
        // The CN-1 back-off survives one too, and leaving with our batch in hand is a miss.
        on_sync_batch_failed(&mut peers, p, now);
        disconnect_peer(&mut peers, &mut memory, p, true, now);
        connect_peer(&mut peers, &mut memory, p, CAP);
        assert_eq!(peers[&p].sync_backoff, SYNC_BACKOFF_BASE * 2, "two misses: the failed batch and the walk-out");
        assert!(peers[&p].sync_backoff_until.is_some_and(|u| u > now));
        // A peer rejected mid-connection (its entry dropped for a bad batch) is restored too.
        disconnect_peer(&mut peers, &mut memory, p, false, now);
        assert_eq!(admit_sync_request(&mut peers, &mut memory, &limiter, &mut SyncServeBudget::new(), p, false, &req, now), SyncAdmission::OverPeerLimit);
        // Bounded: the oldest record goes first, and a restored record leaves the memory.
        let mut memory = PeerMemory::default();
        let mut peers = HashMap::new();
        for i in 0..=PEER_MEMORY_ENTRIES as u16 {
            connect_peer(&mut peers, &mut memory, pid(1000 + i), CAP);
            disconnect_peer(&mut peers, &mut memory, pid(1000 + i), false, now);
        }
        assert_eq!(memory.len(), PEER_MEMORY_ENTRIES);
        assert!(!memory.by_id.contains_key(&pid(1000)), "the oldest record was evicted");
        connect_peer(&mut peers, &mut memory, pid(1001), CAP);
        assert_eq!(memory.len(), PEER_MEMORY_ENTRIES - 1, "a reconnected peer's record moves back to its entry");
        assert_eq!(memory.order.len(), memory.by_id.len());
    }

    /// CN-2, the global half: the per-peer bucket bounds one connection, not the node — 256
    /// inbound ids at 2 a second each was ~512 batch requests a second, each up to a ~6 MiB read.
    /// Many ids each inside their own budget are held to the node-wide one; a by-hash request is
    /// one block and stays outside it (see [`SyncServeBudget`]).
    #[test]
    fn many_peers_each_within_their_budget_are_held_to_the_global_sync_budget() {
        use crate::admission::PeerLimiter;
        let pid = |seed: u16| {
            let mut s = [9u8; 32];
            s[..2].copy_from_slice(&seed.to_le_bytes());
            PeerId::from(libp2p::identity::Keypair::ed25519_from_bytes(s).unwrap().public())
        };
        let limiter = PeerLimiter::new(SYNC_REQUEST_BURST, SYNC_REQUEST_PER_SEC);
        let blocks = SyncRequest::Blocks { from_height: 1, max: 100 };
        let (mut peers, mut memory, mut global) = (HashMap::new(), PeerMemory::default(), SyncServeBudget::new());
        let now = Instant::now();
        let ids: Vec<PeerId> = (0..64).map(pid).collect();
        let mut admit = |t: Instant, req: &SyncRequest| {
            ids.iter().map(|p| admit_sync_request(&mut peers, &mut memory, &limiter, &mut global, *p, false, req, t).serve() as u32).sum::<u32>()
        };
        // Two requests from each of 64 ids — a quarter of each one's own burst.
        let served = admit(now, &blocks) + admit(now, &blocks);
        assert_eq!(served, SYNC_SERVE_BURST, "128 requests, each within its peer's budget, against a node-wide burst");
        let later = now + Duration::from_secs(1);
        assert_eq!(admit(later, &blocks), SYNC_SERVE_PER_SEC as u32, "and the node-wide rate after it");
        // By-hash requests are not charged to it: each id still has its own tokens for them.
        assert_eq!(admit(later, &SyncRequest::BlockByHash(Hash::ZERO)), 64);
    }

    /// Audit v6, SYNC-3: eight stranger identities at their own full rate spend the node-wide
    /// budget — before, a lagging validator's batch request then got an empty answer and backed
    /// this node off. A validator peer draws on a share of its own first, so it is still served;
    /// and when that share is spent too it falls back to the general one, never below a
    /// stranger. A budget refusal is `NodeBusy` (answered `Busy`), an own-bucket one
    /// `OverPeerLimit` (answered `Busy` to a batch too since PROC-8, but still bounded by the bucket).
    #[test]
    fn stranger_identities_spending_the_sync_budget_cannot_starve_a_validator_peer() {
        use crate::admission::PeerLimiter;
        let pid = |seed: u8| PeerId::from(libp2p::identity::Keypair::ed25519_from_bytes([seed; 32]).unwrap().public());
        let limiter = PeerLimiter::new(SYNC_REQUEST_BURST, SYNC_REQUEST_PER_SEC);
        let blocks = SyncRequest::Blocks { from_height: 1, max: 100 };
        let (mut peers, mut memory, mut global) = (HashMap::new(), PeerMemory::default(), SyncServeBudget::new());
        let now = Instant::now();
        let strangers: Vec<PeerId> = (1..=8).map(pid).collect();
        let validator = pid(99);
        let mut busy = 0;
        for _ in 0..SYNC_REQUEST_BURST {
            for s in &strangers {
                if admit_sync_request(&mut peers, &mut memory, &limiter, &mut global, *s, false, &blocks, now) == SyncAdmission::NodeBusy {
                    busy += 1;
                }
            }
        }
        assert_eq!(busy, 8 * SYNC_REQUEST_BURST - SYNC_SERVE_BURST, "the strangers spent the general share, and heard busy past it");
        assert_eq!(
            admit_sync_request(&mut peers, &mut memory, &limiter, &mut global, pid(50), false, &blocks, now),
            SyncAdmission::NodeBusy,
            "a ninth stranger too"
        );
        for i in 0..SYNC_REQUEST_BURST {
            assert_eq!(
                admit_sync_request(&mut peers, &mut memory, &limiter, &mut global, validator, true, &blocks, now),
                SyncAdmission::Serve,
                "the validator's batch request {i} is served from its own share"
            );
        }
        // Its own bucket still binds it.
        assert_eq!(admit_sync_request(&mut peers, &mut memory, &limiter, &mut global, validator, true, &blocks, now), SyncAdmission::OverPeerLimit);

        // With the validators' share spent, a validator falls back to the general one.
        let mut global = SyncServeBudget::new();
        for _ in 0..SYNC_SERVE_BURST {
            assert!(global.allow(true, now));
        }
        assert!(global.allow(true, now), "the general share is still there for a validator");
        assert!(global.allow(false, now), "and for a stranger: the validators' share took nothing from it");
    }

    /// Audit v6, SYNC-3, the asker's side: a `Busy` answer to our batch is no miss — the peer's
    /// back-off and rank do not move — and the next request goes to another peer; the busy one
    /// is asked again once [`SYNC_BUSY_PAUSE`] passes, still ahead of a peer that missed.
    #[test]
    fn a_busy_answer_does_not_back_the_peer_off_and_the_next_request_goes_elsewhere() {
        let pid = |seed: u8| PeerId::from(libp2p::identity::Keypair::ed25519_from_bytes([seed; 32]).unwrap().public());
        let at = |h: u64| Peer { status: Some(Status { height: h, head_hash: Hash::ZERO, view: h, floor: 0 }), connected: true, ..Default::default() };
        let (busy, other) = (pid(1), pid(2));
        let mut peers: HashMap<PeerId, Peer> = [(busy, at(1_000)), (other, at(900))].into_iter().collect();
        let t0 = Instant::now();
        assert_eq!(pick_sync_peer(&peers, 43, 1_000, &[], t0), Some(busy));
        on_sync_busy(&mut peers, busy, t0);
        assert_eq!(peers[&busy].sync_backoff, Duration::ZERO, "no miss recorded");
        assert_eq!(peers[&busy].sync_backoff_until, None, "not backed off");
        assert_eq!(pick_sync_peer(&peers, 43, 1_000, &[], t0), Some(other), "the next request goes to another peer");
        assert_eq!(pick_sync_peer(&peers, 43, 1_000, &[other], t0), None, "the busy one sits out the pause");
        assert_eq!(pick_sync_peer(&peers, 43, 1_000, &[], t0 + SYNC_BUSY_PAUSE), Some(busy), "and is first again after it");
        // A peer that missed ranks behind it: busy is not a miss.
        back_off_sync_peer(peers.get_mut(&other).unwrap(), t0);
        assert_eq!(pick_sync_peer(&peers, 43, 1_000, &[], t0 + SYNC_BACKOFF_BASE + SYNC_BUSY_PAUSE), Some(busy));
    }

    /// CN-2, the off-loop half: a `Blocks` answer is read and assembled on a blocking worker, not
    /// on the loop that handles votes and proposals, under [`MAX_SYNC_SERVES_IN_FLIGHT`] slots —
    /// with every slot taken the request is refused (the caller answers it `Busy`) and no read
    /// starts.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_batch_is_served_off_the_loop_under_a_bounded_number_of_slots() {
        let slots = Arc::new(tokio::sync::Semaphore::new(MAX_SYNC_SERVES_IN_FLIGHT));
        let loop_thread = std::thread::current().id();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let (ran_tx, ran_rx) = std::sync::mpsc::channel();
        let (reply_tx, mut reply_rx) = mpsc::channel(1);
        let spawned = spawn_sync_serve(
            &slots,
            move || {
                ran_tx.send(std::thread::current().id()).unwrap();
                // Holds its worker until the test lets go — inline, this would wait out the timeout.
                let _ = release_rx.recv_timeout(Duration::from_secs(5));
                SyncResponse::Blocks(vec![])
            },
            move |r| async move {
                reply_tx.send(r).await.unwrap();
            },
        );
        assert!(spawned.is_ok());
        let ran_on = ran_rx.recv_timeout(Duration::from_secs(5)).expect("the serve ran");
        assert_ne!(ran_on, loop_thread, "the read ran on the calling thread");
        assert!(reply_rx.try_recv().is_err(), "the caller got control back before the answer was ready");
        release_tx.send(()).unwrap();
        let r = tokio::time::timeout(Duration::from_secs(5), reply_rx.recv()).await.unwrap().unwrap();
        assert!(matches!(r, SyncResponse::Blocks(b) if b.is_empty()));
        // Saturated: every slot held, the next serve is refused and its read never starts.
        let _held = slots.clone().acquire_many_owned(MAX_SYNC_SERVES_IN_FLIGHT as u32).await.unwrap();
        let ran = Arc::new(AtomicBool::new(false));
        let r2 = ran.clone();
        let spawned = spawn_sync_serve(&slots, move || { r2.store(true, SeqCst); SyncResponse::Blocks(vec![]) }, |_| async {});
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(spawned.is_err(), "a serve past the slots is refused, its reply handed back");
        assert!(!ran.load(SeqCst), "and reads nothing");
    }

    /// The startup check (H3): a genesis whose `hc_bundle` is not this build's guest is refused,
    /// and so is any genesis with an `aggregation` section — aggregation's shapes were measured
    /// for the retired bundle guest and are gated off until re-measured. A genesis without the
    /// section and with this build's guest starts.
    #[test]
    fn startup_refuses_another_guest_and_an_aggregation_section() {
        let mut gs = genesis_of(7, &[&key(1)], vec![], 2);
        let hc = gs.hc_bundle;
        assert!(check_build_runs_genesis(&gs, &[hc]).is_ok());
        let other = check_build_runs_genesis(&gs, &[[0xdead; 8]]).unwrap_err().to_string();
        assert!(other.contains("differs from the genesis hc_bundle"), "{other}");
        // The build's guests (v1, the branch-free v2 of INT-2 / GV-1, and v3's split
        // authorisation): a genesis naming any of them starts; one naming none — the retired
        // 2-in-2-out guest, say — does not.
        for named in ZkExecutor::known_hc_bundles() {
            gs.hc_bundle = named;
            // v3 comes with its auth guest (`startup_pairs_bundle_guest_v3_with_hc_auth`).
            gs.ledger.set_hc_auth((named == ZkExecutor::hc_hidden_bundle_v3()).then(ZkExecutor::hc_auth));
            assert!(check_build_runs_genesis(&gs, &ZkExecutor::known_hc_bundles()).is_ok());
        }
        gs.ledger.set_hc_auth(None);
        gs.hc_bundle = ZkExecutor::hc_legacy_bundle();
        let retired = check_build_runs_genesis(&gs, &ZkExecutor::known_hc_bundles()).unwrap_err().to_string();
        assert!(retired.contains("differs from the genesis hc_bundle"), "{retired}");
        gs.hc_bundle = hc;
        gs.ledger.set_aggregation(Some(randprotocol_core::ledger::aggregation::AggregationConfig {
            bond: 100 * randprotocol_core::UNITS_PER_RAND,
            max_covers: 3,
            subsidy_base: 100 * randprotocol_core::UNITS_PER_RAND,
            halving_blocks: 210_000,
            window: 256,
            admitted_shapes: vec![],
        }));
        let gated = check_build_runs_genesis(&gs, &[hc]).unwrap_err().to_string();
        assert!(gated.contains("block aggregation") && gated.contains("re-measured"), "{gated}");
        // And the second reason (the 2026-09-27 recursion-VM report, recommendation 5).
        assert!(gated.contains("RVM-1") && gated.contains("forged-aggregate exercise"), "{gated}");
    }

    /// Split authorisation: genesis `hc_auth` and bundle guest v3 come as a pair, and `hc_auth`
    /// must be this build's auth guest. v3 without `hc_auth` would recompute the v1 digest and
    /// admit nothing; `hc_auth` with a v1/v2 guest likewise (neither publishes the v3 digest); an
    /// unknown `hc_auth` is a guest no wallet of this build can prove.
    #[test]
    fn startup_pairs_bundle_guest_v3_with_hc_auth() {
        let mut gs = genesis_of(7, &[&key(1)], vec![], 2);
        let known = ZkExecutor::known_hc_bundles();
        gs.hc_bundle = ZkExecutor::hc_hidden_bundle_v3();
        gs.ledger.set_hc_auth(Some(ZkExecutor::hc_auth()));
        assert!(check_build_runs_genesis(&gs, &known).is_ok(), "v3 with this build's auth guest starts");
        gs.ledger.set_hc_auth(None);
        let bare = check_build_runs_genesis(&gs, &known).unwrap_err().to_string();
        assert!(bare.contains("v3 needs hc_auth"), "{bare}");
        gs.ledger.set_hc_auth(Some([0xdead; 8]));
        let unknown = check_build_runs_genesis(&gs, &known).unwrap_err().to_string();
        assert!(unknown.contains("not this build's auth guest"), "{unknown}");
        for old in [ZkExecutor::hc_hidden_bundle(), ZkExecutor::hc_hidden_bundle_v2()] {
            gs.hc_bundle = old;
            gs.ledger.set_hc_auth(Some(ZkExecutor::hc_auth()));
            let paired = check_build_runs_genesis(&gs, &known).unwrap_err().to_string();
            assert!(paired.contains("is not bundle guest v3"), "{paired}");
            gs.ledger.set_hc_auth(None);
            assert!(check_build_runs_genesis(&gs, &known).is_ok(), "v1/v2 without hc_auth: today's chains");
        }
    }

    /// The startup guard is independent of genesis validation (the 2026-09-28 interface fixes):
    /// a section `Genesis::validate` now accepts — its one admitted shape the pinned bundle header
    /// (IFACE-9), buildable by the rVM — still does not start. Every aggregation fix since rides
    /// node-only because of this refusal; it lifts only with the re-measurement it names. The
    /// message is not asserted here (it is the startup test's).
    #[test]
    fn startup_still_refuses_an_aggregation_section_that_validates() {
        use randprotocol_core::confidential::ConfidentialExecutor as _;
        use randprotocol_core::genesis::Genesis;
        let hc = ZkExecutor::hc_bundle();
        let shape = randprotocol_core::types::DeclaredShape {
            profile: randprotocol_core::types::FriProfile::Test,
            tier: randprotocol_core::types::BUNDLE_PROOF_TIER,
            program_log_height: 12,
            input_log_height: 10,
            keccak_log_height: 0,
            sha256_log_height: 0,
            public_log_height: randprotocol_core::types::BUNDLE_PUBLIC_LOG_HEIGHT,
            mem_log_height: 16,
        };
        crate::agg_executor::check_admitted_shape(&shape).expect("the rVM builds the pinned header");
        let mut file: Genesis = crate::storage::fixtures::genesis_file_of(7, &[&key(1)], vec![], 2);
        file.fri_profile = "test".into();
        file.hc_bundle = randprotocol_core::notes::word8_to_hex(&hc);
        file.aggregation = Some(randprotocol_core::ledger::aggregation::AggregationConfig {
            bond: 100 * randprotocol_core::UNITS_PER_RAND,
            max_covers: 3,
            subsidy_base: 100 * randprotocol_core::UNITS_PER_RAND,
            halving_blocks: 210_000,
            window: 256,
            admitted_shapes: vec![randprotocol_core::ledger::aggregation::AdmittedShape {
                shape,
                hc: Hash(randprotocol_core::notes::word8_to_bytes(&hc)),
                aggregate_program_digest: StubExecutor.aggregate_program_digest(&shape).unwrap(),
            }],
        });
        let gs = file.build(&StubExecutor).expect("the section validates");
        assert!(gs.ledger.aggregation().is_some());
        assert!(check_build_runs_genesis(&gs, &[hc]).is_err(), "a validating aggregation genesis still does not start");
    }

    /// The aggregation gate survives a restart: it lives in the genesis file, so a reloaded
    /// ledger must carry it — a node that resumed without it would compute state-2 roots and
    /// refuse every aggregation action by name, forking off a chain-9 fleet at its first restart.
    #[test]
    fn a_restart_restores_the_aggregation_gate() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let mut gs = genesis_of(7, &[&key(1)], vec![], 2);
        let cfg = randprotocol_core::ledger::aggregation::AggregationConfig {
            bond: 100 * randprotocol_core::UNITS_PER_RAND,
            max_covers: 3,
            subsidy_base: 100 * randprotocol_core::UNITS_PER_RAND,
            halving_blocks: 210_000,
            window: 256,
            admitted_shapes: vec![],
        };
        gs.ledger.set_aggregation(Some(cfg.clone()));
        storage.init_genesis(&gs).unwrap();
        let reloaded = reload_ledger(&storage, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.aggregation(), Some(&cfg));
        assert_eq!(
            reloaded.state_root(),
            gs.ledger.state_root(),
            "the reloaded ledger hashes the gated state-3 root, not state-2"
        );
    }

    /// Tree aggregation (R4): the `aggregation_tree` section lives in the genesis file beside
    /// `aggregation`, and `load_ledger` comes back without it — a restarted node that kept running
    /// without it would refuse, as `TreeNotAdmitted`, every tree aggregate its peers admit.
    #[test]
    fn a_restart_restores_the_aggregation_tree() {
        use randprotocol_core::ledger::aggregation::{RvmHeights, TreeConfig, TreeStepPin};
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let mut gs = genesis_of(7, &[&key(1)], vec![], 2);
        let shape = randprotocol_core::types::DeclaredShape {
            profile: randprotocol_core::types::FriProfile::Test,
            tier: 14,
            program_log_height: 13,
            input_log_height: 12,
            keccak_log_height: 0,
            sha256_log_height: 0,
            public_log_height: 2,
            mem_log_height: 18,
        };
        let h = RvmHeights { tier: 19, reg_log_height: 20, ram_log_height: 20, poseidon2_log_height: 15, reduce_log_height: 16 };
        let tree = TreeConfig {
            shape,
            leaf_size: 1,
            max_depth: 1,
            leaf: h,
            vk_leaf: [1; 4],
            steps: vec![TreeStepPin { heights: h, program_digest: [2; 4], key: [3; 4] }],
        };
        gs.ledger.set_aggregation(Some(randprotocol_core::ledger::aggregation::AggregationConfig {
            bond: 100 * randprotocol_core::UNITS_PER_RAND,
            max_covers: 3,
            subsidy_base: 100 * randprotocol_core::UNITS_PER_RAND,
            halving_blocks: 210_000,
            window: 256,
            admitted_shapes: vec![],
        }));
        gs.ledger.set_aggregation_tree(Some(tree.clone()));
        storage.init_genesis(&gs).unwrap();
        let reloaded = reload_ledger(&storage, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.aggregation_tree(), Some(&tree));
        assert_eq!(reloaded.state_root(), gs.ledger.state_root(), "a genesis parameter, never in the state root");
    }

    /// The staking gate (audit v4, STAKE-2) survives a restart the same way: it lives in the
    /// genesis file, `load_ledger` comes back without it, and a node that kept running without
    /// it would compute `rand-state-2` roots against peers on `rand-state-5`, refuse nothing the
    /// budget refuses and seat bonds an epoch early — a fork at its first restart.
    #[test]
    fn a_restart_restores_the_staking_gate() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let mut g = crate::storage::fixtures::genesis_file_of(7, &[&key(1)], vec![], 2);
        let cfg = randprotocol_core::genesis::StakingConfig {
            faucet_budget_per_epoch: 100 * randprotocol_core::UNITS_PER_RAND,
            bond_activation_epochs: 2,
            ..Default::default()
        };
        g.staking = Some(cfg.clone());
        let gs = g.build(&StubExecutor).unwrap();
        storage.init_genesis(&gs).unwrap();
        assert!(storage.load_ledger(&StubExecutor).unwrap().staking().is_none(), "storage does not hold the gate");
        let reloaded = reload_ledger(&storage, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.staking(), Some(&cfg));
        assert_eq!(reloaded.state_root(), gs.ledger.state_root(), "the reloaded ledger hashes the gated state-5 root");
        assert_eq!(reloaded, gs.ledger);
    }

    /// Audit v6, STAKE-2: the admitted set survives a restart — it is state, so storage holds
    /// it — and so does the flag that gives it meaning, which lives in the genesis file's
    /// `staking` section. A node that came back without either would compute another state root
    /// than its peers (the `rand-state-admitted-1` wrapper) and judge the admitted key's
    /// registration differently: a fork at its first restart.
    #[test]
    fn a_restart_restores_the_admitted_set() {
        use crate::storage::fixtures::{admission_genesis, admit_tx, make_block};
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let (a, b, c, d) = (key(1), key(2), key(3), key(4));
        let gs = admission_genesis(&[&a, &b, &c, &d]);
        storage.init_genesis(&gs).unwrap();
        let newcomer = key(9);
        let mut ledger = gs.ledger.clone();
        // Three of four vote the newcomer in, in a block the first validator proposes.
        let proposer = gs.validators.iter().next().unwrap().address();
        let proposer = [&a, &b, &c, &d].into_iter().find(|k| k.address() == proposer).unwrap();
        let vote = admit_tx(&ledger, &newcomer, &[&a, &b, &c]);
        let b1 = make_block(&gs.block, &mut ledger, vec![vote], proposer);
        storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        assert!(ledger.admitted().contains(&newcomer.address()));

        let bare = storage.load_ledger(&StubExecutor).unwrap();
        assert!(bare.staking().is_none(), "storage does not hold the gate");
        assert!(bare.admitted().contains(&newcomer.address()), "but it holds the set");
        assert_ne!(bare.state_root(), ledger.state_root(), "without the gate the root is another chain's");
        let reloaded = reload_ledger(&storage, &gs, &StubExecutor).unwrap();
        assert!(reloaded.staking().is_some_and(|s| s.admission_by_vote()));
        assert_eq!(reloaded.admitted(), ledger.admitted());
        assert_eq!(reloaded.state_root(), ledger.state_root(), "the same state root after the restart");
        assert_eq!(reloaded, ledger);
    }

    /// Audit v6, STAKE-1: a slash survives a restart — the jail and the cut stake are state
    /// storage holds — and so does the section that gives them meaning, from the genesis file: the
    /// reloaded ledger keeps the jailed key out and hashes the same `rand-state-slashing-1` root.
    #[test]
    fn a_restart_restores_the_slash_and_the_jail() {
        use crate::storage::fixtures::{make_block, slash_tx, slashing_genesis};
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let keys = [key(1), key(2), key(3), key(4)];
        let gs = slashing_genesis(&keys.iter().collect::<Vec<_>>());
        storage.init_genesis(&gs).unwrap();
        let proposer = keys.iter().find(|k| k.address() == gs.validators.leader(1)).unwrap();
        let offender = keys.iter().find(|k| k.address() != proposer.address()).unwrap();
        let mut ledger = gs.ledger.clone();
        let evidence = slash_tx(&ledger, offender, 1, 1);
        let b1 = make_block(&gs.block, &mut ledger, vec![evidence], proposer);
        storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let bare = storage.load_ledger(&StubExecutor).unwrap();
        assert!(bare.staking().is_none(), "storage does not hold the section");
        assert_eq!(bare.jailed(), ledger.jailed(), "but it holds the jail");
        let reloaded = reload_ledger(&storage, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.state_root(), ledger.state_root());
        assert_eq!(reloaded, ledger);
        assert!(!reloaded.derive_next_set(1).contains(&offender.address()));
    }

    /// Audit v6, STAKE-2: the testnet marker survives a restart the same way — it lives in the
    /// genesis file, `load_ledger` comes back without it, and a node that kept running without it
    /// would tell every wallet and explorer a testnet is not one.
    #[test]
    fn a_restart_restores_the_testnet_marker() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let mut g = crate::storage::fixtures::genesis_file_of(7, &[&key(1)], vec![], 2);
        g.testnet = Some(true);
        let gs = g.build(&StubExecutor).unwrap();
        storage.init_genesis(&gs).unwrap();
        assert!(!storage.load_ledger(&StubExecutor).unwrap().testnet(), "storage does not hold the marker");
        let reloaded = reload_ledger(&storage, &gs, &StubExecutor).unwrap();
        assert!(reloaded.testnet(), "restored from the genesis state");
        assert_eq!(reloaded, gs.ledger, "and it is not state");
    }

    /// PST-1: genesis `program_state.refuse_panics` survives a restart the same way — a node that
    /// came back without it would apply a panicked invoke its peers refuse.
    #[test]
    fn a_restart_restores_the_refuse_panics_rule() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let mut g = crate::storage::fixtures::rpl2_genesis_file(7);
        g.program_state.as_mut().unwrap().refuse_panics = true;
        let gs = g.build(&StubExecutor).unwrap();
        assert!(gs.ledger.refuse_panicked_invokes());
        storage.init_genesis(&gs).unwrap();
        assert!(!storage.load_ledger(&StubExecutor).unwrap().refuse_panicked_invokes(), "storage does not hold the rule");
        let reloaded = reload_ledger(&storage, &gs, &StubExecutor).unwrap();
        assert!(reloaded.refuse_panicked_invokes(), "restored from the genesis state");
        assert_eq!(reloaded, gs.ledger, "and it is not state");
    }

    /// The program cap survives a restart the same way: it lives in the genesis file, and
    /// `load_ledger` alone comes back at the 4 096-word default — so a v0.4 node that resumed
    /// without `reload_ledger` setting it would refuse, as `ProgramTooLarge`, a deploy its peers
    /// admit, and fork off at the first large program after its first restart.
    #[test]
    fn a_restart_restores_the_program_cap() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let mut gs = genesis_of(7, &[&key(1)], vec![], 2);
        gs.ledger.set_max_program_words(gas::MAX_PROGRAM_WORDS_LIMIT);
        storage.init_genesis(&gs).unwrap();
        assert_eq!(storage.load_ledger(&StubExecutor).unwrap().max_program_words(), gas::MAX_PROGRAM_WORDS);
        let reloaded = reload_ledger(&storage, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.max_program_words(), gas::MAX_PROGRAM_WORDS_LIMIT);
        assert_eq!(reloaded, gs.ledger);
    }

    /// The v0.6 switch (`hardening_v6`, ZKV-11's pc window first) survives a restart the same way: `load_ledger` comes back with
    /// it off, and a node that kept it off would apply a deploy its peers refuse.
    #[test]
    fn a_restart_restores_the_hardening_v6_switch() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let mut gs = genesis_of(7, &[&key(1)], vec![], 2);
        gs.ledger.set_hardening_v6(true);
        storage.init_genesis(&gs).unwrap();
        assert!(!storage.load_ledger(&StubExecutor).unwrap().hardening_v6());
        let reloaded = reload_ledger(&storage, &gs, &StubExecutor).unwrap();
        assert!(reloaded.hardening_v6(), "restored from the genesis state");
    }

    /// Split authorisation's auth guest survives a restart the same way (review M-2): a node that
    /// came back without `hc_auth` would recompute the v1 bundle digest and refuse every v3 bundle
    /// its peers apply — a fork at its first transaction after the restart.
    #[test]
    fn a_restart_restores_hc_auth() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let mut gs = genesis_of(7, &[&key(1)], vec![], 2);
        gs.ledger.set_hc_auth(Some([21; 8]));
        storage.init_genesis(&gs).unwrap();
        assert_eq!(storage.load_ledger(&StubExecutor).unwrap().hc_auth(), None);
        let reloaded = reload_ledger(&storage, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.hc_auth(), Some([21; 8]), "restored from the genesis state");
    }

    /// Private multisig phase 4: `hc_auth_multisig` must be this build's msauth guest.
    #[test]
    fn startup_refuses_an_hc_auth_multisig_this_build_does_not_carry() {
        let mut gs = genesis_of(7, &[&key(1)], vec![], 2);
        let known = ZkExecutor::known_hc_bundles();
        gs.hc_bundle = ZkExecutor::hc_hidden_bundle_v3();
        gs.ledger.set_hc_auth(Some(ZkExecutor::hc_auth()));
        gs.ledger.set_hc_auth_multisig(Some(ZkExecutor::hc_auth_multisig()));
        assert!(check_build_runs_genesis(&gs, &known).is_ok());
        gs.ledger.set_hc_auth_multisig(Some([0xdead; 8]));
        let e = check_build_runs_genesis(&gs, &known).unwrap_err().to_string();
        assert!(e.contains("not this build's multisig auth guest"), "{e}");
        assert!(e.contains(&randprotocol_core::notes::word8_to_hex(&ZkExecutor::hc_auth_multisig())), "names this build's: {e}");
    }

    /// `hc_auth_multisig` survives a restart like `hc_auth`: a node that came back without it
    /// would refuse every multisig spend its peers apply — a fork at its first restart.
    #[test]
    fn a_restart_restores_hc_auth_multisig() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let mut gs = genesis_of(7, &[&key(1)], vec![], 2);
        gs.ledger.set_hc_auth(Some([21; 8]));
        gs.ledger.set_hc_auth_multisig(Some([23; 8]));
        storage.init_genesis(&gs).unwrap();
        assert_eq!(storage.load_ledger(&StubExecutor).unwrap().hc_auth_multisig(), None);
        assert_eq!(reload_ledger(&storage, &gs, &StubExecutor).unwrap().hc_auth_multisig(), Some([23; 8]));
    }

    /// v0.6.8: core's `kem_ek_is_valid` (genesis `bridge.fees.recipient`) agrees with the KEM the
    /// node seals with (`address::to_research`, `ml_kem`'s own check) on a real wallet's key, on
    /// the zero key, and on keys with one coefficient at and past the modulus.
    #[test]
    fn the_core_kem_check_agrees_with_ml_kem() {
        use randprotocol_core::notes::{kem_ek_is_valid, ShieldedAddress, KEM_EK_BYTES};
        let real = randprotocol_zkvm::address::address_of(&randprotocol_zkvm::notes::SpendKey::random().viewing_key());
        let mut cases = vec![real.kem_ek.clone(), vec![0; KEM_EK_BYTES], vec![0xff; KEM_EK_BYTES]];
        for (i, triple) in [[0x01, 0x0d, 0x00], [0x00, 0x10, 0xd0], [0x00, 0x0d, 0xd0]].into_iter().enumerate() {
            let mut k = real.kem_ek.clone();
            k[3 * (i + 7)..3 * (i + 7) + 3].copy_from_slice(&triple);
            cases.push(k);
        }
        for kem_ek in cases {
            let ours = kem_ek_is_valid(&kem_ek);
            let theirs = randprotocol_zkvm::address::to_research(&ShieldedAddress { pk: [1; 8], kem_ek }).is_ok();
            assert_eq!(ours, theirs);
        }
        assert!(kem_ek_is_valid(&real.kem_ek));
    }

    /// The gas section (design 2026-09-28 §4.2, §4.3, §7.1) survives a restart the same way:
    /// `load_ledger` comes back at `None`, and a node that kept it would run without the prices
    /// and the bundle gas limit its peers enforce.
    #[test]
    fn a_restart_restores_the_gas_section() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let mut gs = genesis_of(7, &[&key(1)], vec![], 2);
        gs.ledger.set_gas(Some(gas::GasConfig {
            gas_price: 100,
            byte_price: 800,
            bundle_gas_limit: 22_527,
            metering: gas::GasMetering::Circuit,
            dynamic: None,
        }));
        storage.init_genesis(&gs).unwrap();
        assert!(storage.load_ledger(&StubExecutor).unwrap().gas().is_none());
        let reloaded = reload_ledger(&storage, &gs, &StubExecutor).unwrap();
        let g = reloaded.gas().expect("restored from the genesis state");
        assert_eq!(g.gas_price, 100);
        assert_eq!(g.byte_price, 800);
        assert_eq!(g.bundle_gas_limit, 22_527);
    }

    /// Issue #118: genesis `proof_window_blocks` survives a restart. `load_ledger` comes back at
    /// `None`, 256/256, and a node that kept it would refuse a bundle whose anchor or `time` is
    /// 257..window blocks old — admitted and applied by its peers: a fork at the first one.
    #[test]
    fn a_restart_restores_the_proof_window() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let mut gs = genesis_of(7, &[&key(1)], vec![], 2);
        gs.ledger.set_proof_window_blocks(Some(1024));
        storage.init_genesis(&gs).unwrap();
        assert_eq!(storage.load_ledger(&StubExecutor).unwrap().proof_window_blocks(), None, "storage does not hold it");
        let mut reloaded = reload_ledger(&storage, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.proof_window_blocks(), Some(1024), "restored from the genesis state");
        reloaded.set_height(1000);
        assert!(reloaded.time_in_window(0), "a time 1 000 blocks old is inside the restored window");
    }

    /// BIND-1 (audit v6): the binding domain survives a restart the same way. `load_ledger`
    /// comes back at `ChainId`, and a node that kept it on a `binding_domain: 1` chain would
    /// recompute every binding and signed message without the genesis hash: refusing what its
    /// peers apply, admitting what any chain sharing the id would — a fork at its first
    /// transaction after the restart.
    #[test]
    fn a_restart_restores_the_binding_domain() {
        use randprotocol_core::BindingDomain;
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let mut gs = genesis_of(7, &[&key(1)], vec![], 2);
        gs.ledger.set_binding_domain(BindingDomain::Genesis(gs.hash()));
        storage.init_genesis(&gs).unwrap();
        assert_eq!(storage.load_ledger(&StubExecutor).unwrap().binding_domain(), &BindingDomain::ChainId, "storage does not hold it");
        let reloaded = reload_ledger(&storage, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.binding_domain(), &BindingDomain::Genesis(gs.hash()), "restored from the genesis state");
        // A chain-id-bound mint (today's) is refused on the reloaded ledger and a genesis-bound one
        // is admitted — the restored domain is the one that decides.
        let env = randprotocol_core::Envelope { kem_ct: vec![1; 8], to_receiver: vec![], to_sender: vec![], body: vec![2; 8] };
        let chain_id = Transaction::mint(7, [5; 8], 0, [6; 8], env.clone(), 1, &key(1), &StubExecutor);
        let bound = Transaction::mint_in(reloaded.binding_domain(), 7, [5; 8], 0, [6; 8], env, 1, &key(1), &StubExecutor);
        assert_eq!(reloaded.validate(&chain_id, &StubExecutor), Err(randprotocol_core::TxError::BadMintSignature));
        assert_eq!(reloaded.validate(&bound, &StubExecutor), Ok(()));
        // Without the field (chain 18) a restart keeps the chain-id domain and today's mint.
        let plain = genesis_of(7, &[&key(1)], vec![], 2);
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        storage.init_genesis(&plain).unwrap();
        let reloaded = reload_ledger(&storage, &plain, &StubExecutor).unwrap();
        assert_eq!(reloaded.binding_domain(), &BindingDomain::ChainId);
        assert_eq!(reloaded.validate(&chain_id, &StubExecutor), Ok(()));
    }

    /// Multisig accounts: the register is state, never re-seeded from the file, but the file and
    /// the database must agree that the chain has one — a node on one side of it would hash
    /// `rand-state-multisig-1` against peers that do not, or refuse every multisig action they
    /// apply. Each way round is refused by name.
    #[test]
    fn a_database_without_a_multisig_register_is_refused_under_a_genesis_with_the_section() {
        use crate::storage::fixtures::{multisig_genesis, multisig_genesis_file};
        let with = multisig_genesis(7);
        let mut without = multisig_genesis_file(7);
        without.multisig = None;
        let without = without.build(&StubExecutor).unwrap();

        // Written under a genesis without the section, started under one with it.
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        storage.init_genesis(&without).unwrap();
        let err = reload_ledger(&storage, &with, &StubExecutor).unwrap_err().to_string();
        assert!(err.contains("has a multisig section but the database holds no multisig register"), "{err}");

        // And the other way round.
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        storage.init_genesis(&with).unwrap();
        let err = reload_ledger(&storage, &without, &StubExecutor).unwrap_err().to_string();
        assert!(err.contains("has no multisig section but the database holds a multisig register"), "{err}");
        // Agreeing, it starts with the register it stored.
        let reloaded = reload_ledger(&storage, &with, &StubExecutor).unwrap();
        assert_eq!(reloaded.multisig(), with.ledger.multisig());
        assert_eq!(reloaded, with.ledger);
    }

    /// The four call-limits parameters survive a restart the same way: `load_ledger` comes back
    /// at today's caps, and a node that kept them would disagree with its peers about which
    /// proofs, blocks, envelopes and deploys fit.
    #[test]
    fn a_restart_restores_the_call_limits() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let mut gs = genesis_of(7, &[&key(1)], vec![], 2);
        gs.ledger.set_max_proof_bytes(8 << 20);
        gs.ledger.set_max_block_bytes(20 << 20);
        gs.ledger.set_max_call_envelope_bytes(65_536);
        gs.ledger.set_max_program_public_words(32_768);
        storage.init_genesis(&gs).unwrap();
        let stored = storage.load_ledger(&StubExecutor).unwrap();
        assert_eq!(stored.max_proof_bytes(), gas::MAX_PROOF_BYTES);
        assert_eq!(stored.max_block_bytes(), gas::MAX_BLOCK_BYTES);
        assert_eq!(stored.max_call_envelope_bytes(), randprotocol_core::types::actions::MAX_CALL_ENVELOPE_BYTES);
        assert_eq!(stored.max_program_public_words(), gas::MAX_PROGRAM_PUBLIC_WORDS);
        let reloaded = reload_ledger(&storage, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.max_proof_bytes(), 8 << 20);
        assert_eq!(reloaded.max_block_bytes(), 20 << 20);
        assert_eq!(reloaded.max_call_envelope_bytes(), 65_536);
        assert_eq!(reloaded.max_program_public_words(), 32_768);
        assert_eq!(reloaded, gs.ledger);
    }

    /// Spec 2026-09-26 §2.4: the exact envelope size survives a restart too — `load_ledger`
    /// comes back at `None`, and a node that kept it would admit envelopes its peers refuse.
    #[test]
    fn a_restart_restores_envelope_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let mut gs = genesis_of(7, &[&key(1)], vec![], 2);
        gs.ledger.set_envelope_bytes(Some(randprotocol_core::notes::MEMO_ENVELOPE_BYTES));
        storage.init_genesis(&gs).unwrap();
        assert_eq!(storage.load_ledger(&StubExecutor).unwrap().envelope_bytes(), None);
        let reloaded = reload_ledger(&storage, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.envelope_bytes(), Some(randprotocol_core::notes::MEMO_ENVELOPE_BYTES));
    }

    /// Task 6 (spec 2026-09-26 §2.4): the faucet's mint follows the chain's own declared
    /// envelope format, not always the legacy shape. On a plain genesis it seals the legacy way
    /// and the ledger admits it; on a genesis declaring `envelope_bytes: 1860` the same call
    /// produces a 1 860-byte envelope, and *that* is what the ledger admits — sealing the old,
    /// shorter way here is exactly what a validator running yesterday's binary would do, and the
    /// ledger refuses it (`EnvelopeSize`), which is the red this test starts from.
    #[test]
    fn a_faucet_mint_is_sealed_in_the_chains_declared_envelope_format() {
        // The real executor, not `StubExecutor`: `faucet_mint_tx`'s `debug_assert_eq!` checks the
        // sealed note's own commitment against `ConfidentialExecutor::note_commitment`, and those
        // two agree only under a real `ZkExecutor` (`StubExecutor::note_commitment` hashes under
        // a distinct `rand-stub-note` domain, so the assert would fire — in *every* debug build,
        // not just `--release` — for a reason unrelated to what this test is about). Cheap here:
        // a bundle-less mint proves nothing, so this costs no proving key or STARK verify.
        let ex = ZkExecutor::new(randprotocol_zkvm::machine::FriProfile::Test);
        let to = crate::storage::fixtures::payout(9);

        // The plain chain: legacy format, and the ledger admits it.
        let gs = crate::storage::fixtures::genesis(1);
        let tx = faucet_mint_tx(gs.ledger.binding_domain(), gs.ledger.chain_id(), gs.ledger.envelope_bytes(), &to, 1_000, gs.ledger.height(), &key(1), &ex)
            .unwrap();
        let randprotocol_core::types::Action::Mint { envelope, .. } = &tx.action else { panic!("not a mint") };
        assert_ne!(envelope.len(), randprotocol_core::notes::MEMO_ENVELOPE_BYTES, "the legacy shape is shorter");
        assert_eq!(gs.ledger.validate(&tx, &ex), Ok(()));

        // The memo chain: the mint's envelope is exactly `envelope_bytes` long, and the ledger
        // admits it too.
        let mut memo_gs = crate::storage::fixtures::genesis(1);
        memo_gs.ledger.set_envelope_bytes(Some(randprotocol_core::notes::MEMO_ENVELOPE_BYTES));
        let tx = faucet_mint_tx(
            memo_gs.ledger.binding_domain(),
            memo_gs.ledger.chain_id(),
            memo_gs.ledger.envelope_bytes(),
            &to,
            1_000,
            memo_gs.ledger.height(),
            &key(1),
            &ex,
        )
        .unwrap();
        let randprotocol_core::types::Action::Mint { envelope, .. } = &tx.action else { panic!("not a mint") };
        assert_eq!(memo_gs.ledger.validate(&tx, &ex), Ok(()));
        assert_eq!(envelope.len(), randprotocol_core::notes::MEMO_ENVELOPE_BYTES);
    }

    /// HB-1 (zkVM/ISA review, low): a `kem_ek` of the right length (1 184 bytes) that is not an
    /// ML-KEM-768 encapsulation key — a coefficient past q — panicked the vendored
    /// `Envelope::seal` (`.expect("valid encapsulation key")`), and the faucet seals on the node's
    /// own loop (`Node::mint`), so one `rand_mint` call with such an address took the node down.
    /// Now it is the faucet's error, like a wrong-length key already was; every node path that
    /// seals to an address it was handed goes through the same `address::to_research` check.
    #[test]
    fn a_faucet_mint_to_an_invalid_ml_kem_key_is_an_error_not_a_panic() {
        let ex = ZkExecutor::new(randprotocol_zkvm::machine::FriProfile::Test);
        let gs = crate::storage::fixtures::genesis(1);
        let mut to = crate::storage::fixtures::payout(9);
        to.kem_ek = vec![0xff; randprotocol_core::notes::KEM_EK_BYTES];
        let got = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            faucet_mint_tx(gs.ledger.binding_domain(), gs.ledger.chain_id(), gs.ledger.envelope_bytes(), &to, 1_000, gs.ledger.height(), &key(1), &ex)
        }));
        let err = got.expect("the finding: sealing to a length-valid bad key panics").expect_err("refused");
        assert!(err.contains("not a valid ML-KEM-768 encapsulation key"), "{err}");
        // Issue #217: the same for an ML-KEM-1024 and a hybrid key — length-valid (tagged) bytes
        // that fail the modulus check are an error, not a panic inside the KEM.
        use randprotocol_core::kem::KemScheme;
        for (s, what) in [(KemScheme::MlKem1024, "ML-KEM-1024"), (KemScheme::XWingMlKem1024, "ML-KEM-1024")] {
            to.kem_ek = s.encode(&vec![0xff; s.raw_ek_len()]);
            let got = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                faucet_mint_tx(gs.ledger.binding_domain(), gs.ledger.chain_id(), gs.ledger.envelope_bytes(), &to, 1_000, gs.ledger.height(), &key(1), &ex)
            }));
            let err = got.unwrap_or_else(|_| panic!("{s}: sealing to a bad key panics")).expect_err("refused");
            assert!(err.contains(&format!("not a valid {what} encapsulation key")), "{s}: {err}");
            // A wrong length under a tag is refused too.
            to.kem_ek.pop();
            let err = faucet_mint_tx(gs.ledger.binding_domain(), gs.ledger.chain_id(), gs.ledger.envelope_bytes(), &to, 1_000, gs.ledger.height(), &key(1), &ex)
                .expect_err("refused");
            assert!(err.contains("bytes"), "{s}: {err}");
        }
    }

    /// Issue #217: a faucet mint to a valid ML-KEM-1024 or hybrid address seals (the envelope is
    /// its scheme's, as long as the memo envelope plus the longer ciphertext), and the node refuses
    /// it before the KEM activation and passes it from it; ML-KEM-768 at every height.
    #[test]
    fn a_faucet_mint_to_a_tagged_kem_address_waits_for_the_kem_height() {
        use randprotocol_core::kem::KemScheme;
        use randprotocol_core::pq_policy::PqPolicy;
        let ex = ZkExecutor::new(randprotocol_zkvm::machine::FriProfile::Test);
        let gs = crate::storage::fixtures::genesis(1);
        let vk = randprotocol_zkvm::notes::SpendKey([4; 8]).viewing_key();
        for s in KemScheme::ALL {
            let to = randprotocol_zkvm::pq_kem::address_of(&vk, s);
            let unset = faucet_kem_allowed(&PqPolicy::unscheduled(), &to, 1_000);
            assert_eq!(unset.is_ok(), !s.is_tagged(), "{s}: {unset:?}");
            assert!(faucet_kem_allowed(&PqPolicy::unscheduled().with_kem_activation(Some(5)), &to, 5).is_ok());
            let memo = Some(randprotocol_core::notes::MEMO_ENVELOPE_BYTES);
            let tx = faucet_mint_tx(gs.ledger.binding_domain(), gs.ledger.chain_id(), memo, &to, 1_000, 1, &key(1), &ex).unwrap();
            let randprotocol_core::Action::Mint { envelope, cm, .. } = &tx.action else { panic!("a mint") };
            assert_eq!(envelope.len(), randprotocol_core::notes::MEMO_ENVELOPE_BYTES + s.envelope_overhead(), "{s}");
            let keys = randprotocol_zkvm::pq_kem::ScanKeys::of(&vk);
            assert_eq!(keys.open_as_receiver(envelope, *cm).map(|(_, n)| n.amount), Some(1_000), "{s}");
        }
    }

    /// The 2026-09-27 reviews' coverage gap: nothing caught a panic inside proof verification,
    /// and the admission worker is a `spawn_blocking` task that reports its verdict at the end —
    /// so a proof that panicked Plonky3 killed the task, no verdict was ever sent, the worker slot
    /// (`verify_in_flight`, four of them) was never given back and the gossip message was never
    /// reported. Four such proofs and the node verified nothing more. The worker's body now runs
    /// under `guard_verify`: a panic is a `VerifierPanicked` verdict (non-permanent: Ignore, never
    /// cached), which `on_verdict` handles like any other.
    #[test]
    fn a_panic_inside_admission_verification_is_a_verdict_not_a_dead_worker() {
        let got = std::panic::catch_unwind(|| guard_verify(|| panic!("index out of bounds: the len is 3 but the index is 7")));
        let verdict = got.expect("the finding: the panic escapes the worker");
        assert!(matches!(&verdict, Err(randprotocol_core::TxError::VerifierPanicked(m)) if m.contains("index out of bounds")), "{verdict:?}");
        assert!(!admission::is_permanent(&verdict.unwrap_err()), "never cached");
        assert_eq!(guard_verify(|| Ok(())), Ok(()), "a verdict passes through");
        assert_eq!(guard_verify(|| Err(randprotocol_core::TxError::BadDigest)), Err(randprotocol_core::TxError::BadDigest));
    }

    /// Audit v7 addendum, SYNC-5 / CON-6 (#120): the deferral rests on the largest *unsigned*
    /// Status any peer claims, so one connection claiming a huge height stopped every by-hash
    /// fetch — the locked-block fetch and the attempt counter behind CON-6's fall-back included —
    /// for as long as it kept claiming. The deferral is bounded per block: once a block has waited
    /// [`FETCH_DEFER_GRACE`] for the batch sync to bring it, it is fetched anyway, and the attempts
    /// and the fall-back run as they did before the gate.
    #[test]
    fn a_claimed_height_defers_a_fetch_only_for_the_grace_period() {
        let t0 = Instant::now();
        assert!(!fetch_deferred(100, 100, None, t0), "not behind: fetch");
        assert!(fetch_deferred(1_000_000, 100, None, t0), "a first deferral, on a peer's claim");
        assert!(fetch_deferred(1_000_000, 100, Some(t0), t0 + FETCH_DEFER_GRACE / 2), "still inside the grace");
        assert!(
            !fetch_deferred(1_000_000, 100, Some(t0), t0 + FETCH_DEFER_GRACE),
            "a claim that has not brought the block in the grace period no longer holds the fetch back"
        );
        assert!(!fetch_deferred(101, 100, Some(t0), t0), "one behind is a live parent, as before");
    }

    /// One network command a [`bare_node`] sent: a gossip publish, a sync request, or a gossip
    /// validation report.
    #[allow(clippy::large_enum_variant)] // a test's handful of commands: boxing buys nothing
    enum Seen {
        Broadcast(GossipMessage),
        Sync(PeerId, SyncRequest),
        Report(libp2p::gossipsub::MessageAcceptance),
        Stem(PeerId, Transaction),
    }

    /// A `Node` over `storage` and `hs` with no swarm, RPC or loop behind it, for tests that call
    /// its methods directly. The broadcasts, sync requests (reply dropped) and validation reports
    /// the node sends are forwarded to the returned receiver (a dropped reply is a send that got
    /// no request id, which the node already handles), so a test reads exactly what the node
    /// asked the network to do.
    fn bare_node(storage: Storage, gs: GenesisState, hs: HotStuff) -> (Node, mpsc::UnboundedReceiver<Seen>) {
        bare_node_with(storage, gs, hs, false)
    }

    /// [`bare_node`] whose network answers each sync request with a real request id (from a
    /// request-response behaviour with no swarm behind it, which only queues the request), so a
    /// test can answer the request through [`Node::on_sync_response`] as the swarm would.
    fn bare_node_answering(storage: Storage, gs: GenesisState, hs: HotStuff) -> (Node, mpsc::UnboundedReceiver<Seen>) {
        bare_node_with(storage, gs, hs, true)
    }

    /// The harness's nodes deliver proposals inline (`apply_inline`): the tests over gossip,
    /// compact proposals, parks and fetches read the replica straight after the call. The
    /// off-loop path has its own harness, [`offloop_node`].
    fn bare_node_with(storage: Storage, gs: GenesisState, hs: HotStuff, answer: bool) -> (Node, mpsc::UnboundedReceiver<Seen>) {
        let (mut node, seen, _applied) = bare_node_full(storage, gs, hs, answer);
        node.apply_inline = true;
        (node, seen)
    }

    /// [`bare_node`] with the off-loop apply on, as `rand-node run` has it, and the receiver its
    /// applies answer on: a test plays the loop's arm by hand, `node.on_applied(rx.recv().await)`.
    fn offloop_node(storage: Storage, gs: GenesisState, hs: HotStuff) -> (Node, mpsc::UnboundedReceiver<Seen>, mpsc::Receiver<Applied>) {
        bare_node_full(storage, gs, hs, false)
    }

    fn bare_node_full(storage: Storage, gs: GenesisState, hs: HotStuff, answer: bool) -> (Node, mpsc::UnboundedReceiver<Seen>, mpsc::Receiver<Applied>) {
        let local = PeerId::random();
        let (net, mut cmds) = network::NetworkHandle::detached_for_test(local);
        let (seen_tx, seen_rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut sync = compact::tests::test_sync_behaviour();
            while let Some(cmd) = cmds.recv().await {
                let seen = match cmd {
                    network::NetworkCommand::SendSyncRequest { peer, request, reply } => {
                        if answer {
                            let _ = reply.send(sync.send_request(&peer, request.clone()));
                        }
                        Seen::Sync(peer, request)
                    }
                    network::NetworkCommand::Broadcast(m) => Seen::Broadcast(m),
                    network::NetworkCommand::Stem { peer, tx } => Seen::Stem(peer, tx),
                    network::NetworkCommand::ReportValidation { acceptance, .. } => Seen::Report(acceptance),
                    _ => continue,
                };
                let _ = seen_tx.send(seen);
            }
        });
        let cfg = NodeConfig {
            viewing_open: false,
            datadir: PathBuf::new(),
            seed: *key(1).seed(),
            scheme: key(1).scheme(),
            listen: Vec::new(),
            bootstrap: Vec::new(),
            rpc_addr: "127.0.0.1:0".parse().unwrap(),
            enable_mdns: false,
            validator: true,
            block_interval: Duration::from_secs(1),
            base_timeout: Duration::from_secs(1),
            max_timeout: Duration::from_secs(8),
            verify: VerifyMode::Off,
            keep_raw_proofs: false,
            min_free_disk_bytes: 0,
            verify_workers: None,
            apply_inline: false,
            state_proof_tier_cap: None,
            multisig_account_cap: None,
            prune_history: None,
            gas_policy: None,
            msauth: Default::default(),
            perps_keys: Default::default(),
        };
        let wire = network::WireLimits::for_ledger(&gs.ledger);
        let max_block_bytes = gs.ledger.max_block_bytes();
        let (verdicts_tx, _verdicts_rx) = mpsc::channel(VerifyLimits::for_cores(1).in_flight);
        let (applied_tx, applied_rx) = mpsc::channel(OFFLOOP_APPLIES);
        let peer_bindings = crate::peer_bindings::PeerBindings::load(gs.hash(), Default::default(), Default::default());
        let node = Node {
            cfg,
            address: key(1).address(),
            executor: Arc::new(StubExecutor),
            storage: Arc::new(storage),
            gs,
            hs,
            mempool: Mempool::new(16),
            net,
            status: Arc::new(RwLock::new(NodeStatus::default())),
            viewing_count: Arc::new(AtomicUsize::new(0)),
            heads: broadcast::channel(4).0,
            commits: broadcast::channel(4).0,
            refusals: broadcast::channel(4).0,
            ws_conns: Arc::new(AtomicUsize::new(0)),
            peers: HashMap::new(),
            wire,
            timeout: None,
            propose_at: None,
            last_block_at: Instant::now(),
            sync_inflight: None,
            sync_batch: SYNC_BATCH,
            sync_from_committed: false,
            sync_failures: 0,
            sync_late_batches: 0,
            compact_fetched: 0,
            fetch_inflight: HashMap::new(),
            fetch_attempts: HashMap::new(),
            recent_txs: compact::RecentTxs::new(compact::RECENT_TXS_MAX, compact::recent_txs_bytes(max_block_bytes)),
            overflow_txs: compact::OverflowTxs::new(compact::RECENT_TXS_MAX, max_block_bytes),
            parked: BTreeMap::new(),
            first_compact: BTreeMap::new(),
            fetch_deferred_since: HashMap::new(),
            prune_passes: 0,
            compacting: Arc::new(AtomicBool::new(false)),
            no_peer_warned_at: None,
            highest_proposal_seen: 0,
            disk_free_bytes: u64::MAX,
            disk_trend: crate::disk::DiskTrend::default(),
            disk_warned_at: None,
            tier_cap_checked_at: None,
            tier_cap_reader: Arc::new(crate::mempool::host_state_proof_tier_cap),
            deferred_perp_warm: DeferredPerpWarm::default(),
            refused: admission::RefusedCache::new(16),
            proof_refused: admission::ProofRefusedCache::new(16),
            limiter: admission::PeerLimiter::new(admission::PEER_TX_BURST, admission::PEER_TX_PER_SEC),
            status_limiter: admission::PeerLimiter::new(STATUS_GOSSIP_BURST, STATUS_GOSSIP_PER_SEC),
            consensus_limiter: admission::PeerLimiter::new(CONSENSUS_GOSSIP_BURST, CONSENSUS_GOSSIP_PER_SEC),
            consensus_byte_limiter: consensus_byte_limiter(max_block_bytes),
            beacon_seeds: None,
            binding_limiter: admission::PeerLimiter::new(
                crate::peer_bindings::BINDING_GOSSIP_BURST,
                crate::peer_bindings::BINDING_GOSSIP_PER_SEC,
            ),
            stem_limiter: admission::PeerLimiter::new(crate::dandelion::STEM_PEER_BURST, crate::dandelion::STEM_PEER_PER_SEC),
            peer_bindings,
            binding_signer: None,
            binding_announced_at: None,
            binding_announce_wanted: false,
            sources_persisted_at: Instant::now(),
            sync_limiter: admission::PeerLimiter::new(SYNC_REQUEST_BURST, SYNC_REQUEST_PER_SEC),
            not_held_signed: NotHeldCache::default(),
            peer_memory: PeerMemory::default(),
            sync_serve_budget: SyncServeBudget::new(),
            sync_serving: Arc::new(tokio::sync::Semaphore::new(MAX_SYNC_SERVES_IN_FLIGHT)),
            faucet_limiter: admission::PeerLimiter::new(admission::FAUCET_MINT_BURST, admission::FAUCET_MINT_PER_SEC),
            faucet_bucket: admission::TokenBucket::default(),
            snapshot: None,
            verify_in_flight: 0,
            verify_limits: VerifyLimits::for_cores(1),
            admission: AdmissionBudget::new(AdmissionBudget::DEFAULT_MAX),
            verify_queue: VecDeque::new(),
            verdicts_tx,
            applied_tx,
            in_flight: HashSet::new(),
            waiting: HashMap::new(),
            waiting_hashes: HashSet::new(),
            in_flight_keys: HashMap::new(),
            apply_inline: false,
            dandelion: Dandelion::new(DandelionConfig { seed: Some(1), ..DandelionConfig::default() }),
            dandelion_stats: Arc::new(DandelionStats::default()),
        };
        (node, seen_rx, applied_rx)
    }

    /// #153: a validator whose key is outside the chain's faucet minters — a guardian host bonded
    /// after genesis — refuses `rand_mint` up front, naming the minter set, and nothing reaches the
    /// pool.
    #[tokio::test]
    async fn a_validator_outside_the_faucet_minters_refuses_rand_mint_up_front() {
        use randprotocol_core::genesis::{FaucetMinter, StakingConfig};
        let mint_on = |minters: Vec<randprotocol_core::Address>| async move {
            let dir = tempfile::tempdir().unwrap();
            let storage = Storage::open(dir.path()).unwrap();
            let mut g = crate::storage::fixtures::genesis_file_of(1, &[&key(1)], Vec::new(), 10);
            g.faucet = true;
            g.staking = Some(StakingConfig {
                faucet_budget_per_epoch: 1_000 * randprotocol_core::UNITS_PER_RAND,
                bond_activation_epochs: 2,
                faucet_minters: Some(minters.into_iter().map(FaucetMinter).collect()),
                ..Default::default()
            });
            let gs = g.build(&StubExecutor).unwrap();
            storage.init_genesis(&gs).unwrap();
            let hs = resume_consensus(&storage, &gs, Some(key(1)), Duration::from_secs(1), Duration::from_secs(8), Arc::new(StubExecutor)).unwrap();
            let (mut node, _seen) = bare_node(storage, gs, hs);
            let r = node.mint(crate::storage::fixtures::payout(9), 1_000).await;
            (r, node.mempool.len())
        };
        let (r, pooled) = mint_on(vec![key(9).address()]).await;
        let why = r.unwrap_err();
        assert!(why.contains(&format!("this node's key {} is not a faucet minter", key(1).address())), "{why}");
        assert!(why.contains("staking.faucet_minters (1)") && why.contains(&key(9).address().to_base58()), "{why}");
        assert_eq!(pooled, 0, "refused before a mint was built or pooled");
        // (A listed key gets past this check — `admission::faucet_refusal`'s own test; building the
        // mint itself needs the real executor, `a_faucet_mint_is_sealed_in_the_chains_declared_envelope_format`.)
    }

    /// One connected peer claiming `height`.
    fn claiming_peer(node: &mut Node, height: u64) -> PeerId {
        let p = PeerId::random();
        node.peers.insert(
            p,
            Peer { connected: true, status: Some(Status { height, head_hash: Hash::ZERO, view: 0, floor: 0 }), ..Default::default() },
        );
        p
    }

    /// RPL-3 final fix wave, I1: a state proof refused `ProofRefused` is answered from the proof
    /// refusal cache when the same bytes come back over the same segment — nothing queued for
    /// verification — and a different proof is still verified.
    #[tokio::test]
    async fn a_refused_state_proof_is_not_verified_twice() {
        use crate::storage::fixtures::{make_perps_block, perp_state_proof_tx, perps_genesis};
        use randprotocol_core::ledger::perps::PerpError;
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let gs = perps_genesis(7);
        storage.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();
        let mut b1 = make_perps_block(&gs.block, &mut ledger, vec![], &key(1));
        b1.qc.votes = vec![Vote::sign(&randprotocol_core::consensus::SigningDomain::v0(Hash::ZERO), b1.qc.view, b1.qc.block_hash, &key(1))];
        storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let hs = resume_consensus(&storage, &gs, Some(key(1)), Duration::from_secs(1), Duration::from_secs(8), Arc::new(StubExecutor)).unwrap();
        let (mut node, _seen) = bare_node(storage, gs, hs);

        let mut junk = perp_state_proof_tx(&ledger, 1, [7; 8], vec![], 0);
        let randprotocol_core::Action::PerpStateProof { proof, .. } = &mut junk.action else { unreachable!() };
        *proof = b"junk".to_vec();
        let tip = node.hs.tip_ledger().clone();
        let refused = tip.validate(&junk, &StubExecutor).unwrap_err();
        assert!(matches!(refused, randprotocol_core::TxError::Perps(PerpError::ProofRefused(_))), "{refused:?}");
        let key = admission::state_proof_key(&junk, &tip, &StubExecutor).expect("a state proof over a closed window");
        let (first, _) = oneshot::channel();
        node.on_verdict(Verdict { tx: junk.clone(), result: Err(refused.clone()), source: VerifySource::Rpc(first), proof_key: Some(key), busy: false, charge: AdmissionCharge::none() })
            .await
            .unwrap();

        // The same bytes again: refused from the cache, nothing queued.
        let (reply, answer) = oneshot::channel();
        node.submit_tx(junk.clone(), reply).await;
        assert_eq!(answer.await.unwrap(), Err(MempoolError::Invalid(refused)));
        assert!(node.verify_queue.is_empty() && node.verify_in_flight == 0, "no verification scheduled");
        // A different proof of the same window is verified as before.
        let honest = perp_state_proof_tx(&ledger, 1, [8; 8], vec![], 0);
        assert!(node.cached_proof_refusal(&honest).is_none());
        // The proved root moves: the old root's refusals are gone with it.
        let moved = admission::StateProofKey { proved_root: [9; 8], ..key };
        node.proof_refused.insert(Hash::digest(b"another"), moved, randprotocol_core::TxError::Perps(PerpError::ProofRefused("x".into())));
        assert!(node.cached_proof_refusal(&junk).is_none(), "cleared when the root changed");
    }

    /// CON-60 (re-review), on the real zkVM executor: a pool verification of a cold state-proof
    /// shape S that races a build of S — the block-application verify of the same proof, or the
    /// startup warm of S — never deadlocks. The pool's check holds no lock, so the pool verify
    /// takes S's key slot first and the gate inside it, as the other side does. The race is set
    /// up the way a held gate would wedge it: the pool path decides first, then the other side
    /// enters S's build, then the pool verify reaches S. Both finish within the timeout, the key
    /// is built once, and both verdicts are the honest proof's.
    #[test]
    fn a_pool_verify_racing_a_build_of_the_same_shape_never_deadlocks() {
        use crate::storage::fixtures::{key, make_perps_block, perp_state_proof_tx, perps_genesis};
        use randprotocol_zkvm::executor::{prove_call_hardened, ZkExecutor};
        use randprotocol_zkvm::machine::FriProfile as ZkProfile;
        let program = randprotocol_zkvm::guests::fib(10);
        let binding = [9u32; randprotocol_core::types::TX_BINDING_WORDS];
        let (bytes, _, _) = prove_call_hardened(ZkProfile::Test, &program, &[], &[], &binding, [0; 4], None, None).unwrap();
        let hc = program.digest();
        let gs = perps_genesis(7);
        let mut ledger = gs.ledger.clone();
        make_perps_block(&gs.block, &mut ledger, vec![], &key(1));
        let mut tx = perp_state_proof_tx(&ledger, 1, [7; 8], vec![], 0);
        let randprotocol_core::Action::PerpStateProof { proof, .. } = &mut tx.action else { unreachable!() };
        *proof = bytes.clone();
        for other_side in ["block application", "startup warm"] {
            let zk = Arc::new(ZkExecutor::new(ZkProfile::Test));
            let shape = zk.perp_proof_shape(&bytes).expect("a real proof's shape");
            assert!(!zk.perp_key_ready(&shape), "S is cold");
            let (done_tx, done_rx) = std::sync::mpsc::channel::<(&str, bool)>();
            let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
            let pool = {
                let (zk, tx, bytes, done) = (zk.clone(), tx.clone(), bytes.clone(), done_tx.clone());
                std::thread::spawn(move || {
                    // Other tests in this process may hold the gate: a busy answer is retried.
                    let verdict = loop {
                        let mut go = Some(&go_tx);
                        let v = pool_verify_without_waiting(&tx, zk.as_ref(), || {
                            // Decided: now let the other side enter S's build, and reach S after it.
                            if let Some(g) = go.take() {
                                g.send(()).unwrap();
                            }
                            std::thread::sleep(Duration::from_millis(300));
                            zk.verify_perp(&hc, 20, &binding, &bytes).is_ok()
                        });
                        if let Some(v) = v {
                            break v;
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    };
                    done.send(("pool", verdict)).unwrap();
                })
            };
            let other = {
                let (zk, bytes, done) = (zk.clone(), bytes.clone(), done_tx.clone());
                std::thread::spawn(move || {
                    go_rx.recv().unwrap();
                    let ok = if other_side == "block application" {
                        zk.verify_perp(&hc, 20, &binding, &bytes).is_ok()
                    } else {
                        zk.warm_perp(&shape);
                        true
                    };
                    done.send(("other", ok)).unwrap();
                })
            };
            for _ in 0..2 {
                let (who, ok) = done_rx
                    .recv_timeout(Duration::from_secs(300))
                    .unwrap_or_else(|_| panic!("{other_side}: a pool verify and a build of the same shape deadlocked"));
                assert!(ok, "{other_side}: {who} verified the honest proof");
            }
            pool.join().unwrap();
            other.join().unwrap();
            assert_eq!(zk.perp_key_builds(), 1, "{other_side}: S's key is built once");
            assert!(zk.perp_key_ready(&shape));
        }
    }

    /// CON-601: through the node's own submission path, a cold state proof above the node's tier
    /// cap is answered `StateProofAboveNodeTier` and never queued for verification — the only
    /// road to a key build — nor pooled or cached; one within the cap is queued as before.
    #[tokio::test]
    async fn con601_a_cold_state_proof_above_the_tier_cap_never_reaches_verification() {
        use crate::storage::fixtures::{make_perps_block, perp_state_proof_tx, perps_genesis};
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let gs = perps_genesis(7);
        storage.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();
        let mut b1 = make_perps_block(&gs.block, &mut ledger, vec![], &key(1));
        b1.qc.votes = vec![Vote::sign(&randprotocol_core::consensus::SigningDomain::v0(Hash::ZERO), b1.qc.view, b1.qc.block_hash, &key(1))];
        storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let hs = resume_consensus(&storage, &gs, Some(key(1)), Duration::from_secs(1), Duration::from_secs(8), Arc::new(StubExecutor)).unwrap();
        let (mut node, _seen) = bare_node(storage, gs.clone(), hs);
        node.mempool.set_state_proof_tier_cap(14);

        let honest = perp_state_proof_tx(&ledger, 1, [7; 8], vec![], 0);
        let cold = |tier: u8| {
            let mut tx = honest.clone();
            let randprotocol_core::Action::PerpStateProof { proof, .. } = &mut tx.action else { unreachable!() };
            proof[4] = tier;
            proof[38] = 5; // input height 5: a shape the stub holds no key for
            tx
        };
        let over = cold(16);
        let (reply, answer) = oneshot::channel();
        node.submit_tx(over.clone(), reply).await;
        assert_eq!(answer.await.unwrap().unwrap_err(), MempoolError::StateProofAboveNodeTier { tier: 16, cap: 14 });
        assert_eq!((node.verify_in_flight, node.verify_queue.len()), (0, 0), "never queued for verification: no key build can start");
        assert!(node.refused.get(&over.hash()).is_none(), "not cached as a refusal");
        assert!(node.mempool.get(&over.hash()).is_none(), "not pooled");

        let within = cold(14);
        let (reply, _answer) = oneshot::channel();
        node.submit_tx(within, reply).await;
        assert_eq!(node.verify_in_flight + node.verify_queue.len(), 1, "a tier within the cap is verified as before");
    }

    /// CON-60 (review): a pool verification of a state proof whose key is not built never waits
    /// at the key-build gate. While a build holds it the verification does not run and the
    /// verdict is `StateProofBusy` (retryable, nothing cached, nothing pooled); a warm-shaped
    /// proof and any other transaction verify as before; with the gate free the cold proof runs.
    #[tokio::test]
    async fn a_pool_verify_of_a_cold_state_proof_is_busy_while_a_key_build_holds_the_gate() {
        use crate::storage::fixtures::{make_perps_block, perp_state_proof_tx, perps_genesis};
        use randprotocol_zkvm::executor::PERP_KEY_BUILD_GATE;
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let gs = perps_genesis(7);
        storage.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();
        let mut b1 = make_perps_block(&gs.block, &mut ledger, vec![], &key(1));
        b1.qc.votes = vec![Vote::sign(&randprotocol_core::consensus::SigningDomain::v0(Hash::ZERO), b1.qc.view, b1.qc.block_hash, &key(1))];
        storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        let hs = resume_consensus(&storage, &gs, Some(key(1)), Duration::from_secs(1), Duration::from_secs(8), Arc::new(StubExecutor)).unwrap();
        let (mut node, _seen) = bare_node(storage, gs.clone(), hs);

        let warm = perp_state_proof_tx(&ledger, 1, [7; 8], vec![], 0);
        let mut cold = warm.clone();
        let randprotocol_core::Action::PerpStateProof { proof, .. } = &mut cold.action else { unreachable!() };
        proof[38] = 5; // input height 5: a shape the stub holds no key for
        let ex = &StubExecutor;
        assert!(!ex.perp_key_ready(&ex.perp_proof_shape(match &cold.action { randprotocol_core::Action::PerpStateProof { proof, .. } => proof, _ => unreachable!() }).unwrap()));

        // Another thread holds the gate (a build in flight) until told to let go.
        let (taken_tx, taken_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            let hold = PERP_KEY_BUILD_GATE.hold_for_test();
            taken_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            drop(hold);
        });
        taken_rx.recv().unwrap();
        let mut ran = 0;
        assert_eq!(pool_verify_without_waiting(&cold, ex, || ran += 1), None, "busy, at once");
        assert_eq!(ran, 0, "the verification did not run");
        assert_eq!(pool_verify_without_waiting(&warm, ex, || 7), Some(7), "a warm shape never needs the gate");
        // The busy verdict: the RPC caller hears `StateProofBusy`; nothing is cached.
        let (reply, answer) = oneshot::channel();
        node.verify_in_flight = 1;
        node.on_verdict(Verdict { tx: cold.clone(), result: Ok(()), source: VerifySource::Rpc(reply), proof_key: None, busy: true, charge: AdmissionCharge::none() }).await.unwrap();
        let busy = answer.await.unwrap().unwrap_err();
        assert_eq!(busy, MempoolError::StateProofBusy);
        assert!(busy.is_retryable());
        assert_eq!(node.verify_in_flight, 0, "the slot is returned");
        assert!(node.refused.get(&cold.hash()).is_none(), "not cached as a refusal");
        assert!(node.mempool.get(&cold.hash()).is_none(), "not pooled");
        release_tx.send(()).unwrap();
        holder.join().unwrap();
        // The gate free again: the cold proof's verification runs (other tests may build through
        // the gate meanwhile, so wait for it rather than assume it).
        let deadline = Instant::now() + Duration::from_secs(600);
        loop {
            if let Some(v) = pool_verify_without_waiting(&cold, ex, || 9) {
                assert_eq!(v, 9);
                break;
            }
            assert!(Instant::now() < deadline, "the gate never came free");
            std::thread::yield_now();
        }
    }

    /// The by-hash requests the node has sent so far (its network commands are forwarded on a
    /// spawned task, so give it a turn first).
    async fn sent_by_hash(seen: &mut mpsc::UnboundedReceiver<Seen>) -> Vec<(PeerId, Hash)> {
        drain(seen)
            .await
            .into_iter()
            .filter_map(|s| match s {
                Seen::Sync(p, SyncRequest::BlockByHash(h)) => Some((p, h)),
                _ => None,
            })
            .collect()
    }

    /// Everything the node has sent so far, after giving the forwarding task a few turns.
    async fn drain(seen: &mut mpsc::UnboundedReceiver<Seen>) -> Vec<Seen> {
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        let mut out = Vec::new();
        while let Ok(s) = seen.try_recv() {
            out.push(s);
        }
        out
    }

    /// The transaction fetches among `seen`, as (peer, hashes asked for).
    fn tx_fetches(seen: &[Seen]) -> Vec<(PeerId, Vec<Hash>)> {
        seen.iter()
            .filter_map(|s| match s {
                Seen::Sync(p, SyncRequest::Transactions(hs)) => Some((*p, hs.clone())),
                _ => None,
            })
            .collect()
    }

    /// The gossip validation reports among `seen`, in order.
    fn reports(seen: &[Seen]) -> Vec<libp2p::gossipsub::MessageAcceptance> {
        seen.iter()
            .filter_map(|s| match s {
                Seen::Report(a) => Some(*a),
                _ => None,
            })
            .collect()
    }

    /// Audit v7 addendum, PROC-11 (#128): PROC-8's gate and SYNC-5's bound pinned where they act,
    /// in [`Node::fetch_block`], not only as predicates (deleting the call left every test green).
    /// A node at height 2 with a peer claiming 1 000 does not fetch a missing block by hash — the
    /// batch sync brings it — and once that block has waited [`FETCH_DEFER_GRACE`] it is fetched
    /// anyway, from the claiming peer.
    #[tokio::test]
    async fn fetch_block_defers_to_batch_sync_on_a_claimed_height_for_the_grace_only() {
        let (_d, storage, gs, _ledger) = chain_past_a_boundary();
        let hs = resume_consensus(&storage, &gs, Some(key(1)), Duration::from_secs(1), Duration::from_secs(8), Arc::new(StubExecutor)).unwrap();
        assert_eq!((hs.committed_height(), hs.pending_tip_height()), (2, 2));
        let (mut node, mut seen) = bare_node(storage, gs, hs);
        let claimer = claiming_peer(&mut node, 1_000);
        let missing = Hash::digest(b"a block the batch sync will bring");

        assert!(node.fetch_block(missing).await.is_empty());
        assert_eq!(sent_by_hash(&mut seen).await, vec![], "998 blocks behind on a peer's claim: the batch sync brings it");
        assert!(!node.fetch_attempts.contains_key(&missing), "a deferral is not an attempt");
        assert!(node.fetch_deferred_since.contains_key(&missing), "the deferral is timed");

        assert!(node.fetch_block(missing).await.is_empty());
        assert_eq!(sent_by_hash(&mut seen).await, vec![], "still inside the grace");

        let long_ago = Instant::now().checked_sub(FETCH_DEFER_GRACE + Duration::from_secs(1)).expect("a monotonic clock past 11 s");
        node.fetch_deferred_since.insert(missing, long_ago);
        assert!(node.fetch_block(missing).await.is_empty());
        assert_eq!(
            sent_by_hash(&mut seen).await,
            vec![(claimer, missing)],
            "a claim that has not brought the block within the grace no longer holds the fetch back"
        );
    }

    /// Audit v7 addendum, SYNC-6 (#127): a batch commits all but the last two blocks it carries,
    /// so a node synced to its peers' head H has committed H − 2 and holds H − 1 and H as pending.
    /// The by-hash gate read the committed height and called that node behind, deferring the one
    /// fetch no batch can serve (an uncommitted block). It measures what the node holds — its
    /// pending tip — as [`orphan_wants_batch_sync`] does; a claim past that still defers.
    #[tokio::test]
    async fn fetch_block_measures_the_gate_from_the_pending_tip() {
        let (_d, storage, gs, ledger) = chain_past_a_boundary();
        let mut hs = resume_consensus(&storage, &gs, Some(key(1)), Duration::from_secs(1), Duration::from_secs(8), Arc::new(StubExecutor)).unwrap();
        let b3 = next_block(&storage.head_block().unwrap(), &ledger, &key(1));
        hs.on_proposal(b3.clone(), 3).expect("block 3");
        let mut l3 = ledger.clone();
        l3.set_height(3);
        l3.set_timestamp_ms(3);
        l3.apply_transactions(&[], &key(1).address(), &StubExecutor).unwrap();
        l3.record_anchor(3);
        hs.on_proposal(next_block(&b3, &l3, &key(1)), 4).expect("block 4");
        assert_eq!((hs.committed_height(), hs.pending_tip_height()), (2, 4), "synced to 4: 2 committed, 3 and 4 pending");
        let (mut node, mut seen) = bare_node(storage, gs, hs);
        let peer = claiming_peer(&mut node, 4);
        let parent = Hash::digest(b"an uncommitted block no batch serves");

        assert!(node.fetch_block(parent).await.is_empty());
        assert_eq!(sent_by_hash(&mut seen).await, vec![(peer, parent)], "at the peers' head: fetch it by hash");

        node.peers.get_mut(&peer).unwrap().status.as_mut().unwrap().height = 6;
        let far = Hash::digest(b"a block a batch brings");
        assert!(node.fetch_block(far).await.is_empty());
        assert_eq!(sent_by_hash(&mut seen).await, vec![], "two past what it holds: the batch sync brings it");
    }

    /// [`chain_past_a_boundary`] with its replica resumed: committed and pending at height 2.
    fn replica_past_a_boundary() -> (tempfile::TempDir, Storage, GenesisState, HotStuff) {
        let (d, storage, gs, _ledger) = chain_past_a_boundary();
        let hs = resume_consensus(&storage, &gs, Some(key(1)), Duration::from_secs(1), Duration::from_secs(8), Arc::new(StubExecutor)).unwrap();
        assert_eq!((hs.committed_height(), hs.pending_tip_height()), (2, 2));
        assert!(hs.view() > storage.head_block().unwrap().view(), "a proposal at the replica's view extends the head");
        (d, storage, gs, hs)
    }

    /// A bundle the pool and the next block over `ledger` accept, its nullifiers and
    /// commitments drawn from `i` so distinct `i` never conflict with each other or with the
    /// fixture chain's.
    fn next_tx(ledger: &Ledger, i: u32) -> Transaction {
        bundle_tx(ledger, [[40 + i; 8], [50 + i; 8]], [[60 + i; 8], [70 + i; 8]], bundle_fee())
    }

    /// A reader standing in for the host's memory-left reading: it answers `cap` and counts its
    /// calls.
    fn counting_reader(cap: u8) -> (TierCapReader, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        (Arc::new(move || {
            c.fetch_add(1, SeqCst);
            cap
        }), calls)
    }

    /// Audit v13, CON-701: without `--max-state-proof-tier` the status tick re-sizes the cap from
    /// the memory left now, at most once a minute; with the flag it never moves. Audit v14,
    /// CON-752: "the memory left now" is the node's reader, read once per refresh, and a minute
    /// later it is read again.
    #[tokio::test]
    async fn the_host_sized_tier_cap_is_re_measured_and_the_flag_pins_it() {
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let (mut node, _seen) = bare_node(storage, gs, hs);
        let (reader, calls) = counting_reader(12);
        node.tier_cap_reader = reader;
        node.mempool.set_state_proof_tier_cap(3);
        node.refresh_state_proof_tier_cap();
        assert_eq!((node.mempool.state_proof_tier_cap(), calls.load(SeqCst)), (12, 1), "the reader's answer is the pool's cap");
        node.mempool.set_state_proof_tier_cap(3);
        node.refresh_state_proof_tier_cap();
        assert_eq!((node.mempool.state_proof_tier_cap(), calls.load(SeqCst)), (3, 1), "not again within the minute");
        // 59 s on: still not. 61 s on: read again, and stamped, so not a third time at once.
        let ago = |s: u64| Instant::now().checked_sub(Duration::from_secs(s));
        node.tier_cap_checked_at = ago(59);
        assert!(node.tier_cap_checked_at.is_some(), "this host's clock reaches a minute back");
        node.refresh_state_proof_tier_cap();
        assert_eq!((node.mempool.state_proof_tier_cap(), calls.load(SeqCst)), (3, 1), "59 s after the last reading");
        node.tier_cap_checked_at = ago(61);
        node.refresh_state_proof_tier_cap();
        assert_eq!((node.mempool.state_proof_tier_cap(), calls.load(SeqCst)), (12, 2), "re-read a minute after the last reading");
        node.mempool.set_state_proof_tier_cap(3);
        node.refresh_state_proof_tier_cap();
        assert_eq!((node.mempool.state_proof_tier_cap(), calls.load(SeqCst)), (3, 2), "and the minute starts again");
        // The flag: never re-read, however long ago.
        node.tier_cap_checked_at = None;
        node.cfg.state_proof_tier_cap = Some(3);
        node.refresh_state_proof_tier_cap();
        assert_eq!((node.mempool.state_proof_tier_cap(), calls.load(SeqCst)), (3, 2), "--max-state-proof-tier is the override");
    }

    /// Audit v14, CON-701: a node without `--max-state-proof-tier` starts at the lower of its
    /// memory-left reading and 16 — a fresh process reads far more headroom than the node will
    /// have — and the flag wins outright, above or below 16, with the host never read.
    #[test]
    fn con701_the_startup_tier_cap_is_held_and_the_flag_wins() {
        for (measured, want) in [(18, 16), (20, 16), (u8::MAX, 16), (16, 16), (14, 14), (10, 10)] {
            assert_eq!(startup_tier_cap(None, &move || measured), want, "a reading of {measured}");
        }
        let unread = || -> u8 { panic!("the flag is set: the host is not read") };
        for flag in [10, 14, 16, 18, 20] {
            assert_eq!(startup_tier_cap(Some(flag), &unread), flag);
        }
    }

    /// Audit v14, CON-752: the status tick is what re-reads the cap. One tick on a node whose
    /// last reading is a minute old reads the host and moves the pool's cap; the node's loop
    /// runs that tick (`run`'s `status_tick` arm), shown here on the real loop by the reader
    /// being called.
    #[tokio::test]
    async fn con752_the_status_tick_refreshes_the_tier_cap() {
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let (mut node, _seen) = bare_node(storage, gs, hs);
        let (reader, calls) = counting_reader(14);
        node.tier_cap_reader = reader;
        node.mempool.set_state_proof_tier_cap(16);
        node.on_status_tick().await;
        assert_eq!((node.mempool.state_proof_tier_cap(), calls.load(SeqCst)), (14, 1));

        // And the loop itself: its first status tick fires at once.
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let (mut node, _seen, applied) = bare_node_full(storage, gs, hs, false);
        let (reader, calls) = counting_reader(14);
        node.tier_cap_reader = reader;
        let (_events_tx, events) = mpsc::channel(1);
        let (_cmds_tx, cmds) = mpsc::channel(1);
        let (_verdicts_tx, verdicts) = mpsc::channel(1);
        let task = tokio::spawn(node.run(events, cmds, verdicts, applied, Vec::new()));
        let deadline = Instant::now() + Duration::from_secs(20);
        while calls.load(SeqCst) == 0 && Instant::now() < deadline && !task.is_finished() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(calls.load(SeqCst), 1, "the loop's status tick re-read the cap, once");
        task.abort();
    }

    /// Audit v14, CON-701: the startup warm follows the held cap, and what it leaves out is
    /// warmed when a re-reading admits its tier — not before, and never under the flag.
    #[tokio::test]
    async fn con701_shapes_above_the_held_cap_are_warmed_once_a_re_reading_admits_them() {
        let shape = |tier: u8| randprotocol_core::confidential::ProofShape {
            tier,
            program_log_height: 1,
            input_log_height: 1,
            keccak_log_height: 1,
            sha256_log_height: 1,
            public_log_height: 1,
            poseidon2_log_height: 1,
        };
        let (now, later) = split_at_tier_cap(vec![shape(18), shape(14), shape(20), shape(16)], 16);
        assert_eq!((now, later), (vec![shape(14), shape(16)], vec![shape(18), shape(20)]));

        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let (mut node, _seen) = bare_node(storage, gs, hs);
        let waiting = |node: &Node| node.deferred_perp_warm.lock().unwrap().clone();
        *node.deferred_perp_warm.lock().unwrap() = vec![shape(18), shape(20)];
        // A re-reading that still says 16 warms neither.
        node.tier_cap_reader = counting_reader(16).0;
        node.refresh_state_proof_tier_cap();
        assert_eq!(waiting(&node), vec![shape(18), shape(20)]);
        // One that says 18 takes the tier-18 shape and leaves the tier-20 one waiting.
        node.tier_cap_checked_at = None;
        node.tier_cap_reader = counting_reader(18).0;
        node.refresh_state_proof_tier_cap();
        assert_eq!(node.mempool.state_proof_tier_cap(), 18);
        assert_eq!(waiting(&node), vec![shape(20)]);
        // Under the flag nothing is re-read and nothing is taken.
        node.tier_cap_checked_at = None;
        node.cfg.state_proof_tier_cap = Some(20);
        node.refresh_state_proof_tier_cap();
        assert_eq!(waiting(&node), vec![shape(20)]);
    }

    // ------------------------------------------- Dandelion++ (issue #145)

    /// A bare node on [`replica_past_a_boundary`] with one stem-capable peer, at fluff
    /// probability `q` and embargo `embargo`.
    fn stem_node(q: f64, embargo: Duration) -> (tempfile::TempDir, Node, mpsc::UnboundedReceiver<Seen>, PeerId) {
        let (d, storage, gs, hs) = replica_past_a_boundary();
        let (mut node, seen) = bare_node(storage, gs, hs);
        node.dandelion = Dandelion::new(DandelionConfig { fluff_prob: q, embargo, seed: Some(7), ..DandelionConfig::default() });
        let succ = PeerId::random();
        node.dandelion.router.add_peer(succ, true, None, &mut node.dandelion.rng);
        (d, node, seen, succ)
    }

    fn stems(seen: &[Seen]) -> Vec<(PeerId, Hash)> {
        seen.iter().filter_map(|s| match s { Seen::Stem(p, tx) => Some((*p, tx.hash())), _ => None }).collect()
    }

    fn broadcast_txs(seen: &[Seen]) -> Vec<Hash> {
        seen.iter()
            .filter_map(|s| match s {
                Seen::Broadcast(GossipMessage::Transaction(tx)) => Some(tx.hash()),
                _ => None,
            })
            .collect()
    }

    async fn tx_status(node: &mut Node, h: Hash) -> rpc::PoolStatus {
        let (reply, rx) = oneshot::channel();
        node.on_command(NodeCommand::TxStatus { hashes: vec![h], reply }).await.unwrap();
        rx.await.unwrap().remove(0)
    }

    async fn mempool_count(node: &mut Node) -> usize {
        let (reply, rx) = oneshot::channel();
        node.on_command(NodeCommand::MempoolInfo { reply }).await.unwrap();
        rx.await.unwrap().count
    }

    fn served(node: &mut Node, h: Hash) -> Vec<Transaction> {
        let SyncResponse::Transactions(v) = node.serve_sync(SyncRequest::Transactions(vec![h])) else { panic!("served") };
        v
    }

    /// The mempool-probing attack the chain-21 experiment ran, closed: a transaction held on the
    /// stem is in no answer this node gives anyone — `rand_getTransactionStatus` says `unknown`,
    /// `rand_getMempoolInfo` counts nothing, `SyncRequest::Transactions` serves nothing, and no
    /// gossip goes out. Its embargo then fluffs it: pooled, published, and visible everywhere.
    #[tokio::test]
    async fn a_stem_transaction_is_invisible_until_its_embargo_fluffs_it() {
        let (_d, mut node, mut seen, succ) = stem_node(0.0, Duration::from_millis(5));
        let tx = next_tx(node.hs.tip_ledger(), 1);
        let h = tx.hash();
        let pred = PeerId::random();
        node.on_verdict(Verdict { tx: tx.clone(), result: Ok(()), source: VerifySource::Stem(pred), proof_key: None, busy: false, charge: AdmissionCharge::none() })
            .await
            .unwrap();
        let out = drain(&mut seen).await;
        assert_eq!(stems(&out), vec![(succ, h)], "stemmed on to the successor");
        assert_eq!(broadcast_txs(&out), vec![], "not published");
        assert!(node.dandelion.stempool.contains(&h) && !node.mempool.contains(&h));
        assert_eq!(tx_status(&mut node, h).await, rpc::PoolStatus::Unknown, "rand_getTransactionStatus");
        assert_eq!(mempool_count(&mut node).await, 0, "rand_getMempoolInfo");
        assert!(served(&mut node, h).is_empty(), "SyncRequest::Transactions");
        assert_eq!(node.status.read().unwrap().mempool_size, 0);

        // The embargo: b + min(Exp(b/4), b) at a relay, at most 10 ms here.
        tokio::time::sleep(Duration::from_millis(200)).await;
        node.on_embargo().await;
        let out = drain(&mut seen).await;
        assert_eq!(broadcast_txs(&out), vec![h], "fluffed by its embargo");
        assert!(node.mempool.contains(&h) && !node.dandelion.stempool.contains(&h));
        assert_eq!(tx_status(&mut node, h).await, rpc::PoolStatus::Pending);
        assert_eq!(served(&mut node, h), vec![tx]);
        assert_eq!(node.dandelion_stats.get(|s| &s.fluff_embargo), 1);
    }

    /// Audit v12, PRIV-604 (monorepo#30), in the node loop: the submitter's stem successor
    /// acknowledged the stem and nothing came back. At its first embargo the submitter publishes
    /// nothing — it stems the transaction to its other successor and keeps it out of every
    /// answer; only its second embargo fluffs it. Through v0.8.6 the first embargo published it,
    /// from the one node that held it.
    #[tokio::test]
    async fn a_submitter_whose_successor_went_silent_stems_to_the_other_before_it_publishes() {
        let (_d, mut node, mut seen, first) = stem_node(0.0, Duration::from_millis(5));
        let tx = next_tx(node.hs.tip_ledger(), 31);
        let h = tx.hash();
        let (reply, answer) = oneshot::channel();
        node.on_verdict(Verdict { tx: tx.clone(), result: Ok(()), source: VerifySource::Rpc(reply), proof_key: None, busy: false, charge: AdmissionCharge::none() })
            .await
            .unwrap();
        assert_eq!(answer.await.unwrap(), Ok(h));
        assert_eq!(stems(&drain(&mut seen).await), vec![(first, h)], "stemmed to its only successor");
        // A second stem-capable peer: the free successor slot is filled; the edge keeps `first`.
        let other = PeerId::random();
        node.dandelion.router.add_peer(other, true, None, &mut node.dandelion.rng);

        tokio::time::sleep(Duration::from_millis(50)).await;
        node.on_embargo().await;
        let out = drain(&mut seen).await;
        assert_eq!(stems(&out), vec![(other, h)], "the first embargo stems it around the silent successor");
        assert_eq!(broadcast_txs(&out), vec![], "and publishes nothing");
        assert!(node.dandelion.stempool.contains(&h) && !node.mempool.contains(&h), "still held, still invisible");
        assert_eq!(tx_status(&mut node, h).await, rpc::PoolStatus::Unknown);
        assert_eq!(node.dandelion_stats.get(|s| &s.embargo_restem), 1);
        assert_eq!(node.dandelion_stats.get(|s| &s.fluff_embargo), 0);

        tokio::time::sleep(Duration::from_millis(50)).await;
        node.on_embargo().await;
        let out = drain(&mut seen).await;
        assert_eq!(stems(&out), vec![], "no third send");
        assert_eq!(broadcast_txs(&out), vec![h], "the second embargo is the fail-safe");
        assert!(node.mempool.contains(&h) && !node.dandelion.stempool.contains(&h));
        assert_eq!(node.dandelion_stats.get(|s| &s.fluff_embargo), 1);
    }

    /// The node's own RPC submission takes the stem: the caller hears `Ok`, the successor gets
    /// the transaction, nothing is published. The same bytes submitted again are answered alike
    /// and not stemmed a second time — and, audit v12 PRIV-603, not answered before a
    /// verification either: a held transaction waits on the verify queue as an unknown one does,
    /// so the answer's timing does not say the node holds it.
    #[tokio::test]
    async fn an_rpc_submission_is_stemmed_once_and_a_resubmission_answered_alike() {
        let (_d, mut node, mut seen, succ) = stem_node(1.0, Duration::from_secs(60));
        let tx = next_tx(node.hs.tip_ledger(), 2);
        let h = tx.hash();
        let (reply, answer) = oneshot::channel();
        node.on_verdict(Verdict { tx: tx.clone(), result: Ok(()), source: VerifySource::Rpc(reply), proof_key: None, busy: false, charge: AdmissionCharge::none() })
            .await
            .unwrap();
        assert_eq!(answer.await.unwrap(), Ok(h));
        let out = drain(&mut seen).await;
        assert_eq!(stems(&out), vec![(succ, h)], "q = 1 still stems the submitter's own transaction");
        assert_eq!(broadcast_txs(&out), vec![]);
        assert_eq!(tx_status(&mut node, h).await, rpc::PoolStatus::Unknown);

        node.verify_limits = VerifyLimits { in_flight: 0, queue: 64 };
        let (reply, mut answer) = oneshot::channel();
        node.submit_tx(tx.clone(), reply).await;
        assert!(answer.try_recv().is_err(), "a held transaction is not answered before its verification");
        assert_eq!(node.verify_queue.len(), 1, "queued for verification, as an unknown one is");
        let (vtx, source, charge) = node.verify_queue.pop_front().unwrap();
        node.on_verdict(Verdict { tx: vtx, result: Ok(()), source, proof_key: None, busy: false, charge }).await.unwrap();
        assert_eq!(answer.await.unwrap(), Ok(h), "a resubmission hears what the first submission heard");
        assert!(drain(&mut seen).await.is_empty(), "not stemmed again");
        assert_eq!(node.dandelion_stats.get(|s| &s.stem_sent), 1);
        assert!(node.dandelion.stempool.contains(&h), "still held for its embargo");
    }

    /// With no stem-capable peer (a fleet of older nodes) or Dandelion off, a submission is
    /// pooled and published at once, as before v0.8.3.
    #[tokio::test]
    async fn with_no_stem_peer_or_dandelion_off_a_submission_is_published_at_once() {
        for cfg in [DandelionConfig { seed: Some(1), ..DandelionConfig::default() }, DandelionConfig::off()] {
            let (_d, storage, gs, hs) = replica_past_a_boundary();
            let (mut node, mut seen) = bare_node(storage, gs, hs);
            node.dandelion = Dandelion::new(cfg.clone());
            if !cfg.enabled {
                // A capable peer is ignored when Dandelion is off.
                node.on_network_event(NetworkEvent::StemPeer { peer: PeerId::random(), host: None }).await.unwrap();
            }
            let tx = next_tx(node.hs.tip_ledger(), 3);
            let h = tx.hash();
            let (reply, answer) = oneshot::channel();
            node.on_verdict(Verdict { tx, result: Ok(()), source: VerifySource::Rpc(reply), proof_key: None, busy: false, charge: AdmissionCharge::none() }).await.unwrap();
            assert_eq!(answer.await.unwrap(), Ok(h));
            let out = drain(&mut seen).await;
            assert_eq!(broadcast_txs(&out), vec![h], "enabled = {}", cfg.enabled);
            assert!(stems(&out).is_empty());
            assert_eq!(tx_status(&mut node, h).await, rpc::PoolStatus::Pending);
            assert_eq!(node.dandelion_stats.get(|s| &s.fluff_no_route), 1);
        }
    }

    /// A relay fluffs on the coin: at q = 1 a peer's stem is pooled and published by the first
    /// node it reaches.
    #[tokio::test]
    async fn at_q_one_a_relay_fluffs_what_it_was_stemmed() {
        let (_d, mut node, mut seen, _succ) = stem_node(1.0, Duration::from_secs(60));
        let tx = next_tx(node.hs.tip_ledger(), 4);
        let h = tx.hash();
        node.on_verdict(Verdict { tx, result: Ok(()), source: VerifySource::Stem(PeerId::random()), proof_key: None, busy: false, charge: AdmissionCharge::none() })
            .await
            .unwrap();
        let out = drain(&mut seen).await;
        assert_eq!(broadcast_txs(&out), vec![h]);
        assert!(stems(&out).is_empty());
        assert!(node.mempool.contains(&h) && node.dandelion.stempool.is_empty());
        assert_eq!(node.dandelion_stats.get(|s| &s.fluff_coin), 1);
    }

    /// A transaction held on the stem that comes back fluffed over gossip is judged as one this
    /// node never saw (audit v12, PRIV-603): queued for verification and reported — so relayed —
    /// only on its verdict, exactly as an unknown transaction delivered beside it. Answering the
    /// held one at once let a peer read the stem path off the relay delay. On the verdict it is
    /// pooled, accepted, and its embargo is off.
    #[tokio::test]
    async fn a_held_transaction_seen_on_gossip_waits_for_a_verification_like_an_unknown_one() {
        let (_d, mut node, mut seen, _succ) = stem_node(0.0, Duration::from_secs(60));
        node.verify_limits = VerifyLimits { in_flight: 0, queue: 64 };
        let ledger = node.hs.tip_ledger().clone();
        let (held, unknown) = (next_tx(&ledger, 5), next_tx(&ledger, 8));
        let h = held.hash();
        node.on_verdict(Verdict { tx: held.clone(), result: Ok(()), source: VerifySource::Stem(PeerId::random()), proof_key: None, busy: false, charge: AdmissionCharge::none() })
            .await
            .unwrap();
        drain(&mut seen).await;
        assert!(node.dandelion.stempool.contains(&h));
        node.on_gossiped_tx(held, gossip_id()).await.unwrap();
        node.on_gossiped_tx(unknown.clone(), gossip_id()).await.unwrap();
        assert!(drain(&mut seen).await.is_empty(), "neither is reported before its verification");
        assert_eq!(node.verify_queue.len(), 2, "both wait on the verify queue");
        for _ in 0..2 {
            let (tx, source, charge) = node.verify_queue.pop_front().unwrap();
            node.on_verdict(Verdict { tx, result: Ok(()), source, proof_key: None, busy: false, charge }).await.unwrap();
        }
        let out = drain(&mut seen).await;
        let accepts = out.iter().filter(|s| matches!(s, Seen::Report(libp2p::gossipsub::MessageAcceptance::Accept))).count();
        assert_eq!(accepts, 2, "both accepted on their verdicts");
        assert!(node.mempool.contains(&h) && node.mempool.contains(&unknown.hash()));
        assert!(node.dandelion.stempool.is_empty() && node.dandelion.stempool.next_deadline().is_none(), "no embargo left");
    }

    /// The marker form (GOSSIP-2) of `tx`: its proof replaced by `PRUNED_PROOF_MARKER` and the
    /// proof's hash. The same id by design; refused `PrunedFormOutsideSync` outside a sync.
    fn marker_form_of(tx: &Transaction) -> Transaction {
        let mut marker = tx.clone();
        let b = marker.bundle.as_mut().expect("a bundle");
        let mut m = randprotocol_core::notes::PRUNED_PROOF_MARKER.to_vec();
        m.extend_from_slice(Hash::digest(&b.proof).as_bytes());
        b.proof = m;
        assert_eq!(marker.hash(), tx.hash(), "the marker form carries the raw id");
        assert!(compact::is_marker_form(&marker));
        marker
    }

    /// Gossip `copy` into `node` and run its verification the way a worker does — against the
    /// tip, so its verdict is the ledger's own — handling that verdict. Returns the verdict.
    async fn gossip_and_verify(node: &mut Node, copy: Transaction) -> Result<(), randprotocol_core::TxError> {
        node.verify_limits = VerifyLimits { in_flight: 0, queue: 64 };
        node.on_gossiped_tx(copy, gossip_id()).await.unwrap();
        assert_eq!(node.verify_queue.len(), 1, "the copy passes the pre-screen and the precheck and is queued");
        let (tx, source, charge) = node.verify_queue.pop_front().unwrap();
        let result = node.hs.tip_ledger().validate(&tx, &StubExecutor);
        node.on_verdict(Verdict { tx, result: result.clone(), source, proof_key: None, busy: false, charge }).await.unwrap();
        result
    }

    /// Audit v13, PRIV-701: a marker-form copy of a transaction this node holds on the stem has
    /// the held one's id. Gossiped, it passes the pre-screen and the precheck, is queued, and
    /// fails `PrunedFormOutsideSync` — and that failed verdict used to take the honest held
    /// transaction out of the stempool and cancel its embargo, so it was then neither held,
    /// pooled nor published although its submitter had heard `Ok`. Only an `Ok` verdict ends the
    /// embargo now: at a relay and at the submitter the held transaction survives the copy and
    /// its embargo still fluffs it.
    #[tokio::test]
    async fn a_failed_marker_form_copy_does_not_end_a_held_transactions_embargo() {
        for local in [false, true] {
            let (_d, mut node, mut seen, succ) = stem_node(0.0, Duration::from_millis(5));
            let tx = next_tx(node.hs.tip_ledger(), 21);
            let h = tx.hash();
            let source = if local {
                let (reply, answer) = oneshot::channel();
                node.on_verdict(Verdict { tx: tx.clone(), result: Ok(()), source: VerifySource::Rpc(reply), proof_key: None, busy: false, charge: AdmissionCharge::none() })
                    .await
                    .unwrap();
                assert_eq!(answer.await.unwrap(), Ok(h), "the submitter hears Ok");
                "submitter"
            } else {
                node.on_verdict(Verdict { tx: tx.clone(), result: Ok(()), source: VerifySource::Stem(PeerId::random()), proof_key: None, busy: false, charge: AdmissionCharge::none() })
                    .await
                    .unwrap();
                "relay"
            };
            assert_eq!(stems(&drain(&mut seen).await), vec![(succ, h)], "{source}: stemmed");
            assert!(node.dandelion.stempool.contains(&h), "{source}: held");

            let verdict = gossip_and_verify(&mut node, marker_form_of(&tx)).await;
            assert_eq!(verdict, Err(randprotocol_core::TxError::PrunedFormOutsideSync), "{source}");
            let out = drain(&mut seen).await;
            assert!(broadcast_txs(&out).is_empty(), "{source}: the copy is not published");
            assert!(node.dandelion.stempool.contains(&h), "{source}: still held after the copy's failed verdict");
            assert!(node.dandelion.stempool.next_deadline().is_some(), "{source}: its embargo still set");
            assert!(!node.mempool.contains(&h), "{source}: not pooled by the copy");

            tokio::time::sleep(Duration::from_millis(200)).await;
            node.on_embargo().await;
            let out = drain(&mut seen).await;
            assert_eq!(broadcast_txs(&out), vec![h], "{source}: the embargo fluffs the honest transaction");
            assert!(node.mempool.contains(&h) && !node.dandelion.stempool.contains(&h), "{source}");
            assert_eq!(served(&mut node, h), vec![tx], "{source}: the raw bytes are what is pooled");
        }
    }

    /// PRIV-701's control: to a node that holds nothing, the same marker-form copy is refused
    /// and leaves no trace — not pooled, not held, not published — and the raw transaction
    /// gossiped afterwards is verified and pooled as usual.
    #[tokio::test]
    async fn a_marker_form_copy_is_harmless_to_a_node_that_does_not_hold_it() {
        let (_d, mut node, mut seen, _succ) = stem_node(0.0, Duration::from_millis(5));
        let tx = next_tx(node.hs.tip_ledger(), 22);
        let h = tx.hash();
        let verdict = gossip_and_verify(&mut node, marker_form_of(&tx)).await;
        assert_eq!(verdict, Err(randprotocol_core::TxError::PrunedFormOutsideSync));
        let out = drain(&mut seen).await;
        assert!(broadcast_txs(&out).is_empty() && stems(&out).is_empty());
        assert!(!node.mempool.contains(&h) && node.dandelion.stempool.is_empty());
        assert!(node.refused.get(&h).is_none(), "not cached against the id: the raw form must still get in");

        assert_eq!(gossip_and_verify(&mut node, tx).await, Ok(()));
        assert!(node.mempool.contains(&h), "the raw one is pooled");
    }

    /// Audit v13, PRIV-605: with the stempool full, the node's own RPC submission used to be
    /// fluffed (`Full`) — pooled and published by the submitter itself, first. Now the oldest
    /// transaction held for a peer is fluffed to make room, and the submission takes the stem as
    /// usual. A relayed one arriving at a full stempool is still fluffed (`Full`), and with
    /// nothing relayed left to evict — every entry the node's own — the old answer stands.
    #[tokio::test]
    async fn a_full_stempool_evicts_its_oldest_relayed_entry_for_the_nodes_own_submission() {
        let (_d, mut node, mut seen, succ) = stem_node(0.0, Duration::from_secs(60));
        node.dandelion.stempool = crate::dandelion::Stempool::new(2, crate::dandelion::STEMPOOL_MAX_BYTES);
        let ledger = node.hs.tip_ledger().clone();
        let (r1, r2, r3, own, own2) = (next_tx(&ledger, 31), next_tx(&ledger, 32), next_tx(&ledger, 33), next_tx(&ledger, 34), next_tx(&ledger, 35));
        for r in [&r1, &r2] {
            node.on_verdict(Verdict { tx: r.clone(), result: Ok(()), source: VerifySource::Stem(PeerId::random()), proof_key: None, busy: false, charge: AdmissionCharge::none() })
                .await
                .unwrap();
            // Distinct hold times, so "oldest" is well defined whatever the clock's resolution.
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert_eq!(stems(&drain(&mut seen).await).len(), 2);
        assert_eq!(node.dandelion.stempool.len(), 2, "full");

        // A peer's stem at a full stempool: fluffed, as before.
        node.on_verdict(Verdict { tx: r3.clone(), result: Ok(()), source: VerifySource::Stem(PeerId::random()), proof_key: None, busy: false, charge: AdmissionCharge::none() })
            .await
            .unwrap();
        assert_eq!(broadcast_txs(&drain(&mut seen).await), vec![r3.hash()], "a relayed arrival still fluffs when full");

        // The node's own submission: the oldest relayed entry is fluffed, the submission stemmed.
        let (reply, answer) = oneshot::channel();
        node.on_verdict(Verdict { tx: own.clone(), result: Ok(()), source: VerifySource::Rpc(reply), proof_key: None, busy: false, charge: AdmissionCharge::none() })
            .await
            .unwrap();
        assert_eq!(answer.await.unwrap(), Ok(own.hash()));
        let out = drain(&mut seen).await;
        assert_eq!(broadcast_txs(&out), vec![r1.hash()], "the oldest relayed entry is fluffed, not the submission");
        assert_eq!(stems(&out), vec![(succ, own.hash())], "the submission keeps the stem");
        assert!(node.dandelion.stempool.contains(&own.hash()) && !node.mempool.contains(&own.hash()));
        assert!(node.mempool.contains(&r1.hash()) && !node.dandelion.stempool.contains(&r1.hash()));
        assert!(node.dandelion.stempool.contains(&r2.hash()), "the younger relayed entry is still held");

        // Evict r2 the same way; then every entry is the node's own and a further submission
        // fluffs as before.
        let (reply, _a) = oneshot::channel();
        node.on_verdict(Verdict { tx: own2.clone(), result: Ok(()), source: VerifySource::Rpc(reply), proof_key: None, busy: false, charge: AdmissionCharge::none() })
            .await
            .unwrap();
        let out = drain(&mut seen).await;
        assert_eq!((broadcast_txs(&out), stems(&out)), (vec![r2.hash()], vec![(succ, own2.hash())]));
        let own3 = next_tx(&ledger, 36);
        let (reply, answer) = oneshot::channel();
        node.on_verdict(Verdict { tx: own3.clone(), result: Ok(()), source: VerifySource::Rpc(reply), proof_key: None, busy: false, charge: AdmissionCharge::none() })
            .await
            .unwrap();
        assert_eq!(answer.await.unwrap(), Ok(own3.hash()));
        assert_eq!(broadcast_txs(&drain(&mut seen).await), vec![own3.hash()], "nothing relayed to evict: fluffed (Full)");
        assert!(node.dandelion.stempool.contains(&own.hash()) && node.dandelion.stempool.contains(&own2.hash()));
    }

    /// Issue #157 × #145: a stemmed transaction waits on the verify queue with its bytes charged
    /// against the admission budget, like a gossiped or submitted one. Past the budget it is
    /// dropped — nothing reported, cached or sent, so its peer is not penalised — and the charge
    /// comes back once its verdict is handled, even while the transaction is still held on the
    /// stem. No worker runs (no verify slots), so nothing here depends on timing.
    #[tokio::test]
    async fn a_stemmed_transaction_is_charged_and_shed_unpenalised_past_the_budget() {
        let (_d, mut node, mut seen, succ) = stem_node(0.0, Duration::from_secs(60));
        let ledger = node.hs.tip_ledger().clone();
        let (first, second) = (next_tx(&ledger, 11), next_tx(&ledger, 12));
        node.admission = AdmissionBudget::new(admission::charge_of(&first));
        node.verify_limits = VerifyLimits { in_flight: 0, queue: 64 };
        let pred = PeerId::random();

        node.on_network_event(NetworkEvent::StemTx { from: pred, tx: first.clone() }).await.unwrap();
        assert_eq!(node.verify_queue.len(), 1, "the first fits the budget exactly");
        assert_eq!(node.admission.in_use(), node.admission.limit());

        node.on_network_event(NetworkEvent::StemTx { from: pred, tx: second.clone() }).await.unwrap();
        assert_eq!(node.verify_queue.len(), 1, "the second is not queued");
        assert!(node.refused.get(&second.hash()).is_none(), "nothing cached against it");
        assert!(drain(&mut seen).await.is_empty(), "nothing reported, stemmed or published");

        // The first one's verdict: stemmed on, still held — and its charge is back.
        let (tx, source, charge) = node.verify_queue.pop_front().unwrap();
        node.on_verdict(Verdict { tx, result: Ok(()), source, proof_key: None, busy: false, charge }).await.unwrap();
        assert_eq!(stems(&drain(&mut seen).await), vec![(succ, first.hash())]);
        assert!(node.dandelion.stempool.contains(&first.hash()));
        assert_eq!(node.admission.in_use(), 0, "released on its verdict, not when the stem ends");

        // A later copy of the shed one is judged afresh.
        let room = node.admission.limit() >= admission::charge_of(&second);
        node.on_network_event(NetworkEvent::StemTx { from: pred, tx: second.clone() }).await.unwrap();
        assert_eq!(node.verify_queue.len(), usize::from(room));
    }

    /// A stem that comes back to the node holding it is sent on by the edge's route without a
    /// second verification; a peer that leaves stops being a successor; a failed send moves the
    /// transaction to the next successor.
    #[tokio::test]
    async fn a_looping_stem_goes_on_and_a_failed_send_moves_to_the_next_successor() {
        let (_d, mut node, mut seen, succ) = stem_node(0.0, Duration::from_secs(60));
        let second = PeerId::random();
        node.on_network_event(NetworkEvent::StemPeer { peer: second, host: None }).await.unwrap();
        assert_eq!(node.dandelion.router.successors().len(), 2);
        let tx = next_tx(node.hs.tip_ledger(), 6);
        let h = tx.hash();
        let (reply, _answer) = oneshot::channel();
        node.on_verdict(Verdict { tx: tx.clone(), result: Ok(()), source: VerifySource::Rpc(reply), proof_key: None, busy: false, charge: AdmissionCharge::none() })
            .await
            .unwrap();
        let first = stems(&drain(&mut seen).await);
        assert_eq!(first.len(), 1);
        let to = first[0].0;
        // It comes back from the successor it went to: on to the other one, unverified.
        node.on_network_event(NetworkEvent::StemTx { from: to, tx: tx.clone() }).await.unwrap();
        let other = if to == succ { second } else { succ };
        assert_eq!(stems(&drain(&mut seen).await), vec![(other, h)]);
        assert!(node.verify_queue.is_empty() && node.verify_in_flight == 0);
        assert_eq!(node.dandelion_stats.get(|s| &s.loop_restem), 1);
        // The send to `other` failed: it is dropped and nothing is left to send to but `to`,
        // which already has it — the embargo covers the rest.
        node.on_network_event(NetworkEvent::StemFailed { peer: other, hash: h }).await.unwrap();
        assert!(!node.dandelion.router.successors().contains(&other));
        assert!(stems(&drain(&mut seen).await).is_empty());
        assert!(node.dandelion.stempool.contains(&h), "still held for its embargo");
        // A departed peer leaves the successors.
        node.on_network_event(NetworkEvent::PeerDisconnected(to)).await.unwrap();
        assert!(node.dandelion.router.successors().is_empty());
        assert_eq!(node.dandelion_stats.stem_peers.load(Ordering::Relaxed), 0);
    }

    /// Audit v12, PRIV-602: a stem peer is a preferred successor because a validator's binding
    /// names it, never because of how it connected: with a validator's peer among a dozen others
    /// (all on hosts of their own), the validator's is a successor in every epoch, and a binding
    /// recorded later promotes a peer already known.
    #[tokio::test]
    async fn a_stem_successor_is_preferred_for_its_binding_not_its_connection() {
        let (_d, mut node, _seen, _succ) = stem_node(0.0, Duration::from_secs(60));
        node.dandelion = Dandelion::new(DandelionConfig { seed: Some(3), epoch: Duration::from_secs(1), ..DandelionConfig::default() });
        let validator = PeerId::random();
        node.peer_bindings.insert_for_test(Keypair::from_seed([77; 32]).unwrap().address(), validator);
        let host = |n: u8| Some(network::edge::Source::V4(std::net::Ipv4Addr::new(203, 0, 113, n)));
        for n in 1..=12u8 {
            node.on_network_event(NetworkEvent::StemPeer { peer: PeerId::random(), host: host(n) }).await.unwrap();
        }
        node.on_network_event(NetworkEvent::StemPeer { peer: validator, host: host(50) }).await.unwrap();
        let t0 = Instant::now();
        for k in 0..20 {
            node.dandelion.router.route(Edge::Local, t0 + Duration::from_secs(k), &mut node.dandelion.rng);
            assert!(node.dandelion.router.successors().contains(&validator), "epoch {k}: the validator's peer is not a successor");
        }
        // A binding recorded after the peer was known promotes it too.
        let late = PeerId::random();
        node.on_network_event(NetworkEvent::StemPeer { peer: late, host: host(51) }).await.unwrap();
        node.peer_bindings.insert_for_test(Keypair::from_seed([78; 32]).unwrap().address(), late);
        node.apply_binding_change(crate::peer_bindings::BindingChange { reserve: Some(late), unreserve: vec![], persist: false }).await;
        node.dandelion.router.route(Edge::Local, t0 + Duration::from_secs(100), &mut node.dandelion.rng);
        let mut s = node.dandelion.router.successors().to_vec();
        s.sort();
        let mut want = vec![validator, late];
        want.sort();
        assert_eq!(s, want, "both validators' peers, none of the others");
    }

    /// A peer's stem is pre-screened like gossip — over its allowance it is dropped unverified —
    /// and an accepted one is queued for verification, not pooled.
    #[tokio::test]
    async fn a_peers_stem_is_metered_and_queued_for_verification() {
        let (_d, mut node, mut seen, _succ) = stem_node(0.0, Duration::from_secs(60));
        let pred = PeerId::random();
        let tx = next_tx(node.hs.tip_ledger(), 7);
        node.on_network_event(NetworkEvent::StemTx { from: pred, tx: tx.clone() }).await.unwrap();
        assert_eq!(node.verify_in_flight + node.verify_queue.len(), 1, "queued for the verifier");
        assert!(!node.mempool.contains(&tx.hash()));
        assert!(drain(&mut seen).await.is_empty(), "nothing sent before the verdict");
        // Spend the forwarder's allowance: its next stem is dropped before any work.
        let mut spent = admission::TokenBucket::default();
        let now = Instant::now();
        while node.stem_limiter.allow(&mut spent, now) {}
        node.peers.entry(pred).or_default().stem_bucket = spent;
        let before = node.verify_in_flight + node.verify_queue.len();
        node.on_network_event(NetworkEvent::StemTx { from: pred, tx: next_tx(node.hs.tip_ledger(), 8) }).await.unwrap();
        assert_eq!(node.verify_in_flight + node.verify_queue.len(), before, "over its allowance: not verified");
        assert_eq!(node.dandelion_stats.get(|s| &s.stem_received), 2);
    }

    /// A delivery id from a fresh forwarder.
    fn gossip_id() -> GossipId {
        GossipId { message_id: libp2p::gossipsub::MessageId::new(b"compact"), propagation_source: PeerId::random(), lane: Default::default() }
    }

    /// A compact proposal naming only transactions in the pool rebuilds and is handled as a
    /// full proposal: the replica holds the block, nothing is parked and no request goes out
    /// although a peer is there to ask (spec 2026-10-08 §5.2); the delivery is reported once,
    /// with the pre-screen's `Accept`.
    #[tokio::test]
    async fn a_compact_proposal_rebuilds_from_the_pool() {
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (mut node, mut seen) = bare_node(storage, gs, hs);
        let ledger = node.hs.tip_ledger().clone();
        let tx = next_tx(&ledger, 1);
        node.mempool.insert_verified(tx.clone(), &ledger, &StubExecutor).unwrap();
        let block = block_on(&head, &ledger, &key(1), node.hs.view(), vec![tx]);
        claiming_peer(&mut node, 4);

        node.on_compact_proposal(CompactBlock::of(&block), gossip_id()).await.unwrap();
        assert!(node.hs.has_block(&block.hash()), "handled as a proposal");
        assert!(node.parked.is_empty());
        let sent = drain(&mut seen).await;
        assert!(
            sent.iter().any(|s| matches!(s, Seen::Broadcast(GossipMessage::Consensus(ConsensusMessage::Vote(v))) if v.block_hash == block.hash())),
            "the replica voted for the rebuilt block"
        );
        assert_eq!(tx_fetches(&sent), vec![], "nothing fetched");
        assert_eq!(reports(&sent), vec![libp2p::gossipsub::MessageAcceptance::Accept], "reported once");
    }

    /// The beacon's prefilled form (`CompactProposalPrefilled`) on a chain **without** the
    /// beacon: the bodies sent along are dropped unread — nothing is filed in the recent cache —
    /// and the proposal is handled exactly as the plain compact form: parked, its missing body
    /// fetched, reported once.
    #[tokio::test]
    async fn a_prefilled_body_is_not_kept_on_a_chain_without_the_beacon() {
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        assert!(gs.ledger.beacon().is_none());
        let head = storage.head_block().unwrap();
        let (mut node, mut seen) = bare_node(storage, gs, hs);
        let ledger = node.hs.tip_ledger().clone();
        let tx = next_tx(&ledger, 1);
        let block = block_on(&head, &ledger, &key(1), node.hs.view(), vec![tx.clone()]);
        claiming_peer(&mut node, 4);

        node.on_compact_proposal_prefilled(CompactBlock::of(&block), vec![tx.clone()], gossip_id()).await.unwrap();
        assert!(node.recent_txs.get(&tx.hash()).is_none(), "the body that rode along was not kept");
        assert!(!node.hs.has_block(&block.hash()), "not rebuilt from it");
        assert_eq!(node.parked.len(), 1, "parked, as the plain form is");
        let sent = drain(&mut seen).await;
        assert!(!tx_fetches(&sent).is_empty(), "the body is fetched by hash");
        assert_eq!(reports(&sent), vec![libp2p::gossipsub::MessageAcceptance::Accept], "reported once");
    }

    /// Final review I6 (c): a compact proposal naming a body only the recent cache holds — not
    /// the pool — rebuilds from the cache alone and is handled with no fetch (spec 2026-10-08
    /// §5.2, §5.4).
    #[tokio::test]
    async fn a_compact_proposal_rebuilds_from_the_recent_cache_alone() {
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (mut node, mut seen) = bare_node(storage, gs, hs);
        let ledger = node.hs.tip_ledger().clone();
        let tx = next_tx(&ledger, 1);
        node.recent_txs.remember(tx.clone());
        assert!(!node.mempool.contains(&tx.hash()), "not in the pool");
        let block = block_on(&head, &ledger, &key(1), node.hs.view(), vec![tx]);
        claiming_peer(&mut node, 4);

        node.on_compact_proposal(CompactBlock::of(&block), gossip_id()).await.unwrap();
        assert!(node.hs.has_block(&block.hash()), "handled as a proposal");
        assert!(node.parked.is_empty());
        let sent = drain(&mut seen).await;
        assert!(voted_for(&sent, &block), "the replica voted for the rebuilt block");
        assert_eq!(tx_fetches(&sent), vec![], "nothing fetched");
    }

    /// A missing body parks the proposal and asks the proposer's bound peer first, ahead of
    /// every other peer at our height (spec 2026-10-08 §5.3).
    #[tokio::test]
    async fn a_missing_body_parks_and_asks_the_leader_first() {
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (mut node, mut seen) = bare_node(storage, gs, hs);
        let ledger = node.hs.tip_ledger().clone();
        let tx = next_tx(&ledger, 1);
        let block = block_on(&head, &ledger, &key(1), node.hs.view(), vec![tx.clone()]);
        let leader_peer = claiming_peer(&mut node, 4);
        node.peer_bindings.insert_for_test(key(1).address(), leader_peer);
        for _ in 0..16 {
            claiming_peer(&mut node, 4);
        }

        node.on_compact_proposal(CompactBlock::of(&block), gossip_id()).await.unwrap();
        assert!(!node.hs.has_block(&block.hash()));
        let p = the_park(&node).expect("parked");
        assert_eq!(p.missing(), vec![tx.hash()]);
        assert_eq!((p.attempts(), p.asked.clone()), (1, vec![leader_peer]));
        let sent = drain(&mut seen).await;
        assert_eq!(tx_fetches(&sent), vec![(leader_peer, vec![tx.hash()])], "the leader's peer first");
        assert_eq!(reports(&sent), vec![libp2p::gossipsub::MessageAcceptance::Accept], "reported once");
    }

    /// With no binding for the leader, the forwarder is asked first: it is the one peer known to
    /// have had the proposal (spec 2026-10-08 §5.3).
    #[tokio::test]
    async fn an_unbound_leaders_missing_body_is_asked_of_the_forwarder_first() {
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (mut node, mut seen) = bare_node(storage, gs, hs);
        let ledger = node.hs.tip_ledger().clone();
        let tx = next_tx(&ledger, 1);
        let block = block_on(&head, &ledger, &key(1), node.hs.view(), vec![tx.clone()]);
        let forwarder = claiming_peer(&mut node, 4);
        for _ in 0..16 {
            claiming_peer(&mut node, 4);
        }
        let id = GossipId { propagation_source: forwarder, ..gossip_id() };

        node.on_compact_proposal(CompactBlock::of(&block), id).await.unwrap();
        assert_eq!(the_park(&node).map(|p| p.from), Some(forwarder));
        assert_eq!(tx_fetches(&drain(&mut seen).await), vec![(forwarder, vec![tx.hash()])], "the forwarder first");
    }

    /// Final review I2, the lagging replica: at view `v` with the park for `v + 1` fetching, a
    /// proposal for `v + 2` (its justify certifying `v + 1`) that is missing a body parks in the
    /// second slot and is fetched for; a second delivery of a parked proposal keeps its park,
    /// attempts and all.
    #[tokio::test]
    async fn a_lagging_replica_parks_the_successor_beside_the_park_it_is_fetching() {
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (mut node, mut seen) = bare_node(storage, gs, hs);
        let ledger = node.hs.tip_ledger().clone();
        let v = node.hs.view();
        let (tx_a, tx_b, tx_c) = (next_tx(&ledger, 1), next_tx(&ledger, 2), next_tx(&ledger, 3));
        node.mempool.insert_verified(tx_a.clone(), &ledger, &StubExecutor).unwrap();
        let at_v = block_on(&head, &ledger, &key(1), v, vec![tx_a]);
        let at_v1 = block_on(&at_v, &ledger, &key(1), v + 1, vec![tx_b.clone()]);
        let at_v2 = block_on(&at_v1, &ledger, &key(1), v + 2, vec![tx_c.clone()]);
        claiming_peer(&mut node, 4);

        node.on_compact_proposal(CompactBlock::of(&at_v1), gossip_id()).await.unwrap();
        assert_eq!(node.parked.keys().copied().collect::<Vec<_>>(), vec![v + 1], "the next view parks");
        node.on_compact_proposal(CompactBlock::of(&at_v2), gossip_id()).await.unwrap();
        assert_eq!(node.parked.keys().copied().collect::<Vec<_>>(), vec![v + 1, v + 2], "its successor parks in the second slot");
        node.on_compact_proposal(CompactBlock::of(&at_v1), gossip_id()).await.unwrap();
        assert_eq!(node.parked.get(&(v + 1)).map(|p| (p.compact.hash(), p.attempts())), Some((at_v1.hash(), 1)), "a redelivery keeps the park");
        assert_eq!(node.highest_proposal_seen, at_v2.height(), "every pre-screened proposal counts");

        let sent = drain(&mut seen).await;
        let asked: Vec<Vec<Hash>> = tx_fetches(&sent).into_iter().map(|(_, h)| h).collect();
        assert_eq!(asked, vec![vec![tx_b.hash()], vec![tx_c.hash()]], "each park asked once");
        assert_eq!(reports(&sent).len(), 3, "each delivery reported once");
    }

    /// Final review I2: a junk park for the next view — its leader names a body nobody holds —
    /// leaves the second slot to the honest proposal for the replica's own view.
    #[tokio::test]
    async fn a_junk_park_for_the_next_view_does_not_keep_the_current_view_out() {
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (mut node, mut seen) = bare_node(storage, gs, hs);
        let ledger = node.hs.tip_ledger().clone();
        let v = node.hs.view();
        let (junk_tx, honest_tx) = (next_tx(&ledger, 1), next_tx(&ledger, 2));
        let junk = block_on(&head, &ledger, &key(1), v + 1, vec![junk_tx.clone()]);
        let honest = block_on(&head, &ledger, &key(1), v, vec![honest_tx.clone()]);
        claiming_peer(&mut node, 4);

        node.on_compact_proposal(CompactBlock::of(&junk), gossip_id()).await.unwrap();
        node.on_compact_proposal(CompactBlock::of(&honest), gossip_id()).await.unwrap();
        assert_eq!(node.parked.keys().copied().collect::<Vec<_>>(), vec![v, v + 1], "both parked");
        let asked: Vec<Vec<Hash>> = tx_fetches(&drain(&mut seen).await).into_iter().map(|(_, h)| h).collect();
        assert_eq!(asked, vec![vec![junk_tx.hash()], vec![honest_tx.hash()]], "the current view is fetched for");
    }

    /// Final review I2: with both slots taken, a new view in the band replaces the lowest-view
    /// park, but never the park that is its own parent.
    #[tokio::test]
    async fn with_both_slots_taken_the_lowest_makes_room_unless_it_is_the_parent() {
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (mut node, mut seen) = bare_node(storage, gs, hs);
        let ledger = node.hs.tip_ledger().clone();
        let v = node.hs.view();
        let txs: Vec<Transaction> = (1..=4).map(|i| next_tx(&ledger, i)).collect();
        let at_v = block_on(&head, &ledger, &key(1), v, vec![txs[0].clone()]);
        let at_v1 = block_on(&at_v, &ledger, &key(1), v + 1, vec![txs[1].clone()]);
        let at_v2 = block_on(&at_v1, &ledger, &key(1), v + 2, vec![txs[2].clone()]);
        // A view change past `v + 2`: the leader of `v + 3` extends `v + 1`.
        let fork_v3 = block_on(&at_v1, &ledger, &key(1), v + 3, vec![txs[3].clone()]);
        claiming_peer(&mut node, 4);

        for b in [&at_v, &at_v1] {
            node.on_compact_proposal(CompactBlock::of(b), gossip_id()).await.unwrap();
        }
        assert_eq!(node.parked.keys().copied().collect::<Vec<_>>(), vec![v, v + 1]);
        node.on_compact_proposal(CompactBlock::of(&at_v2), gossip_id()).await.unwrap();
        assert_eq!(node.parked.keys().copied().collect::<Vec<_>>(), vec![v + 1, v + 2], "the lowest, not its parent, made room");
        node.on_compact_proposal(CompactBlock::of(&fork_v3), gossip_id()).await.unwrap();
        assert_eq!(node.parked.keys().copied().collect::<Vec<_>>(), vec![v + 1, v + 2], "the lowest is its parent: kept");
        let asked = tx_fetches(&drain(&mut seen).await);
        assert_eq!(asked.len(), 3, "nothing fetched for the proposal that did not park");
    }

    /// Compact follow-ups (spec 2026-10-08 §0): with both slots taken — the replica's own view
    /// `v` parked honestly and incomplete, `v + 1` parked as junk — a proposal for `v + 2` whose
    /// justify certifies a view under `v` does not evict the `v` park: two adjacent Byzantine
    /// leaders cannot clear an honest current-view park by building on an older parent. A
    /// proposal for `v + 2` carrying a forged justify — naming `v + 1`, with no votes, which the
    /// pre-screen's shape check passes — does not evict it either: the justify is verified in
    /// full before a replace. A proposal for `v + 2` whose real justify certifies view `v` (a
    /// sibling of the parked block, so not its child) replaces it as before.
    #[tokio::test]
    async fn a_proposal_certifying_an_older_view_does_not_evict_the_lowest_park() {
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (mut node, mut seen) = bare_node(storage, gs, hs);
        let ledger = node.hs.tip_ledger().clone();
        let v = node.hs.view();
        assert!(head.view() < v, "the head's view is under the replica's");
        let txs: Vec<Transaction> = (1..=5).map(|i| next_tx(&ledger, i)).collect();
        let honest = block_on(&head, &ledger, &key(1), v, vec![txs[0].clone()]);
        let junk = block_on(&head, &ledger, &key(1), v + 1, vec![txs[1].clone()]);
        // Built on the head: its justify certifies `head.view() < v`.
        let evictor = block_on(&head, &ledger, &key(1), v + 2, vec![txs[2].clone()]);
        // A sibling at `v`, and a `v + 2` on it: its justify certifies `v`, the lowest park's view.
        let sibling = block_on(&head, &ledger, &key(1), v, vec![txs[3].clone()]);
        let successor = block_on(&sibling, &ledger, &key(1), v + 2, vec![txs[4].clone()]);
        // On the junk park, its justify naming `v + 1` with no votes, re-signed by the leader.
        let forged = {
            let b = block_on(&junk, &ledger, &key(1), v + 2, vec![txs[2].clone()]);
            let mut header = b.header.clone();
            header.justify.votes.clear();
            Block::sign(&randprotocol_core::consensus::SigningDomain::v0(Hash::ZERO), header, b.transactions, &key(1))
        };
        claiming_peer(&mut node, 4);

        for b in [&honest, &junk] {
            node.on_compact_proposal(CompactBlock::of(b), gossip_id()).await.unwrap();
        }
        assert_eq!(node.parked.keys().copied().collect::<Vec<_>>(), vec![v, v + 1]);
        assert_eq!(
            park_slot(&node.parked, v, &evictor.header, |qc| node.hs.justify_verifies(qc)),
            ParkSlot::No("both slots are taken and the new header does not extend past the lowest")
        );
        node.on_compact_proposal(CompactBlock::of(&evictor), gossip_id()).await.unwrap();
        assert_eq!(node.parked.keys().copied().collect::<Vec<_>>(), vec![v, v + 1], "not parked");
        assert_eq!(node.parked.get(&v).map(|p| p.compact.hash()), Some(honest.hash()), "the v park survives");

        // The fixture's one key leads every view, so each later `v + 2` header would be the
        // evictor's equivocation (final review C1); on a chain where they differ each is fresh.
        node.first_compact.clear();
        assert_eq!(
            park_slot(&node.parked, v, &forged.header, |qc| node.hs.justify_verifies(qc)),
            ParkSlot::No("the justify does not verify")
        );
        node.on_compact_proposal(CompactBlock::of(&forged), gossip_id()).await.unwrap();
        assert_eq!(node.parked.keys().copied().collect::<Vec<_>>(), vec![v, v + 1], "the forged evictor is not parked");
        assert_eq!(node.parked.get(&v).map(|p| p.compact.hash()), Some(honest.hash()), "the v park survives it");

        assert_eq!(park_slot(&node.parked, v, &successor.header, |qc| node.hs.justify_verifies(qc)), ParkSlot::Replace(v));
        node.first_compact.clear();
        node.on_compact_proposal(CompactBlock::of(&successor), gossip_id()).await.unwrap();
        assert_eq!(node.parked.keys().copied().collect::<Vec<_>>(), vec![v + 1, v + 2], "replaces as before");
        assert_eq!(node.parked.get(&(v + 2)).map(|p| p.compact.hash()), Some(successor.hash()));
        let asked: Vec<Vec<Hash>> = tx_fetches(&drain(&mut seen).await).into_iter().map(|(_, h)| h).collect();
        assert_eq!(asked, vec![vec![txs[0].hash()], vec![txs[1].hash()], vec![txs[4].hash()]], "nothing fetched for the evictor");
    }

    /// [`park_slot`]'s band runs from the replica's view to one past the highest parked view.
    #[test]
    fn the_park_band_runs_from_the_replica_view_to_one_past_the_highest_park() {
        let (_d, storage, _gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let ledger = hs.tip_ledger().clone();
        let v = hs.view();
        let header = |view: u64| block_on(&head, &ledger, &key(1), view, vec![]).header;
        let mut parked = BTreeMap::new();
        assert_eq!(park_slot(&parked, v, &header(v - 1), |_| true), ParkSlot::No("outside the park band"));
        assert_eq!(park_slot(&parked, v, &header(v), |_| true), ParkSlot::Free);
        assert_eq!(park_slot(&parked, v, &header(v + 1), |_| true), ParkSlot::Free);
        assert_eq!(park_slot(&parked, v, &header(v + 2), |_| true), ParkSlot::No("outside the park band"));
        let b = block_on(&head, &ledger, &key(1), v + 1, vec![]);
        parked.insert(v + 1, compact::Parked::new(CompactBlock::of(&b), Vec::new(), PeerId::random(), Instant::now()));
        assert_eq!(park_slot(&parked, v, &header(v + 1), |_| true), ParkSlot::No("its view is parked already"));
        assert_eq!(park_slot(&parked, v, &header(v + 2), |_| true), ParkSlot::Free, "one past the highest park");
        assert_eq!(park_slot(&parked, v, &header(v + 3), |_| true), ParkSlot::No("outside the park band"));
    }

    /// A proposal for a view past the park band is neither parked nor fetched for, and does not
    /// displace a park of the replica's own view, although the pre-screen admits it (final
    /// review I2: the band ends one past the highest parked view, here `hs.view() + 1`).
    #[tokio::test]
    async fn a_far_ahead_compact_proposal_is_not_parked() {
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (mut node, mut seen) = bare_node(storage, gs, hs);
        let ledger = node.hs.tip_ledger().clone();
        let (tx_a, tx_b) = (next_tx(&ledger, 1), next_tx(&ledger, 2));
        let current = block_on(&head, &ledger, &key(1), node.hs.view(), vec![tx_a.clone()]);
        let far = block_on(&head, &ledger, &key(1), node.hs.view() + 3, vec![tx_b]);
        claiming_peer(&mut node, 4);

        node.on_compact_proposal(CompactBlock::of(&far), gossip_id()).await.unwrap();
        assert!(node.parked.is_empty(), "not parked on its own");
        node.on_compact_proposal(CompactBlock::of(&current), gossip_id()).await.unwrap();
        node.on_compact_proposal(CompactBlock::of(&far), gossip_id()).await.unwrap();
        assert_eq!(the_park(&node).map(|p| p.compact.hash()), Some(current.hash()), "the current view's park stands");

        let sent = drain(&mut seen).await;
        let asked: Vec<Vec<Hash>> = tx_fetches(&sent).into_iter().map(|(_, h)| h).collect();
        assert_eq!(asked, vec![vec![tx_a.hash()]], "nothing fetched for the far view");
        assert_eq!(reports(&sent), vec![libp2p::gossipsub::MessageAcceptance::Accept; 3], "admitted and reported once each");
    }

    /// The marker form of a transaction has the transaction's id (review finding I1). Gossiped
    /// ahead of a proposal naming the transaction, or even pooled, it is not what the proposal
    /// is rebuilt from,
    /// and a fetch answer carrying it does not fill the slot: the real body completes the park
    /// and the block is handled.
    #[tokio::test]
    async fn a_marker_form_copy_does_not_poison_the_rebuild() {
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (mut node, _seen) = bare_node(storage, gs, hs);
        let ledger = node.hs.tip_ledger().clone();
        let tx = next_tx(&ledger, 1);
        let mut marker = tx.clone();
        let b = marker.bundle.as_mut().unwrap();
        b.proof = [randprotocol_core::notes::PRUNED_PROOF_MARKER, Hash::digest(&b.proof).as_bytes().as_slice()].concat();
        assert_eq!(marker.hash(), tx.hash(), "the marker form keeps the id");
        let block = block_on(&head, &ledger, &key(1), node.hs.view(), vec![tx.clone()]);
        claiming_peer(&mut node, 4);

        node.on_gossiped_tx(marker.clone(), gossip_id()).await.unwrap();
        assert!(node.recent_txs.get(&tx.hash()).is_none(), "the marker copy is not cached");
        // The pool's admission verifies proofs first, so it never pools a marker copy; the
        // rebuild's lookup refuses one from any source all the same.
        node.mempool.insert_verified(marker.clone(), &ledger, &StubExecutor).unwrap();
        node.on_compact_proposal(CompactBlock::of(&block), gossip_id()).await.unwrap();
        let mut p = std::mem::take(&mut node.parked).into_values().next().expect("parked: the marker copy is not a body");
        assert_eq!(p.missing(), vec![tx.hash()]);
        assert_eq!(p.accept(vec![marker]), 0, "a fetch answer's marker copy is refused");
        assert_eq!(p.accept(vec![tx]), 1);
        node.handle_rebuilt(p.into_block().expect("complete")).await.unwrap();
        assert!(node.hs.has_block(&block.hash()), "the real body's block is handled");
    }

    /// Audit v10, NODE-101: a rebuilt block's bodies are remembered only when the precheck
    /// accepts it — a header the leader signed over a root its list carries. One the precheck
    /// ignores (here: a view too far ahead, screened before the signature and the list) is
    /// handed on as the full path hands it on, but nothing of it is cached; one it rejects (a
    /// list the header does not commit to) is dropped, nothing cached either.
    #[tokio::test]
    async fn a_rebuilt_block_is_remembered_only_once_the_precheck_accepts_it() {
        use randprotocol_core::consensus::PROPOSAL_VIEW_WINDOW;
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (mut node, _seen) = bare_node(storage, gs, hs);
        let ledger = node.hs.tip_ledger().clone();
        let view = node.hs.view();

        let far = block_on(&head, &ledger, &key(1), view + PROPOSAL_VIEW_WINDOW + 1, vec![next_tx(&ledger, 1)]);
        assert!(matches!(node.hs.precheck_gossip(&ConsensusMessage::Proposal(far.clone())), randprotocol_core::consensus::GossipPrecheck::Ignore(_)));
        node.handle_rebuilt(far.clone()).await.unwrap();
        assert!(node.recent_txs.is_empty(), "an ignored block's bodies are not cached");
        assert!(!node.hs.has_block(&far.hash()));

        let mut swapped = block_on(&head, &ledger, &key(1), view, vec![next_tx(&ledger, 2)]);
        swapped.transactions = vec![next_tx(&ledger, 3)];
        assert!(matches!(node.hs.precheck_gossip(&ConsensusMessage::Proposal(swapped.clone())), randprotocol_core::consensus::GossipPrecheck::Reject(_)));
        node.handle_rebuilt(swapped).await.unwrap();
        assert!(node.recent_txs.is_empty(), "a rejected block's bodies are not cached");

        let honest = block_on(&head, &ledger, &key(1), view, vec![next_tx(&ledger, 4)]);
        node.handle_rebuilt(honest.clone()).await.unwrap();
        assert!(node.hs.has_block(&honest.hash()));
        assert!(honest.transactions.iter().all(|t| node.recent_txs.get(&t.hash()) == Some(t)), "an accepted block's bodies are cached");
    }

    /// A compact proposal for a block the replica already holds makes no fetch, even when its
    /// bodies have since left the pool and the cache (spec 2026-10-08 §5.2).
    #[tokio::test]
    async fn a_held_block_is_not_fetched_again() {
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (mut node, mut seen) = bare_node(storage, gs, hs);
        let ledger = node.hs.tip_ledger().clone();
        let tx = next_tx(&ledger, 1);
        node.mempool.insert_verified(tx.clone(), &ledger, &StubExecutor).unwrap();
        let block = block_on(&head, &ledger, &key(1), node.hs.view(), vec![tx]);
        claiming_peer(&mut node, 4);
        node.on_compact_proposal(CompactBlock::of(&block), gossip_id()).await.unwrap();
        assert!(node.hs.has_block(&block.hash()));

        node.mempool = Mempool::new(16);
        node.recent_txs = compact::RecentTxs::new(compact::RECENT_TXS_MAX, compact::RECENT_TXS_MAX);
        drain(&mut seen).await;
        node.on_compact_proposal(CompactBlock::of(&block), gossip_id()).await.unwrap();
        assert!(node.parked.is_empty(), "no park for a held block");
        let sent = drain(&mut seen).await;
        assert_eq!(tx_fetches(&sent), vec![], "no request for a held block");
        assert_eq!(reports(&sent).len(), 1, "still reported once");
    }

    /// A replica with a compact proposal at its view parked, naming `n` bundles it holds none
    /// of, and `peers` connected peers at its height. The park's first request is in flight
    /// under a real id ([`bare_node_answering`]); returned with the peer it went to, and
    /// drained from the receiver.
    async fn parked_node(
        n: u32,
        peers: usize,
    ) -> (tempfile::TempDir, Node, mpsc::UnboundedReceiver<Seen>, Block, Vec<Transaction>, PeerId) {
        let (d, storage, gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (mut node, mut seen) = bare_node_answering(storage, gs, hs);
        let ledger = node.hs.tip_ledger().clone();
        let txs: Vec<Transaction> = (1..=n).map(|i| next_tx(&ledger, i)).collect();
        let block = block_on(&head, &ledger, &key(1), node.hs.view(), txs.clone());
        for _ in 0..peers {
            claiming_peer(&mut node, 4);
        }
        node.on_compact_proposal(CompactBlock::of(&block), gossip_id()).await.unwrap();
        let asked = tx_fetches(&drain(&mut seen).await);
        assert_eq!(asked.len(), 1, "one request");
        assert_eq!(the_park(&node).expect("parked").inflight.len(), 1, "in flight under a real id");
        (d, node, seen, block, txs, asked[0].0)
    }

    /// The node's one park, if it has one (a test with two looks at `parked` itself).
    fn the_park(node: &Node) -> Option<&compact::Parked> {
        assert!(node.parked.len() <= 1, "more than one park: {:?}", node.parked.keys().collect::<Vec<_>>());
        node.parked.values().next()
    }

    /// The id of the park's oldest request in flight.
    fn parked_request(node: &Node) -> libp2p::request_response::OutboundRequestId {
        the_park(node).expect("parked").inflight[0].id
    }

    /// Whether `sent` holds this node's vote for `block`.
    fn voted_for(sent: &[Seen], block: &Block) -> bool {
        sent.iter().any(|s| matches!(s, Seen::Broadcast(GossipMessage::Consensus(ConsensusMessage::Vote(v))) if v.block_hash == block.hash()))
    }

    /// The bodies a peer returns complete the park; the proposal is handled and the replica
    /// votes (spec 2026-10-08 §5.3). A stranger in the response is discarded, and an answer
    /// under an id the park did not send is ignored.
    #[tokio::test]
    async fn a_transactions_response_completes_the_park() {
        let (_d, mut node, mut seen, block, txs, peer) = parked_node(1, 3).await;
        let rid = parked_request(&node);
        let other = compact::tests::test_request_ids(2).into_iter().find(|id| *id != rid).expect("two distinct ids");
        node.on_sync_response(peer, other, SyncResponse::Transactions(vec![txs[0].clone()])).await.unwrap();
        assert_eq!(the_park(&node).map(|p| p.missing()), Some(vec![txs[0].hash()]), "an unknown id is ignored");

        let stranger = next_tx(node.hs.tip_ledger(), 9);
        // The stranger is past the one hash asked for, so it is cut before it is even hashed.
        node.on_sync_response(peer, rid, SyncResponse::Transactions(vec![txs[0].clone(), stranger])).await.unwrap();
        assert!(node.hs.has_block(&block.hash()), "handled as a proposal");
        assert!(node.parked.is_empty());
        let sent = drain(&mut seen).await;
        assert!(voted_for(&sent, &block), "the replica voted for the rebuilt block");
        assert_eq!(tx_fetches(&sent), vec![], "nothing more fetched");
    }

    /// An answer holding more bodies than its request named is cut to that many before any is
    /// placed (final review fold-in): a body past the cut is not placed even when it is wanted.
    #[tokio::test]
    async fn an_answer_is_cut_to_the_number_of_hashes_asked() {
        let (_d, mut node, mut seen, _block, txs, first) = parked_node(1, 3).await;
        let stranger = next_tx(node.hs.tip_ledger(), 9);
        node.on_sync_response(first, parked_request(&node), SyncResponse::Transactions(vec![stranger, txs[0].clone()])).await.unwrap();
        assert_eq!(the_park(&node).map(|p| p.missing()), Some(vec![txs[0].hash()]), "the wanted body past the cut is not placed");
        assert_eq!(node.compact_fetched, 0);
        let asked = tx_fetches(&drain(&mut seen).await);
        assert_eq!(asked.len(), 1, "the next peer is asked");
        assert_ne!(asked[0].0, first);
    }

    /// A body gossiped on the transaction topic while its proposal is parked fills the slot and,
    /// the last one missing, completes the park: the block is handled and voted for with no
    /// fetch answer (final review fold-in). It is not counted as fetched.
    #[tokio::test]
    async fn a_gossiped_body_completes_an_open_park() {
        let (_d, mut node, mut seen, block, txs, _first) = parked_node(1, 3).await;
        node.on_gossiped_tx(txs[0].clone(), gossip_id()).await.unwrap();
        assert!(node.parked.is_empty(), "the park completed");
        assert!(node.hs.has_block(&block.hash()), "handled as a proposal");
        assert!(voted_for(&drain(&mut seen).await, &block), "and voted for");
        assert_eq!(node.compact_fetched, 0, "nothing was fetched");
    }

    /// A park whose block reaches the replica another way — here a full proposal — is dropped on
    /// the next status tick without asking anyone again (final review fold-in). The park is put
    /// back by hand after the block is handled: the replica's own view change drops it too, and
    /// this is the rule for a block that arrives without one (a fetched parent, a batch).
    #[tokio::test]
    async fn a_park_is_dropped_when_its_block_arrives_another_way() {
        let (_d, mut node, mut seen, block, _txs, _first) = parked_node(1, 3).await;
        let park = std::mem::take(&mut node.parked);
        node.on_consensus(ConsensusMessage::Proposal(block.clone())).await.unwrap();
        assert!(node.hs.has_block(&block.hash()));
        node.parked = park;
        drain(&mut seen).await;
        let timeout = node.wire.sync_request_timeout;
        node.parked.values_mut().next().unwrap().inflight[0].sent =
            Instant::now().checked_sub(timeout + Duration::from_secs(1)).expect("a monotonic clock past the timeout");
        node.expire_parked_requests().await;
        assert!(node.parked.is_empty(), "dropped");
        assert_eq!(tx_fetches(&drain(&mut seen).await), vec![], "its expired request is not asked again");
    }

    /// A response missing some hashes keeps the park and asks the next peer for the rest.
    #[tokio::test]
    async fn a_partial_response_moves_to_the_next_peer() {
        let (_d, mut node, mut seen, _block, txs, first) = parked_node(2, 3).await;
        let rid = parked_request(&node);
        node.on_sync_response(first, rid, SyncResponse::Transactions(vec![txs[0].clone()])).await.unwrap();
        let p = the_park(&node).expect("still parked");
        assert_eq!(p.missing(), vec![txs[1].hash()]);
        assert_eq!((p.inflight.len(), p.attempts()), (1, 2));
        let asked = tx_fetches(&drain(&mut seen).await);
        assert_eq!(asked.len(), 1);
        assert_ne!(asked[0].0, first, "another peer");
        assert_eq!(asked[0].1, vec![txs[1].hash()], "for the rest only");
    }

    /// `compact_fetched` counts the bodies a fetch placed, and only those (spec 2026-10-08
    /// §5.3): a stranger in the response adds nothing, and the count reaches `rand_status`.
    #[tokio::test]
    async fn placed_bodies_count_toward_compact_fetched() {
        let (_d, mut node, _seen, _block, txs, first) = parked_node(2, 3).await;
        assert_eq!(node.compact_fetched, 0);
        let rid = parked_request(&node);
        let stranger = next_tx(node.hs.tip_ledger(), 9);
        node.on_sync_response(first, rid, SyncResponse::Transactions(vec![stranger, txs[0].clone()])).await.unwrap();
        assert_eq!(node.compact_fetched, 1, "one body placed, the stranger not counted");
        let rid = parked_request(&node);
        node.on_sync_response(first, rid, SyncResponse::Transactions(vec![txs[1].clone()])).await.unwrap();
        assert_eq!(node.compact_fetched, 2, "the second body placed");
        node.publish_status();
        assert_eq!(node.status.read().unwrap().compact_fetched, 2, "published in the status");
    }

    /// A body whose hash differs from what was asked is not placed, and the peer counts as not
    /// holding it: the next peer is asked (spec 2026-10-08 §5.3). The first request's answer,
    /// arriving after that, is no longer in flight and is ignored.
    #[tokio::test]
    async fn a_wrong_body_is_discarded() {
        let (_d, mut node, mut seen, _block, txs, first) = parked_node(1, 3).await;
        let rid = parked_request(&node);
        let wrong = next_tx(node.hs.tip_ledger(), 7);
        node.on_sync_response(first, rid, SyncResponse::Transactions(vec![wrong])).await.unwrap();
        assert_eq!(the_park(&node).map(|p| p.missing()), Some(vec![txs[0].hash()]), "park unchanged");
        let asked = tx_fetches(&drain(&mut seen).await);
        assert_eq!(asked.len(), 1);
        assert_ne!(asked[0].0, first, "another peer");
        assert_eq!(asked[0].1, vec![txs[0].hash()]);

        node.on_sync_response(first, rid, SyncResponse::Transactions(vec![txs[0].clone()])).await.unwrap();
        assert_eq!(the_park(&node).map(|p| p.missing()), Some(vec![txs[0].hash()]), "a request no longer in flight places nothing");
    }

    /// A park's request that fails, or is answered `Busy`, is taken to the next peer.
    #[tokio::test]
    async fn a_failed_or_busy_park_request_moves_to_the_next_peer() {
        let (_d, mut node, mut seen, _block, txs, first) = parked_node(1, 3).await;
        let rid = parked_request(&node);
        node.on_network_event(NetworkEvent::SyncFailed { peer: first, request_id: rid, error: "timeout".into() }).await.unwrap();
        let asked = tx_fetches(&drain(&mut seen).await);
        assert_eq!(asked.len(), 1);
        let second = asked[0].0;
        assert_ne!(second, first);
        let rid = parked_request(&node);
        node.on_sync_response(second, rid, SyncResponse::Busy).await.unwrap();
        let asked = tx_fetches(&drain(&mut seen).await);
        assert_eq!(asked.len(), 1);
        assert!(asked[0].0 != first && asked[0].0 != second, "a third peer");
        assert_eq!(asked[0].1, vec![txs[0].hash()]);
        assert_eq!(
            the_park(&node).map(|p| (p.inflight.len(), p.attempts(), p.busy.clone())),
            Some((1, 2, vec![second])),
            "the failure counts, the busy answer does not (final review I7)"
        );
    }

    /// Final review I7: a peer sent several batches in one go is one attempt.
    #[tokio::test]
    async fn a_peer_asked_several_batches_is_one_attempt() {
        let n = network::TX_FETCH_BATCH as u32 + 1;
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (mut node, mut seen) = bare_node_answering(storage, gs, hs);
        let ledger = node.hs.tip_ledger().clone();
        // `next_tx`'s words collide past ten; these are distinct for every `i`.
        let w = |i: u32, k: u32| [1_000_000 + 4 * i + k; 8];
        let txs: Vec<Transaction> = (0..n).map(|i| bundle_tx(&ledger, [w(i, 0), w(i, 1)], [w(i, 2), w(i, 3)], bundle_fee())).collect();
        let block = block_on(&head, &ledger, &key(1), node.hs.view(), txs);
        claiming_peer(&mut node, 4);
        claiming_peer(&mut node, 4);
        node.on_compact_proposal(CompactBlock::of(&block), gossip_id()).await.unwrap();
        let asked = tx_fetches(&drain(&mut seen).await);
        assert_eq!(asked.iter().map(|(_, h)| h.len()).collect::<Vec<_>>(), vec![network::TX_FETCH_BATCH, 1], "two batches");
        assert_eq!(asked[0].0, asked[1].0, "to one peer");
        assert_eq!(the_park(&node).map(|p| (p.inflight.len(), p.attempts())), Some((2, 1)), "one attempt");
    }

    /// Final review I7: `Busy` answers cost no attempt. Every peer busy, the park waits — it is
    /// neither dropped nor re-asked at round-trip speed — and the status tick asks the first
    /// busy peer again.
    #[tokio::test]
    async fn busy_answers_cost_no_attempt_and_busy_peers_are_retried_on_the_tick() {
        let (_d, mut node, mut seen, _block, txs, first) = parked_node(1, 2).await;
        node.on_sync_response(first, parked_request(&node), SyncResponse::Busy).await.unwrap();
        let asked = tx_fetches(&drain(&mut seen).await);
        assert_eq!(asked.len(), 1);
        let second = asked[0].0;
        assert_ne!(second, first, "the other peer first");
        assert_eq!(the_park(&node).map(|p| p.attempts()), Some(1), "the busy answer did not count");
        node.on_sync_response(second, parked_request(&node), SyncResponse::Busy).await.unwrap();
        assert_eq!(tx_fetches(&drain(&mut seen).await), vec![], "only busy peers left: not asked again at once");
        assert_eq!(the_park(&node).map(|p| (p.attempts(), p.inflight.len(), p.busy.clone())), Some((0, 0, vec![first, second])), "kept");
        node.expire_parked_requests().await;
        assert_eq!(tx_fetches(&drain(&mut seen).await), vec![(first, vec![txs[0].hash()])], "the tick asks the first busy peer again");
        assert_eq!(the_park(&node).map(|p| (p.attempts(), p.busy.clone())), Some((1, vec![second])));
    }

    /// Final review I6 (a): peers that answer with nothing usable each cost an attempt, and at
    /// `MAX_FETCH_ATTEMPTS` distinct peers the park is dropped, with peers still unasked.
    #[tokio::test]
    async fn exhausting_the_fetch_attempts_drops_the_park() {
        let (_d, mut node, mut seen, _block, _txs, first) = parked_node(1, MAX_FETCH_ATTEMPTS + 2).await;
        let mut peers = vec![first];
        for i in 0..MAX_FETCH_ATTEMPTS {
            let peer = *peers.last().unwrap();
            node.on_sync_response(peer, parked_request(&node), SyncResponse::Transactions(vec![])).await.unwrap();
            let asked = tx_fetches(&drain(&mut seen).await);
            if i + 1 < MAX_FETCH_ATTEMPTS {
                assert_eq!(asked.len(), 1, "answer {i}: the next peer is asked");
                peers.push(asked[0].0);
            } else {
                assert_eq!(asked, vec![], "the cap reached: nobody else is asked");
            }
        }
        peers.sort();
        peers.dedup();
        assert_eq!(peers.len(), MAX_FETCH_ATTEMPTS, "distinct peers");
        assert!(node.parked.is_empty(), "the park is dropped");
    }

    /// A response completing a park for a block the replica already holds — it came another
    /// way — drops the park without handling the block again. The park is put back by hand:
    /// the replica's own view change would have dropped it.
    #[tokio::test]
    async fn a_response_for_a_held_block_does_not_handle_it_again() {
        let (_d, mut node, mut seen, block, txs, peer) = parked_node(1, 3).await;
        let rid = parked_request(&node);
        let park = std::mem::take(&mut node.parked);
        node.on_consensus(ConsensusMessage::Proposal(block.clone())).await.unwrap();
        assert!(node.hs.has_block(&block.hash()));
        assert!(voted_for(&drain(&mut seen).await, &block));
        node.parked = park;

        node.on_sync_response(peer, rid, SyncResponse::Transactions(vec![txs[0].clone()])).await.unwrap();
        assert!(node.parked.is_empty(), "the park is dropped");
        assert!(node.recent_txs.get(&txs[0].hash()).is_none(), "not handled as a rebuilt block (which remembers its bodies)");
        assert!(drain(&mut seen).await.is_empty(), "nothing sent: no second vote");
    }

    /// A park's request with no answer past the wire's timeout is dropped and its hashes asked
    /// of the next peer; a fresh one is left alone.
    #[tokio::test]
    async fn an_expired_park_request_is_asked_again() {
        let (_d, mut node, mut seen, _block, txs, first) = parked_node(1, 3).await;
        node.expire_parked_requests().await;
        assert_eq!(tx_fetches(&drain(&mut seen).await), vec![], "a fresh request is left alone");

        let timeout = node.wire.sync_request_timeout;
        let sent = Instant::now().checked_sub(timeout + Duration::from_secs(1)).expect("a monotonic clock past the timeout");
        node.parked.values_mut().next().unwrap().inflight[0].sent = sent;
        node.expire_parked_requests().await;
        let asked = tx_fetches(&drain(&mut seen).await);
        assert_eq!(asked.len(), 1);
        assert_ne!(asked[0].0, first, "another peer");
        assert_eq!(asked[0].1, vec![txs[0].hash()]);
        let p = the_park(&node).unwrap();
        assert_eq!((p.inflight.len(), p.attempts()), (1, 2));
    }

    /// The server answers from the pool and the recent cache, in the order asked, never with a
    /// marker-form body and never from committed storage (spec 2026-10-08 §6 as amended); over
    /// the batch size it is `Busy`.
    #[tokio::test]
    async fn the_server_answers_from_pool_and_cache_and_refuses_oversize() {
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let committed = storage.head_block().unwrap().transactions[0].clone();
        assert!(storage.tx_by_hash(&committed.hash()).unwrap().is_some(), "storage holds it");
        let (mut node, _seen) = bare_node(storage, gs, hs);
        let ledger = node.hs.tip_ledger().clone();
        let (pooled, cached, marked) = (next_tx(&ledger, 1), next_tx(&ledger, 2), next_tx(&ledger, 3));
        node.mempool.insert_verified(pooled.clone(), &ledger, &StubExecutor).unwrap();
        node.recent_txs.remember(cached.clone());
        let mut marker = marked.clone();
        let b = marker.bundle.as_mut().unwrap();
        b.proof = [randprotocol_core::notes::PRUNED_PROOF_MARKER, Hash::digest(&b.proof).as_bytes().as_slice()].concat();
        node.mempool.insert_verified(marker, &ledger, &StubExecutor).unwrap();

        let asked = [cached.hash(), Hash::digest(b"unknown"), marked.hash(), committed.hash(), pooled.hash()];
        let SyncResponse::Transactions(got) = node.serve_transactions(&asked) else { panic!("served") };
        assert_eq!(got, vec![cached.clone(), pooled.clone()], "the pool and the cache, in the order asked; no marker form, no storage");
        let SyncResponse::Transactions(via) = node.serve_sync(SyncRequest::Transactions(asked.to_vec())) else { panic!("served") };
        assert_eq!(via, got, "serve_sync answers the same");

        let oversize = vec![pooled.hash(); network::TX_FETCH_BATCH + 1];
        assert!(matches!(node.serve_transactions(&oversize), SyncResponse::Busy));
        assert!(matches!(node.serve_transactions(&oversize[1..]), SyncResponse::Transactions(_)), "the batch size itself is served");
    }

    /// Admission of a `Transactions` request (spec 2026-10-08 §6): within the batch size it is
    /// charged per peer and node-wide, like `Blocks`; over it, `Oversize` (answered `Busy`)
    /// with the peer's own token spent and no node-wide one; past the peer's own limit, `Busy`.
    #[test]
    fn a_transactions_request_is_charged_node_wide_only_when_it_will_be_served() {
        let limiter = admission::PeerLimiter::new(SYNC_REQUEST_BURST, SYNC_REQUEST_PER_SEC);
        let (mut peers, mut memory, mut global) = (HashMap::new(), PeerMemory::default(), SyncServeBudget::new());
        let now = Instant::now();
        let oversize = SyncRequest::Transactions(vec![Hash::ZERO; network::TX_FETCH_BATCH + 1]);
        let full = SyncRequest::Transactions(vec![Hash::ZERO; network::TX_FETCH_BATCH]);
        let mut admit = |peer: PeerId, req: &SyncRequest| admit_sync_request(&mut peers, &mut memory, &limiter, &mut global, peer, false, req, now);
        for _ in 0..2 * SYNC_SERVE_BURST {
            assert_eq!(admit(PeerId::random(), &oversize), SyncAdmission::Oversize);
        }
        for i in 0..SYNC_SERVE_BURST {
            assert_eq!(admit(PeerId::random(), &full), SyncAdmission::Serve, "request {i}: no oversize one spent the node's budget");
        }
        assert_eq!(admit(PeerId::random(), &full), SyncAdmission::NodeBusy, "charged node-wide, like Blocks");
        assert!(matches!(refused_sync_response(&full), SyncResponse::Busy));

        let mut global = SyncServeBudget::new();
        let (mut peers, mut memory) = (HashMap::new(), PeerMemory::default());
        let p = PeerId::random();
        for _ in 0..SYNC_REQUEST_BURST {
            assert_eq!(admit_sync_request(&mut peers, &mut memory, &limiter, &mut global, p, false, &oversize, now), SyncAdmission::Oversize);
        }
        assert_eq!(
            admit_sync_request(&mut peers, &mut memory, &limiter, &mut global, p, false, &full, now),
            SyncAdmission::OverPeerLimit,
            "an oversize request still costs the peer its own token"
        );
    }

    /// The leader publishes its proposal in compact form and remembers the bodies to serve them
    /// (spec 2026-10-08 §4); votes and NewViews go out as before.
    #[tokio::test]
    async fn a_proposal_is_broadcast_compact_and_remembered() {
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (mut node, mut seen) = bare_node(storage, gs, hs);
        let ledger = node.hs.tip_ledger().clone();
        let tx = next_tx(&ledger, 1);
        let block = block_on(&head, &ledger, &key(1), node.hs.view(), vec![tx.clone()]);
        node.handle_actions(vec![Action::Broadcast(ConsensusMessage::Proposal(block.clone()))]).await.unwrap();
        let out = drain(&mut seen).await;
        assert!(
            matches!(&out[..], [Seen::Broadcast(GossipMessage::CompactProposal(c))] if c.tx_hashes == vec![tx.hash()] && c.header == block.header),
            "a compact proposal and nothing else"
        );
        assert!(node.recent_txs.get(&tx.hash()).is_some(), "the bodies are remembered to serve");

        let vote = randprotocol_core::types::Vote::sign(node.hs.domain(), 1, block.hash(), &key(1));
        node.handle_actions(vec![Action::Broadcast(ConsensusMessage::Vote(vote))]).await.unwrap();
        assert!(matches!(&drain(&mut seen).await[..], [Seen::Broadcast(GossipMessage::Consensus(ConsensusMessage::Vote(_)))]));
    }

    /// The park is dropped when the replica schedules a later view's timeout, and kept while the
    /// view is its own (spec 2026-10-08 §5.3).
    #[tokio::test]
    async fn a_park_is_dropped_on_view_change() {
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (mut node, _seen) = bare_node(storage, gs, hs);
        let ledger = node.hs.tip_ledger().clone();
        let block = block_on(&head, &ledger, &key(1), node.hs.view(), vec![next_tx(&ledger, 1)]);
        claiming_peer(&mut node, 4);
        node.on_compact_proposal(CompactBlock::of(&block), gossip_id()).await.unwrap();
        let view = the_park(&node).expect("parked").view();

        node.handle_actions(vec![Action::ScheduleTimeout { view, duration: Duration::from_secs(1) }]).await.unwrap();
        assert!(!node.parked.is_empty(), "the park's own view keeps it");
        node.handle_actions(vec![Action::ScheduleTimeout { view: view + 1, duration: Duration::from_secs(1) }]).await.unwrap();
        assert!(node.parked.is_empty(), "a later view drops it");
    }

    /// A gossiped transaction is remembered as soon as it is queued for verification, so a
    /// proposal that names it rebuilds while it is still waiting for its verdict; one the
    /// refused cache answers is not (spec 2026-10-08 §5.4).
    #[tokio::test]
    async fn a_gossiped_transaction_is_remembered_before_its_verdict() {
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let (mut node, mut seen) = bare_node(storage, gs, hs);
        let ledger = node.hs.tip_ledger().clone();
        let tx = next_tx(&ledger, 1);
        node.on_gossiped_tx(tx.clone(), gossip_id()).await.unwrap();
        assert!(node.recent_txs.get(&tx.hash()).is_some(), "remembered");
        assert!(!node.mempool.contains(&tx.hash()), "before its verdict");

        let junk = next_tx(&ledger, 2);
        node.refused.insert(junk.hash(), randprotocol_core::TxError::BadDigest);
        node.on_gossiped_tx(junk.clone(), gossip_id()).await.unwrap();
        assert!(node.recent_txs.get(&junk.hash()).is_none(), "bytes already refused are not cached");
        assert_eq!(reports(&drain(&mut seen).await).len(), 1, "the refused one reported now, the queued one on its verdict");
    }

    /// Issue #157: the verify queue holds a transaction only with its bytes charged against the
    /// admission budget. Past the budget a gossiped transaction is shed `Ignore` (never `Reject`)
    /// and an RPC submission is answered `AdmissionBusy` at once; the charge comes back when the
    /// verdict has been handled, and the next transaction is queued. No worker runs (no verify
    /// slots), so nothing here depends on timing.
    #[tokio::test]
    async fn the_verify_queue_is_bounded_by_the_admission_budget() {
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let (mut node, mut seen) = bare_node(storage, gs, hs);
        let ledger = node.hs.tip_ledger().clone();
        let (first, second, third) = (next_tx(&ledger, 1), next_tx(&ledger, 2), next_tx(&ledger, 3));
        node.admission = AdmissionBudget::new(admission::charge_of(&first));
        node.verify_limits = VerifyLimits { in_flight: 0, queue: 64 };

        node.on_gossiped_tx(first.clone(), gossip_id()).await.unwrap();
        assert_eq!(node.verify_queue.len(), 1, "the first fits the budget exactly");
        assert_eq!(node.admission.in_use(), node.admission.limit());

        node.on_gossiped_tx(second.clone(), gossip_id()).await.unwrap();
        assert_eq!(node.verify_queue.len(), 1, "the second is not queued");
        assert_eq!(reports(&drain(&mut seen).await), vec![libp2p::gossipsub::MessageAcceptance::Ignore], "shed, its forwarder not penalised");
        assert!(node.refused.get(&second.hash()).is_none(), "and nothing cached against it");

        let (reply, rx) = oneshot::channel();
        node.submit_tx(third.clone(), reply).await;
        let refused = rx.await.unwrap().unwrap_err();
        assert!(matches!(refused, MempoolError::AdmissionBusy(_)) && refused.is_retryable(), "{refused}");
        assert_eq!(node.verify_queue.len(), 1);

        // The first one's verdict: handled, then its charge is back.
        let (tx, source, charge) = node.verify_queue.pop_front().unwrap();
        node.on_verdict(Verdict { tx, result: Ok(()), source, proof_key: None, busy: false, charge }).await.unwrap();
        assert!(node.mempool.contains(&first.hash()), "pooled on its verdict");
        assert_eq!(node.admission.in_use(), 0, "released once the verdict is handled");

        // The budget has room again: the RPC submission now queues (its size fits the budget).
        let room = node.admission.limit() >= admission::charge_of(&third);
        let (reply, _rx) = oneshot::channel();
        node.submit_tx(third.clone(), reply).await;
        assert_eq!(node.verify_queue.len(), usize::from(room));
    }

    /// Audit v12, OPS-602, the node's half: a burst of RPC submissions at once against a budget
    /// that holds three. Every submission is answered exactly once; the ones past the budget hear
    /// `AdmissionBusy` (`-32005`) before anything is queued, and every one answered `Ok` is in the
    /// pool (or the stempool) when its caller hears it — the node never acknowledges a submission
    /// it then drops. The budget's bytes in use never exceed its limit at any step.
    #[tokio::test]
    async fn a_submission_burst_is_either_pooled_or_told_busy_never_acknowledged_and_dropped() {
        const BURST: u32 = 8;
        const HELD: usize = 3;
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let (mut node, _seen) = bare_node(storage, gs, hs);
        let ledger = node.hs.tip_ledger().clone();
        let txs: Vec<Transaction> = (1..=BURST).map(|i| next_tx(&ledger, i)).collect();
        let each = admission::charge_of(&txs[0]);
        assert!(txs.iter().all(|t| admission::charge_of(t) == each), "equal sizes, as the 27 Oct burst");
        node.admission = AdmissionBudget::new(HELD * each);
        node.verify_limits = VerifyLimits { in_flight: 0, queue: 64 };

        let mut replies = Vec::new();
        for tx in &txs {
            let (reply, rx) = oneshot::channel();
            node.submit_tx(tx.clone(), reply).await;
            assert!(node.admission.in_use() <= node.admission.limit());
            replies.push((tx.hash(), rx));
        }
        assert_eq!(node.verify_queue.len(), HELD, "three queued, the rest refused at once");
        // The verdicts, as the workers would hand them back.
        while let Some((tx, source, charge)) = node.verify_queue.pop_front() {
            node.on_verdict(Verdict { tx, result: Ok(()), source, proof_key: None, busy: false, charge }).await.unwrap();
            assert!(node.admission.in_use() <= node.admission.limit());
        }
        let (mut acked, mut busy) = (0, 0);
        for (hash, mut rx) in replies {
            match rx.try_recv().expect("every submission is answered") {
                Ok(h) => {
                    assert_eq!(h, hash);
                    assert!(
                        node.mempool.contains(&hash) || node.dandelion.stempool.contains(&hash),
                        "acknowledged {hash} is held by this node"
                    );
                    acked += 1;
                }
                Err(e) => {
                    assert!(matches!(e, MempoolError::AdmissionBusy(_)) && e.is_retryable(), "{e}");
                    assert!(!node.mempool.contains(&hash));
                    busy += 1;
                }
            }
        }
        assert_eq!((acked, busy), (HELD, BURST as usize - HELD));
        assert_eq!(node.admission.in_use(), 0, "every charge back once its verdict is handled");
    }

    /// A connected forwarder whose transaction allowance is spent, under a limiter that does not
    /// refill, so every delivery it forwards in the test is the limiter's refusal.
    fn over_its_allowance(node: &mut Node) -> PeerId {
        node.limiter = admission::PeerLimiter::new(admission::PEER_TX_BURST, 0.0);
        let f = claiming_peer(node, 4);
        let now = Instant::now();
        let bucket = &mut node.peers.get_mut(&f).expect("inserted").tx_bucket;
        while node.limiter.allow(bucket, now) {}
        f
    }

    /// Compact follow-ups (spec 2026-10-08 §0): a transaction delivered over its forwarder's
    /// limit is reported `Ignore` once and neither pooled, cached as recent nor served; a later
    /// compact proposal naming it rebuilds from the overflow cache with no fetch, and is handled.
    #[tokio::test]
    async fn a_limiter_dropped_body_rebuilds_a_later_proposal_without_a_fetch() {
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (mut node, mut seen) = bare_node(storage, gs, hs);
        let ledger = node.hs.tip_ledger().clone();
        let tx = next_tx(&ledger, 1);
        let block = block_on(&head, &ledger, &key(1), node.hs.view(), vec![tx.clone()]);
        let f = over_its_allowance(&mut node);

        node.on_gossiped_tx(tx.clone(), GossipId { propagation_source: f, ..gossip_id() }).await.unwrap();
        let sent = drain(&mut seen).await;
        assert_eq!(reports(&sent), vec![libp2p::gossipsub::MessageAcceptance::Ignore], "reported once, as before");
        assert!(!node.mempool.contains(&tx.hash()) && node.verify_queue.is_empty(), "not pooled, not queued");
        assert!(node.recent_txs.get(&tx.hash()).is_none(), "not in the recent cache");
        assert_eq!(node.overflow_txs.len(), 1, "held in the overflow cache");
        node.overflow_txs.settle();
        let SyncResponse::Transactions(served) = node.serve_transactions(&[tx.hash()]) else { panic!("answered") };
        assert!(served.is_empty(), "never served from overflow");

        node.on_compact_proposal(CompactBlock::of(&block), gossip_id()).await.unwrap();
        assert!(node.hs.has_block(&block.hash()), "handled as a proposal");
        assert!(node.parked.is_empty());
        let sent = drain(&mut seen).await;
        assert!(voted_for(&sent, &block), "the replica voted for the rebuilt block");
        assert_eq!(tx_fetches(&sent), vec![], "no SyncRequest::Transactions sent");
    }

    /// Compact follow-ups: a limiter-dropped body that arrives while its proposal is parked
    /// fills the park and, the last one missing, completes it — handled and voted for, nothing
    /// counted as fetched, the delivery still reported `Ignore` once.
    #[tokio::test]
    async fn a_limiter_dropped_body_completes_an_open_park() {
        let (_d, mut node, mut seen, block, txs, _first) = parked_node(1, 3).await;
        let f = over_its_allowance(&mut node);
        node.on_gossiped_tx(txs[0].clone(), GossipId { propagation_source: f, ..gossip_id() }).await.unwrap();
        assert!(node.parked.is_empty(), "the park completed");
        assert!(node.hs.has_block(&block.hash()), "handled as a proposal");
        let sent = drain(&mut seen).await;
        assert!(voted_for(&sent, &block), "and voted for");
        assert_eq!(reports(&sent), vec![libp2p::gossipsub::MessageAcceptance::Ignore], "reported once");
        assert_eq!(node.compact_fetched, 0, "nothing was fetched");
        assert!(!node.mempool.contains(&txs[0].hash()), "not pooled");
    }

    /// Compact follow-ups: a forwarder flooding past its allowance churns the overflow cache only
    /// — its bytes stay within the cap, the oldest junk goes first — and the recent cache keeps
    /// exactly what it held.
    #[tokio::test]
    async fn an_overflow_flood_evicts_only_overflow_entries() {
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let (mut node, mut seen) = bare_node(storage, gs, hs);
        let ledger = node.hs.tip_ledger().clone();
        let kept = next_tx(&ledger, 1);
        node.recent_txs.remember(kept.clone());
        let (recent_len, recent_bytes) = (node.recent_txs.len(), node.recent_txs.bytes());
        let junk: Vec<Transaction> = (2..=11).map(|i| next_tx(&ledger, i)).collect();
        let one = bincode::serialized_size(&junk[0]).unwrap() as usize;
        let cap = 3 * one + one / 2;
        node.overflow_txs = compact::OverflowTxs::new(compact::RECENT_TXS_MAX, cap);
        let f = over_its_allowance(&mut node);

        for (i, t) in junk.iter().enumerate() {
            node.on_gossiped_tx(t.clone(), GossipId { propagation_source: f, ..gossip_id() }).await.unwrap();
            if i == 4 {
                node.overflow_txs.settle(); // a rebuild in mid-flood: eviction crosses both stages
            }
        }
        assert!(node.overflow_txs.bytes() <= cap, "within the byte cap");
        assert_eq!(node.overflow_txs.len(), 3);
        node.overflow_txs.settle();
        assert!(junk[..7].iter().all(|t| node.overflow_txs.get(&t.hash()).is_none()), "the oldest went");
        assert!(junk[7..].iter().all(|t| node.overflow_txs.get(&t.hash()).is_some()), "the newest stayed");
        assert_eq!((node.recent_txs.len(), node.recent_txs.bytes()), (recent_len, recent_bytes), "the recent cache untouched");
        assert_eq!(node.recent_txs.get(&kept.hash()), Some(&kept));
        assert_eq!(reports(&drain(&mut seen).await).len(), junk.len(), "each delivery reported once");
    }

    /// Compact follow-ups: the marker form of a transaction (review finding I1), dropped by the
    /// limiter, is not placed in the overflow cache.
    #[tokio::test]
    async fn a_limiter_dropped_marker_form_is_not_held() {
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let (mut node, _seen) = bare_node(storage, gs, hs);
        let ledger = node.hs.tip_ledger().clone();
        let mut marker = next_tx(&ledger, 1);
        let b = marker.bundle.as_mut().unwrap();
        b.proof = [randprotocol_core::notes::PRUNED_PROOF_MARKER, Hash::digest(&b.proof).as_bytes().as_slice()].concat();
        assert!(compact::is_marker_form(&marker));
        let f = over_its_allowance(&mut node);
        node.on_gossiped_tx(marker, GossipId { propagation_source: f, ..gossip_id() }).await.unwrap();
        assert!(node.overflow_txs.is_empty(), "not held");
    }

    /// A compact proposal whose hash list does not match its signed root is rejected by the
    /// pre-screen: one `Reject` report, no park, no fetch (spec 2026-10-08 §5.1).
    #[tokio::test]
    async fn a_tampered_compact_proposal_is_rejected_once_and_not_fetched() {
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (mut node, mut seen) = bare_node(storage, gs, hs);
        let ledger = node.hs.tip_ledger().clone();
        let block = block_on(&head, &ledger, &key(1), node.hs.view(), vec![next_tx(&ledger, 1)]);
        claiming_peer(&mut node, 4);
        let mut c = CompactBlock::of(&block);
        c.tx_hashes[0] = Hash::digest(b"not the signed transaction");

        node.on_compact_proposal(c, gossip_id()).await.unwrap();
        assert!(node.parked.is_empty());
        let sent = drain(&mut seen).await;
        assert_eq!(tx_fetches(&sent), vec![]);
        assert_eq!(reports(&sent), vec![libp2p::gossipsub::MessageAcceptance::Reject]);
    }

    /// Final review I3, reverted (open-findings fix 1): a compact proposal the pre-screen
    /// `Ignore`s (here, at the committed height) is reported `Ignore` and dropped, though every
    /// body it names is in the pool — not rebuilt (no body enters the recent cache, the replica
    /// is not handed the block), not parked, not fetched for, and not counted in
    /// `highest_proposal_seen`. The `Ignore` verdicts come before the signature check, so a
    /// rebuild here would be work any keyless peer could order.
    #[tokio::test]
    async fn a_stale_compact_proposal_with_every_body_held_is_ignored_and_not_rebuilt() {
        use libp2p::gossipsub::MessageAcceptance::Ignore;
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (mut node, mut seen) = bare_node(storage, gs, hs);
        let ledger = node.hs.tip_ledger().clone();
        let pooled = next_tx(&ledger, 1);
        node.mempool.insert_verified(pooled.clone(), &ledger, &StubExecutor).unwrap();
        let b = block_on(&head, &ledger, &key(1), node.hs.view(), vec![pooled.clone()]);
        let mut header = b.header;
        header.height = node.hs.committed_height();
        let stale = Block::sign(&randprotocol_core::consensus::SigningDomain::v0(Hash::ZERO), header, vec![pooled.clone()], &key(1));
        claiming_peer(&mut node, 4);
        assert!(node.recent_txs.get(&pooled.hash()).is_none(), "the body is in the pool only");
        let seen_before = node.highest_proposal_seen;

        node.on_compact_proposal(CompactBlock::of(&stale), gossip_id()).await.unwrap();
        assert!(node.recent_txs.get(&pooled.hash()).is_none(), "not rebuilt: nothing was remembered");
        assert!(!node.hs.has_block(&stale.hash()), "the replica was not handed the block");
        assert!(node.parked.is_empty(), "not parked");
        assert_eq!(node.highest_proposal_seen, seen_before, "an unverified header is not counted");
        let sent = drain(&mut seen).await;
        assert_eq!(reports(&sent), vec![Ignore], "reported once, not forwarded");
        assert_eq!(sent.len(), 1, "and nothing else: no fetch, no broadcast");
    }

    /// Final review C1: a leader that signs a second, different header for its own view gets it
    /// reported `Ignore`, and it is neither rebuilt (its body, though pooled, is not remembered
    /// and the block is not handled) nor parked (its missing body is not fetched); the first
    /// header delivered again proceeds as before.
    #[tokio::test]
    async fn a_second_header_for_the_same_view_is_ignored_and_not_rebuilt() {
        use libp2p::gossipsub::MessageAcceptance::{Accept, Ignore};
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (mut node, mut seen) = bare_node(storage, gs, hs);
        let ledger = node.hs.tip_ledger().clone();
        let (a, b, c) = (next_tx(&ledger, 1), next_tx(&ledger, 2), next_tx(&ledger, 3));
        node.mempool.insert_verified(a.clone(), &ledger, &StubExecutor).unwrap();
        node.mempool.insert_verified(c.clone(), &ledger, &StubExecutor).unwrap();
        let view = node.hs.view();
        let first = block_on(&head, &ledger, &key(1), view, vec![a]);
        let missing = block_on(&head, &ledger, &key(1), view, vec![b]);
        let held = block_on(&head, &ledger, &key(1), view, vec![c.clone()]);
        claiming_peer(&mut node, 4);

        node.on_compact_proposal(CompactBlock::of(&first), gossip_id()).await.unwrap();
        assert!(node.hs.has_block(&first.hash()), "the first header is handled");
        let cached = node.recent_txs.len();
        node.on_compact_proposal(CompactBlock::of(&missing), gossip_id()).await.unwrap();
        assert!(node.parked.is_empty(), "the second header is not parked");
        node.on_compact_proposal(CompactBlock::of(&held), gossip_id()).await.unwrap();
        assert!(!node.hs.has_block(&held.hash()), "a third header is not handled");
        assert_eq!(node.recent_txs.len(), cached, "nor rebuilt: nothing was remembered");
        assert!(node.recent_txs.get(&c.hash()).is_none());
        node.on_compact_proposal(CompactBlock::of(&first), gossip_id()).await.unwrap();

        let sent = drain(&mut seen).await;
        assert_eq!(tx_fetches(&sent), vec![], "nothing fetched for the second header");
        assert_eq!(reports(&sent), vec![Accept, Ignore, Ignore, Accept], "each reported once; the first again proceeds");
        assert_eq!(slash_broadcasts(&sent), vec![], "a chain without slashing gets no evidence");
    }

    /// The slashing transactions among `seen` — what [`Node::pool_equivocation`] gossips once
    /// it has pooled a piece of evidence.
    fn slash_broadcasts(seen: &[Seen]) -> Vec<Transaction> {
        seen.iter()
            .filter_map(|s| match s {
                Seen::Broadcast(GossipMessage::Transaction(tx)) if matches!(tx.action, randprotocol_core::types::Action::SlashEquivocation { .. }) => Some(tx.clone()),
                _ => None,
            })
            .collect()
    }

    /// Open-findings fix 2 (audit v6, STAKE-1): on a chain that slashes, a leader that signs a
    /// second header for its view through compact proposals is caught. The second header is
    /// still reported `Ignore` and neither rebuilt (its pooled body is not remembered) nor
    /// parked, but the pair — both signatures verified by the pre-screen — becomes one
    /// `SlashEquivocation`, pooled and gossiped exactly as the replica's own evidence is. A third
    /// header, or the second again, adds none; the same pair from the replica is the pool's
    /// duplicate.
    #[tokio::test]
    async fn a_second_compact_header_on_a_slashing_chain_is_pooled_as_evidence_once() {
        use crate::storage::fixtures::slashing_genesis;
        use libp2p::gossipsub::MessageAcceptance::{Accept, Ignore};
        use randprotocol_core::types::actions::SignedHeader;
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let keys = [key(1), key(2), key(3), key(4)];
        let gs = slashing_genesis(&keys.iter().collect::<Vec<_>>());
        storage.init_genesis(&gs).unwrap();
        let hs = resume_consensus(&storage, &gs, Some(key(1)), Duration::from_secs(1), Duration::from_secs(8), Arc::new(StubExecutor)).unwrap();
        let genesis = gs.block.clone();
        let view = hs.view();
        let leader = keys.iter().find(|k| k.address() == gs.validators.leader(view)).unwrap();
        let (mut node, mut seen) = bare_node(storage, gs, hs);
        let ledger = node.hs.tip_ledger().clone();
        let pooled = next_tx(&ledger, 1);
        node.mempool.insert_verified(pooled.clone(), &ledger, &StubExecutor).unwrap();
        let signed = |ts: u64, txs: Vec<Transaction>| {
            let header = BlockHeader {
                height: 1,
                view,
                parent: genesis.hash(),
                proposer: leader.public_key().clone(),
                timestamp_ms: ts,
                tx_root: Block::tx_root(&txs),
                state_root: Hash::ZERO,
                justify: QuorumCertificate::genesis(genesis.hash()),
            };
            Block::sign(node.hs.domain(), header, txs, leader)
        };
        let (first, second, third) = (signed(1, Vec::new()), signed(2, vec![pooled.clone()]), signed(3, Vec::new()));
        claiming_peer(&mut node, 4);

        node.on_compact_proposal(CompactBlock::of(&first), gossip_id()).await.unwrap();
        node.on_compact_proposal(CompactBlock::of(&second), gossip_id()).await.unwrap();
        assert!(node.recent_txs.get(&pooled.hash()).is_none(), "the second header is not rebuilt");
        assert!(node.parked.is_empty(), "nor parked");
        node.on_compact_proposal(CompactBlock::of(&third), gossip_id()).await.unwrap();
        node.on_compact_proposal(CompactBlock::of(&second), gossip_id()).await.unwrap();
        let sent = drain(&mut seen).await;
        assert_eq!(reports(&sent), vec![Accept, Ignore, Ignore, Ignore], "each delivery reported once");
        assert_eq!(tx_fetches(&sent), vec![], "nothing fetched");
        let evidence = slash_broadcasts(&sent);
        assert_eq!(evidence.len(), 1, "one piece of evidence for the view's leader");
        let sh = |b: &Block| SignedHeader { header: b.header.clone(), signature: b.signature.clone() };
        let (lo, hi) = SignedHeader::ordered(sh(&first), sh(&second));
        assert!(
            matches!(&evidence[0].action, randprotocol_core::types::Action::SlashEquivocation { first, second } if *first == lo && *second == hi),
            "the first header and the second, in the canonical order"
        );
        assert!(node.mempool.contains(&evidence[0].hash()), "pooled for the next leader");

        // The replica's copy of the same pair (one of the two arrived in full) is the pool's
        // duplicate: nothing is gossiped twice.
        node.handle_actions(vec![Action::Equivocation { first: lo, second: hi }]).await.unwrap();
        assert_eq!(slash_broadcasts(&drain(&mut seen).await), vec![], "the same pair from the replica adds nothing");
    }

    /// The equivocation record is pruned under the committed view and capped, oldest view first
    /// (final review C1).
    #[tokio::test]
    async fn the_first_header_record_is_pruned_and_capped() {
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let storage_head = storage.head_block().unwrap();
        let (mut node, _seen) = bare_node(storage, gs, hs);
        let floor = node.hs.committed_qc_view();
        assert!(floor > 0, "the fixture has committed past view 0");
        let who = key(1).address();
        let c = CompactBlock::of(&storage_head);
        node.note_first_compact((floor - 1, who), &c, Hash::ZERO);
        node.note_first_compact((floor, who), &c, Hash::ZERO);
        assert_eq!(node.first_compact.keys().map(|k| k.0).collect::<Vec<_>>(), vec![floor], "under the committed view: pruned");
        assert_eq!(FIRST_COMPACT_MAX, 64, "the cap: 64 signed headers, ~6 MB at 26 validators");
        for v in 1..=FIRST_COMPACT_MAX as u64 {
            node.note_first_compact((floor + v, who), &c, Hash::ZERO);
        }
        assert_eq!(node.first_compact.len(), FIRST_COMPACT_MAX);
        assert!(!node.first_compact.contains_key(&(floor, who)), "the oldest view went first");
        // Past the cap, each insert evicts the oldest view still held, and the map stays at 64.
        let past = FIRST_COMPACT_MAX as u64 + 10;
        for v in FIRST_COMPACT_MAX as u64 + 1..=past {
            node.note_first_compact((floor + v, who), &c, Hash::ZERO);
        }
        assert_eq!(node.first_compact.len(), FIRST_COMPACT_MAX, "exactly the cap");
        assert_eq!(
            node.first_compact.keys().map(|k| k.0).collect::<Vec<_>>(),
            (floor + past - FIRST_COMPACT_MAX as u64 + 1..=floor + past).collect::<Vec<_>>(),
            "the newest 64 views, the oldest out first"
        );
        node.note_first_compact((floor + past, who), &c, Hash::digest(b"later"));
        assert_eq!(node.first_compact.get(&(floor + past, who)).map(|f| f.hash), Some(Hash::ZERO), "the first record stands");
    }

    /// Audit v6, PROC-8: a node more than one block behind defers by-hash fetches to batch sync;
    /// at the head, and one block behind (a live proposal's parent), it fetches.
    #[test]
    fn by_hash_fetches_wait_for_batch_sync_while_behind() {
        assert!(!fetch_deferred_to_batch_sync(0, 0), "no status yet: fetch");
        assert!(!fetch_deferred_to_batch_sync(100, 100));
        assert!(!fetch_deferred_to_batch_sync(101, 100), "one block behind is a live proposal's parent");
        assert!(fetch_deferred_to_batch_sync(102, 100));
        assert!(fetch_deferred_to_batch_sync(1_000, 100));
        assert!(!fetch_deferred_to_batch_sync(50, 100), "peers behind us say nothing about what we lack");
    }

    /// Audit v6, ZKV-4's second recommendation: the pool's pre-screen runs inline on the event
    /// loop and reads proof headers before anything is verified, so a panic in it (the debug-build
    /// overflow beside ZKV-4's loop; anything a later re-vendor adds) stopped the node. Under
    /// `guard_precheck` it is a refusal of that one transaction.
    #[test]
    fn a_panic_inside_the_pool_pre_screen_is_a_refusal_not_a_dead_node() {
        let got = std::panic::catch_unwind(|| guard_precheck::<()>(|| panic!("attempt to shift left with overflow")));
        let verdict = got.expect("the finding: the panic escapes the event loop");
        match verdict {
            Err(MempoolError::Invalid(e @ randprotocol_core::TxError::VerifierPanicked(_))) => {
                assert!(e.to_string().contains("shift left"), "{e}");
                assert!(!admission::is_permanent(&e), "never cached");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(guard_precheck(|| Ok(7)).ok(), Some(7), "an answer passes through");
        assert!(matches!(guard_precheck::<()>(|| Err(MempoolError::Full)), Err(MempoolError::Full)));
    }

    /// The register and the bucket survive the same restart, hashed into and computed into the
    /// state root as they are: a node that came back without them would fork at the next block
    /// (the register's root) or mis-pay the next aggregate (the bucket's excesses).
    #[test]
    fn a_restart_restores_the_aggregator_register_and_the_fee_bucket() {
        use crate::storage::fixtures::make_block;
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let mut gs = genesis_of(7, &[&key(1)], vec![], 2);
        let cfg = randprotocol_core::ledger::aggregation::AggregationConfig {
            bond: 100 * randprotocol_core::UNITS_PER_RAND,
            max_covers: 3,
            subsidy_base: 100 * randprotocol_core::UNITS_PER_RAND,
            halving_blocks: 210_000,
            window: 256,
            admitted_shapes: vec![],
        };
        gs.ledger.set_aggregation(Some(cfg.clone()));
        storage.init_genesis(&gs).unwrap();

        // Block 1: a fee-paying bundle (its excess buckets) and a registration, both anchored
        // to the genesis root, applied by `make_block`.
        let mut ledger = gs.ledger.clone();
        ledger.set_height(1);
        let fee = randprotocol_core::gas::BUNDLE_BASE + 60;
        let fee_tx = bundle_tx(&ledger, [[41; 8], [42; 8]], [[43; 8], [44; 8]], fee);
        let register_tx = {
            let kp = key(7);
            let payout = ShieldedAddress { pk: [7; 8], kem_ek: vec![8; randprotocol_core::notes::KEM_EK_BYTES] };
            let registration = AggregatorRegistration {
                public_key: kp.public_key().clone(),
                payout: payout.clone(),
                signature: kp.sign(aggregator_register_message(7, &payout).as_bytes()),
            };
            let mut b = randprotocol_core::notes::Bundle {
                anchor: ledger.root(),
                nullifiers: crate::storage::fixtures::pad4([[45; 8], [46; 8]]),
                commitments: crate::storage::fixtures::pad4([[47; 8], [48; 8]]),
                fee: randprotocol_core::gas::BUNDLE_BASE,
                burn_a: 0,
                burn_r: cfg.bond,
                burn_asset: 0,
                time: 1,
                envelopes: [env(1), env(2), env(1), env(2)],
                proof: vec![],
                auth_commit: [0; 8],
                auth_proof: Vec::new(),
            };
            let d = StubExecutor.bundle_digest(&b.digest_input());
            b.proof = StubExecutor::make_bundle_proof(&HC, &d, &[0; 8]);
            randprotocol_core::confidential::StubExecutor::bound(Transaction::shielded(7, b, randprotocol_core::types::Action::RegisterAggregator { registration }))
        };
        let b1 = make_block(&gs.block, &mut ledger, vec![fee_tx, register_tx], &key(1));
        storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(ledger.unsealed_fees().len(), 2, "every bundle is recorded: the excess, and the register's at 0");
        assert_eq!(ledger.aggregators().len(), 1, "the aggregator is registered");

        let reloaded = reload_ledger(&storage, &gs, &StubExecutor).unwrap();
        assert_eq!(reloaded.aggregators(), ledger.aggregators(), "the register round-trips");
        assert_eq!(reloaded.unsealed_fees(), ledger.unsealed_fees(), "the bucket round-trips");
        assert_eq!(reloaded.state_root(), ledger.state_root(), "and the root agrees");
    }

    // ---------------------------------- block aggregation: covered assembly and the worker arm

    use crate::storage::fixtures::{env, make_block_unchecked, HC};
    use randprotocol_core::ledger::aggregation::{AggregationConfig, AggregationError};
    use randprotocol_core::types::actions::{aggregate_signing_hash, aggregator_register_message, AggregatorRegistration};
    use randprotocol_core::types::{CoveredBundle, DeclaredShape};

    /// The fixture proof's declared shape as the ledger's mirror type (profile `Test`).
    fn fixture_shape(p: &randprotocol_zkvm::machine::Proof) -> DeclaredShape {
        DeclaredShape {
            profile: randprotocol_core::types::FriProfile::Test,
            tier: p.tier.0 as u8,
            program_log_height: p.program_log_height,
            input_log_height: p.input_log_height,
            keccak_log_height: p.keccak_log_height,
            sha256_log_height: p.sha256_log_height,
            public_log_height: p.public_log_height,
            mem_log_height: p.mem_log_height,
        }
    }

    /// The fixture bundle's guest digest as a `Hash`: its `HC0..7` public values are the eight
    /// little-endian `u32` words of it.
    fn fixture_hc(p: &randprotocol_zkvm::machine::Proof) -> Hash {
        let words: [u32; 8] = std::array::from_fn(|k| {
            u32::try_from(p.public_values[randprotocol_core::types::pv::HC0 + k]).expect("a guest digest word is u32-range")
        });
        Hash(randprotocol_core::notes::word8_to_bytes(&words))
    }

    fn agg_cfg(shape: DeclaredShape, hc: Hash) -> AggregationConfig {
        AggregationConfig {
            bond: 100 * randprotocol_core::UNITS_PER_RAND,
            max_covers: 3,
            subsidy_base: 100 * randprotocol_core::UNITS_PER_RAND,
            halving_blocks: 210_000,
            window: 256,
            admitted_shapes: vec![randprotocol_core::ledger::aggregation::AdmittedShape {
                shape,
                hc,
                aggregate_program_digest: StubExecutor.aggregate_program_digest(&shape).unwrap(),
            }],
        }
    }

    /// An aggregate signed for the payout `l` pays now (`Ledger::payout_total_for`; 0 for covers
    /// it does not hold — a test of an earlier refusal).
    fn aggregate_tx(l: &Ledger, chain_id: u64, kp: &Keypair, nonce: u64, time: u32, covers: Vec<Hash>, proof: Vec<u8>) -> Transaction {
        let aggregator = kp.public_key().address();
        let r = [9; 8];
        let payout_total = l.payout_total_for(&covers).unwrap_or(0);
        let signature = kp.sign(
            aggregate_signing_hash(chain_id, nonce, time, &r, &covers, &Hash::digest(&proof), &randprotocol_core::types::actions::envelope_digest(&env(9)), payout_total)
                .as_bytes(),
        );
        Transaction {
            chain_id,
            bundle: None,
            action: randprotocol_core::types::Action::Aggregate {
                covers,
                proof,
                aggregator,
                nonce,
                time,
                r,
                envelope: env(9),
                signature,
                payout_total,
                layout: randprotocol_core::types::AggregateLayout::Flat,
            },
        }
    }

    /// Register `kp` as an aggregator on a stub-executor ledger: the registration bundle burns
    /// exactly the bond, its stub proof publishing the digest the ledger recomputes.
    fn register_aggregator(l: &mut Ledger, kp: &Keypair, bond: u64) {
        let mut b = randprotocol_core::notes::Bundle {
            anchor: l.root(),
            nullifiers: crate::storage::fixtures::pad4([[1; 8], [2; 8]]),
            commitments: crate::storage::fixtures::pad4([[3; 8], [4; 8]]),
            fee: gas::BUNDLE_BASE,
            burn_a: 0,
            burn_r: bond,
            burn_asset: 0,
            time: l.height() as u32,
            envelopes: [env(1), env(2), env(1), env(2)],
            proof: vec![],
            auth_commit: [0; 8],
            auth_proof: Vec::new(),
        };
        let d = StubExecutor.bundle_digest(&b.digest_input());
        b.proof = StubExecutor::make_bundle_proof(&HC, &d, &[0; 8]);
        let payout = ShieldedAddress { pk: [7; 8], kem_ek: vec![8; randprotocol_core::notes::KEM_EK_BYTES] };
        let registration = AggregatorRegistration {
            public_key: kp.public_key().clone(),
            payout: payout.clone(),
            signature: kp.sign(aggregator_register_message(l.chain_id(), &payout).as_bytes()),
        };
        let tx = randprotocol_core::confidential::StubExecutor::bound(Transaction::shielded(l.chain_id(), b, randprotocol_core::types::Action::RegisterAggregator { registration }));
        let proposer = *l.validators().keys().next().unwrap();
        l.apply_tx(&tx, &proposer, &StubExecutor).unwrap();
    }

    /// A chain whose block 1 carries two transactions: a bundle whose proof is a real fixture
    /// proof, and a bundle-less mint. The block is built `unchecked` (a stub-executor chain
    /// cannot apply a real proof); the ledger the commit is balanced against applies the stub
    /// twins — the same commitments and nullifiers, so the note bookkeeping matches.
    fn chain_with_a_real_proof() -> (tempfile::TempDir, Storage, GenesisState, Transaction, Transaction) {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let gs = genesis_of(7, &[&key(1)], vec![], 2);
        storage.init_genesis(&gs).unwrap();

        // The stored set: the fixture-proof bundle and the mint.
        let mut covered_tx = bundle_tx(&gs.ledger, [[21; 8], [22; 8]], [[23; 8], [24; 8]], bundle_fee());
        covered_tx.bundle.as_mut().unwrap().proof = crate::agg_executor::fixture_proof(0).to_bytes();
        let mint_tx = Transaction::mint(7, [31; 8], 0, [31; 8], env(3), 1000, &key(1), &StubExecutor);
        // The applied set: identical apart from the bundle's proof, which is the stub's.
        let stub_tx = bundle_tx(&gs.ledger, [[21; 8], [22; 8]], [[23; 8], [24; 8]], bundle_fee());
        let mut ledger_after = gs.ledger.clone();
        ledger_after.set_height(1);
        ledger_after.set_timestamp_ms(1);
        ledger_after
            .apply_transactions(&[stub_tx, mint_tx.clone()], &key(1).address(), &StubExecutor)
            .unwrap();
        ledger_after.record_anchor(1);

        let b1 = make_block_unchecked(&gs.block, &ledger_after, vec![covered_tx.clone(), mint_tx.clone()], &key(1));
        storage.commit(std::slice::from_ref(&b1), &ledger_after, &[], &StubExecutor).unwrap();
        (dir, storage, gs, covered_tx, mint_tx)
    }

    /// The sync path's inline record and the off-loop apply's (`HotStuff::covered_sidecar` through
    /// `StoreCovered`, i.e. `Storage::covered_record`) are one builder: equal for a raw proof, and
    /// both refuse a proof declaring a modq table.
    #[test]
    fn the_sync_paths_cover_record_is_the_covered_sidecars() {
        use randprotocol_core::consensus::CoveredSource;
        let (_d, storage, _gs, covered_tx, _mint) = chain_with_a_real_proof();
        let profile = randprotocol_core::types::FriProfile::Test;
        let inline = sync_raw_cover(&covered_tx.bundle.as_ref().unwrap().proof, profile).expect("a raw proof's record");
        assert_eq!(Some(inline.clone()), storage.covered_record(&covered_tx.hash(), profile).unwrap());
        let source = StoreCovered { storage: Arc::new(storage), profile };
        assert_eq!(source.covered(&[covered_tx.hash()]), Some(vec![inline]));
        let modq = crate::agg_executor::modq_fixture_proof_bytes();
        assert_eq!(sync_raw_cover(modq, profile), None, "a modq-declaring proof is refused inline");
        assert!(crate::agg_executor::covered_bundle_of(&postcard::from_bytes(modq).unwrap(), profile).is_err(), "and by the store's builder");
    }

    /// Assembly reads the store (spec §3.2): the covered bundle's `pv::NUM` public values and its
    /// declared shape come back off the stored proof's header, the profile filled from the chain.
    #[test]
    fn assembly_reads_the_stored_bundle_records() {
        let (_d, storage, _gs, covered_tx, _mint) = chain_with_a_real_proof();
        let proof = crate::agg_executor::fixture_proof(0);
        let covered =
            assemble_covered(&storage, 1, 256, randprotocol_core::types::FriProfile::Test, &[covered_tx.hash()]).unwrap();
        assert_eq!(covered.len(), 1);
        let expected: [u64; randprotocol_core::types::pv::NUM] = proof.public_values.clone().try_into().unwrap();
        assert_eq!(covered[0], CoveredBundle { public_values: expected, shape: fixture_shape(&proof) });
    }

    /// The coverability refusals: a hash no committed transaction has, a transaction with no
    /// bundle, and a block scrolled out of the window — each named.
    #[test]
    fn assembly_refuses_the_unknown_the_bundle_less_and_the_window_expired() {
        let (_d, storage, _gs, covered_tx, mint_tx) = chain_with_a_real_proof();
        let unknown = Hash::digest(b"nobody committed this");
        assert_eq!(
            assemble_covered(&storage, 1, 256, randprotocol_core::types::FriProfile::Test, &[unknown]),
            Err(randprotocol_core::TxError::Aggregation(AggregationError::UnknownCover(unknown)))
        );
        assert_eq!(
            assemble_covered(&storage, 1, 256, randprotocol_core::types::FriProfile::Test, &[mint_tx.hash()]),
            Err(randprotocol_core::TxError::Aggregation(AggregationError::CoverNotABundle(mint_tx.hash())))
        );
        // Height 1 is inside the window at head 200 and out of it at head 300 (window 256).
        let hash = covered_tx.hash();
        assert!(
            assemble_covered(&storage, 200, 256, randprotocol_core::types::FriProfile::Test, &[hash]).is_ok(),
            "height 1 + 256 > 200 is inside"
        );
        assert_eq!(
            assemble_covered(&storage, 300, 256, randprotocol_core::types::FriProfile::Test, &[hash]),
            Err(randprotocol_core::TxError::Aggregation(AggregationError::CoverOutsideWindow {
                cover: hash,
                block: 1,
                head: 300
            }))
        );
        // And a sealed bundle is never coverable again (spec §3.2.3): the mark lands and the
        // same assembly now names it.
        storage.mark_sealed(hash, Hash::digest(b"the covering aggregate"), 2).unwrap();
        assert_eq!(
            assemble_covered(&storage, 200, 256, randprotocol_core::types::FriProfile::Test, &[hash]),
            Err(randprotocol_core::TxError::Aggregation(AggregationError::CoverSealed(hash)))
        );
    }

    // ---------------------------------- the proposer–validator invariant, live

    /// The capstone's mechanism, replayed against a real store: two replicas with a
    /// `StoreCovered` over one storage — the leader's own block carrying an aggregate applies
    /// on it with no state-root mismatch, and the peer accepts it to the same root.
    #[test]
    fn a_proposal_carrying_an_aggregate_applies_identically_on_proposer_and_peer_live() {
        use randprotocol_core::consensus::{ConsensusConfig, CoveredSource, HotStuff};

        let (_d, storage, gs, covered_tx, _mint) = chain_with_a_real_proof();
        let storage = Arc::new(storage);
        let proof = crate::agg_executor::fixture_proof(0);
        let cfg = randprotocol_core::ledger::aggregation::AggregationConfig {
            bond: 100 * randprotocol_core::UNITS_PER_RAND,
            max_covers: 3,
            subsidy_base: 100 * randprotocol_core::UNITS_PER_RAND,
            halving_blocks: 210_000,
            window: 256,
            admitted_shapes: vec![randprotocol_core::ledger::aggregation::AdmittedShape {
                shape: fixture_shape(&proof),
                hc: fixture_hc(&proof),
                aggregate_program_digest: StubExecutor.aggregate_program_digest(&fixture_shape(&proof)).unwrap(),
            }],
        };
        // The gated ledger, with the aggregator registered at height 1 (the block-1 state the
        // proposal builds on).
        let mut ledger = gs.ledger.clone();
        ledger.set_aggregation(Some(cfg));
        ledger.set_height(1);
        let kp = key(7);
        register_aggregator(&mut ledger, &kp, 100 * randprotocol_core::UNITS_PER_RAND);
        // The stored bundle was applied before the section was set, so it is not in the
        // ledger's coverable set (H1's block rule): record it as the gated apply would have.
        ledger.set_unsealed_fees([(covered_tx.hash(), (0, key(1).address(), u64::MAX))].into_iter().collect());

        let executor: Arc<dyn ConfidentialExecutor> = Arc::new(StubExecutor);
        let source: Arc<dyn CoveredSource> = Arc::new(StoreCovered {
            storage: storage.clone(),
            profile: randprotocol_core::types::FriProfile::Test,
        });
        let mk = |signer: Option<randprotocol_core::Keypair>| {
            let mut hs = HotStuff::new(
                ConsensusConfig::new(7, gs.validators.clone(), gs.hash()),
                signer,
                gs.block.clone(),
                ledger.clone(),
                executor.clone(),
            );
            hs.set_covered_source(source.clone());
            hs
        };
        let mut leader = mk(Some(key(1)));
        let mut peer = mk(Some(key(1)));
        leader.start();
        peer.start();

        let tx = aggregate_tx(&ledger, 7, &kp, 0, 1, vec![covered_tx.hash()], b"ok".to_vec());
        let acts = leader.propose(1, vec![tx.clone()], 1).expect("the leader's own block must apply");
        let block = acts
            .iter()
            .find_map(|a| match a {
                randprotocol_core::consensus::Action::Broadcast(randprotocol_core::consensus::ConsensusMessage::Proposal(b)) => Some(b.clone()),
                _ => None,
            })
            .expect("a proposal was built");
        assert!(block.transactions.iter().any(|t| t.hash() == tx.hash()), "the aggregate is in the block");
        peer.on_proposal(block, 1).expect("the peer applies the same block to the same root");
        assert_eq!(
            peer.committed_ledger().state_root(),
            leader.committed_ledger().state_root(),
            "proposer and peer hold one root"
        );
    }

    // ---------------------------------- the fee-feedback rules on the live path (issue #134)

    /// The tip the fee-rule chain's bundles pay over `BUNDLE_BASE`: what each one's bucket holds
    /// and, for the covered one, the proving share its aggregate pays out.
    const FEE_RULES_TIP: u64 = 7_000;

    /// Both rules on (`docs/fees.md` §1.3).
    fn both_fee_rules() -> randprotocol_core::ledger::FeesConfig {
        randprotocol_core::ledger::FeesConfig { burn_base: Some(true), subsidy_net_of_fees: Some(true), burn_floor: None, proposer_share_bps: None, prove_base: None, usd_subsidy: None }
    }

    /// A tip-paying stub bundle anchored to `ledger`'s newest root.
    fn tipping_bundle(ledger: &Ledger, tag: u32) -> Transaction {
        bundle_tx(ledger, [[tag; 8], [tag + 1; 8]], [[tag + 2; 8], [tag + 3; 8]], gas::BUNDLE_BASE + FEE_RULES_TIP)
    }

    /// The registration [`register_aggregator`] applies, as a transaction a block carries: the
    /// bundle burns the bond and pays the bare base, and the payout is `pk = [7; 8]`.
    fn aggregator_registration(l: &Ledger, kp: &Keypair, bond: u64) -> Transaction {
        let mut b = randprotocol_core::notes::Bundle {
            anchor: l.anchors().back().expect("a ledger always has an anchor").1,
            nullifiers: crate::storage::fixtures::pad4([[61; 8], [62; 8]]),
            commitments: crate::storage::fixtures::pad4([[63; 8], [64; 8]]),
            fee: gas::BUNDLE_BASE,
            burn_a: 0,
            burn_r: bond,
            burn_asset: 0,
            time: l.height() as u32,
            envelopes: [env(1), env(2), env(1), env(2)],
            proof: vec![],
            auth_commit: [0; 8],
            auth_proof: Vec::new(),
        };
        let d = StubExecutor.bundle_digest(&b.digest_input());
        b.proof = StubExecutor::make_bundle_proof(&HC, &d, &[0; 8]);
        let registration = AggregatorRegistration {
            public_key: kp.public_key().clone(),
            payout: fee_rules_payout(),
            signature: kp.sign(aggregator_register_message(l.chain_id(), &fee_rules_payout()).as_bytes()),
        };
        randprotocol_core::confidential::StubExecutor::bound(Transaction::shielded(l.chain_id(), b, randprotocol_core::types::Action::RegisterAggregator { registration }))
    }

    fn fee_rules_payout() -> ShieldedAddress {
        ShieldedAddress { pk: [7; 8], kem_ek: vec![8; randprotocol_core::notes::KEM_EK_BYTES] }
    }

    /// A store on a chain with `aggregation` (the fixture proof's shape admitted) and both `fees`
    /// rules, whose block 1 — certified by a signed QC, so a replica resumes on it — carries a
    /// tip-paying bundle with a real fixture proof (the cover) and key(7)'s aggregator
    /// registration. Built `unchecked` as [`chain_with_a_real_proof`] is: the ledger applies the
    /// stub twin of the covered bundle, whose hash differs by the proof's, so its bucket entry is
    /// moved to the stored transaction's hash — the entry a real-proof apply would have made —
    /// before the root is taken. Both bundles' bases burn here, under `burn_base`.
    fn fee_rules_chain() -> (tempfile::TempDir, Arc<Storage>, GenesisState, Transaction, Ledger) {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let mut gs = genesis_of(7, &[&key(1)], vec![], 2);
        let proof = crate::agg_executor::fixture_proof(0);
        let cfg = agg_cfg(fixture_shape(&proof), fixture_hc(&proof));
        gs.ledger.set_aggregation(Some(cfg.clone()));
        gs.ledger.set_fees(both_fee_rules());
        storage.init_genesis(&gs).unwrap();

        let mut ledger = gs.ledger.clone();
        ledger.set_height(1);
        ledger.set_timestamp_ms(1);
        let stub_tx = tipping_bundle(&ledger, 21);
        let mut covered_tx = stub_tx.clone();
        covered_tx.bundle.as_mut().unwrap().proof = proof.to_bytes();
        let register_tx = aggregator_registration(&ledger, &key(7), cfg.bond);
        ledger.apply_transactions(&[stub_tx.clone(), register_tx.clone()], &key(1).address(), &StubExecutor).unwrap();
        let mut bucket = ledger.unsealed_fees().clone();
        let entry = bucket.remove(&stub_tx.hash()).expect("the gated apply buckets the covered bundle's tip");
        assert_eq!(entry.0, FEE_RULES_TIP, "an aggregating chain buckets the whole tip: the base burned, the proposer kept nothing");
        bucket.insert(covered_tx.hash(), entry);
        ledger.set_unsealed_fees(bucket);
        ledger.record_anchor(1);
        assert_eq!(ledger.base_fees_burned(), 2 * gas::BUNDLE_BASE, "block 1's two bundles each burn their base");

        let mut b1 = make_block_unchecked(&gs.block, &ledger, vec![covered_tx.clone(), register_tx], &key(1));
        b1.qc.votes = vec![Vote::sign(&gs.signing_domain(), b1.qc.view, b1.qc.block_hash, &key(1))];
        storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        (dir, Arc::new(storage), gs, covered_tx, ledger)
    }

    /// A replica as the node builds one at start (`resume_consensus`: the head, its certificate,
    /// `reload_ledger`, the safety state, the pending set, the epoch sets), with the store as its
    /// covered source.
    fn resume_over(storage: &Arc<Storage>, gs: &GenesisState) -> HotStuff {
        resume_over_with(storage, gs, Arc::new(StubExecutor))
    }

    /// [`resume_over`] through `executor` — a node's `CachingExecutor`, for a test of the cache.
    fn resume_over_with(storage: &Arc<Storage>, gs: &GenesisState, executor: Arc<dyn ConfidentialExecutor>) -> HotStuff {
        let mut hs = resume_consensus(storage, gs, Some(key(1)), Duration::from_secs(1), Duration::from_secs(8), executor).unwrap();
        hs.set_covered_source(Arc::new(StoreCovered { storage: storage.clone(), profile: randprotocol_core::types::FriProfile::Test }));
        hs.start();
        hs
    }

    /// One batch of a replica's actions, executed against `storage` as `Node::handle_actions`
    /// and `Node::commit` execute them: the safety state and the pending set persisted, the
    /// commits gathered and written in one `Storage::commit` with the committed ledger and the
    /// epoch sets recorded beside them, a pending set that follows a commit written after it.
    /// Returns the committed blocks.
    fn persist_actions(hs: &HotStuff, storage: &Storage, acts: Vec<randprotocol_core::consensus::Action>) -> Vec<CommittedBlock> {
        use randprotocol_core::consensus::Action as A;
        let (mut to_commit, mut to_record, mut pending) = (Vec::new(), Vec::new(), None);
        for a in acts {
            match a {
                A::PersistSafety(s) => storage.save_safety(&s).unwrap(),
                A::PersistPending(blocks) if to_commit.is_empty() => storage.save_pending_blocks(&blocks).unwrap(),
                A::PersistPending(blocks) => pending = Some(blocks),
                A::Commit(blocks) => to_commit.extend(blocks),
                A::RecordEpochSet(epoch, set) => to_record.push((epoch, set)),
                A::SafetyViolation { .. } => panic!("one honest leader never conflicts with itself"),
                _ => {}
            }
        }
        if !to_commit.is_empty() || !to_record.is_empty() {
            storage.commit(&to_commit, hs.committed_ledger(), &to_record, &StubExecutor).unwrap();
        }
        if let Some(blocks) = pending {
            storage.save_pending_blocks(&blocks).unwrap();
        }
        to_commit
    }

    /// The leader proposes `txs` in its current view and every peer applies the proposal: the
    /// proposer's trial-apply root (the header's) is the root each peer's own apply reaches —
    /// a peer that computed another refuses the block as `ConsensusError::Execution`. The
    /// leader's actions run against the store; the blocks they commit come back.
    fn propose_to_all(leader: &mut HotStuff, peers: &mut [&mut HotStuff], storage: &Storage, txs: Vec<Transaction>, now_ms: u64) -> (Block, Vec<CommittedBlock>) {
        let view = leader.view();
        let acts = leader.propose(view, txs, now_ms).expect("the leader's own block applies on its own tree");
        let block = acts
            .iter()
            .find_map(|a| match a {
                randprotocol_core::consensus::Action::Broadcast(randprotocol_core::consensus::ConsensusMessage::Proposal(b)) => Some(b.clone()),
                _ => None,
            })
            .expect("a proposal was built");
        let committed = persist_actions(leader, storage, acts);
        assert_eq!(leader.tip_ledger().state_root(), block.header.state_root, "the leader's speculative apply is the header's root");
        for peer in peers.iter_mut() {
            // `apply_block_for_sync` refuses a header root its own apply does not reach
            // (`BlockError::StateRootMismatch`), so acceptance is the agreement.
            peer.on_proposal(block.clone(), now_ms).expect("the peer applies the same block to the same root");
            assert!(peer.has_block(&block.hash()), "the block is in the peer's tree, not held as an orphan");
        }
        (block, committed)
    }

    /// Issue #134, the live half. Under `fees.burn_base` and `fees.subsidy_net_of_fees`, a block
    /// carrying a tip-paying bundle and an aggregate that covers block 1's tip-paying bundle is
    /// built by the leader's trial apply (a ledger clone in the 512-block tree) and applied by a
    /// peer to the same root — the fork a side that lost its `fees` section would show. Driven on
    /// (empty blocks, the single validator certifying each) until the three-chain commits it, the
    /// store the node writes answers: `rand_getSupply.base_fees_burned` (`Storage::
    /// base_fees_burned`, read as is) is one base per bundle, the live block's one included; and
    /// the aggregate's record (`CF_SEALS` `a‖tx`, what `rand_getAggregate` serves) is the netted
    /// subsidy plus the covered tip, which is exactly the amount of the payout note the ledger
    /// appended.
    #[test]
    fn under_both_fee_rules_the_proposer_and_the_peer_agree_and_the_store_records_the_burn_and_the_payout() {
        let (_d, storage, gs, covered_tx, _b1_ledger) = fee_rules_chain();
        let (mut leader, mut peer) = (resume_over(&storage, &gs), resume_over(&storage, &gs));
        assert_eq!(leader.committed_ledger().fees(), &both_fee_rules(), "the resumed replica runs the genesis rules");
        let cfg = leader.committed_ledger().aggregation().cloned().unwrap();

        let bundle = tipping_bundle(leader.tip_ledger(), 31);
        let (time, r) = (1, [9; 8]);
        let aggregate = aggregate_tx(leader.tip_ledger(), 7, &key(7), 0, time, vec![covered_tx.hash()], b"ok".to_vec());
        let (b2, _) = propose_to_all(&mut leader, &mut [&mut peer], &storage, vec![bundle.clone(), aggregate.clone()], 2);
        assert_eq!(
            b2.transactions.iter().map(|t| t.hash()).collect::<Vec<_>>(),
            vec![bundle.hash(), aggregate.hash()],
            "both made the block: the trial apply refused neither"
        );

        // Empty blocks until block 2 commits (three consecutive certified views above it).
        let mut committed = Vec::new();
        for now in 3..8 {
            let (_, c) = propose_to_all(&mut leader, &mut [&mut peer], &storage, vec![], now);
            committed.extend(c);
            if storage.head().unwrap().height >= 2 {
                break;
            }
        }
        let cb2 = committed.iter().find(|cb| cb.block.height() == 2).expect("the three-chain committed block 2");
        assert_eq!(cb2.block.hash(), b2.hash());
        assert_eq!(peer.committed_ledger().state_root(), leader.committed_ledger().state_root(), "the committed heads agree");
        assert_eq!(leader.committed_ledger().state_root(), storage.head_block().unwrap().header.state_root);

        // `burn_base`, live: block 1's two bundles and block 2's one each burned their base.
        assert_eq!(storage.base_fees_burned().unwrap(), 3 * gas::BUNDLE_BASE, "one base per bundle, the live block's included");
        assert_eq!(peer.committed_ledger().base_fees_burned(), 3 * gas::BUNDLE_BASE, "and the peer counted the same");

        // `subsidy_net_of_fees`, live: the covered tip pays the schedule first; only the rest is
        // minted, and the note is the schedule in full.
        let schedule = gas::subsidy(0, &cfg);
        assert!(schedule > FEE_RULES_TIP, "the shares fall short of the schedule, so the netting shows");
        let (subsidy, share, n) = storage.aggregate_payment(&aggregate.hash()).unwrap().expect("the aggregate's record is written with its block");
        assert_eq!((subsidy, share, n), (schedule - FEE_RULES_TIP, FEE_RULES_TIP, 0), "minted is the schedule net of the covered tip");
        let [deposit] = cb2.deposits.as_slice() else { panic!("the aggregate appends one note: {:?}", cb2.deposits) };
        assert_eq!(
            deposit.cm,
            StubExecutor.note_commitment(&fee_rules_payout().pk, &[0; 8], subsidy + share, 0, time, &r),
            "the record's subsidy + proving_share is the payout note's amount"
        );
        assert_eq!(leader.committed_ledger().supply().subsidised, schedule - FEE_RULES_TIP, "and `subsidised` moved by the minted part only");
    }

    /// Issue #134, the restart half. The same chain, then the store reopened the way a node
    /// restarts — `resume_consensus`, through `reload_ledger` — for the leader and for a second
    /// replica, while the first peer keeps running untouched. The restarted replicas come back
    /// with the rules and the counter; the restarted leader's next block, another tip-paying
    /// bundle, is applied to its root by both the restarted replica and the one that never
    /// stopped; and once it commits the store's counter holds the fourth base. A restart path
    /// that dropped `fees` would pay the base it should burn and fork right here.
    #[test]
    fn under_both_fee_rules_the_roots_still_agree_after_a_restart_and_the_counters_persist() {
        let (_d, storage, gs, covered_tx, _b1_ledger) = fee_rules_chain();
        let (mut leader, mut peer) = (resume_over(&storage, &gs), resume_over(&storage, &gs));
        let aggregate = aggregate_tx(leader.tip_ledger(), 7, &key(7), 0, 1, vec![covered_tx.hash()], b"ok".to_vec());
        let bundle = tipping_bundle(leader.tip_ledger(), 31);
        propose_to_all(&mut leader, &mut [&mut peer], &storage, vec![bundle, aggregate.clone()], 2);
        let mut now = 3;
        while storage.head().unwrap().height < 2 {
            assert!(now < 10, "three certified views commit block 2");
            propose_to_all(&mut leader, &mut [&mut peer], &storage, vec![], now);
            now += 1;
        }
        let record = storage.aggregate_payment(&aggregate.hash()).unwrap();
        assert!(record.is_some());
        drop(leader);

        // The restart: the leader, and a second replica, from the store alone.
        let mut leader = resume_over(&storage, &gs);
        let mut restarted_peer = resume_over(&storage, &gs);
        for hs in [&leader, &restarted_peer] {
            assert_eq!(hs.committed_ledger().fees(), &both_fee_rules(), "`reload_ledger` restores the rules from the genesis file");
            assert_eq!(hs.committed_ledger().base_fees_burned(), 3 * gas::BUNDLE_BASE, "and the counter from the store");
            assert_eq!(hs.tip_ledger().state_root(), peer.tip_ledger().state_root(), "the pending blocks re-execute to the running peer's tip");
        }

        // The restarted leader is back in the view it proposed in, which it never proposes in
        // twice (audit v6, STAKE-1): its first timer moves it on, as it would on a node.
        let acts = leader.on_timeout(leader.view());
        persist_actions(&leader, &storage, acts);
        let bundle = tipping_bundle(leader.tip_ledger(), 41);
        let (b, _) = propose_to_all(&mut leader, &mut [&mut restarted_peer, &mut peer], &storage, vec![bundle.clone()], now);
        assert_eq!(b.transactions.iter().map(|t| t.hash()).collect::<Vec<_>>(), vec![bundle.hash()], "the restarted leader includes the bundle");
        assert_eq!(leader.tip_ledger().base_fees_burned(), 4 * gas::BUNDLE_BASE, "the restarted leader burns the fourth base");
        while storage.head().unwrap().height < b.height() {
            now += 1;
            assert!(now < 20, "three certified views commit the post-restart block");
            propose_to_all(&mut leader, &mut [&mut restarted_peer, &mut peer], &storage, vec![], now);
        }
        assert_eq!(storage.base_fees_burned().unwrap(), 4 * gas::BUNDLE_BASE, "the counter persisted across the restart and moved by one base");
        assert_eq!(storage.aggregate_payment(&aggregate.hash()).unwrap(), record, "the aggregate's record is untouched by the restart");
        assert_eq!(peer.committed_ledger().state_root(), leader.committed_ledger().state_root(), "the peer that never stopped agrees");
        assert_eq!(restarted_peer.committed_ledger().state_root(), leader.committed_ledger().state_root());
    }

    /// What one live run of the fee-rule chain leaves behind: the committed root, the store's
    /// `base_fees_burned`, the aggregate's `a` record, the store's supply counters, and the
    /// cache's hit count (0 without one).
    type LiveRun = (Hash, u64, Option<(u64, u64, u64)>, randprotocol_core::ledger::supply::Supply, (u64, u64, u64));

    /// The #134 live run — a tip-paying bundle and an aggregate over block 1's cover, proposed by
    /// the leader and applied by a peer, driven until it commits — with the leader's replica
    /// running through a node's verify cache (`CachingExecutor`) when `cached`, the block's bundle
    /// and aggregate already admitted through it, as the mempool's verification workers admit a
    /// transaction. The peer never gets one: it verifies every proof cold.
    fn fee_rules_live_run(cached: bool) -> LiveRun {
        let (_d, storage, gs, covered_tx, _b1_ledger) = fee_rules_chain();
        let cache = Arc::new(crate::verify_cache::CachingExecutor::new(Arc::new(StubExecutor)));
        let leader_executor: Arc<dyn ConfidentialExecutor> = if cached { cache.clone() } else { Arc::new(StubExecutor) };
        let (mut leader, mut peer) = (resume_over_with(&storage, &gs, leader_executor), resume_over(&storage, &gs));
        let bundle = tipping_bundle(leader.tip_ledger(), 31);
        let aggregate = aggregate_tx(leader.tip_ledger(), 7, &key(7), 0, 1, vec![covered_tx.hash()], b"ok".to_vec());
        if cached {
            for tx in [&bundle, &aggregate] {
                let profile = randprotocol_core::types::FriProfile::Test;
                assert_eq!(validate_for_pool(tx, leader.tip_ledger(), &storage, profile, cache.as_ref()), Ok(()), "admitted");
            }
        }
        // Every inner verifier call the cache makes is a miss (`CachingExecutor::cached` calls the
        // inner executor exactly then), so its miss count is the inner verify count.
        let admitted = cache.cache().misses();
        let (b2, _) = propose_to_all(&mut leader, &mut [&mut peer], &storage, vec![bundle.clone(), aggregate.clone()], 2);
        assert_eq!(
            b2.transactions.iter().map(|t| t.hash()).collect::<Vec<_>>(),
            vec![bundle.hash(), aggregate.hash()],
            "cached {cached}: both made the block"
        );
        let mut now = 3;
        while storage.head().unwrap().height < 2 {
            assert!(now < 10, "cached {cached}: three certified views commit block 2");
            propose_to_all(&mut leader, &mut [&mut peer], &storage, vec![], now);
            now += 1;
        }
        let root = storage.head_block().unwrap().header.state_root;
        assert_eq!(peer.committed_ledger().state_root(), root, "cached {cached}: the cold peer's committed root is the store's");
        assert_eq!(leader.committed_ledger().state_root(), root, "cached {cached}: and the leader's");
        assert_eq!(
            peer.committed_ledger().base_fees_burned(),
            leader.committed_ledger().base_fees_burned(),
            "cached {cached}: the cold peer burned what the leader burned"
        );
        (
            root,
            storage.base_fees_burned().unwrap(),
            storage.aggregate_payment(&aggregate.hash()).unwrap(),
            storage.supply().unwrap(),
            (admitted, cache.cache().misses(), cache.cache().hits()),
        )
    }

    /// The #134 live path with the verify cache attached (the open follow-up AGENTS.md names; the
    /// cache took over from the retired verified set, spec 2026-10-12 verified fold). On a node the
    /// leader's replica runs through the `CachingExecutor` its mempool's admission fills, so its
    /// trial apply (`apply_tx_checked`) of a transaction admission already verified answers the
    /// STARK verifications from the cache instead of running them again. A peer that never saw the
    /// transaction verifies it cold. The fee split under `burn_base` + `subsidy_net_of_fees` — the
    /// base burned, the tip bucketed, the aggregate's netted subsidy — is computed from the fee and
    /// the ledger's state, never from which proof path ran; were it to read anything off the verify
    /// path, the cached leader's header root would differ from the cold peer's and the block would
    /// fork. So: the leader's inner verifiers run at admission and never again across propose and
    /// commit (every later verify is a cache hit), the cold peer still applies the leader's block to its
    /// root, and every counter — the committed root, `base_fees_burned`, the `a` record, the supply
    /// — is byte for byte the no-cache run's.
    #[test]
    fn under_both_fee_rules_the_admission_cache_on_the_leader_changes_no_root_and_no_counter() {
        let cold = fee_rules_live_run(false);
        let cached = fee_rules_live_run(true);
        let (admitted, after, hits) = cached.4;
        assert!(admitted >= 2, "admission verified the bundle and the aggregate through the cache: {admitted}");
        assert_eq!(after, admitted, "no inner verify on the leader across propose and commit");
        assert!(hits >= 2, "its trial apply and its own block's apply were answered from the cache: {hits}");
        assert_eq!(cached.0, cold.0, "the committed root does not depend on the leader's cache");
        assert_eq!(cached.1, cold.1, "nor does base_fees_burned");
        assert_eq!(cold.1, 3 * gas::BUNDLE_BASE, "one base per bundle in either run");
        assert_eq!(cached.2, cold.2, "nor the aggregate's a record");
        assert!(cold.2.is_some(), "the record was written");
        assert_eq!(cached.3, cold.3, "nor the supply counters");
    }

    /// A store on a chain with a fixed-price `gas` section and `fees { burn_base, burn_floor }`
    /// (no aggregation: the proposer keeps the tip at inclusion), whose block 1 — certified by a
    /// signed QC so a replica resumes on it — deploys the program the live block calls. Returns the
    /// program's id and the deploy's settled floor, which block 1 burned.
    fn burn_floor_gas_chain() -> (tempfile::TempDir, Arc<Storage>, GenesisState, randprotocol_core::ProgramId, u64) {
        use crate::storage::fixtures::{burn_floor_rules, deploy_program_tx, fixed_gas, make_block};
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let mut gs = genesis_of(7, &[&key(1)], vec![], 2);
        gs.ledger.set_gas(Some(fixed_gas()));
        gs.ledger.set_fees(burn_floor_rules(false));
        storage.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();
        let (program, deploy) = deploy_program_tx(&ledger, 81, 0x13, 3);
        let deploy_floor = gas::fee_floor(&deploy.action);
        let mut b1 = make_block(&gs.block, &mut ledger, vec![deploy], &key(1));
        b1.qc.votes = vec![Vote::sign(&gs.signing_domain(), b1.qc.view, b1.qc.block_hash, &key(1))];
        storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        assert_eq!(storage.base_fees_burned().unwrap(), deploy_floor, "block 1's deploy burned its whole floor");
        (dir, Arc::new(storage), gs, program, deploy_floor)
    }

    /// Issue #135 on the live path. Under a `gas` section and `fees { burn_base, burn_floor }`, the
    /// leader's trial apply and a peer's apply of a block carrying a tier-14 `Call` (its stub
    /// proof declaring the tier's ceiling, `gas_max(14, 0, 0)`) and a transfer reach one root, and
    /// once it commits the store's `base_fees_burned` has grown by exactly the transfer's
    /// `BUNDLE_BASE` plus the call's tier-exact floor, `circuit_call_floor(gas_price, byte_price,
    /// limit, bytes)` — with the prices read off the chain's own `rand_getLimits`, so a floor
    /// priced at anything but the prices the chain serves (or the pre-verify floor at a limit of
    /// 1) would miss. The proposer keeps only the two tips.
    #[test]
    fn under_burn_floor_and_a_gas_section_the_live_block_burns_the_calls_tier_exact_floor() {
        use crate::storage::fixtures::{call_tx_bytes, gas_call_tx};
        let (_d, storage, gs, program, deploy_floor) = burn_floor_gas_chain();
        let limits = crate::rpc::tests::served_now(storage.clone(), &gs, "rand_getLimits");
        let price = |k: &str| -> u64 { limits[k].as_str().unwrap_or_else(|| panic!("{k} is served: {limits}")).parse().unwrap() };
        let (gas_price, byte_price) = (price("gas_price"), price("byte_price"));
        assert_eq!(
            limits["fee_rules"],
            serde_json::json!({ "burn_base": true, "subsidy_net_of_fees": false, "burn_floor": true, "proposer_share_bps": null, "prove_base": null, "usd_subsidy": null }),
            "the chain serves the burn-floor rules"
        );

        let (mut leader, mut peer) = (resume_over(&storage, &gs), resume_over(&storage, &gs));
        let limit = gas::gas_max(14, 0, 0);
        let probe = gas_call_tx(leader.tip_ledger(), 91, &program, 14, limit, 0);
        let floor = gas::circuit_call_floor(gas_price, byte_price, limit, call_tx_bytes(&probe));
        assert!(floor > gas::BUNDLE_BASE + gas_price, "the tier-exact floor, well above the pre-verify one at a limit of 1");
        let call = gas_call_tx(leader.tip_ledger(), 91, &program, 14, limit, floor + 11);
        let transfer = bundle_tx(leader.tip_ledger(), [[95; 8], [96; 8]], [[97; 8], [98; 8]], gas::BUNDLE_BASE + 5);
        let rewards_before = leader.committed_ledger().validators()[&key(1).address()].rewards;
        let (b2, _) = propose_to_all(&mut leader, &mut [&mut peer], &storage, vec![call.clone(), transfer.clone()], 2);
        assert_eq!(
            b2.transactions.iter().map(|t| t.hash()).collect::<Vec<_>>(),
            vec![call.hash(), transfer.hash()],
            "both made the block: the trial apply refused neither"
        );
        let mut now = 3;
        while storage.head().unwrap().height < 2 {
            assert!(now < 10, "three certified views commit block 2");
            propose_to_all(&mut leader, &mut [&mut peer], &storage, vec![], now);
            now += 1;
        }
        assert_eq!(peer.committed_ledger().state_root(), leader.committed_ledger().state_root(), "leader and peer agree");
        assert_eq!(leader.committed_ledger().state_root(), storage.head_block().unwrap().header.state_root);
        assert_eq!(
            storage.base_fees_burned().unwrap() - deploy_floor,
            gas::BUNDLE_BASE + floor,
            "the live block burned the transfer's base and the call's whole tier-exact floor"
        );
        assert_eq!(peer.committed_ledger().base_fees_burned(), storage.base_fees_burned().unwrap(), "and the peer counted the same");
        assert_eq!(
            leader.committed_ledger().validators()[&key(1).address()].rewards - rewards_before,
            11 + 5,
            "the proposer kept the two tips and nothing of either floor"
        );
    }

    /// RPL-2, the pool and the proposer together. Three invokes are pooled: two on disjoint
    /// cells and a third that reads and writes the first one's cell. The proposer is offered all
    /// three, packs the two that do not touch each other into one block and skips the third
    /// where it sits (its read is stale on the state the first left); a peer applies that block
    /// to the same root; and at the prune that follows the block the third leaves the pool
    /// rather than being re-offered to every block after.
    #[test]
    fn the_proposer_packs_two_invokes_on_disjoint_cells_and_the_stale_third_is_pruned() {
        use crate::mempool::Mempool;
        use crate::storage::fixtures::{rpl2_cell, rpl2_genesis, rpl2_invoke_tx, rpl2_program, rpl2_setup_txs, rpl2_transition, RPL2_FEE};
        use randprotocol_core::consensus::{ConsensusConfig, HotStuff};
        use randprotocol_core::ledger::program_state::Transition;

        let gs = rpl2_genesis(7);
        // The state the proposal builds on: the program deployed and its token registered (the
        // fixture chain's first block, applied in place — the replicas start from it).
        let mut ledger = gs.ledger.clone();
        for tx in rpl2_setup_txs(&gs.ledger) {
            ledger.apply_tx(&tx, &key(1).address(), &StubExecutor).unwrap();
        }
        let step = |k, from, to| Transition { reads: vec![rpl2_cell(k, from)], writes: vec![rpl2_cell(k, to)], ..rpl2_transition() };
        let first = rpl2_invoke_tx(&ledger, 10, RPL2_FEE, (0, 0, 0), step(1, 0, 5));
        let disjoint = rpl2_invoke_tx(&ledger, 20, RPL2_FEE, (0, 0, 0), step(2, 0, 5));
        // Pays less, so it is tried after `first` — and reads the cell `first` writes.
        let loser = rpl2_invoke_tx(&ledger, 30, RPL2_FEE - 1_000, (0, 0, 0), step(1, 0, 9));
        let mut pool = Mempool::new(100);
        for tx in [&first, &disjoint, &loser] {
            pool.insert(tx.clone(), &ledger, &StubExecutor).unwrap();
        }

        let executor: Arc<dyn ConfidentialExecutor> = Arc::new(StubExecutor);
        let mk = || {
            HotStuff::new(
                ConsensusConfig::new(7, gs.validators.clone(), gs.hash()),
                Some(key(1)),
                gs.block.clone(),
                ledger.clone(),
                executor.clone(),
            )
        };
        let (mut leader, mut peer) = (mk(), mk());
        leader.start();
        peer.start();
        let candidates = pool.block_candidates(leader.tip_ledger());
        assert_eq!(candidates.len(), 3, "the pool offers all three: which fit is the trial apply's to say");
        let acts = leader.propose(1, candidates, 1).expect("the leader's own block applies");
        let block = acts
            .iter()
            .find_map(|a| match a {
                randprotocol_core::consensus::Action::Broadcast(randprotocol_core::consensus::ConsensusMessage::Proposal(b)) => Some(b.clone()),
                _ => None,
            })
            .expect("a proposal was built");
        let mined: Vec<Hash> = block.transactions.iter().map(|t| t.hash()).collect();
        assert_eq!(mined.len(), 2, "two invokes in one block");
        assert!(mined.contains(&first.hash()) && mined.contains(&disjoint.hash()), "the two on disjoint cells");
        peer.on_proposal(block.clone(), 1).expect("the peer applies the same block");

        // The state after the block, and the commit path's two pool steps against it.
        let mut after = ledger.clone();
        after.apply_transactions(&block.transactions, &key(1).address(), &StubExecutor).unwrap();
        let (program, _) = rpl2_program();
        let state = after.program_state().unwrap();
        assert_eq!(state.cell(&program, &rpl2_cell(1, 0).key), rpl2_cell(1, 5).value, "`first` won cell 1");
        assert_eq!(state.cell(&program, &rpl2_cell(2, 0).key), rpl2_cell(2, 5).value);
        pool.remove(&mined);
        assert_eq!(pool.len(), 1);
        assert!(matches!(
            after.validate(&loser, &StubExecutor),
            Err(randprotocol_core::TxError::ProgramState(randprotocol_core::ledger::program_state::ProgramStateError::StaleRead { .. }))
        ));
        pool.prune(&after);
        assert!(pool.is_empty(), "the stale invoke is pruned at the block that made it stale");
    }

    /// The hardening fork at the pool and the proposer (monorepo #94). The pool validates on the
    /// tip, so a mint pooled while the tip is below the height is judged by the old rules — and
    /// the block it would ride is the one at the height. The proposer's trial apply is the
    /// authority: the mint above its minter's share is left out of the block and stays pooled
    /// (the next epoch admits it again), the mint inside its share is packed, and a replica
    /// applies the block. A leader on a build without the fork packs both, and a replica on this
    /// build refuses that block, naming the transaction. At the new tip the pool refuses such a
    /// mint at admission.
    #[test]
    fn a_pooled_mint_the_hardening_height_makes_invalid_is_left_out_of_the_block_at_the_height() {
        use crate::mempool::{Mempool, MempoolError};
        use crate::storage::fixtures::{genesis_file_of, mint_tx};
        use randprotocol_core::consensus::{Action as ConsensusAction, ConsensusConfig, ConsensusError, ConsensusMessage, HotStuff};
        use randprotocol_core::ledger::BlockError;
        use randprotocol_core::{TxError, UNITS_PER_RAND as RAND};

        let mut g = genesis_file_of(7, &[&key(1), &key(2)], Vec::new(), 10);
        g.staking = Some(randprotocol_core::genesis::StakingConfig { faucet_budget_per_epoch: 100 * RAND, bond_activation_epochs: 1, ..Default::default() });
        let gs = g.build(&StubExecutor).unwrap();
        // The fork at block 1: the tip (height 0) is below it, the block built on the tip is at it.
        let mut forked = gs.ledger.clone();
        forked.set_hardening_from(Some(1));
        assert!(!forked.hardening());
        // Two minters share 100 RAND: 50 each from the height on.
        let over = mint_tx(7, [21; 8], 60 * RAND, &key(1));
        let within = mint_tx(7, [22; 8], 40 * RAND, &key(2));
        let mut pool = Mempool::new(100);
        pool.insert(over.clone(), &forked, &StubExecutor).expect("valid on the tip, below the height");
        pool.insert(within.clone(), &forked, &StubExecutor).unwrap();

        let executor: Arc<dyn ConfidentialExecutor> = Arc::new(StubExecutor);
        let leads: u8 = if gs.validators.leader(1) == key(1).address() { 1 } else { 2 };
        let replica = |ledger: &randprotocol_core::Ledger, n: u8| {
            let mut hs = HotStuff::new(ConsensusConfig::new(7, gs.validators.clone(), gs.hash()), Some(key(n)), gs.block.clone(), ledger.clone(), executor.clone());
            hs.start();
            hs
        };
        let proposal = |acts: &[ConsensusAction]| {
            acts.iter()
                .find_map(|a| match a {
                    ConsensusAction::Broadcast(ConsensusMessage::Proposal(b)) => Some(b.clone()),
                    _ => None,
                })
                .expect("a proposal was built")
        };
        let (mut leader, mut peer) = (replica(&forked, leads), replica(&forked, 3 - leads));
        let candidates = pool.block_candidates(leader.tip_ledger());
        assert_eq!(candidates.len(), 2, "the pool offers both: the block's height is the trial apply's to judge");
        let block = proposal(&leader.propose(1, candidates.clone(), 1).expect("the leader's own block applies"));
        assert_eq!(block.height(), 1);
        let mined: Vec<Hash> = block.transactions.iter().map(|t| t.hash()).collect();
        assert_eq!(mined, vec![within.hash()], "the mint above its share is left out of the block at the height");
        peer.on_proposal(block.clone(), 1).expect("a replica on the same build applies the block");

        // A leader on a build without the fork packs both; this build's replica refuses its block.
        let mut old_leader = replica(&gs.ledger, leads);
        let old_block = proposal(&old_leader.propose(1, candidates, 1).expect("valid under the old rules"));
        assert_eq!(old_block.transactions.len(), 2);
        let mut upgraded = replica(&forked, 3 - leads);
        let verdict = upgraded.on_proposal(old_block.clone(), 1);
        assert!(
            matches!(
                &verdict,
                Err(ConsensusError::Execution(BlockError::InvalidTx { error: TxError::FaucetMinterShareExhausted { share, minted: 0, .. }, .. })) if *share == 50 * RAND
            ),
            "{verdict:?}"
        );
        assert!(!upgraded.has_block(&old_block.hash()), "a refused block is not kept");

        // The commit path's two pool steps: the packed mint leaves, the refused one stays — its
        // refusal is the epoch's state, not its bytes — and admission at the new tip is the fork's.
        let mut after = forked.clone();
        after.set_height(1);
        after.apply_transactions(&block.transactions, &block.proposer(), &StubExecutor).unwrap();
        assert!(after.hardening());
        pool.remove(&mined);
        pool.prune(&after);
        assert!(pool.contains(&over.hash()) && pool.len() == 1, "still pooled, and still left out by every proposer this epoch");
        assert_eq!(
            pool.insert(mint_tx(7, [23; 8], 60 * RAND, &key(1)), &after, &StubExecutor),
            Err(MempoolError::Invalid(TxError::FaucetMinterShareExhausted { minter: key(1).address(), share: 50 * RAND, minted: 0 }))
        );
        assert!(pool.insert(mint_tx(7, [24; 8], 50 * RAND, &key(1)), &after, &StubExecutor).is_ok(), "a mint inside the share pools");
    }

    /// The replay flavor (spec §3.2's data, not its admission policy): a cover whose window
    /// has long passed still answers its record — a slow syncer replaying a historical
    /// aggregate block must not be refused for what is no longer coverable today. The
    /// admission-side check (`assemble_covered`'s window arm) is where that policy lives.
    #[test]
    fn the_covered_source_answers_replayed_history_past_the_window() {
        use randprotocol_core::consensus::CoveredSource as _;
        let (_d, storage, _gs, covered_tx, _mint) = chain_with_a_real_proof();
        let proof = crate::agg_executor::fixture_proof(0);
        let source = StoreCovered { storage: Arc::new(storage), profile: randprotocol_core::types::FriProfile::Test };
        let covered = source.covered(&[covered_tx.hash()]).expect("the record answers at any head");
        let expect = fixture_shape(&proof);
        assert_eq!(covered.len(), 1);
        assert_eq!(covered[0].shape, expect);
        let pv: [u64; randprotocol_core::types::pv::NUM] = proof.public_values.clone().try_into().unwrap();
        assert_eq!(covered[0].public_values, pv);
        // And the admission policy is where it belongs: `assemble_covered` still refuses the
        // same bundle once the window passes.
        match assemble_covered(source.storage.as_ref(), 300, 256, randprotocol_core::types::FriProfile::Test, &[covered_tx.hash()]) {
            Err(randprotocol_core::TxError::Aggregation(AggregationError::CoverOutsideWindow { .. })) => {}
            other => panic!("the window is admission policy, got {other:?}"),
        }
    }

    // ---------------------------------- sealed-form sync (spec §7)

    /// A sealed-form block built from `chain_with_a_real_proof`'s covered tx: the proof swapped
    /// for the marker form, the side table attesting the raw hash, proof hash, pv and shape.
    fn sealed_form_fixture() -> (tempfile::TempDir, Storage, GenesisState, CommittedBlock) {
        let (dir, storage, gs, covered_tx, _mint) = chain_with_a_real_proof();
        let proof = crate::agg_executor::fixture_proof(0);
        let proof_hash = Hash::digest(&proof.to_bytes());
        let mut marker = randprotocol_core::notes::PRUNED_PROOF_MARKER.to_vec();
        marker.extend_from_slice(proof_hash.as_bytes());
        let mut marker_tx = covered_tx.clone();
        marker_tx.bundle.as_mut().unwrap().proof = marker;
        let side = randprotocol_core::consensus::PrunedBundle {
            tx_hash: covered_tx.hash(),
            proof_hash,
            public_values: proof.public_values.clone(),
            shape: fixture_shape(&proof),
        };
        let mut cb = make_block_unchecked(&gs.block, &gs.ledger, vec![marker_tx], &key(1));
        cb.pruned = vec![side];
        (dir, storage, gs, cb)
    }

    /// The sealed form of a hidden-asset (four-slot) bundle, end to end and with no recursion
    /// fixture: the pruned record round-trips through RocksDB with all four nullifiers,
    /// commitments and envelopes and the three burn fields intact; the marker form hashes to the
    /// raw hash, so the served block's certified tx root still holds; the serve path swaps in the
    /// marker and its side-table entry; the coverage rule accepts it once sealed; and a fresh
    /// replica replaying the sealed block reaches the raw block's state root with four leaves
    /// appended. A peer substituting any single slot word or envelope — the dummy slots included —
    /// breaks the root (pre-v0.1 M1, per slot), and a side table whose `OUT` words are not the
    /// four-slot digest is refused at the ledger's pruned branch.
    #[test]
    fn a_four_slot_bundle_round_trips_through_the_pruned_record_and_the_sealed_form() {
        use crate::storage::fixtures::with_distinct_envelopes;
        use crate::storage::TxRecord;
        use randprotocol_core::confidential::ConfidentialExecutor;
        use randprotocol_core::notes::PRUNED_PROOF_MARKER;
        use randprotocol_core::types::pv;
        use randprotocol_core::BlockError;

        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let gs = genesis_of(7, &[&key(1)], vec![], 100);
        storage.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();
        let raw = with_distinct_envelopes(bundle_tx(&ledger, [[21; 8], [22; 8]], [[23; 8], [24; 8]], bundle_fee()), 0x30);
        let b1 = crate::storage::fixtures::make_block(&gs.block, &mut ledger, vec![raw.clone()], &key(1));
        storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();

        // The pruned record exactly as the pruning pass writes it: the marker form, the proof
        // hash, `pv::NUM` public values whose `OUT` words are the bundle's digest, a declared shape.
        let bundle = raw.bundle.as_ref().unwrap();
        let digest = StubExecutor.bundle_digest(&bundle.digest_input());
        let mut public_values = vec![0u64; pv::NUM];
        public_values[pv::TIER] = 14;
        // The covered proof's H_PUB is its transaction's binding (INTERFACE-6 checks it).
        let hpub = StubExecutor.public_digest(&raw.binding(&randprotocol_core::BindingDomain::ChainId));
        for k in 0..8 {
            public_values[pv::OUT0 + k] = digest[k] as u64;
            public_values[pv::HC0 + k] = HC[k] as u64;
            public_values[pv::PUB0 + k] = hpub[k] as u64;
        }
        let shape = DeclaredShape {
            profile: randprotocol_core::types::FriProfile::Test,
            tier: 14,
            program_log_height: 13,
            input_log_height: 12,
            keccak_log_height: 0,
            sha256_log_height: 0,
            public_log_height: 2,
            mem_log_height: 18,
        };
        let proof_hash = Hash::digest(&bundle.proof);
        let mut marker_tx = raw.clone();
        marker_tx.bundle.as_mut().unwrap().proof = [PRUNED_PROOF_MARKER, proof_hash.as_bytes().as_slice()].concat();
        let record = TxRecord::Pruned {
            height: 1,
            index: 0,
            tx_hash: raw.hash(),
            tx: marker_tx.clone(),
            proof_hash,
            public_values: public_values.clone(),
            shape,
        };
        storage.put_pruned(&record).unwrap();

        // The round trip: every slot and every burn field survives, and the marker form is the
        // raw transaction by id.
        let back = storage.tx_record(&raw.hash()).unwrap().unwrap();
        assert_eq!(back, record);
        let (was, now) = (raw.bundle.as_ref().unwrap(), back.transaction().bundle.as_ref().unwrap());
        assert_eq!((now.nullifiers, now.commitments), (was.nullifiers, was.commitments));
        assert_eq!(now.envelopes, was.envelopes, "all four envelopes, each in its slot");
        assert_eq!((now.fee, now.burn_a, now.burn_r, now.burn_asset, now.time), (was.fee, was.burn_a, was.burn_r, was.burn_asset, was.time));
        assert_eq!(back.transaction().hash(), raw.hash(), "the proof enters the id by digest");
        assert_eq!(storage.tx_hash_by_proof_hash(&proof_hash).unwrap(), Some(raw.hash()));

        // Serve: the marker form and one side entry, under the block's own certified root.
        let served = sealed_form_of(&storage, &b1);
        assert_eq!(served.block.transactions, vec![marker_tx.clone()]);
        assert_eq!(served.pruned.len(), 1);
        assert_eq!((served.pruned[0].tx_hash, served.pruned[0].proof_hash), (raw.hash(), proof_hash));
        assert_eq!(served.pruned[0].public_values, public_values);
        assert!(served.block.verify_tx_root(), "the marker form hashes to the raw hash");

        // Accept: covered by a local mark, then replayed by a fresh replica to the raw root.
        assert!(check_sealed_coverage(&storage, &BTreeSet::new(), &served).is_err(), "unsealed: the fallback");
        storage.mark_sealed(raw.hash(), Hash::digest(b"the covering aggregate"), 2).unwrap();
        check_sealed_coverage(&storage, &BTreeSet::new(), &served).unwrap();
        let mut replica = gs.ledger.clone();
        replica.apply_block_for_sync(&served.block, &BTreeMap::new(), &served.pruned, &StubExecutor).unwrap();
        assert_eq!(replica.state_root(), ledger.state_root());
        assert_eq!(replica.next_index(), gs.ledger.next_index() + 4, "four leaves, dummies included");

        // A substituted slot word or envelope — any of the four — breaks the certified root.
        let substitute = |f: &dyn Fn(&mut randprotocol_core::Bundle)| {
            let mut bad = served.clone();
            f(bad.block.transactions[0].bundle.as_mut().unwrap());
            gs.ledger.clone().apply_block_for_sync(&bad.block, &BTreeMap::new(), &bad.pruned, &StubExecutor)
        };
        for slot in 0..4 {
            assert_eq!(substitute(&|b| b.nullifiers[slot][0] ^= 1), Err(BlockError::TxRootMismatch), "nf {slot}");
            assert_eq!(substitute(&|b| b.commitments[slot][0] ^= 1), Err(BlockError::TxRootMismatch), "cm {slot}");
            assert_eq!(substitute(&|b| b.envelopes[slot].body[0] ^= 1), Err(BlockError::TxRootMismatch), "env {slot}");
        }
        assert_eq!(substitute(&|b| b.burn_r = 1), Err(BlockError::TxRootMismatch), "a burn field");
        // And a side table vouching for another digest is refused at the pruned branch.
        let mut lying = served.clone();
        lying.pruned[0].public_values[pv::OUT0] ^= 1;
        assert!(matches!(
            gs.ledger.clone().apply_block_for_sync(&lying.block, &BTreeMap::new(), &lying.pruned, &StubExecutor),
            Err(BlockError::InvalidTx { index: 0, error: randprotocol_core::TxError::BadDigest })
        ));
    }

    /// INTERFACE-6's residual (issue #59): a side-table entry's shape was taken on the serving
    /// peer's word. It must be a shape the genesis admits for the guest its `HC0..7` names; any
    /// other shape, another guest's words, or a chain without aggregation is a damaged batch.
    #[test]
    fn a_pruned_records_shape_must_be_an_admitted_shape_of_its_guest() {
        use randprotocol_core::ledger::aggregation::{AdmittedShape, AggregationConfig};
        use randprotocol_core::types::pv;
        let shape = DeclaredShape {
            profile: randprotocol_core::types::FriProfile::Test,
            tier: 14,
            program_log_height: 13,
            input_log_height: 12,
            keccak_log_height: 0,
            sha256_log_height: 0,
            public_log_height: 2,
            mem_log_height: 18,
        };
        let cfg = AggregationConfig {
            bond: 100 * randprotocol_core::UNITS_PER_RAND,
            max_covers: 3,
            subsidy_base: 100 * randprotocol_core::UNITS_PER_RAND,
            halving_blocks: 210_000,
            window: 256,
            admitted_shapes: vec![AdmittedShape {
                shape,
                hc: Hash(randprotocol_core::notes::word8_to_bytes(&HC)),
                aggregate_program_digest: StubExecutor.aggregate_program_digest(&shape).unwrap(),
            }],
        };
        let mut public_values = vec![0u64; pv::NUM];
        for k in 0..8 {
            public_values[pv::HC0 + k] = HC[k] as u64;
        }
        let entry = randprotocol_core::consensus::PrunedBundle {
            tx_hash: Hash::digest(b"a sealed bundle"),
            proof_hash: Hash::digest(b"its proof"),
            public_values,
            shape,
        };
        check_pruned_shapes(Some(&cfg), 5, std::slice::from_ref(&entry)).unwrap();
        let mut taller = entry.clone();
        taller.shape.mem_log_height += 1;
        let err = check_pruned_shapes(Some(&cfg), 5, &[entry.clone(), taller]).unwrap_err().to_string();
        assert!(err.contains("block 5") && err.contains("shape"), "{err}");
        let mut other_guest = entry.clone();
        other_guest.public_values[pv::HC0] ^= 1;
        assert!(check_pruned_shapes(Some(&cfg), 5, &[other_guest]).is_err(), "the shape, but for another guest");
        assert!(check_pruned_shapes(None, 5, std::slice::from_ref(&entry)).is_err(), "no aggregation, no pruned record");
        check_pruned_shapes(None, 5, &[]).unwrap();
    }

    /// The coverage rule (spec §7): a pruned bundle is accepted when its raw hash is sealed
    /// locally or carried by an aggregate in the batch — and falls back to the raw form,
    /// never a ban, when neither holds.
    #[test]
    fn the_sealed_coverage_rule_accepts_marks_and_batch_and_falls_back_otherwise() {
        let (_d, storage, _gs, cb) = sealed_form_fixture();
        let hash = cb.pruned[0].tx_hash;
        // No mark, no batch aggregate: the raw-form fallback, at the block's height.
        let err = check_sealed_coverage(&storage, &BTreeSet::new(), &cb).unwrap_err();
        assert!(err.downcast_ref::<RawFallback>().is_some(), "expected RawFallback, got {err:?}");
        // A batch carrying an aggregate for it: accepted.
        let batch: BTreeSet<Hash> = [hash].into_iter().collect();
        check_sealed_coverage(&storage, &batch, &cb).unwrap();
        // A local mark: accepted without the batch too.
        storage.mark_sealed(hash, Hash::digest(b"the covering aggregate"), 2).unwrap();
        check_sealed_coverage(&storage, &BTreeSet::new(), &cb).unwrap();
        // A marker with no side-table entry is a damaged batch, not a fallback.
        let mut damaged = cb.clone();
        damaged.pruned = Vec::new();
        let err = check_sealed_coverage(&storage, &batch, &damaged).unwrap_err();
        assert!(err.downcast_ref::<RawFallback>().is_none(), "a damaged batch is not the fallback: {err:?}");
    }

    /// The serve half (spec §7): on a pruned store the block rides with its pruned bundle in
    /// marker form and the side table carrying exactly the record's contents; the same block
    /// before pruning is raw by construction.
    #[test]
    fn the_serve_form_carries_the_marker_and_the_table_once_pruned() {
        let (_d, storage, gs, covered_tx, _mint) = chain_with_a_real_proof();
        let raw_cb = make_block_unchecked(&gs.block, &gs.ledger, vec![covered_tx.clone()], &key(1));
        let raw_form = sealed_form_of(&storage, &raw_cb);
        assert!(raw_form.pruned.is_empty(), "nothing pruned: the raw form");
        assert_eq!(raw_form.block.transactions[0], covered_tx, "untouched");
        // Seal and prune it, then serve again.
        storage.mark_sealed(covered_tx.hash(), Hash::digest(b"the covering aggregate"), 1).unwrap();
        assert_eq!(storage.prune_sealed(300, 256, randprotocol_core::types::FriProfile::Test).unwrap(), 1);
        let sealed = sealed_form_of(&storage, &raw_cb);
        assert_eq!(sealed.pruned.len(), 1, "one bundle, one side entry");
        let side = &sealed.pruned[0];
        assert_eq!(side.tx_hash, covered_tx.hash());
        let proof = crate::agg_executor::fixture_proof(0);
        assert_eq!(side.proof_hash, Hash::digest(&proof.to_bytes()));
        assert_eq!(side.public_values, proof.public_values);
        assert_eq!(side.shape, fixture_shape(&proof));
        let served_tx = &sealed.block.transactions[0];
        let field = served_tx.bundle.as_ref().unwrap().proof.clone();
        assert!(field.starts_with(randprotocol_core::notes::PRUNED_PROOF_MARKER), "the marker form rides");
    }

    /// The capstone stall's chain shape, stored: block 2 carries the fixture-proof bundle,
    /// `fat` heights each carry one max-size raw proof (the raw bundles that spend the byte
    /// budget between a window and its cover), and the covering aggregate lands at
    /// `aggregate_at`, the chain's last block. The bundle is sealed at the aggregate's height
    /// and pruned, so serving returns block 2 in marker form. The stored blocks are built
    /// unchecked; the ledger applies each bundle's stub twin (same commitments and
    /// nullifiers), so the commit's note bookkeeping balances.
    fn chain_with_a_split_cover(fat: &[u64], aggregate_at: u64) -> (tempfile::TempDir, Storage, Transaction) {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let gs = genesis_of(7, &[&key(1)], vec![], 2);
        storage.init_genesis(&gs).unwrap();
        let mut ledger_after = gs.ledger.clone();
        let mut covered: Option<Transaction> = None;
        let mut agg: Option<Transaction> = None;
        let mut parent = gs.block.clone();
        let mut blocks = Vec::new();
        for h in 1..=aggregate_at {
            ledger_after.set_height(h);
            ledger_after.set_timestamp_ms(h);
            let stored: Vec<Transaction> = if h == 2 {
                let twin = bundle_tx(&ledger_after, [[21; 8], [22; 8]], [[23; 8], [24; 8]], bundle_fee());
                ledger_after.apply_transactions(std::slice::from_ref(&twin), &key(1).address(), &StubExecutor).unwrap();
                let mut tx = twin;
                tx.bundle.as_mut().unwrap().proof = crate::agg_executor::fixture_proof(0).to_bytes();
                covered = Some(tx.clone());
                vec![tx]
            } else if h == aggregate_at {
                let tx = aggregate_tx(&ledger_after, 7, &key(7), 0, 1, vec![covered.as_ref().unwrap().hash()], b"ok".to_vec());
                agg = Some(tx.clone());
                vec![tx]
            } else if fat.contains(&h) {
                let n = h as u32;
                let twin = bundle_tx(&ledger_after, [[n; 8], [n + 40; 8]], [[n + 80; 8], [n + 120; 8]], bundle_fee());
                ledger_after.apply_transactions(std::slice::from_ref(&twin), &key(1).address(), &StubExecutor).unwrap();
                let mut tx = twin;
                tx.bundle.as_mut().unwrap().proof = vec![7u8; gas::MAX_PROOF_BYTES];
                vec![tx]
            } else {
                vec![]
            };
            ledger_after.record_anchor(h);
            let cb = make_block_unchecked(&parent, &ledger_after, stored, &key(1));
            parent = cb.block.clone();
            blocks.push(cb);
        }
        storage.commit(&blocks, &ledger_after, &[], &StubExecutor).unwrap();
        let covered = covered.expect("block 2 carries the covered bundle");
        storage.mark_sealed(covered.hash(), agg.expect("the last block carries the aggregate").hash(), aggregate_at).unwrap();
        assert_eq!(storage.prune_sealed(aggregate_at + 256, 256, randprotocol_core::types::FriProfile::Test).unwrap(), 1);
        (dir, storage, covered)
    }

    /// Serve `Blocks { from_height: 1, max }` against the split-cover store the way
    /// `serve_sync` does: the lazy read, the sealed form, the budget — and the coverage
    /// closure.
    fn serve_blocks(storage: &Storage, max: u64) -> Vec<CommittedBlock> {
        let heights = 1..1u64.saturating_add(max);
        let blocks = heights
            .map_while(|h| storage.committed_block(h).ok().flatten())
            .map(|cb| sealed_form_of(storage, &cb));
        let mut batch = fill_sync_batch(blocks, serve_sync_budget(&network::WireLimits::default()));
        close_batch_coverage(storage, &mut batch, &network::WireLimits::default());
        batch
    }

    /// What the syncer does with a batch: the covers its aggregates carry, then the coverage
    /// check against its own (fresh, mark-less) store.
    fn accepted_by_a_fresh_store(batch: &[CommittedBlock]) -> Result<()> {
        let dir = tempfile::tempdir().unwrap();
        let client = Storage::open(dir.path()).unwrap();
        let mut batch_covers = BTreeSet::new();
        for cb in batch {
            for tx in &cb.block.transactions {
                if let randprotocol_core::types::Action::Aggregate { covers, .. } = &tx.action {
                    batch_covers.extend(covers.iter().copied());
                }
            }
        }
        for cb in batch {
            check_sealed_coverage(&client, &batch_covers, cb)?;
        }
        Ok(())
    }

    /// The stall's mechanism, pinned: a batch cut between a pruned block and its covering
    /// aggregate — here by the count, halved on wire failures under load — is unusable to the
    /// syncer and comes back as the raw-form fallback, identically from every pruned peer
    /// (the ping-pong the capstone showed). The serve closes the coverage instead: the
    /// response extends past the count it was asked for until the cover is in, and the
    /// syncer accepts the batch.
    #[test]
    fn a_batch_cut_short_of_its_cover_extends_until_the_coverage_closes() {
        let (_d, storage, covered_tx) = chain_with_a_split_cover(&[], 5);
        // The fill without the closure: the halved count's three blocks, the cover at 5
        // unserved — the exact shape the fallback ping-ponged on.
        let heights = 1..=3u64;
        let blocks = heights
            .map_while(|h| storage.committed_block(h).ok().flatten())
            .map(|cb| sealed_form_of(&storage, &cb));
        let cut = fill_sync_batch(blocks, serve_sync_budget(&network::WireLimits::default()));
        assert_eq!(cut.len(), 3);
        assert_eq!(cut[1].pruned.len(), 1, "block 2 rides in marker form");
        assert!(accepted_by_a_fresh_store(&cut).unwrap_err().downcast_ref::<RawFallback>().is_some());
        // The served batch: the closure reaches the aggregate's block, and the syncer takes it.
        let batch = serve_blocks(&storage, 3);
        assert_eq!(batch.last().unwrap().block.height(), 5, "the extension closed the coverage");
        assert!(batch[1].pruned[0].tx_hash == covered_tx.hash());
        accepted_by_a_fresh_store(&batch).expect("a coverage-closed batch is accepted");
    }

    /// The byte-budget twin of the count cut: max-proof raw bundles between the pruned block
    /// and its cover spend the budget before the cover's height, so even a full-count ask is
    /// cut. The extension goes past the soft budget but stays inside the reader's limit.
    #[test]
    fn a_batch_cut_by_bytes_short_of_its_cover_extends_within_the_reader_limit() {
        let (_d, storage, _covered_tx) = chain_with_a_split_cover(&[4, 5, 6], 7);
        let batch = serve_blocks(&storage, SYNC_BATCH as u64);
        assert!(batch.last().unwrap().block.height() > 5, "the budget alone would have cut at 5");
        assert_eq!(batch.last().unwrap().block.height(), 7, "the cover's block");
        let on_the_wire = wire_size(&batch);
        assert!(
            on_the_wire > network::SYNC_MAX_WIRE_BYTES,
            "the closure goes past the soft budget: {on_the_wire} B"
        );
        assert!(
            on_the_wire <= network::SYNC_RESPONSE_WIRE_LIMIT,
            "and stays readable: {on_the_wire} B over {} B",
            network::SYNC_RESPONSE_WIRE_LIMIT
        );
        accepted_by_a_fresh_store(&batch).expect("a coverage-closed batch is accepted");
    }

    /// The case the fallback is for: a cover so far out the extension cannot reach it inside
    /// the reader limit. The serve stops at the limit rather than past it — an undeliverable
    /// response helps no one — and the syncer's raw-form fallback (an archive peer) is what
    /// remains.
    #[test]
    fn the_extension_stops_at_the_reader_limit_and_serves_what_it_can() {
        let (_d, storage, _covered_tx) = chain_with_a_split_cover(&[4, 5, 6, 7, 8, 9, 10, 11], 12);
        let batch = serve_blocks(&storage, SYNC_BATCH as u64);
        let last = batch.last().unwrap().block.height();
        assert!(last > 5, "it extended past the soft cut as far as the limit allows: {last}");
        assert!(last < 12, "the cover at 12 stays out of reach: {last}");
        let on_the_wire = wire_size(&batch);
        assert!(
            on_the_wire <= network::SYNC_RESPONSE_WIRE_LIMIT,
            "never past the reader's limit: {on_the_wire} B over {} B",
            network::SYNC_RESPONSE_WIRE_LIMIT
        );
        // Unclosed, so the fresh syncer's answer is the fallback — the archive case, pinned
        // in `the_sealed_coverage_rule_accepts_marks_and_batch_and_falls_back_otherwise`.
        assert!(accepted_by_a_fresh_store(&batch).unwrap_err().downcast_ref::<RawFallback>().is_some());
    }

    /// INTERFACE-9 (issue #51): the pruning pass now shrinks the block row with the record, so
    /// a node serves its own pruned history from a marker-form row, exactly as a node that
    /// synced it in sealed form always has. The serve path must not notice: the same marker
    /// form and side entry as the record, a batch cut short of the cover still extends until
    /// the coverage closes, and a fresh syncer accepts it. Stub-proved end to end (the pass's
    /// reader is `stub_proof_reader`), so it runs without a recursion fixture — the stub twin
    /// of `a_batch_cut_short_of_its_cover_extends_until_the_coverage_closes`.
    #[test]
    fn a_block_row_this_node_pruned_serves_coverage_closed_like_a_sealed_synced_one() {
        use crate::storage::TxRecord;
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let gs = genesis_of(7, &[&key(1)], vec![], 2);
        storage.init_genesis(&gs).unwrap();
        let mut ledger_after = gs.ledger.clone();
        let mut covered: Option<Transaction> = None;
        let mut parent = gs.block.clone();
        let mut blocks = Vec::new();
        for h in 1..=5u64 {
            ledger_after.set_height(h);
            ledger_after.set_timestamp_ms(h);
            let stored: Vec<Transaction> = match h {
                2 => {
                    let tx = bundle_tx(&ledger_after, [[21; 8], [22; 8]], [[23; 8], [24; 8]], bundle_fee());
                    ledger_after.apply_transactions(std::slice::from_ref(&tx), &key(1).address(), &StubExecutor).unwrap();
                    covered = Some(tx.clone());
                    vec![tx]
                }
                5 => vec![aggregate_tx(&ledger_after, 7, &key(7), 0, 1, vec![covered.as_ref().unwrap().hash()], b"ok".to_vec())],
                _ => vec![],
            };
            ledger_after.record_anchor(h);
            let cb = make_block_unchecked(&parent, &ledger_after, stored, &key(1));
            parent = cb.block.clone();
            blocks.push(cb);
        }
        storage.commit(&blocks, &ledger_after, &[], &StubExecutor).unwrap();
        let covered = covered.unwrap();
        assert_eq!(storage.sealed_by(&covered.hash()).unwrap().map(|(_, at)| at), Some(5), "the aggregate's commit sealed it");
        let reader = crate::storage::fixtures::stub_proof_reader(std::slice::from_ref(&covered));
        assert_eq!(storage.prune_sealed_with(5 + 256, 256, u64::MAX, &reader).unwrap(), 1);

        // The block row is the marker form now, under the certified root.
        let row = storage.block_by_height(2).unwrap().unwrap();
        let Some(TxRecord::Pruned { tx: marker_tx, proof_hash, public_values, shape, .. }) = storage.tx_record(&covered.hash()).unwrap()
        else {
            panic!("the record is pruned")
        };
        assert_eq!(row.transactions, vec![marker_tx.clone()], "the block row shrank with the record");
        assert_eq!(row.hash(), blocks[1].block.hash());

        // Served from that row: the record's form and its side entry.
        let served = sealed_form_of(&storage, &storage.committed_block(2).unwrap().unwrap());
        assert_eq!(served.block.transactions, vec![marker_tx]);
        assert_eq!(served.pruned.len(), 1);
        let side = &served.pruned[0];
        assert_eq!((side.tx_hash, side.proof_hash, &side.public_values, side.shape), (covered.hash(), proof_hash, &public_values, shape));

        // Coverage-closed: a count cut at 3 extends to the aggregate at 5, and a fresh store takes it.
        let batch = serve_blocks(&storage, 3);
        assert_eq!(batch.last().unwrap().block.height(), 5, "the extension closed the coverage");
        assert_eq!(batch[1].pruned[0].tx_hash, covered.hash());
        accepted_by_a_fresh_store(&batch).expect("a coverage-closed batch is accepted");
    }

    /// The worker arm's ordering (cheap before expensive, and bytes before storage): the wire
    /// caps and the chain id refuse before a single cover is looked up, an ungated chain names
    /// the gate, and anything that is not an aggregate is the ledger's own `validate`.
    #[test]
    fn validate_for_pool_preflights_before_any_storage_read() {
        let (_d, storage, gs, _covered, _mint) = chain_with_a_real_proof();
        let kp = key(7);
        let mut gated = gs.ledger.clone();
        gated.set_aggregation(Some(agg_cfg(
            fixture_shape(&crate::agg_executor::fixture_proof(0)),
            fixture_hc(&crate::agg_executor::fixture_proof(0)),
        )));
        // Wrong chain id *and* an unknown cover: the byte verdict must come first.
        let tx = aggregate_tx(&gated, 99, &kp, 0, 1, vec![Hash::digest(b"unknown")], b"ok".to_vec());
        match validate_for_pool(&tx, &gated, &storage, randprotocol_core::types::FriProfile::Test, &StubExecutor) {
            Err(randprotocol_core::TxError::WrongChain { expected: 7, actual: 99 }) => {}
            other => panic!("the preflight's WrongChain must precede assembly, got {other:?}"),
        }
        // Ungated: the gate is the preflight's first check.
        let tx = aggregate_tx(&gated, 7, &kp, 0, 1, vec![], b"ok".to_vec());
        assert_eq!(
            validate_for_pool(&tx, &gs.ledger, &storage, randprotocol_core::types::FriProfile::Test, &StubExecutor),
            Err(randprotocol_core::TxError::UnsupportedAction("aggregation"))
        );
        // Not an aggregate: delegated. A valid mint validates; a forged one is the ledger's answer.
        let mint = Transaction::mint(7, [41; 8], 0, [41; 8], env(4), 1000, &key(1), &StubExecutor);
        assert!(
            validate_for_pool(&mint, &gs.ledger, &storage, randprotocol_core::types::FriProfile::Test, &StubExecutor).is_ok()
        );
    }

    /// The rescan's ZKQ-1: `preflight_aggregate` checked only the gate, the sizes and the chain
    /// id, so the cover count, the duplicates and the aggregator's signature were checked after
    /// `assemble_covered` had read every cover from the store. One real bundle hash repeated to
    /// the byte cap (~65 000 times, with a junk proof) cost that many RocksDB reads and decodes of
    /// a ~1.2 MB record, and saturated the admission workers. Every one of those verdicts is the
    /// transaction's own bytes or the register's, so each now refuses before a single read.
    #[test]
    fn a_cover_set_or_signature_admission_can_refuse_reads_nothing_from_the_store() {
        let gs = genesis_of(7, &[&key(1)], vec![], 2);
        let shape = DeclaredShape {
            profile: randprotocol_core::types::FriProfile::Test,
            tier: 14,
            program_log_height: 12,
            input_log_height: 10,
            keccak_log_height: 0,
            sha256_log_height: 0,
            public_log_height: 4,
            mem_log_height: 16,
        };
        let mut ledger = gs.ledger.clone();
        ledger.set_aggregation(Some(agg_cfg(shape, Hash::digest(b"the bundle guest"))));
        ledger.set_height(1);
        let kp = key(7);
        register_aggregator(&mut ledger, &kp, 100 * randprotocol_core::UNITS_PER_RAND);
        let reads = std::cell::Cell::new(0usize);
        let run = |tx: &Transaction| {
            validate_for_pool_with(tx, &ledger, &StubExecutor, |_, covers| {
                reads.set(reads.get() + covers.len());
                Err(randprotocol_core::TxError::Aggregation(AggregationError::UnknownCover(covers[0])))
            })
        };
        let h = |i: u8| Hash::digest(&[i]);
        let repeated = aggregate_tx(&ledger, 7, &kp, 0, 1, vec![h(1); 1000], b"junk".to_vec());
        let too_many = aggregate_tx(&ledger, 7, &kp, 0, 1, (0..4).map(h).collect(), b"junk".to_vec());
        let empty = aggregate_tx(&ledger, 7, &kp, 0, 1, vec![], b"junk".to_vec());
        let unknown = aggregate_tx(&ledger, 7, &key(8), 0, 1, vec![h(1)], b"junk".to_vec());
        let mut forged = aggregate_tx(&ledger, 7, &kp, 0, 1, vec![h(1)], b"junk".to_vec());
        if let randprotocol_core::types::Action::Aggregate { signature, .. } = &mut forged.action {
            *signature = key(8).sign(b"not the aggregate's signing hash");
        }
        let stale = aggregate_tx(&ledger, 7, &kp, 3, 1, vec![h(1)], b"junk".to_vec());
        for (what, tx) in [
            ("repeated", &repeated),
            ("too many", &too_many),
            ("empty", &empty),
            ("unregistered", &unknown),
            ("forged", &forged),
            ("stale nonce", &stale),
        ] {
            match run(tx) {
                Err(randprotocol_core::TxError::Aggregation(
                    AggregationError::TooManyCovers { .. }
                    | AggregationError::DuplicateCover(_)
                    | AggregationError::EmptyCoverSet
                    | AggregationError::UnknownAggregator(_)
                    | AggregationError::BadSignature
                    | AggregationError::BadNonce { .. },
                )) => {}
                other => panic!("{what}: refused by its bytes or the register, got {other:?}"),
            }
            assert_eq!(reads.get(), 0, "{what}: no cover was read from the store");
        }
        // A well-formed one does reach the store, once per cover.
        let fine = aggregate_tx(&ledger, 7, &kp, 0, 1, vec![h(1), h(2)], b"junk".to_vec());
        assert!(run(&fine).is_err());
        assert_eq!(reads.get(), 2, "the honest set is assembled");
    }

    /// End to end through the worker arm: the stored fixture bundle assembled, the ledger's
    /// nine steps against it, and a well-formed aggregate admitted.
    #[test]
    fn validate_for_pool_admits_a_well_formed_aggregate_end_to_end() {
        let (_d, storage, gs, covered_tx, _mint) = chain_with_a_real_proof();
        let proof = crate::agg_executor::fixture_proof(0);
        let cfg = agg_cfg(fixture_shape(&proof), fixture_hc(&proof));
        let mut ledger = gs.ledger.clone();
        ledger.set_aggregation(Some(cfg.clone()));
        ledger.set_height(1);
        let kp = key(7);
        register_aggregator(&mut ledger, &kp, cfg.bond);
        // As above: the stored bundle into the coverable set the gated apply would have built.
        ledger.set_unsealed_fees([(covered_tx.hash(), (0, key(1).address(), u64::MAX))].into_iter().collect());

        let tx = aggregate_tx(&ledger, 7, &kp, 0, 1, vec![covered_tx.hash()], b"ok".to_vec());
        validate_for_pool(&tx, &ledger, &storage, randprotocol_core::types::FriProfile::Test, &StubExecutor)
            .expect("a well-formed aggregate over a stored bundle validates");
        // And the state-dependent verdicts come off the snapshot: a wrong nonce is the
        // register's answer, not assembly's.
        let tx = aggregate_tx(&ledger, 7, &kp, 5, 1, vec![covered_tx.hash()], b"ok".to_vec());
        match validate_for_pool(&tx, &ledger, &storage, randprotocol_core::types::FriProfile::Test, &StubExecutor) {
            Err(randprotocol_core::TxError::Aggregation(AggregationError::BadNonce { expected: 0, actual: 5 })) => {}
            other => panic!("expected BadNonce, got {other:?}"),
        }
    }

    // ------------------------------------------------------- sync batch wire budget
    //
    // Chain 8 stopped a late-joining node dead at the height of the chain's first
    // constraint-set-5 transfer: every peer asked for the 100-block batch containing it answered
    // with a response the reader cut at its 10 MiB limit, which then failed to decode
    // (`Eof { name: "bytes", .. }`). The server believed the batch was inside its 8 MiB budget,
    // because that budget counted `cb.block.encode()` and ignored the QC certifying the block —
    // on an 18-validator chain, half of what goes on the wire.

    /// `n` votes over `hash`, by the first `n` of `ks`.
    fn votes_of(view: u64, hash: Hash, ks: &[Keypair], n: usize) -> QuorumCertificate {
        QuorumCertificate { view, block_hash: hash, votes: ks[..n].iter().map(|k| Vote::sign(&randprotocol_core::consensus::SigningDomain::v0(Hash::ZERO), view, hash, k)).collect() }
    }

    /// A committed block shaped like chain 8's: `votes` votes in both the header's `justify` QC and
    /// the QC that certifies it, carrying `txs`.
    fn sized_block(height: u64, ks: &[Keypair], votes: usize, txs: Vec<Transaction>) -> CommittedBlock {
        let parent = Hash::digest(&height.to_be_bytes());
        let header = BlockHeader {
            height,
            view: height,
            parent,
            proposer: ks[0].public_key().clone(),
            timestamp_ms: height,
            tx_root: Block::tx_root(&txs),
            state_root: parent,
            justify: votes_of(height.saturating_sub(1), parent, ks, votes),
        };
        let block = Block::sign(&randprotocol_core::consensus::SigningDomain::v0(Hash::ZERO), header, txs, &ks[0]);
        let hash = block.hash();
        CommittedBlock {
            block,
            pruned: Vec::new(),
            qc: votes_of(height, hash, ks, votes),
            receipts: Vec::new(),
            deposits: Vec::new(),
            aggregates: Vec::new(),
            perp_words: None,
        }
    }

    fn validators(n: u8) -> Vec<Keypair> {
        (1..=n).map(|i| Keypair::from_seed([i; 32]).unwrap()).collect()
    }

    /// A shielded transaction carrying a `proof_bytes`-byte proof, standing in for a real one.
    ///
    /// The proof bytes are pseudo-random (a splitmix64 stream seeded by the length), as a real
    /// proof's are: a run of one small value would measure the CBOR wire at one byte per byte
    /// even as an integer array (CBOR writes an integer below 24 in one byte), hiding the ~1.9x an
    /// integer array costs on real proof bytes.
    fn fat_tx(proof_bytes: usize) -> Transaction {
        let mut state = proof_bytes as u64 ^ 0x5eed_5eed_5eed_5eed;
        let mut next = || {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        let proof: Vec<u8> = (0..proof_bytes.div_ceil(8)).flat_map(|_| next().to_le_bytes()).take(proof_bytes).collect();
        let bundle = randprotocol_core::notes::Bundle {
            anchor: [1; 8],
            nullifiers: crate::storage::fixtures::pad4([[2; 8], [3; 8]]),
            commitments: crate::storage::fixtures::pad4([[4; 8], [5; 8]]),
            fee: 1,
            burn_a: 0,
            burn_r: 0,
            burn_asset: 0,
            time: 1,
            envelopes: [crate::storage::fixtures::env(1), crate::storage::fixtures::env(2), crate::storage::fixtures::env(1), crate::storage::fixtures::env(2)],
            proof,
            auth_commit: [0; 8],
            auth_proof: Vec::new(),
        };
        randprotocol_core::confidential::StubExecutor::bound(Transaction::shielded(7, bundle, randprotocol_core::Action::None))
    }

    /// The byte-vector fields ride the CBOR sync wire as byte strings (`crypto::wire_bytes`), not
    /// as integer arrays: a block of pseudo-random proof bytes weighs on the wire what it weighs
    /// in bincode, plus the CBOR map keys and headers — about 500 B here, where an integer array
    /// would have been ~1.9x.
    #[test]
    fn a_block_of_random_proof_bytes_is_no_larger_in_cbor_than_in_bincode() {
        let ks = validators(4);
        let cb = sized_block(1, &ks, 4, vec![fat_tx(2 << 20), fat_tx(1 << 20), fat_tx(300_000)]);
        let bincode_len = bincode::serialize(&cb).unwrap().len() as u64;
        let cbor_len = wire_size(std::slice::from_ref(&cb));
        // Measured: 3 480 995 B bincode, 3 481 497 B CBOR (6 604 236 B as integer arrays).
        let margin = 16 << 10;
        assert!(bincode_len > 3 << 20, "{bincode_len} B");
        assert!(cbor_len <= bincode_len + margin, "cbor {cbor_len} B vs bincode {bincode_len} B");
    }

    fn wire_size(blocks: &[CommittedBlock]) -> u64 {
        network::codec::cbor_size(&SyncResponse::Blocks(blocks.to_vec())).unwrap() as u64
    }

    /// The measurement that explains the stall: on an 18-validator chain a batch of 100 *empty*
    /// blocks is over 13 MiB on the wire, while the retired budget — `block.encode()` only, capped
    /// at 8 MiB — saw less than 7 MiB of it and let it go.
    #[test]
    fn a_hundred_empty_chain_8_blocks_overrun_the_reader_limit_libp2p_would_have_used() {
        let ks = validators(18);
        let blocks: Vec<CommittedBlock> = (1..=100).map(|h| sized_block(h, &ks, 18, vec![])).collect();
        let on_the_wire = wire_size(&blocks);
        // The limit libp2p's own `cbor::Behaviour` would have applied, and truncated at.
        const LIBP2P_DEFAULT_RESPONSE_MAXIMUM: u64 = 10 << 20;
        assert!(
            on_the_wire > LIBP2P_DEFAULT_RESPONSE_MAXIMUM,
            "expected a 100-block batch to overrun 10 MiB, measured {on_the_wire} B"
        );
        let old_budget_would_have_counted: u64 = blocks.iter().map(|b| b.block.encode().len() as u64).sum();
        assert!(
            old_budget_would_have_counted < 8 << 20,
            "the old 8 MiB budget should have thought this batch fit: {old_budget_would_have_counted} B"
        );
    }

    #[test]
    fn the_batch_budget_is_at_most_half_the_reader_limit() {
        const { assert!(2 * network::SYNC_MAX_WIRE_BYTES <= network::SYNC_RESPONSE_WIRE_LIMIT) };
        assert_eq!(serve_sync_budget(&network::WireLimits::default()), network::SYNC_MAX_WIRE_BYTES);
        // A raised chain's budget is its own, and keeps the same relation to its reader limit.
        let raised = network::WireLimits::for_block_bytes(20 << 20);
        assert_eq!(serve_sync_budget(&raised), 22 << 20);
        assert!(2 * serve_sync_budget(&raised) <= raised.sync_response_wire_limit);
    }

    /// Twenty-mebibyte blocks (call limits spec §8): the worst block a 20 MiB chain admits is
    /// over the default reader limit, so the limits must come from the ledger — and with them it
    /// is servable alone and readable.
    #[test]
    fn the_largest_block_a_20_mib_chain_admits_is_servable_and_readable_alone() {
        let mut ledger = crate::storage::fixtures::genesis(1).ledger;
        ledger.set_max_proof_bytes(8 << 20);
        ledger.set_max_block_bytes(20 << 20);
        let limits = network::WireLimits::for_ledger(&ledger);
        let ks = validators(18);
        let txs = vec![fat_tx(8 << 20), fat_tx(8 << 20), fat_tx(3 << 20)];
        let tx_bytes: usize = txs.iter().map(|t| bincode::serialize(t).unwrap().len()).sum();
        assert!(tx_bytes <= ledger.max_block_bytes(), "a block the chain admits: {tx_bytes} B");
        let block = sized_block(1, &ks, 18, txs);

        let batch = fill_sync_batch(vec![block], serve_sync_budget(&limits));
        assert_eq!(batch.len(), 1);
        let on_the_wire = wire_size(&batch);
        assert!(on_the_wire > network::SYNC_RESPONSE_WIRE_LIMIT, "the default reader would refuse it: {on_the_wire} B");
        assert!(
            on_the_wire <= limits.sync_response_wire_limit,
            "the chain's own reader takes it: {on_the_wire} B over {} B",
            limits.sync_response_wire_limit
        );
    }

    async fn wait_for_event<T>(
        rx: &mut mpsc::Receiver<NetworkEvent>,
        timeout: Duration,
        mut f: impl FnMut(NetworkEvent) -> Option<T>,
    ) -> Option<T> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(remaining, rx.recv()).await {
                Ok(Some(ev)) => {
                    if let Some(v) = f(ev) {
                        return Some(v);
                    }
                }
                _ => return None,
            }
        }
    }

    /// Two swarms on loopback with `limits`, B bootstrapped to A, both sides connected.
    async fn two_swarms(
        limits: network::WireLimits,
        seeds: (u8, u8),
    ) -> (NetworkHandle, mpsc::Receiver<NetworkEvent>, NetworkHandle, mpsc::Receiver<NetworkEvent>) {
        let cfg = |bootstrap| NetworkConfig {
            chain_id: 7,
            listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
            bootstrap,
            enable_mdns: false,
            limits,
        };
        let (a, mut a_rx) = network::start(cfg(vec![]), [seeds.0; 32]).await.unwrap();
        let a_addr = wait_for_event(&mut a_rx, Duration::from_secs(5), |e| match e {
            NetworkEvent::Listening(addr) => Some(addr),
            _ => None,
        })
        .await
        .expect("A listening");
        let a_full = a_addr.with(libp2p::multiaddr::Protocol::P2p(a.local_peer_id));
        let (b, mut b_rx) = network::start(cfg(vec![a_full]), [seeds.1; 32]).await.unwrap();
        let b_id = b.local_peer_id;
        let a_id = a.local_peer_id;
        assert!(wait_for_event(&mut a_rx, Duration::from_secs(10), |e| matches!(e, NetworkEvent::PeerConnected(p) if p == b_id).then_some(())).await.is_some());
        assert!(wait_for_event(&mut b_rx, Duration::from_secs(10), |e| matches!(e, NetworkEvent::PeerConnected(p) if p == a_id).then_some(())).await.is_some());
        (a, a_rx, b, b_rx)
    }

    /// A asks B for block 1; B serves `block` through the node's own batch fill. What A hears.
    async fn sync_one_block(limits: network::WireLimits, seeds: (u8, u8), block: CommittedBlock) -> Result<Vec<CommittedBlock>, String> {
        let (a, mut a_rx, b, mut b_rx) = two_swarms(limits, seeds).await;
        let req_id = a
            .send_sync_request(b.local_peer_id, SyncRequest::Blocks { from_height: 1, max: 1 })
            .await
            .expect("request id");
        let a_id = a.local_peer_id;
        let channel = wait_for_event(&mut b_rx, Duration::from_secs(10), |e| match e {
            NetworkEvent::SyncRequest { peer, channel, .. } if peer == a_id => Some(channel),
            _ => None,
        })
        .await
        .expect("B got the sync request");
        let batch = fill_sync_batch(vec![block], serve_sync_budget(&limits));
        b.send_sync_response(channel, SyncResponse::Blocks(batch)).await;
        let b_id = b.local_peer_id;
        let out = wait_for_event(&mut a_rx, limits.sync_request_timeout + Duration::from_secs(10), |e| match e {
            NetworkEvent::SyncResponse { peer, request_id, response: SyncResponse::Blocks(v) } if peer == b_id && request_id == req_id => {
                Some(Ok(v))
            }
            NetworkEvent::SyncFailed { peer, request_id, error } if peer == b_id && request_id == req_id => Some(Err(error)),
            _ => None,
        })
        .await
        .expect("A heard back about its request");
        a.shutdown().await;
        b.shutdown().await;
        out
    }

    /// Two local nodes sync a block larger than 6 MiB — larger, in fact, than the whole default
    /// reader limit (12.25 MiB) — on a chain whose genesis raised `max_block_bytes` to 20 MiB,
    /// because both ends size their sync codec from the ledger. The same block between nodes on
    /// today's constants is refused: the limits are what moved.
    #[tokio::test]
    async fn two_nodes_on_a_20_mib_chain_sync_a_block_over_the_default_reader_limit() {
        let ks = validators(4);
        let block = sized_block(1, &ks, 4, (0..7).map(|_| fat_tx(2 << 20)).collect());
        let on_the_wire = wire_size(std::slice::from_ref(&block));
        assert!(on_the_wire > 6 << 20, "{on_the_wire} B");
        assert!(on_the_wire > network::SYNC_RESPONSE_WIRE_LIMIT, "{on_the_wire} B");
        let want = block.block.hash();

        let mut ledger = crate::storage::fixtures::genesis(1).ledger;
        ledger.set_max_proof_bytes(8 << 20);
        ledger.set_max_block_bytes(20 << 20);
        let got = sync_one_block(network::WireLimits::for_ledger(&ledger), (31, 32), block.clone())
            .await
            .expect("a 20 MiB chain's nodes sync it");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].block.hash(), want);

        let refused = sync_one_block(network::WireLimits::default(), (33, 34), block).await;
        assert!(refused.is_err(), "today's limits cannot carry it");
    }

    #[test]
    fn a_capped_batch_of_chain_8_blocks_fits_on_the_wire() {
        let ks = validators(18);
        let blocks: Vec<CommittedBlock> = (1..=SYNC_BATCH as u64).map(|h| sized_block(h, &ks, 18, vec![])).collect();
        let batch = fill_sync_batch(blocks, serve_sync_budget(&network::WireLimits::default()));
        assert!(batch.len() < SYNC_BATCH as usize, "the budget should have cut the batch short");
        assert!(!batch.is_empty());
        let on_the_wire = wire_size(&batch);
        assert!(
            on_the_wire <= network::SYNC_RESPONSE_WIRE_LIMIT,
            "a capped batch must be readable: {on_the_wire} B over {} B",
            network::SYNC_RESPONSE_WIRE_LIMIT
        );
        // Contiguous from the first block, so the client can apply it.
        for (i, cb) in batch.iter().enumerate() {
            assert_eq!(cb.block.height(), 1 + i as u64);
        }
    }

    /// The worst block the consensus rules admit: `MAX_BLOCK_BYTES` of transactions — two proofs at
    /// `MAX_PROOF_BYTES` — under 18-validator QCs. It has to be servable on its own, because a node
    /// stuck behind it has no other way past it, and readable, or the reader limit is the new wall.
    #[test]
    fn the_largest_admissible_block_is_servable_and_readable_alone() {
        let ks = validators(18);
        let txs = vec![fat_tx(gas::MAX_PROOF_BYTES), fat_tx(gas::MAX_PROOF_BYTES)];
        let tx_bytes: usize = txs.iter().map(|t| bincode::serialize(t).unwrap().len()).sum();
        assert!(tx_bytes >= gas::MAX_BLOCK_BYTES / 2, "the fixture should be a fat block: {tx_bytes} B");
        let block = sized_block(1, &ks, 18, txs);

        let batch = fill_sync_batch(vec![block], serve_sync_budget(&network::WireLimits::default()));
        assert_eq!(batch.len(), 1, "a fat block must never be dropped from an empty batch");
        let on_the_wire = wire_size(&batch);
        assert!(
            on_the_wire <= network::SYNC_RESPONSE_WIRE_LIMIT,
            "the largest admissible block must be readable: {on_the_wire} B over {} B",
            network::SYNC_RESPONSE_WIRE_LIMIT
        );
    }

    /// A block over the budget ends the batch rather than joining it — but only once something is
    /// in the batch already.
    #[test]
    fn a_block_over_the_budget_ends_the_batch_it_cannot_join() {
        let ks = validators(4);
        let small = sized_block(1, &ks, 4, vec![]);
        let fat = sized_block(2, &ks, 4, vec![fat_tx(gas::MAX_PROOF_BYTES)]);
        let tiny_budget = committed_block_wire_size(&small) + 1;
        let batch = fill_sync_batch(vec![small, fat], tiny_budget);
        assert_eq!(batch.len(), 1, "the fat block should not have been admitted over the budget");
        assert_eq!(batch[0].block.height(), 1);
    }

    /// A batch is charged for the whole `CommittedBlock`, not just its block: the certifying QC is
    /// most of an empty block on a large validator set, and missing it is what let batches overrun.
    #[test]
    fn the_wire_size_of_a_block_counts_its_certifying_qc() {
        let ks = validators(18);
        let cb = sized_block(1, &ks, 18, vec![]);
        let counted = committed_block_wire_size(&cb);
        let block_only = cb.block.encode().len() as u64;
        assert!(
            counted > block_only + (60 << 10),
            "an 18-vote QC is ~68 KB and must be charged for: counted {counted} B against {block_only} B of block"
        );
    }

    #[test]
    fn the_client_batch_halves_toward_one_and_never_below() {
        let mut batch = SYNC_BATCH;
        let mut seen = vec![batch];
        for _ in 0..10 {
            batch = (batch / 2).max(SYNC_BATCH_MIN);
            seen.push(batch);
        }
        assert_eq!(&seen[..4], &[100, 50, 25, 12]);
        assert_eq!(*seen.last().unwrap(), SYNC_BATCH_MIN);
        assert!(seen.iter().all(|b| *b >= 1));
    }

    /// After a success the batch *doubles* rather than snapping back to full.
    ///
    /// Snapping back oscillated against a peer still on the old build, whose block-only budget puts
    /// a 13.57 MiB response on the wire for a 100-block request: full, rejected, halved, succeeds,
    /// full again — paying a rejected multi-megabyte download every other round trip for as long as
    /// we sync from it. Doubling settles at the largest size that peer can deliver.
    #[test]
    fn the_client_batch_grows_back_geometrically_and_stops_at_full() {
        let grow = |b: u32| (b * 2).min(SYNC_BATCH);
        assert_eq!(grow(SYNC_BATCH_MIN), 2);
        assert_eq!(grow(25), 50);
        // Never past the ceiling, from either side of it.
        assert_eq!(grow(50), SYNC_BATCH);
        assert_eq!(grow(SYNC_BATCH), SYNC_BATCH);

        // A peer that can serve 25 but not 50: halving after each failure and doubling after each
        // success settles on 25 rather than retrying 100 forever.
        let mut batch = SYNC_BATCH;
        let deliverable = 25;
        let mut asked = Vec::new();
        for _ in 0..8 {
            asked.push(batch);
            batch = if batch > deliverable { (batch / 2).max(SYNC_BATCH_MIN) } else { grow(batch) };
        }
        // It reaches the deliverable size and then alternates 25/50 — never back to 100.
        assert_eq!(&asked[..3], &[100, 50, 25]);
        assert!(asked[3..].iter().all(|b| *b <= 50), "must not snap back to a full batch: {asked:?}");
        assert!(asked[3..].contains(&deliverable));
    }

    /// A late but usable batch is applied, counted as late rather than as a failure, and — the fix —
    /// leaves the in-flight slot alone.
    ///
    /// When the give-up fires the node sends a replacement and records it. If the abandoned
    /// request's answer then arrives and is applied, clearing the slot would forget that live
    /// replacement: the follow-up would put a third request on the wire and the replacement's
    /// answer, up to a full batch, would arrive orphaned.
    #[test]
    fn a_late_acceptance_applies_the_batch_and_leaves_the_live_replacement_recorded() {
        let d = batch_decision(Some(301), 300, false);
        assert!(d.apply, "the blocks continue our chain, whoever asked for them");
        assert!(d.late, "counted as late, not as a failure");
        assert!(!d.clear_inflight, "the replacement request is still on the wire");
    }

    /// SYNC-2 (network scan 2026-09-26, medium): a peer that claims a huge height and answers our
    /// live batch request empty (or starting elsewhere) was re-picked on every tick by
    /// `pick_sync_peer`'s `max_by_key` on the claimed height, so the node never asked anyone
    /// else. Such an answer is now a miss: the peer is backed off — five seconds, doubling to a
    /// two-minute cap — and the next candidate is asked meanwhile; a batch that applies clears it.
    #[test]
    fn a_peer_that_answers_our_batch_empty_is_backed_off_and_another_is_asked() {
        let pid = |seed: u8| PeerId::from(libp2p::identity::Keypair::ed25519_from_bytes([seed; 32]).unwrap().public());
        let at = |h: u64| Peer { status: Some(Status { height: h, head_hash: Hash::ZERO, view: h, floor: 0 }), connected: true, ..Default::default() };
        let (liar, honest) = (pid(1), pid(2));
        let mut peers: HashMap<PeerId, Peer> = [(liar, at(1_000_000)), (honest, at(500))].into_iter().collect();
        let t0 = Instant::now();
        assert_eq!(pick_sync_peer(&peers, 43, 1_000_000, &[], t0), Some(liar), "the highest claim is asked first");
        // The live request's own answer, empty or mis-started, is a miss; a stale one is not.
        for first in [None, Some(40u64), Some(45)] {
            assert!(batch_decision(first, 43, true).miss, "{first:?}");
            assert!(!batch_decision(first, 43, false).miss, "a stale answer is no one's miss: {first:?}");
        }
        assert!(!batch_decision(Some(44), 43, true).miss);
        back_off_sync_peer(peers.get_mut(&liar).unwrap(), t0);
        assert_eq!(pick_sync_peer(&peers, 43, 1_000_000, &[], t0), Some(honest), "the next candidate is asked");
        assert_eq!(pick_sync_peer(&peers, 43, 1_000_000, &[], t0 + SYNC_BACKOFF_BASE - Duration::from_millis(1)), Some(honest));
        // Back once the back-off expires — a candidate again, though no longer ahead of a peer
        // with no miss (CN-1: the record ranks before the claim), so shown with that peer skipped.
        assert_eq!(pick_sync_peer(&peers, 43, 1_000_000, &[honest], t0 + SYNC_BACKOFF_BASE - Duration::from_millis(1)), None);
        assert_eq!(pick_sync_peer(&peers, 43, 1_000_000, &[honest], t0 + SYNC_BACKOFF_BASE), Some(liar), "back once the back-off expires");
        assert_eq!(pick_sync_peer(&peers, 43, 1_000_000, &[], t0 + SYNC_BACKOFF_BASE), Some(honest), "but outranked by a peer with no miss");
        // A second miss in a row doubles it.
        let t1 = t0 + SYNC_BACKOFF_BASE;
        back_off_sync_peer(peers.get_mut(&liar).unwrap(), t1);
        assert_eq!(pick_sync_peer(&peers, 43, 1_000_000, &[honest], t1 + SYNC_BACKOFF_BASE), None);
        assert_eq!(pick_sync_peer(&peers, 43, 1_000_000, &[honest], t1 + 2 * SYNC_BACKOFF_BASE), Some(liar));
        // The fallback branch (no fresh candidate) honours it too: alone and backed off, no pick.
        let mut alone: HashMap<PeerId, Peer> = [(liar, at(1_000_000))].into_iter().collect();
        back_off_sync_peer(alone.get_mut(&liar).unwrap(), t0);
        assert_eq!(pick_sync_peer(&alone, 43, 1_000_000, &[], t0), None);
        // Capped.
        let p = peers.get_mut(&liar).unwrap();
        for _ in 0..20 {
            back_off_sync_peer(p, t0);
        }
        assert_eq!(p.sync_backoff, SYNC_BACKOFF_MAX);
        // A batch that applied clears it: asked again at once, and the next miss starts over.
        clear_sync_backoff(p);
        assert_eq!(pick_sync_peer(&peers, 43, 1_000_000, &[], t0), Some(liar));
        back_off_sync_peer(peers.get_mut(&liar).unwrap(), t0);
        assert_eq!(peers[&liar].sync_backoff, SYNC_BACKOFF_BASE);
    }

    /// CN-1 (2026-09-27, high): two peers that each claim a height near `u64::MAX` and never answer
    /// held a lagging node's batch sync for ever. A failed or timed-out batch request halved the
    /// batch and re-picked with only that one peer skipped, so the two alternated — each holding
    /// the request for the wire's whole timeout — and the honest peer slightly ahead was asked
    /// zero times. A failure now backs the peer off as SYNC-2's empty answer does, and the picker
    /// ranks the fewest consecutive misses before the claimed height: the back-off alone expires
    /// (5 s) well inside the 30 s a silent peer holds each request, so it cannot be the whole fix.
    #[test]
    fn two_silent_sybils_claiming_the_top_height_cannot_starve_the_honest_peer() {
        let pid = |seed: u8| PeerId::from(libp2p::identity::Keypair::ed25519_from_bytes([seed; 32]).unwrap().public());
        let at = |h: u64| Peer { status: Some(Status { height: h, head_hash: Hash::ZERO, view: h, floor: 0 }), connected: true, ..Default::default() };
        let (s1, s2, honest) = (pid(1), pid(2), pid(3));
        let top = u64::MAX - 1;
        let mut peers: HashMap<PeerId, Peer> = [(s1, at(top)), (s2, at(top)), (honest, at(50))].into_iter().collect();
        let my = 43;
        let mut now = Instant::now();
        // The node's own loop, reduced to its decisions: pick; a sybil holds the request for the
        // wire's whole timeout and it fails (`SyncFailed`, or `sync_from`'s abandon on the tick);
        // the failure handling runs and the next candidate is picked with that peer skipped.
        let mut skip: Option<PeerId> = None;
        let mut asked = Vec::new();
        for _ in 0..8 {
            let Some(p) = pick_sync_peer(&peers, my, top, skip.as_slice(), now) else {
                now += Duration::from_secs(2); // the sync tick
                skip = None;
                continue;
            };
            asked.push(p);
            if p == honest {
                break;
            }
            now += network::SYNC_REQUEST_TIMEOUT;
            on_sync_batch_failed(&mut peers, p, now);
            skip = Some(p);
        }
        assert_eq!(asked.last(), Some(&honest), "the honest peer must be asked; asked: {asked:?}");
        assert!(asked.len() <= 3, "each sybil costs at most one request; asked: {asked:?}");
        // The honest batch applies. Its next request goes to it again — even once the sybils'
        // back-offs have expired, their unbroken misses rank them below it.
        clear_sync_backoff(peers.get_mut(&honest).unwrap());
        let later = now + SYNC_BACKOFF_MAX;
        assert_eq!(pick_sync_peer(&peers, my, top, &[], later), Some(honest));
        // Liveness: with the honest peer gone, an expired back-off is a candidate again (on the
        // fresh branch and the fallback alike), never a stall ...
        peers.remove(&honest);
        assert!(pick_sync_peer(&peers, my, top, &[], later).is_some());
        // ... and while every ahead peer is still backed off there is no pick until one expires.
        for p in [s1, s2] {
            on_sync_batch_failed(&mut peers, p, later);
        }
        assert_eq!(pick_sync_peer(&peers, my, top, &[], later), None);
        assert!(pick_sync_peer(&peers, my, top, &[], later + SYNC_BACKOFF_MAX).is_some());
    }

    /// Answering the request the slot holds frees it, and is not late.
    #[test]
    fn the_current_requests_answer_frees_the_slot() {
        let d = batch_decision(Some(301), 300, true);
        assert!(d.apply);
        assert!(!d.late);
        assert!(d.clear_inflight);
    }

    /// An unusable response frees the slot only when it is the one the slot holds — otherwise it is
    /// a stale answer to a request we already gave up on, and the live one must survive it.
    #[test]
    fn an_unusable_batch_never_takes_the_live_request_with_it() {
        for first in [None, Some(300u64), Some(302), Some(250)] {
            let stale = batch_decision(first, 300, false);
            assert!(!stale.apply, "{first:?}");
            assert!(!stale.late, "an unapplied batch is not a late batch: {first:?}");
            assert!(!stale.clear_inflight, "a stale answer must not free the live slot: {first:?}");

            let current = batch_decision(first, 300, true);
            assert!(!current.apply, "{first:?}");
            assert!(current.clear_inflight, "the slot's own answer frees it even when unusable: {first:?}");
        }
    }

    // ------------------------------------------------- the response-acceptance rule
    //
    // A batch is judged by what it holds, not by which request asked for it. The node used to drop
    // any response whose id was not the current one, so a batch that arrived after its own 10 s
    // give-up had re-requested the same range was thrown away — and on a 1-vCPU peer serving 100
    // blocks, most of them did.

    /// Whether a batch would be applied, over the shipped decision.
    fn accepts(first_height: Option<u64>, my_height: u64) -> bool {
        batch_decision(first_height, my_height, true).apply
    }

    #[test]
    fn a_batch_starting_at_our_next_height_is_accepted_however_late() {
        assert!(accepts(Some(301), 300));
    }

    #[test]
    fn a_batch_that_is_behind_or_overlaps_what_we_already_have_is_ignored() {
        // Applied from another response while this one was in flight.
        assert!(!accepts(Some(301), 400));
        // Starts at a height we already hold, so it would not be contiguous.
        assert!(!accepts(Some(300), 300));
    }

    #[test]
    fn a_batch_that_skips_a_height_is_ignored() {
        assert!(!accepts(Some(302), 300));
    }

    #[test]
    fn an_empty_batch_is_not_progress() {
        assert!(!accepts(None, 300));
    }

    /// The invariant the stall turned on: a give-up shorter than the wire's timeout abandons live
    /// requests and then discards their answers.
    #[test]
    fn the_client_give_up_is_not_shorter_than_the_wire_timeout() {
        assert!(SYNC_GIVE_UP >= network::SYNC_REQUEST_TIMEOUT);
        // The running node gives up on its chain's own wire timeout, the one `network::start`
        // hands to request-response — the same value, so neither side is shorter.
        for block_bytes in [randprotocol_core::gas::MAX_BLOCK_BYTES, 20 << 20] {
            let wire = network::WireLimits::for_block_bytes(block_bytes);
            assert!(wire.sync_request_timeout >= SYNC_GIVE_UP);
        }
    }

    // ------------------------------------- gossip validation: one acceptance per delivery
    //
    // With `validate_messages()` on, gossipsub holds every delivered message until this node
    // reports on it, and an unreported message is one this node silently stops forwarding for
    // everyone. So the decision path has to name exactly one acceptance on every path, including
    // the ones that never reach a proof.

    /// A distinct shielded transfer per `tag`. Nothing here verifies a proof, so the bytes only
    /// have to differ.
    fn transfer(tag: u8) -> Transaction {
        let n = tag as u32;
        let bundle = randprotocol_core::notes::Bundle {
            anchor: [n; 8],
            nullifiers: crate::storage::fixtures::pad4([[n + 10; 8], [n + 20; 8]]),
            commitments: crate::storage::fixtures::pad4([[n + 30; 8], [n + 40; 8]]),
            fee: 1,
            burn_a: 0,
            burn_r: 0,
            burn_asset: 0,
            time: 1,
            envelopes: [crate::storage::fixtures::env(tag), crate::storage::fixtures::env(tag.wrapping_add(1)), crate::storage::fixtures::env(tag), crate::storage::fixtures::env(tag.wrapping_add(1))],
            proof: vec![tag; 32],
            auth_commit: [0; 8],
            auth_proof: Vec::new(),
        };
        randprotocol_core::confidential::StubExecutor::bound(Transaction::shielded(7, bundle, randprotocol_core::Action::None))
    }

    #[test]
    fn every_gossip_outcome_names_exactly_one_acceptance() {
        use crate::admission::{Acceptance, GossipOutcome, PeerLimiter, RefusedCache, TokenBucket, VerifyLimits};
        let mut refused = RefusedCache::new(4);
        let limiter = PeerLimiter::new(1, 1.0);
        // One forwarding peer's bucket, as it is held on `node::Peer::tx_bucket`.
        let mut bucket = TokenBucket::default();
        let t = Instant::now();
        let tx = transfer(1);
        refused.insert(tx.hash(), randprotocol_core::TxError::BadDigest);

        // A consensus or status message is accepted at once — this node does not validate them at
        // the application level, exactly as before validate_messages() was turned on.
        assert_eq!(GossipOutcome::for_consensus(), GossipOutcome::Report(Acceptance::Accept));
        // A transaction already refused here is rejected without any verification — from within
        // its forwarder's allowance, which the hash that finds it in the cache is paid from
        // (audit v6, GOSSIP-1).
        assert_eq!(
            GossipOutcome::for_transaction(&tx, Some(&mut TokenBucket::default()), &mut refused, &limiter, 0, VerifyLimits::for_cores(1).queue, t),
            GossipOutcome::Report(Acceptance::Reject)
        );
        // A fresh one is queued (and the caller must report when the verdict lands).
        let fresh = transfer(2);
        assert_eq!(
            GossipOutcome::for_transaction(&fresh, Some(&mut bucket), &mut refused, &limiter, 0, VerifyLimits::for_cores(1).queue, t),
            GossipOutcome::Verify
        );
        // The same *forwarder's* next one is over the rate limit: ignored, not rejected — an honest
        // peer in a burst must not be penalised. Its own outcome, reported as `Ignore`.
        assert_eq!(
            GossipOutcome::for_transaction(&fresh, Some(&mut bucket), &mut refused, &limiter, 0, VerifyLimits::for_cores(1).queue, t),
            GossipOutcome::Limited
        );
        // A different forwarder has its own bucket, because it has its own `node::Peer`.
        let mut other = TokenBucket::default();
        assert_eq!(
            GossipOutcome::for_transaction(&fresh, Some(&mut other), &mut refused, &limiter, 0, VerifyLimits::for_cores(1).queue, t),
            GossipOutcome::Verify
        );
        // And a full queue sheds the same way (no bucket: this is the RPC path).
        assert_eq!(
            GossipOutcome::for_transaction(&fresh, None, &mut refused, &limiter, VerifyLimits::for_cores(1).queue, VerifyLimits::for_cores(1).queue, t),
            GossipOutcome::Report(Acceptance::Ignore)
        );
        // The refused cache is consulted before the queue depth, so a full queue does not mask a
        // refusal — but after the bucket (GOSSIP-1): a forwarder over its allowance is ignored
        // before its transaction is hashed, known-bad or not.
        assert_eq!(
            GossipOutcome::for_transaction(&tx, Some(&mut TokenBucket::default()), &mut refused, &limiter, VerifyLimits::for_cores(1).queue, VerifyLimits::for_cores(1).queue, t),
            GossipOutcome::Report(Acceptance::Reject)
        );
        assert_eq!(
            GossipOutcome::for_transaction(&tx, Some(&mut bucket), &mut refused, &limiter, 0, VerifyLimits::for_cores(1).queue, t),
            GossipOutcome::Limited
        );
    }

    /// Audit v6, GOSSIP-1: the transaction id hashes the whole transaction, proofs included, and
    /// it was computed for the refused-cache lookup before the forwarder's bucket was consulted —
    /// so a forwarder over its allowance still cost a hash of every frame. Counted through the
    /// hashing seam: an empty bucket, no hash; within the allowance, one.
    #[test]
    fn a_gossiped_transaction_is_hashed_only_within_its_forwarders_allowance() {
        use crate::admission::{GossipOutcome, PeerLimiter, RefusedCache, TokenBucket};
        let (mut refused, limiter, t) = (RefusedCache::new(4), PeerLimiter::new(1, 0.0), Instant::now());
        let tx = transfer(3);
        let hashes = std::cell::Cell::new(0u32);
        let counted = || {
            hashes.set(hashes.get() + 1);
            tx.hash()
        };
        let mut spent = TokenBucket::default();
        assert!(limiter.allow(&mut spent, t));
        assert_eq!(
            GossipOutcome::for_transaction_hashed(&tx, counted, Some(&mut spent), &mut refused, &limiter, 0, VerifyLimits::for_cores(1).queue, t),
            GossipOutcome::Limited
        );
        assert_eq!(hashes.get(), 0, "a forwarder over its allowance cost no hash");
        let counted = || {
            hashes.set(hashes.get() + 1);
            tx.hash()
        };
        assert_eq!(
            GossipOutcome::for_transaction_hashed(&tx, counted, Some(&mut TokenBucket::default()), &mut refused, &limiter, 0, VerifyLimits::for_cores(1).queue, t),
            GossipOutcome::Verify
        );
        assert_eq!(hashes.get(), 1, "within it, the transaction is hashed once");
    }

    /// Task 5b review, fix round 1: a marker-form copy must not poison the refused cache. The
    /// copy — the honest transaction with `bundle.proof` replaced by the sealed form's marker —
    /// hashes to the honest transaction's id by design (M1). If its refusal were cached, the node
    /// would then refuse the honest transaction from the cache without verifying it: any gossip
    /// peer that saw a transaction first could censor it network-wide. The copy first, then the
    /// honest one: the honest one is verified and admitted.
    #[test]
    fn a_marker_form_copy_does_not_poison_the_refused_cache_for_the_raw_transaction() {
        use crate::admission::{acceptance_for, Acceptance, GossipOutcome, PeerLimiter, RefusedCache};
        let (_d, storage, gs) = crate::storage::fixtures::genesis_with_two_notes();
        let raw = bundle_tx(&gs.ledger, [[1; 8], [2; 8]], [[3; 8], [4; 8]], bundle_fee());
        let mut marker = raw.clone();
        let b = marker.bundle.as_mut().unwrap();
        let mut m = randprotocol_core::notes::PRUNED_PROOF_MARKER.to_vec();
        m.extend_from_slice(Hash::digest(&b.proof).as_bytes());
        b.proof = m;
        assert_eq!(marker.hash(), raw.hash(), "the marker form carries the raw id");
        let profile = randprotocol_core::types::FriProfile::Test;
        let mut refused = RefusedCache::new(8);
        let limiter = PeerLimiter::new(16, 4.0);
        let now = std::time::Instant::now();
        // The copy arrives first and is verified — and refused, but not as a statement about the id.
        assert_eq!(GossipOutcome::for_transaction(&marker, None, &mut refused, &limiter, 0, VerifyLimits::for_cores(1).queue, now), GossipOutcome::Verify);
        let verdict = validate_for_pool(&marker, &gs.ledger, &storage, profile, &StubExecutor);
        assert!(verdict.is_err(), "the marker form is not admissible outside sync");
        assert_ne!(acceptance_for(&verdict, marker.hash(), &mut refused), Acceptance::Reject);
        assert!(refused.is_empty(), "nothing cached under the shared id: {:?}", refused.get(&raw.hash()));
        // The honest transaction is then verified, not answered from the cache, and admitted.
        assert_eq!(GossipOutcome::for_transaction(&raw, None, &mut refused, &limiter, 0, VerifyLimits::for_cores(1).queue, now), GossipOutcome::Verify);
        assert_eq!(validate_for_pool(&raw, &gs.ledger, &storage, profile, &StubExecutor), Ok(()));
    }

    /// A verdict decides the acceptance, and only a permanent one reaches the cache.
    #[test]
    fn a_verdict_reports_and_caches_by_permanence() {
        use crate::admission::{acceptance_for, Acceptance, RefusedCache};
        use randprotocol_core::TxError;
        let mut refused = RefusedCache::new(8);
        assert_eq!(acceptance_for(&Ok(()), Hash::ZERO, &mut refused), Acceptance::Accept);
        assert_eq!(refused.len(), 0);
        assert_eq!(
            acceptance_for(&Err(TxError::BadDigest), Hash::digest(b"a"), &mut refused),
            Acceptance::Reject
        );
        assert_eq!(refused.len(), 1, "a bad digest is worth remembering");
        assert_eq!(
            acceptance_for(&Err(TxError::UnknownAnchor { window: 256 }), Hash::digest(b"b"), &mut refused),
            Acceptance::Ignore
        );
        assert_eq!(refused.len(), 1, "a stale anchor is not this transaction's fault");
    }

    /// The pre-screen's refusals map the same way, one level up: the pool's own answers are about
    /// this node, and only a `TxError` about the bytes is cached and rejected.
    #[test]
    fn a_pre_screen_refusal_reports_by_whose_fault_it_is() {
        use crate::admission::{acceptance_for_pool, Acceptance, RefusedCache};
        use crate::mempool::MempoolError;
        use randprotocol_core::TxError;
        let mut refused = RefusedCache::new(8);
        let h = Hash::digest(b"x");
        // A transaction we already hold, one that collides with a pending one, and a full pool are
        // all statements about this node's pool — another node's may have room for it.
        for e in [
            MempoolError::Duplicate,
            MempoolError::Conflict([1; 8]),
            MempoolError::AttestationConflict(h),
            MempoolError::Full,
        ] {
            assert_eq!(acceptance_for_pool(&e, h, &mut refused), Acceptance::Ignore, "{e}");
        }
        assert_eq!(refused.len(), 0, "nothing about the pool is worth caching");
        // The pre-screen's own byte-level refusal: an attestation over the cap.
        assert_eq!(
            acceptance_for_pool(&MempoolError::Invalid(TxError::AttestationTooLarge), h, &mut refused),
            Acceptance::Reject
        );
        assert_eq!(refused.len(), 1);
        // And its state-level one, which is not.
        assert_eq!(
            acceptance_for_pool(&MempoolError::Invalid(TxError::Spent([2; 8])), Hash::digest(b"y"), &mut refused),
            Acceptance::Ignore
        );
        assert_eq!(refused.len(), 1);
    }

    /// What an RPC submitter hears for a decision taken before any verification. The messages are
    /// the ones `Mempool::insert` already produced, because `docs/rpc.md` quotes them.
    #[test]
    fn an_rpc_submission_refused_before_verification_keeps_the_pools_own_errors() {
        use crate::admission::{rpc_refusal, Acceptance, RefusedCache};
        use crate::mempool::MempoolError;
        use randprotocol_core::TxError;
        let mut refused = RefusedCache::new(8);
        let h = Hash::digest(b"z");
        refused.insert(h, TxError::BadDigest);
        // A `Reject` can only be the refused cache — the RPC path passes no bucket and a full
        // queue is an `Ignore` — so the caller hears the verdict the ledger gave it the first time.
        assert_eq!(rpc_refusal(Acceptance::Reject, &h, &refused), MempoolError::Invalid(TxError::BadDigest));
        // A full verify queue is a "not now", which is what `Full` already says to a client.
        assert_eq!(rpc_refusal(Acceptance::Ignore, &h, &refused), MempoolError::Full);
    }

    // ---- Off-loop proposal apply (spec 2026-10-11 off-loop apply §4; §5 tests 5–11) ----

    /// The stub executor, running `hook` before each `verify_bundle` and counting those calls:
    /// what the off-loop tests hold an apply on (a gate) or break it with (a panic).
    struct Hooked {
        hook: Box<dyn Fn() + Send + Sync>,
        bundles: AtomicUsize,
    }

    impl Hooked {
        fn new(hook: impl Fn() + Send + Sync + 'static) -> Arc<Self> {
            Arc::new(Hooked { hook: Box::new(hook), bundles: AtomicUsize::new(0) })
        }
        fn bundles(&self) -> usize {
            self.bundles.load(SeqCst)
        }
    }

    impl ConfidentialExecutor for Hooked {
        fn auth_header(&self, proof: &[u8]) -> Result<(randprotocol_core::confidential::AuthShape, randprotocol_core::notes::Word8, Option<u64>), randprotocol_core::confidential::ConfidentialError> {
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
        fn max_callable_program_words(&self, n: usize) -> Option<usize> {
            StubExecutor.max_callable_program_words(n)
        }
        fn verify_call(&self, p: &ProgramRecord, proof: &[u8]) -> Result<CallOutcome, ConfidentialError> {
            StubExecutor.verify_call(p, proof)
        }
        fn decode_call(&self, p: &ProgramRecord, proof: &[u8]) -> Result<CallOutcome, ConfidentialError> {
            StubExecutor.decode_call(p, proof)
        }
        fn verify_call_hardened(&self, p: &ProgramRecord, proof: &[u8], s: &[u32]) -> Result<CallOutcome, ConfidentialError> {
            StubExecutor.verify_call_hardened(p, proof, s)
        }
        fn decode_call_hardened(&self, p: &ProgramRecord, proof: &[u8], s: &[u32]) -> Result<CallOutcome, ConfidentialError> {
            StubExecutor.decode_call_hardened(p, proof, s)
        }
        fn verify_invoke(&self, p: &ProgramRecord, proof: &[u8], s: &[u32]) -> Result<CallOutcome, ConfidentialError> {
            StubExecutor.verify_invoke(p, proof, s)
        }
        fn decode_invoke(&self, p: &ProgramRecord, proof: &[u8], s: &[u32]) -> Result<CallOutcome, ConfidentialError> {
            StubExecutor.decode_invoke(p, proof, s)
        }
        fn verify_perp(&self, hc: &Word8, max_tier: u8, s: &[u32], proof: &[u8]) -> Result<CallOutcome, ConfidentialError> {
            StubExecutor.verify_perp(hc, max_tier, s, proof)
        }
        fn decode_perp(&self, hc: &Word8, max_tier: u8, s: &[u32], proof: &[u8]) -> Result<CallOutcome, ConfidentialError> {
            StubExecutor.decode_perp(hc, max_tier, s, proof)
        }
        fn public_digest(&self, words: &[u32]) -> Word8 {
            StubExecutor.public_digest(words)
        }
        fn node_hash(&self, l: &Word8, r: &Word8) -> Word8 {
            StubExecutor.node_hash(l, r)
        }
        fn hash_domain(&self, d: u32, m: &[u32]) -> Word8 {
            StubExecutor.hash_domain(d, m)
        }
        fn note_commitment(&self, pk: &Word8, from: &Word8, amount: u64, asset: u32, time: u32, r: &Word8) -> Word8 {
            StubExecutor.note_commitment(pk, from, amount, asset, time, r)
        }
        fn bundle_digest(&self, i: &BundleDigestInput) -> Word8 {
            StubExecutor.bundle_digest(i)
        }
        fn bundle_digest_v3(&self, i: &BundleDigestInput) -> Word8 {
            StubExecutor.bundle_digest_v3(i)
        }
        fn bundle_proof_digest(&self, hc: &Word8, proof: &[u8]) -> Result<Word8, ConfidentialError> {
            StubExecutor.bundle_proof_digest(hc, proof)
        }
        fn auth_proof_digest(&self, proof: &[u8]) -> Result<Word8, ConfidentialError> {
            StubExecutor.auth_proof_digest(proof)
        }
        fn verify_auth(&self, hc: &Word8, proof: &[u8], b: &[u32; TX_BINDING_WORDS]) -> Result<Word8, ConfidentialError> {
            StubExecutor.verify_auth(hc, proof, b)
        }
        fn bundle_gas_limit(&self, proof: &[u8]) -> Result<Option<u64>, ConfidentialError> {
            StubExecutor.bundle_gas_limit(proof)
        }
        fn auth_gas_limit(&self, proof: &[u8]) -> Result<Option<u64>, ConfidentialError> {
            StubExecutor.auth_gas_limit(proof)
        }
        fn verify_bundle(&self, hc: &Word8, proof: &[u8], b: &[u32; TX_BINDING_WORDS]) -> Result<(), ConfidentialError> {
            self.bundles.fetch_add(1, SeqCst);
            (self.hook)();
            StubExecutor.verify_bundle(hc, proof, b)
        }
        fn non_canonical_proof(&self, proof: &[u8]) -> Option<String> {
            StubExecutor.non_canonical_proof(proof)
        }
        fn aggregate_program_digest(&self, s: &DeclaredShape) -> Result<[u64; 4], ConfidentialError> {
            StubExecutor.aggregate_program_digest(s)
        }
        fn check_aggregate_header(&self, proof: &[u8]) -> Result<(), ConfidentialError> {
            StubExecutor.check_aggregate_header(proof)
        }
        fn verify_aggregate(&self, s: &DeclaredShape, c: &[CoveredBundle], proof: &[u8], b: &[u32; 8]) -> Result<Vec<[u32; 8]>, ConfidentialError> {
            StubExecutor.verify_aggregate(s, c, proof, b)
        }
        fn aggregate_proof_tier(&self, proof: &[u8]) -> Result<u8, ConfidentialError> {
            StubExecutor.aggregate_proof_tier(proof)
        }
        fn tree_digests(&self, t: &TreeConfig) -> Result<TreeDigests, ConfidentialError> {
            StubExecutor.tree_digests(t)
        }
        fn verify_tree(&self, t: &TreeConfig, c: &[CoveredBundle], proof: &[u8], b: &[u32; 8], depth: u32) -> Result<Vec<[u32; 8]>, ConfidentialError> {
            StubExecutor.verify_tree(t, c, proof, b, depth)
        }
    }

    /// `block`'s post-state over `ledger`, its parent's: what the replica will hold for it, and
    /// what a child proposal is built on.
    fn post_state(ledger: &Ledger, block: &Block) -> Ledger {
        let mut after = ledger.clone();
        after.apply_block_for_sync(block, &BTreeMap::new(), &[], &StubExecutor).expect("the block applies");
        after
    }

    /// The next [`Applied`] — the loop's arm, played by hand — and the block it carries.
    async fn complete(node: &mut Node, applied: &mut mpsc::Receiver<Applied>) -> Hash {
        let a = tokio::time::timeout(Duration::from_secs(10), applied.recv()).await.expect("an apply comes back").expect("the node holds a sender");
        let hash = a.block.hash();
        node.on_applied(a).await.unwrap();
        hash
    }

    /// Spec §5 test 5: a proposal goes off the loop — not held right after `on_consensus`, no
    /// vote yet — and once its apply comes back the replica holds exactly the entry the inline
    /// path inserts and has voted as the inline path votes.
    #[tokio::test]
    async fn an_incoming_proposal_is_applied_off_the_loop_and_voted_as_inline() {
        let (_d1, storage, gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (mut inline, mut inline_seen) = bare_node(storage, gs, hs);
        let (_d2, storage, gs, hs) = replica_past_a_boundary();
        assert_eq!(storage.head_block().unwrap().hash(), head.hash(), "the two fixtures are one chain");
        let (mut node, mut seen, mut applied) = offloop_node(storage, gs, hs);
        let ledger = node.hs.tip_ledger().clone();
        let block = block_on(&head, &ledger, &key(1), node.hs.view(), vec![next_tx(&ledger, 1)]);
        let hash = block.hash();

        inline.on_consensus(ConsensusMessage::Proposal(block.clone())).await.unwrap();
        assert!(inline.hs.has_block(&hash));
        assert!(voted_for(&drain(&mut inline_seen).await, &block));

        node.on_consensus(ConsensusMessage::Proposal(block.clone())).await.unwrap();
        assert!(!node.hs.has_block(&hash), "not applied on the loop");
        assert!(node.in_flight.contains(&hash));
        assert!(!voted_for(&drain(&mut seen).await, &block), "no vote before the apply is back");

        assert_eq!(complete(&mut node, &mut applied).await, hash);
        assert!(node.hs.has_block(&hash) && node.in_flight.is_empty());
        assert!(voted_for(&drain(&mut seen).await, &block), "voted once the apply was in");
        assert!(node.hs.ledger_after(&hash).unwrap() == inline.hs.ledger_after(&hash).unwrap(), "the same entry");
        assert_eq!(node.hs.ledger_after(&hash).unwrap().state_root(), block.header.state_root);
        assert_eq!(node.hs.safety_state(), inline.hs.safety_state());
        assert_eq!((node.hs.view(), node.hs.high_qc()), (inline.hs.view(), inline.hs.high_qc()));
        assert!(applied.try_recv().is_err(), "one apply");
    }

    /// Spec §5 test 6: the loop is not blocked by an apply. The apply waits on a gate in the
    /// executor; meanwhile the node takes the block's own vote, forms the QC (this one-validator
    /// chain's) and does not fetch the block the QC names, which is on its way. Only then is
    /// the gate opened. A loop that ran the apply itself would wait out the gate's timeout
    /// first, which the executor records.
    #[tokio::test]
    async fn the_loop_handles_a_vote_while_a_proposal_applies() {
        let (_d, storage, gs, _ledger) = chain_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (open, gate) = std::sync::mpsc::channel::<()>();
        let gate = std::sync::Mutex::new(gate);
        let timed_out = Arc::new(AtomicBool::new(false));
        let t = timed_out.clone();
        let exec = Hooked::new(move || {
            if gate.lock().unwrap().recv_timeout(Duration::from_secs(5)).is_err() {
                t.store(true, SeqCst);
            }
        });
        // The replica holds the same executor, as `rand-node run`'s does: an apply on the loop
        // would wait at the gate too.
        let hs = resume_consensus(&storage, &gs, Some(key(1)), Duration::from_secs(1), Duration::from_secs(8), exec.clone()).unwrap();
        let (mut node, mut seen, mut applied) = offloop_node(storage, gs, hs);
        node.executor = exec;
        claiming_peer(&mut node, 3);
        let ledger = node.hs.tip_ledger().clone();
        let block = block_on(&head, &ledger, &key(1), node.hs.view(), vec![next_tx(&ledger, 1)]);
        let hash = block.hash();

        node.on_consensus(ConsensusMessage::Proposal(block.clone())).await.unwrap();
        let vote = Vote::sign(&randprotocol_core::consensus::SigningDomain::v0(Hash::ZERO), block.view(), hash, &key(1));
        node.on_consensus(ConsensusMessage::Vote(vote)).await.unwrap();
        assert_eq!(node.hs.high_qc().block_hash, hash, "the vote was handled while the apply waits");
        assert!(!node.hs.has_block(&hash));
        assert!(!timed_out.load(SeqCst), "the apply is still at the gate");
        let acts = node.fetch_block(hash).await;
        node.handle_actions(acts).await.unwrap();
        assert_eq!(sent_by_hash(&mut seen).await, vec![], "the block being applied is not fetched");

        open.send(()).unwrap();
        assert_eq!(complete(&mut node, &mut applied).await, hash);
        assert!(node.hs.has_block(&hash));
        assert!(!timed_out.load(SeqCst), "the gate was opened by the test, after the vote");
    }

    /// Spec §5 test 7: N and N+1 back to back. N+1 waits behind N rather than being orphaned,
    /// and gets its own off-loop apply on N once N is in; nothing is fetched. A child whose
    /// parent's apply is refused is still released, and the replica treats it as today.
    #[tokio::test]
    async fn a_chain_of_proposals_applies_off_the_loop_in_order_and_none_is_orphaned() {
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (mut node, mut seen, mut applied) = offloop_node(storage, gs, hs);
        claiming_peer(&mut node, 3);
        let ledger = node.hs.tip_ledger().clone();
        let v = node.hs.view();
        let n = block_on(&head, &ledger, &key(1), v, vec![next_tx(&ledger, 1)]);
        let after_n = post_state(&ledger, &n);
        let n1 = block_on(&n, &after_n, &key(1), v + 1, vec![next_tx(&after_n, 2)]);

        node.on_consensus(ConsensusMessage::Proposal(n.clone())).await.unwrap();
        node.on_consensus(ConsensusMessage::Proposal(n1.clone())).await.unwrap();
        assert_eq!(node.in_flight, HashSet::from([n.hash()]), "N+1 is not applied on a parent not yet held");
        assert_eq!(node.waiting.get(&n.hash()).map(|w| w.len()), Some(1), "N+1 waits behind N");
        assert!(node.applying(&n1.hash()));

        assert_eq!(complete(&mut node, &mut applied).await, n.hash());
        assert!(node.hs.has_block(&n.hash()));
        assert!(node.waiting.is_empty() && node.in_flight == HashSet::from([n1.hash()]), "N+1 went off the loop on N");
        assert!(!node.hs.has_block(&n1.hash()));
        assert_eq!(complete(&mut node, &mut applied).await, n1.hash(), "N+1's own apply");
        assert!(node.hs.has_block(&n1.hash()) && node.in_flight.is_empty());
        let sent = drain(&mut seen).await;
        assert!(voted_for(&sent, &n) && voted_for(&sent, &n1));
        assert!(!sent.iter().any(|s| matches!(s, Seen::Sync(_, SyncRequest::BlockByHash(_)))), "no parent was fetched");

        // A parent the apply refuses (a state root its transactions do not produce): the child
        // waiting behind it is still released and delivered, and orphaned by the replica as it
        // would be today — the refused parent is then fetched, not lost track of.
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let (mut node, mut seen, mut applied) = offloop_node(storage, gs, hs);
        claiming_peer(&mut node, 3);
        let mut header = n.header.clone();
        header.state_root = Hash::digest(b"not the post-state");
        let bad = Block::sign(&randprotocol_core::consensus::SigningDomain::v0(Hash::ZERO), header, n.transactions.clone(), &key(1));
        let orphan = block_on(&bad, &after_n, &key(1), v + 1, vec![next_tx(&after_n, 2)]);
        node.on_consensus(ConsensusMessage::Proposal(bad.clone())).await.unwrap();
        node.on_consensus(ConsensusMessage::Proposal(orphan.clone())).await.unwrap();
        assert_eq!(node.waiting_hashes.len(), 1);
        assert_eq!(complete(&mut node, &mut applied).await, bad.hash());
        assert!(!node.hs.has_block(&bad.hash()), "refused");
        assert!(node.waiting.is_empty() && node.in_flight.is_empty(), "nothing left waiting or in flight");
        assert!(applied.try_recv().is_err(), "the child was delivered on the loop, not applied");
        assert_eq!(sent_by_hash(&mut seen).await.into_iter().map(|(_, h)| h).collect::<Vec<_>>(), vec![bad.hash()], "the orphan's parent is fetched");
    }

    /// Spec §5 test 8: a copy of a proposal in flight — full or compact — starts no second
    /// apply, and a by-hash fetch of it sends nothing, though a peer is there to ask (a hash
    /// nobody holds is fetched from it).
    #[tokio::test]
    async fn a_copy_of_an_in_flight_proposal_is_neither_applied_again_nor_fetched() {
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (mut node, mut seen, mut applied) = offloop_node(storage, gs, hs);
        let exec = Hooked::new(|| {});
        node.executor = exec.clone();
        claiming_peer(&mut node, 3);
        let ledger = node.hs.tip_ledger().clone();
        let tx = next_tx(&ledger, 1);
        node.mempool.insert_verified(tx.clone(), &ledger, &StubExecutor).unwrap();
        let block = block_on(&head, &ledger, &key(1), node.hs.view(), vec![tx]);
        let hash = block.hash();

        node.on_consensus(ConsensusMessage::Proposal(block.clone())).await.unwrap();
        node.on_consensus(ConsensusMessage::Proposal(block.clone())).await.unwrap();
        node.on_compact_proposal(CompactBlock::of(&block), gossip_id()).await.unwrap();
        assert_eq!(node.in_flight.len(), 1);
        assert!(node.waiting.is_empty());
        let acts = node.fetch_block(hash).await;
        node.handle_actions(acts).await.unwrap();
        assert_eq!(sent_by_hash(&mut seen).await, vec![], "an in-flight block is not fetched");
        let other = Hash::digest(b"a block nobody holds");
        assert!(node.fetch_block(other).await.is_empty());
        assert_eq!(sent_by_hash(&mut seen).await.len(), 1, "the control: an unheld hash is fetched");

        assert_eq!(complete(&mut node, &mut applied).await, hash);
        assert!(node.hs.has_block(&hash));
        assert!(applied.try_recv().is_err(), "one apply for three copies");
        assert_eq!(exec.bundles(), 1, "the block's bundle was verified once");
    }

    /// Audit v10, CON-101: the marker-form variant of the leader's block — its bundle proof
    /// replaced by `PRUNED_PROOF_MARKER ‖ digest(proof)` — has the honest block's hash and
    /// signature. Before, it passed `precheck_proposal`, took the in-flight slot, and the honest
    /// block arriving behind it was dropped as a copy; the apply then refused the marker and the
    /// honest block was lost until a child's fetch. Now the precheck refuses it on the loop,
    /// nothing is in flight under the hash, and the honest block that follows is applied.
    #[tokio::test]
    async fn the_pruned_marker_variant_of_a_proposal_never_takes_the_honest_blocks_place_in_flight() {
        use randprotocol_core::notes::PRUNED_PROOF_MARKER;
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (mut node, mut seen, mut applied) = offloop_node(storage, gs, hs);
        claiming_peer(&mut node, 3);
        let ledger = node.hs.tip_ledger().clone();
        let block = block_on(&head, &ledger, &key(1), node.hs.view(), vec![next_tx(&ledger, 1)]);
        let hash = block.hash();
        let mut marker = block.clone();
        let proof_hash = Hash::digest(&block.transactions[0].bundle.as_ref().unwrap().proof);
        marker.transactions[0].bundle.as_mut().unwrap().proof = [PRUNED_PROOF_MARKER, proof_hash.as_bytes().as_slice()].concat();
        assert_eq!(marker.hash(), hash, "the finding: one hash, two bodies");
        assert!(marker.verify_tx_root());

        // The marker variant first: refused on the loop, no worker, no slot taken.
        node.on_consensus(ConsensusMessage::Proposal(marker.clone())).await.unwrap();
        assert!(node.in_flight.is_empty() && node.waiting.is_empty(), "the marker variant is not in flight");
        assert!(!node.hs.has_block(&hash), "and not held");
        assert!(applied.try_recv().is_err(), "no apply was started for it");

        // The honest block behind it goes off the loop and is applied.
        node.on_consensus(ConsensusMessage::Proposal(block.clone())).await.unwrap();
        assert_eq!(node.in_flight, HashSet::from([hash]), "the honest block takes the slot");
        // A marker copy arriving while the honest block is in flight is a copy, dropped.
        node.on_consensus(ConsensusMessage::Proposal(marker)).await.unwrap();
        assert_eq!(node.in_flight.len(), 1);
        assert_eq!(complete(&mut node, &mut applied).await, hash);
        assert!(node.hs.has_block(&hash), "the honest block is held");
        assert!(voted_for(&drain(&mut seen).await, &block));
    }

    /// Spec §5 test 9: with [`OFFLOOP_APPLIES`] applies in flight, the next proposal is
    /// delivered on the loop; the four in flight still complete.
    #[tokio::test]
    async fn at_the_cap_the_next_proposal_is_delivered_inline() {
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (mut node, _seen, mut applied) = offloop_node(storage, gs, hs);
        let ledger = node.hs.tip_ledger().clone();
        let v = node.hs.view();
        // Siblings over the head at successive views, by its one leader: five distinct proposals.
        let blocks: Vec<Block> = (0..=OFFLOOP_APPLIES as u64).map(|i| block_on(&head, &ledger, &key(1), v + i, vec![next_tx(&ledger, i as u32)])).collect();
        let (fifth, four) = blocks.split_last().unwrap();
        for b in four {
            node.on_consensus(ConsensusMessage::Proposal(b.clone())).await.unwrap();
        }
        assert_eq!(node.in_flight.len(), OFFLOOP_APPLIES);
        assert!(four.iter().all(|b| !node.hs.has_block(&b.hash())));
        node.on_consensus(ConsensusMessage::Proposal(fifth.clone())).await.unwrap();
        assert!(node.hs.has_block(&fifth.hash()), "over the cap: applied on the loop, at once");
        assert_eq!(node.in_flight.len(), OFFLOOP_APPLIES);
        let mut done = HashSet::new();
        for _ in four {
            done.insert(complete(&mut node, &mut applied).await);
        }
        assert_eq!(done, four.iter().map(Block::hash).collect());
        assert!(four.iter().all(|b| node.hs.has_block(&b.hash())) && node.in_flight.is_empty());
    }

    /// Spec §5 test 10: a panic in the off-loop apply delivers the proposal on the loop, where
    /// the replica applies it itself (the executor panics only once), and the node goes on to
    /// handle the next proposal off the loop again.
    #[tokio::test]
    async fn a_panic_in_the_off_loop_apply_is_delivered_on_the_loop() {
        let (_d, storage, gs, _ledger) = chain_past_a_boundary();
        let head = storage.head_block().unwrap();
        let panicked = Arc::new(AtomicBool::new(false));
        let p = panicked.clone();
        let exec = Hooked::new(move || {
            if !p.swap(true, SeqCst) {
                panic!("a verifier bug, once");
            }
        });
        // The replica holds the same executor, as `rand-node run`'s does.
        let hs = resume_consensus(&storage, &gs, Some(key(1)), Duration::from_secs(1), Duration::from_secs(8), exec.clone()).unwrap();
        let (mut node, mut seen, mut applied) = offloop_node(storage, gs, hs);
        node.executor = exec.clone();
        let ledger = node.hs.tip_ledger().clone();
        let v = node.hs.view();
        let n = block_on(&head, &ledger, &key(1), v, vec![next_tx(&ledger, 1)]);

        node.on_consensus(ConsensusMessage::Proposal(n.clone())).await.unwrap();
        assert_eq!(complete(&mut node, &mut applied).await, n.hash());
        assert!(panicked.load(SeqCst), "the off-loop apply panicked");
        assert_eq!(exec.bundles(), 2, "and the loop applied the block again");
        assert!(node.hs.has_block(&n.hash()) && node.in_flight.is_empty());
        assert!(voted_for(&drain(&mut seen).await, &n));

        let after_n = post_state(&ledger, &n);
        let n1 = block_on(&n, &after_n, &key(1), v + 1, vec![next_tx(&after_n, 2)]);
        node.on_consensus(ConsensusMessage::Proposal(n1.clone())).await.unwrap();
        assert!(node.in_flight.contains(&n1.hash()), "the next proposal goes off the loop");
        assert_eq!(complete(&mut node, &mut applied).await, n1.hash());
        assert!(node.hs.has_block(&n1.hash()));
    }

    /// Spec §5 test 11: `--apply-proposals-inline` delivers on the loop, as before: held and
    /// voted straight after `on_consensus`, nothing in flight, no apply sent off.
    #[tokio::test]
    async fn apply_inline_delivers_the_proposal_on_the_loop() {
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (mut node, mut seen, mut applied) = offloop_node(storage, gs, hs);
        node.apply_inline = true;
        let ledger = node.hs.tip_ledger().clone();
        let block = block_on(&head, &ledger, &key(1), node.hs.view(), vec![next_tx(&ledger, 1)]);
        node.on_consensus(ConsensusMessage::Proposal(block.clone())).await.unwrap();
        assert!(node.hs.has_block(&block.hash()));
        assert!(voted_for(&drain(&mut seen).await, &block));
        assert!(node.in_flight.is_empty() && node.waiting.is_empty());
        tokio::task::yield_now().await;
        assert!(applied.try_recv().is_err(), "nothing was applied off the loop");
    }

    /// Off-loop apply fix round 1 (I1): a block that shares the honest proposal's hash without
    /// being it — the GOSSIP-2 repeated tail, or the header under a forged signature — arrives
    /// first, by a by-hash fetch. The replica's precheck refuses it before any worker sees it, so
    /// it takes no slot, and the honest copy arriving on gossip after it is applied off the loop,
    /// inserted and voted for. A fetch answered with some other block is dropped.
    #[tokio::test]
    async fn a_variant_under_the_honest_hash_does_not_take_its_place() {
        for variant in ["repeated tail", "forged signature"] {
            let (_d, storage, gs, hs) = replica_past_a_boundary();
            let head = storage.head_block().unwrap();
            let (mut node, mut seen, mut applied) = bare_node_full(storage, gs, hs, true);
            let peer = claiming_peer(&mut node, 3);
            let ledger = node.hs.tip_ledger().clone();
            let txs: Vec<Transaction> = (1..=3).map(|i| next_tx(&ledger, i)).collect();
            let honest = block_on(&head, &ledger, &key(1), node.hs.view(), txs.clone());
            let mut bad = honest.clone();
            match variant {
                "repeated tail" => bad.transactions.push(txs[2].clone()),
                _ => bad.signature = Block::sign(&randprotocol_core::consensus::SigningDomain::v0(Hash::ZERO), honest.header.clone(), txs.clone(), &key(2)).signature,
            }
            assert_eq!(bad.hash(), honest.hash(), "{variant}: the honest block's hash");
            assert!(node.hs.precheck_proposal(&bad).is_err() && node.hs.precheck_proposal(&honest).is_ok());

            // The variant answers a by-hash fetch of the honest hash.
            assert!(node.fetch_block(honest.hash()).await.is_empty());
            let id = *node.fetch_inflight.keys().next().expect("a fetch in flight");
            node.on_sync_response(peer, id, SyncResponse::Block(Some(bad))).await.unwrap();
            assert!(node.in_flight.is_empty() && node.waiting.is_empty(), "{variant}: no slot taken");
            assert!(!node.hs.has_block(&honest.hash()));
            tokio::task::yield_now().await;
            assert!(applied.try_recv().is_err(), "{variant}: no worker applied it");
            drain(&mut seen).await;

            node.on_consensus(ConsensusMessage::Proposal(honest.clone())).await.unwrap();
            assert!(node.in_flight.contains(&honest.hash()), "{variant}: the honest copy goes off the loop");
            assert_eq!(complete(&mut node, &mut applied).await, honest.hash());
            assert!(node.hs.has_block(&honest.hash()), "{variant}: the honest block is inserted");
            assert!(voted_for(&drain(&mut seen).await, &honest), "{variant}: and voted for");
        }

        // A fetch answered with a different (valid) block: dropped, and the next peer asked.
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (mut node, mut seen, mut applied) = bare_node_full(storage, gs, hs, true);
        claiming_peer(&mut node, 3);
        claiming_peer(&mut node, 3);
        let ledger = node.hs.tip_ledger().clone();
        let other = block_on(&head, &ledger, &key(1), node.hs.view(), vec![next_tx(&ledger, 1)]);
        let wanted = Hash::digest(b"the block asked for");
        node.fetch_block(wanted).await;
        let id = *node.fetch_inflight.keys().next().unwrap();
        let first = sent_by_hash(&mut seen).await[0].0;
        node.on_sync_response(first, id, SyncResponse::Block(Some(other.clone()))).await.unwrap();
        assert!(!node.hs.has_block(&other.hash()) && node.in_flight.is_empty(), "not delivered");
        tokio::task::yield_now().await;
        assert!(applied.try_recv().is_err());
        let again = sent_by_hash(&mut seen).await;
        assert_eq!(again.len(), 1, "asked again");
        assert_eq!(again[0].1, wanted);
        assert_ne!(again[0].0, first, "of another peer");
    }

    /// Off-loop apply fix round 1 (I1): a proposal the replica's precheck refuses — here a
    /// proposer that does not lead the view, which the gossip precheck only `Ignore`s — is not
    /// sent to a worker: it is delivered on the loop and refused there.
    #[tokio::test]
    async fn a_proposal_the_precheck_refuses_is_not_applied_off_the_loop() {
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (mut node, _seen, mut applied) = offloop_node(storage, gs, hs);
        let exec = Hooked::new(|| {});
        node.executor = exec.clone();
        let ledger = node.hs.tip_ledger().clone();
        let honest = block_on(&head, &ledger, &key(1), node.hs.view(), vec![next_tx(&ledger, 1)]);
        let mut header = honest.header.clone();
        header.proposer = key(2).public_key().clone();
        let block = Block::sign(&randprotocol_core::consensus::SigningDomain::v0(Hash::ZERO), header, honest.transactions.clone(), &key(2));
        assert_eq!(node.hs.precheck_proposal(&block), Err(ConsensusError::WrongLeader(block.view())));
        node.on_consensus(ConsensusMessage::Proposal(block.clone())).await.unwrap();
        assert!(node.in_flight.is_empty() && node.waiting.is_empty());
        assert!(!node.hs.has_block(&block.hash()));
        tokio::task::yield_now().await;
        assert!(applied.try_recv().is_err(), "no Applied: nothing went to a worker");
        assert_eq!(exec.bundles(), 0, "nothing was verified for it");
    }

    /// Off-loop apply fix round 1 (M4): a parked compact proposal whose bodies arrive while the
    /// same block, come in full, is being applied: the park is dropped as held, and the block is
    /// applied once.
    #[tokio::test]
    async fn a_park_completing_while_its_block_is_in_flight_is_dropped() {
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (mut node, mut seen, mut applied) = bare_node_full(storage, gs, hs, true);
        let exec = Hooked::new(|| {});
        node.executor = exec.clone();
        let peer = claiming_peer(&mut node, 4);
        let ledger = node.hs.tip_ledger().clone();
        let txs = vec![next_tx(&ledger, 1)];
        let block = block_on(&head, &ledger, &key(1), node.hs.view(), txs.clone());
        node.on_compact_proposal(CompactBlock::of(&block), gossip_id()).await.unwrap();
        assert_eq!(tx_fetches(&drain(&mut seen).await).len(), 1, "parked, its body asked for");
        let rid = parked_request(&node);

        node.on_consensus(ConsensusMessage::Proposal(block.clone())).await.unwrap();
        assert!(node.in_flight.contains(&block.hash()));
        node.on_sync_response(peer, rid, SyncResponse::Transactions(txs)).await.unwrap();
        assert!(node.parked.is_empty(), "the park went, its block being applied");
        assert_eq!(node.in_flight.len(), 1);

        assert_eq!(complete(&mut node, &mut applied).await, block.hash());
        assert!(node.hs.has_block(&block.hash()));
        assert!(applied.try_recv().is_err(), "one apply");
        assert_eq!(exec.bundles(), 1);
        assert!(voted_for(&drain(&mut seen).await, &block));
    }

    /// Off-loop apply fix round 1 (M4): a compact proposal whose parent is being applied
    /// rebuilds from the pool and waits behind the parent, then gets its own off-loop apply.
    #[tokio::test]
    async fn a_compact_proposal_whose_parent_is_in_flight_waits_behind_it() {
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (mut node, mut seen, mut applied) = offloop_node(storage, gs, hs);
        claiming_peer(&mut node, 4);
        let ledger = node.hs.tip_ledger().clone();
        let v = node.hs.view();
        let n = block_on(&head, &ledger, &key(1), v, vec![next_tx(&ledger, 1)]);
        let after_n = post_state(&ledger, &n);
        let tx = next_tx(&after_n, 2);
        // Its body held already (anchored past the tip, so the recent cache, not the pool).
        node.recent_txs.remember(tx.clone());
        let n1 = block_on(&n, &after_n, &key(1), v + 1, vec![tx]);

        node.on_consensus(ConsensusMessage::Proposal(n.clone())).await.unwrap();
        node.on_compact_proposal(CompactBlock::of(&n1), gossip_id()).await.unwrap();
        assert!(node.parked.is_empty(), "rebuilt from the pool");
        assert!(node.waiting_hashes.contains(&n1.hash()), "N+1 waits behind N");
        assert_eq!(complete(&mut node, &mut applied).await, n.hash());
        assert!(node.in_flight.contains(&n1.hash()));
        assert_eq!(complete(&mut node, &mut applied).await, n1.hash());
        assert!(node.hs.has_block(&n1.hash()));
        let sent = drain(&mut seen).await;
        assert!(voted_for(&sent, &n) && voted_for(&sent, &n1));
        assert!(!sent.iter().any(|s| matches!(s, Seen::Sync(_, SyncRequest::BlockByHash(_)))), "nothing fetched");
    }

    /// Final review M3(a): an [`Applied`] that comes back after `HotStuff::resume` replaced the
    /// replica, as [`Node::apply_synced`] does. With the parent still held under the same hash
    /// the result is inserted as any other; with the parent gone the replica falls back to its
    /// orphan path (the parent is fetched, and the child is inserted once the parent arrives).
    /// Neither panics.
    #[tokio::test]
    async fn an_apply_landing_after_a_resume_inserts_or_orphans() {
        let resume = |node: &Node| resume_consensus(&node.storage, &node.gs, Some(key(1)), Duration::from_secs(1), Duration::from_secs(8), Arc::new(StubExecutor)).unwrap();

        // The parent (the committed head) is held by the resumed replica too.
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (mut node, mut seen, mut applied) = offloop_node(storage, gs, hs);
        let ledger = node.hs.tip_ledger().clone();
        let n = block_on(&head, &ledger, &key(1), node.hs.view(), vec![next_tx(&ledger, 1)]);
        node.on_consensus(ConsensusMessage::Proposal(n.clone())).await.unwrap();
        assert!(node.in_flight.contains(&n.hash()));
        node.hs = resume(&node);
        assert!(node.hs.has_block(&head.hash()), "the parent is held under the same hash");
        assert_eq!(complete(&mut node, &mut applied).await, n.hash());
        assert!(node.hs.has_block(&n.hash()), "inserted by the resumed replica");
        assert_eq!(node.hs.ledger_after(&n.hash()).unwrap().state_root(), n.header.state_root);
        assert!(node.in_flight.is_empty() && node.in_flight_keys.is_empty());
        assert!(voted_for(&drain(&mut seen).await, &n));

        // The parent (an uncertified block) is gone from the resumed replica.
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let (mut node, mut seen, mut applied) = offloop_node(storage, gs, hs);
        claiming_peer(&mut node, 3);
        let ledger = node.hs.tip_ledger().clone();
        let v = node.hs.view();
        let n = block_on(&head, &ledger, &key(1), v, vec![next_tx(&ledger, 1)]);
        let after_n = post_state(&ledger, &n);
        let n1 = block_on(&n, &after_n, &key(1), v + 1, vec![next_tx(&after_n, 2)]);
        node.on_consensus(ConsensusMessage::Proposal(n.clone())).await.unwrap();
        assert_eq!(complete(&mut node, &mut applied).await, n.hash());
        node.on_consensus(ConsensusMessage::Proposal(n1.clone())).await.unwrap();
        assert!(node.in_flight.contains(&n1.hash()));
        // As a sync past N would leave it: off the synced branch, dropped by `resume`.
        node.storage.save_pending_blocks(&[]).unwrap();
        node.hs = resume(&node);
        assert!(!node.hs.has_block(&n.hash()), "the parent is not held after the resume");
        drain(&mut seen).await;
        assert_eq!(complete(&mut node, &mut applied).await, n1.hash());
        assert!(!node.hs.has_block(&n1.hash()), "not inserted without its parent");
        assert!(node.in_flight.is_empty() && node.in_flight_keys.is_empty());
        assert_eq!(sent_by_hash(&mut seen).await.into_iter().map(|(_, h)| h).collect::<Vec<_>>(), vec![n.hash()], "orphaned: its parent is fetched");
        // The parent arrives again: the orphan is replayed on it.
        node.on_consensus(ConsensusMessage::Proposal(n.clone())).await.unwrap();
        assert_eq!(complete(&mut node, &mut applied).await, n.hash());
        assert!(node.hs.has_block(&n1.hash()), "the orphan was inserted once its parent was");
    }

    /// Final review I2 / M3(b): a leader's two blocks for one view, back to back. The second is
    /// not sent to a worker while the first is in flight: it waits behind the first, and once
    /// the first is in, it is refused on the loop as an `Equivocation`, its evidence pooled.
    #[tokio::test]
    async fn an_equivocating_pair_gets_one_off_loop_apply_and_evidence() {
        use crate::storage::fixtures::slashing_genesis;
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let keys = [key(1), key(2), key(3), key(4)];
        let gs = slashing_genesis(&keys.iter().collect::<Vec<_>>());
        storage.init_genesis(&gs).unwrap();
        let hs = resume_consensus(&storage, &gs, Some(key(1)), Duration::from_secs(1), Duration::from_secs(8), Arc::new(StubExecutor)).unwrap();
        let genesis = gs.block.clone();
        let view = hs.view();
        let leader = keys.iter().find(|k| k.address() == gs.validators.leader(view)).unwrap();
        let (mut node, mut seen, mut applied) = offloop_node(storage, gs, hs);
        let ledger = node.hs.tip_ledger().clone();
        let signed = |ts: u64| {
            let mut after = ledger.clone();
            after.set_height(1);
            after.set_timestamp_ms(ts);
            after.apply_transactions(&[], &leader.address(), &StubExecutor).unwrap();
            after.record_anchor(1);
            let header = BlockHeader {
                height: 1,
                view,
                parent: genesis.hash(),
                proposer: leader.public_key().clone(),
                timestamp_ms: ts,
                tx_root: Block::tx_root(&[]),
                state_root: after.state_root(),
                justify: QuorumCertificate::genesis(genesis.hash()),
            };
            Block::sign(node.hs.domain(), header, Vec::new(), leader)
        };
        let (first, second) = (signed(1), signed(2));
        assert_ne!(first.hash(), second.hash());
        assert!(node.hs.precheck_proposal(&first).is_ok() && node.hs.precheck_proposal(&second).is_ok());

        node.on_consensus(ConsensusMessage::Proposal(first.clone())).await.unwrap();
        node.on_consensus(ConsensusMessage::Proposal(second.clone())).await.unwrap();
        assert_eq!(node.in_flight, HashSet::from([first.hash()]), "one worker apply for the view");
        assert_eq!(node.waiting.get(&first.hash()).map(|w| w.len()), Some(1), "the second waits behind the first");
        assert!(!node.hs.has_block(&second.hash()), "and is not applied on the loop either");

        assert_eq!(complete(&mut node, &mut applied).await, first.hash());
        assert!(node.hs.has_block(&first.hash()), "the first is inserted");
        assert!(!node.hs.has_block(&second.hash()), "the second is refused");
        assert!(node.in_flight.is_empty() && node.waiting.is_empty() && node.in_flight_keys.is_empty());
        tokio::task::yield_now().await;
        assert!(applied.try_recv().is_err(), "no second apply");
        let sent = drain(&mut seen).await;
        assert_eq!(slash_broadcasts(&sent).len(), 1, "the equivocation's evidence is pooled and gossiped");
    }

    /// Final review M3(c): N in flight, N+1 waiting behind it, N+2 waiting behind N+1. All three
    /// are applied off the loop in order and inserted; nothing is fetched.
    #[tokio::test]
    async fn a_grandchild_waits_behind_a_waiting_child_and_all_three_land() {
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (mut node, mut seen, mut applied) = offloop_node(storage, gs, hs);
        claiming_peer(&mut node, 3);
        let ledger = node.hs.tip_ledger().clone();
        let v = node.hs.view();
        let n = block_on(&head, &ledger, &key(1), v, vec![next_tx(&ledger, 1)]);
        let after_n = post_state(&ledger, &n);
        let n1 = block_on(&n, &after_n, &key(1), v + 1, vec![next_tx(&after_n, 2)]);
        let after_n1 = post_state(&after_n, &n1);
        let n2 = block_on(&n1, &after_n1, &key(1), v + 2, vec![next_tx(&after_n1, 3)]);

        for b in [&n, &n1, &n2] {
            node.on_consensus(ConsensusMessage::Proposal(b.clone())).await.unwrap();
        }
        assert_eq!(node.in_flight, HashSet::from([n.hash()]));
        assert_eq!(node.waiting.get(&n.hash()).map(|w| w.len()), Some(1), "N+1 waits behind N");
        assert_eq!(node.waiting.get(&n1.hash()).map(|w| w.len()), Some(1), "N+2 waits behind N+1");
        for b in [&n, &n1, &n2] {
            assert_eq!(complete(&mut node, &mut applied).await, b.hash());
            assert!(node.hs.has_block(&b.hash()));
        }
        assert!(node.in_flight.is_empty() && node.waiting.is_empty() && node.waiting_hashes.is_empty() && node.in_flight_keys.is_empty());
        let sent = drain(&mut seen).await;
        assert!(voted_for(&sent, &n) && voted_for(&sent, &n1) && voted_for(&sent, &n2));
        assert!(!sent.iter().any(|s| matches!(s, Seen::Sync(_, SyncRequest::BlockByHash(_)))), "nothing fetched");
    }

    /// Final review I1 / M3(d): a block validly signed by a key that leads no view, naming an
    /// in-flight parent, is not queued — the replica's orphan checks refuse it, and it is
    /// delivered on the loop, where it is refused. And one proposer holds at most
    /// [`WAITING_PER_PROPOSER`] waiting places: its next block is delivered on the loop, where
    /// the replica orphans it.
    #[tokio::test]
    async fn a_non_leader_cannot_fill_waiting_and_one_proposer_holds_two_places() {
        let (_d, storage, gs, hs) = replica_past_a_boundary();
        let head = storage.head_block().unwrap();
        let (mut node, _seen, mut applied) = offloop_node(storage, gs, hs);
        let ledger = node.hs.tip_ledger().clone();
        let v = node.hs.view();
        let n = block_on(&head, &ledger, &key(1), v, vec![next_tx(&ledger, 1)]);
        let after_n = post_state(&ledger, &n);
        node.on_consensus(ConsensusMessage::Proposal(n.clone())).await.unwrap();
        assert!(node.in_flight.contains(&n.hash()));

        // A child of N signed by a key that leads no view, over its own header.
        let honest = block_on(&n, &after_n, &key(1), v + 1, vec![next_tx(&after_n, 2)]);
        let mut header = honest.header.clone();
        header.proposer = key(2).public_key().clone();
        let rogue = Block::sign(&randprotocol_core::consensus::SigningDomain::v0(Hash::ZERO), header, honest.transactions.clone(), &key(2));
        node.on_consensus(ConsensusMessage::Proposal(rogue.clone())).await.unwrap();
        assert!(node.waiting.is_empty() && !node.applying(&rogue.hash()), "the non-leader's block is not queued");
        assert!(!node.hs.has_block(&rogue.hash()));
        // Its signature checks (the precheck gets past it) and its leader does not.
        assert_eq!(node.hs.precheck_proposal(&rogue), Err(ConsensusError::WrongLeader(rogue.view())));

        // Three children of N by its leader, at three views: two wait, the third does not.
        let kids: Vec<Block> = (1..=3u64).map(|i| block_on(&n, &after_n, &key(1), v + i, vec![next_tx(&after_n, 30 + i as u32)])).collect();
        for k in &kids {
            node.on_consensus(ConsensusMessage::Proposal(k.clone())).await.unwrap();
        }
        assert_eq!(node.waiting_hashes, HashSet::from([kids[0].hash(), kids[1].hash()]), "two places for one proposer");
        assert!(!node.applying(&kids[2].hash()), "the third was delivered on the loop");

        assert_eq!(complete(&mut node, &mut applied).await, n.hash());
        assert!(node.hs.has_block(&kids[2].hash()), "orphaned on the loop, replayed once N was in");
        for _ in 0..2 {
            complete(&mut node, &mut applied).await;
        }
        assert!(kids.iter().all(|k| node.hs.has_block(&k.hash())));
        assert!(node.in_flight.is_empty() && node.waiting.is_empty() && node.in_flight_keys.is_empty());
    }
}
