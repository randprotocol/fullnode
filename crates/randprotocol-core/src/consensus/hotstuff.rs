use super::{
    Action, CommittedBlock, ConsensusConfig, ConsensusError, ConsensusMessage, EpochSets, NewView, NotHeld, SafetyState,
    SigningDomain, MAX_VOTED_KEPT, NOT_HELD_VIEW_WINDOW, PROPOSAL_VIEW_WINDOW,
};
use crate::confidential::ConfidentialExecutor;
use crate::crypto::{Address, Hash, Keypair, PublicKey, Signature};
use crate::ledger::{BlockError, Ledger, TxError};
use crate::types::{Block, BlockHeader, CoveredBundle, QuorumCertificate, Transaction, ValidatorSet, Vote};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

mod precheck;
pub use precheck::GossipPrecheck;

/// How far ahead of our current view an inbound message's view may be before it is
/// rejected. Deliberately generous (days of timed-out views): the bound exists to keep
/// `view + 1` arithmetic away from u64 overflow and to bound speculative state, not to
/// police legitimate catch-up, which goes through block sync and `resume`.
///
/// It is **not** what stops one validator moving the fleet (audit v6, CH-1): until the
/// timeout-certificate pacemaker a single signed NewView inside this bound moved every replica
/// there. A view is now entered only on a certificate for the view before it or on the NewViews
/// of more than two thirds of the stake (see [`HotStuff::on_new_view`]).
const MAX_VIEW_AHEAD: u64 = 1_000_000;
/// Cap on distinct (view, block) vote collections kept. A backstop only since CONS-1: the view
/// window and one vote per (view, voter) hold the map to validators × (window + 2) keys.
const MAX_PENDING_VOTE_KEYS: usize = 4096;
/// The equivocation record (`proposed`) is bounded on its own, not by the tree: entries above
/// the committed head's view are kept whether or not their block still is (deep scan
/// 2026-09-24), oldest views dropped past this many.
const MAX_PROPOSED_KEYS: usize = 4096;
/// Cap on cached epoch-set derivations. Every key is a block in the tree, so this only bites if
/// the tree cap is raised far past it.
const MAX_DERIVED_SETS: usize = 1024;
/// How many half-applied candidates one proposal tolerates before it closes the block with the
/// candidates it has (spec 2026-10-05): each half-apply ([`crate::ledger::ApplyFailure::HalfApplied`])
/// replays the accepted set, O(accepted), so a mempool that admitted many candidates failing
/// after their first write cannot make a proposal quadratic. A clean refusal
/// ([`crate::ledger::ApplyFailure::Refused`] — a double spend, a stale read, a contending RPL-2
/// invoke the trial apply decides against) wrote nothing, costs no replay and is not counted.
pub const MAX_PROPOSE_REPLAYS: usize = 8;
/// The most equivocation evidence pairs held for the node to collect (audit v6, STAKE-1): each is
/// two headers with their certificates, and the node drains them after every message.
const MAX_EVIDENCE_HELD: usize = 16;

/// Three certificate views are consecutive — the three-chain's commit condition — only when
/// each is exactly one more than the last; the same arithmetic as `commit_rule` (checked, so
/// the top of `u64` never reads as consecutive). Saturating here is what the deep scan
/// (2026-09-24) found; the sync path was already exact.
pub(super) fn consecutive_views(a: u64, b: u64, c: u64) -> bool {
    a.checked_add(1) == Some(b) && b.checked_add(1) == Some(c)
}
/// How many epochs back a replica keeps validator sets for. Blocks below the committed head are
/// refused as stale, so nothing consensus verifies reaches further back than the committed
/// height's own epoch; the node keeps the durable copy for replay and sync.
const EPOCH_SETS_KEPT: u64 = 2;

struct Entry {
    block: Block,
    ledger_after: Ledger,
    receipts: Vec<crate::program::CallReceipt>,
    /// The certificate this replica has seen for the block, if any (audit v5, CON-4): a child's
    /// `justify`, or a QC that was the high QC. What `highest_held_qc` falls back to — a QC only
    /// ever held as `high_qc` was lost the moment a QC on a block nobody held replaced it.
    qc: Option<QuorumCertificate>,
}

/// A proposal's apply, computed off the consensus loop (spec 2026-10-11 off-loop apply, §3):
/// `apply_block_for_sync`'s outcome on a clone of [`HotStuff::ledger_after`] the block's parent,
/// with [`HotStuff::covered_sidecar`]'s records and the replica's own executor.
/// [`HotStuff::on_proposal_with`] takes it in place of applying on the loop, and only when
/// `parent` is the block's parent and that parent is still in the tree; otherwise it is dropped
/// and the block is applied as [`HotStuff::on_proposal`] applies it. Apply is deterministic and a
/// tree entry's post-state never changes while it is held, so the two are the same result.
/// An apply that ran across a commit can carry a `SharedSet` delta that the shared base has since
/// absorbed, until the entry's next absorb: logically equal, costing only memory.
pub struct PreApplied {
    /// The hash of the block whose `ledger_after` was cloned.
    pub parent: Hash,
    /// The apply's post-state and receipts, or its refusal.
    pub result: Result<(Ledger, Vec<crate::program::CallReceipt>), BlockError>,
}

/// Chained HotStuff replica. Validators hold a `signer`; observing full nodes do not.
/// What the covered-carrying apply path asks of the node (block aggregation, spec §3.2): the
/// covered bundles' records for an aggregate's cover set, or `None` when any of them is
/// unavailable — which the block's validators then read as the covered-carrying admission's
/// own refusal, at the aggregate's index. The node answers from its transaction store; the
/// ledger itself has none, which is why this is a callback and not a method on it.
pub trait CoveredSource: Send + Sync {
    fn covered(&self, covers: &[Hash]) -> Option<Vec<CoveredBundle>>;
}

/// What a proposer on a beacon chain (genesis `beacon`, `ledger::beacon`) asks of the node: the
/// preimage of this validator's beacon commitment — the reveal its next block must open with —
/// or `None` when the node holds no seed whose chain passes through `commitment` (no seed file,
/// a spent chain, a commitment registered from another seed). The node answers from its seed
/// file; consensus holds no secret. Without an answer the validator cannot build a valid block:
/// `propose` returns `NotReady`, the view times out and the next leader proposes.
pub trait RevealSource: Send + Sync {
    fn reveal(&self, commitment: &[u8; 32]) -> Option<[u8; 32]>;
}

impl RevealSource for crate::ledger::beacon::SeedChain {
    fn reveal(&self, commitment: &[u8; 32]) -> Option<[u8; 32]> {
        self.reveal_for(commitment).map(|(r, _)| r)
    }
}

/// Certificates this replica has verified, by the hash of their bytes and the set they passed
/// under (spec 2026-10-05 §7.2), FIFO, oldest first. A QC that arrives as a proposal's justify
/// and again as a NewView's high QC is verified once; an invalid one is never kept.
pub const VERIFIED_QCS_KEPT: usize = 1024;

pub(crate) struct VerifiedQcs {
    seen: std::collections::HashSet<Hash>,
    order: std::collections::VecDeque<Hash>,
    cap: usize,
}

impl VerifiedQcs {
    pub(crate) fn new(cap: usize) -> VerifiedQcs {
        VerifiedQcs { seen: Default::default(), order: Default::default(), cap }
    }

    /// The key covers the validator set as well as the certificate, so a certificate that passed
    /// under one set is never vouched for under another.
    fn key(qc: &QuorumCertificate, set: &ValidatorSet) -> Hash {
        let mut b = bincode::serialize(qc).expect("a certificate serializes");
        b.extend_from_slice(&bincode::serialize(set).expect("a validator set serializes"));
        Hash::digest_domain(b"rand-verified-qc-1", &b)
    }

    pub(crate) fn check(&mut self, domain: &SigningDomain, qc: &QuorumCertificate, set: &ValidatorSet) -> bool {
        let k = Self::key(qc, set);
        if self.seen.contains(&k) {
            return true;
        }
        if !qc.verify(domain, set) {
            return false;
        }
        if self.order.len() >= self.cap {
            if let Some(old) = self.order.pop_front() {
                self.seen.remove(&old);
            }
        }
        self.seen.insert(k);
        self.order.push_back(k);
        true
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.seen.len()
    }
}

pub struct HotStuff {
    cfg: ConsensusConfig,
    signer: Option<Keypair>,
    executor: Arc<dyn ConfidentialExecutor>,
    /// The node's covered-bundle record source (block aggregation, spec §3.2): consulted only
    /// for blocks and candidates that carry an `Aggregate`, whose admission needs the covered
    /// bundles' records — which live in the node's store, not the ledger. `None` until the node
    /// sets one (tests, and any chain that never aggregates): an `Aggregate` then takes the T4
    /// signpost error, exactly as before.
    covered: Option<Arc<dyn CoveredSource>>,
    /// The node's beacon seed (genesis `beacon`): consulted only by `propose`, and only on a
    /// chain with the section. `None` on an observer and on every chain without it.
    reveals: Option<Arc<dyn RevealSource>>,
    /// Certificates already verified, keyed by their bytes and the set they passed under, so a QC
    /// seen as a proposal's justify and again as a NewView's high QC is checked once (spec
    /// 2026-10-05 §7.2).
    verified_qcs: VerifiedQcs,

    view: u64,
    high_qc: QuorumCertificate,
    locked_qc: QuorumCertificate,
    /// QC certifying the committed head; the fallback when `high_qc`'s block is unobtainable.
    head_qc: QuorumCertificate,
    last_voted_view: u64,
    /// The block this replica voted for in each view above the committed head's (audit v6,
    /// CON-4), persisted with the vote (`SafetyState::voted`). What `not_held` consults: a
    /// replica does not attest not holding a block its own vote helped certify, held or not.
    voted: BTreeMap<u64, Hash>,
    consecutive_timeouts: u32,
    proposed_in_view: bool,

    committed_height: u64,
    committed_hash: Hash,
    committed_ledger: Ledger,
    /// Uncommitted blocks plus the committed head (so children can find their parent).
    tree: HashMap<Hash, Entry>,
    /// Blocks waiting for a parent, keyed by parent hash, each with its encoded size. Only a
    /// block that passed `check_orphan` is kept; the pool is capped by count and by bytes, and a
    /// full pool gives way to a lower height (scan sweep 2026-09-26, SW-1).
    orphans: HashMap<Hash, Vec<(Block, usize)>>,
    orphan_count: usize,
    orphan_bytes: usize,
    /// The one block this replica holds per (view, proposer) (audit v4, CON-3): a second,
    /// different block from the same leader for the same view is an equivocation and is refused.
    /// Entries outlive their blocks: `prune` drops those at or under the committed head's view
    /// (decided), `evict_for_room` drops none (an evicted first block must not open the view to
    /// a second — deep scan 2026-09-24), and the map is capped at `MAX_PROPOSED_KEYS`, oldest
    /// views first.
    proposed: BTreeMap<(u64, Address), Hash>,
    /// Validators of the current set that have signed that they do not hold the locked block
    /// (audit v4, CON-4), keyed by that block's hash, each with the highest view it signed at
    /// (scan 2026-09-27, CN-3: one entry per signer, so a signer counts once however many of its
    /// words arrive; the stake counted is only that of entries still within
    /// `NOT_HELD_VIEW_WINDOW` of this replica's view). Kept for the locked block alone — the one
    /// hash the evidence can act on — so it holds at most one entry; cleared when the block
    /// arrives, when the lock is released, and on commit.
    not_held: HashMap<Hash, BTreeMap<Address, u64>>,
    /// Blocks every fetch failed for — the hash `fallback_high_qc` moved away from. A QC on one
    /// of them is not raised again until the block itself arrives (`execute_and_insert` removes
    /// it; a commit clears the set): after a whole-fleet restart every replica's persisted high
    /// QC named a block nobody held, each fell back, and every peer's NewView re-announced the
    /// ghost and raised it straight back, so no leader ever proposed on the head — the livelock
    /// that held chain 14 for hours on 2026-09-24.
    unobtainable: std::collections::HashSet<Hash>,

    /// Votes collected while acting as the next leader: (view, block) -> voter -> vote.
    pending_votes: BTreeMap<(u64, Hash), BTreeMap<Address, Vote>>,
    /// The block each voter's counted vote names, per view (scan 2026-09-26, CONS-1): a second
    /// vote from the same voter for the same view and another block is an equivocation and is
    /// not counted, so one key opens at most one `pending_votes` entry per view. Pruned with
    /// `pending_votes` in `enter_view`.
    vote_of: BTreeMap<(u64, Address), Hash>,
    /// The pacemaker's evidence (audit v6, CH-1): for each validator, the highest view it has
    /// asked to enter — its latest signed NewView's view, this replica's own included. One
    /// entry per validator of the current set, so one key holds one slot however many views it
    /// names (the old per-view map let one key open 2 048 views and crowd honest ones out). A
    /// view `v` is *asked for* by every validator whose entry is at or past `v`: an ask for a
    /// later view is an ask to leave every earlier one.
    asked: BTreeMap<Address, u64>,
    /// The view this replica's own latest NewView asked for; each timeout in one view asks for
    /// one view further, so a repeated NewView is a new message (gossip drops repeats) and a
    /// replica that was away hears how far the others have got.
    my_ask: u64,
    /// Proposals this replica holds for views it has not reached, by view (audit v6, CH-1): a
    /// proposal no longer moves the view, so one that arrives ahead of the evidence for its view
    /// waits here and gets its vote when the replica enters that view. Only a block that passed
    /// the clock-drift vote rule on arrival is listed. At most `PROPOSAL_VIEW_WINDOW` entries:
    /// nothing further ahead is accepted, and entering a view drops everything under it.
    deferred: BTreeMap<u64, Hash>,
    /// The highest view this replica signed a proposal for, persisted before the proposal left
    /// (audit v6, STAKE-1; `SafetyState::last_proposed_view`). `propose` refuses a view at or
    /// under it.
    last_proposed_view: u64,
    /// Equivocation evidence detected by `on_proposal` and not yet collected by the node
    /// (`Action::Equivocation`, [`HotStuff::take_equivocations`]); at most `MAX_EVIDENCE_HELD`.
    evidence: Vec<Action>,

    /// Sets of the epochs whose first block has committed, for the node to persist (spec §8).
    epoch_sets: EpochSets,
    /// Sets derived from the block tree for epochs that have started but not committed their
    /// first block, keyed by `(epoch, hash of the epoch-start block's parent)`. Deriving walks
    /// the register, which consensus would otherwise redo for every proposal and every vote.
    /// `prune` drops entries whose parent has left the tree — by then the epoch's first block is
    /// committed, so `epoch_sets` answers for it. Behind a `Mutex` only so a replica stays
    /// `Sync`: the lock is never held across a call and never contended.
    derived: Mutex<HashMap<(u64, Hash), Arc<ValidatorSet>>>,
    /// The set of `epoch(high_qc height + 1)`: the set that proposes, votes and counts NewView
    /// quorums for the block this replica would build next.
    current: Arc<ValidatorSet>,
    /// The epoch `current` was derived for. It falls behind `epoch(high_qc height + 1)` only when
    /// the newer set is unresolvable, which [`current_set_epoch_gap`](HotStuff::current_set_epoch_gap)
    /// reports so callers fail closed instead of counting a quorum in the wrong epoch.
    current_epoch: u64,
}

impl HotStuff {
    /// Start from genesis.
    pub fn new(
        cfg: ConsensusConfig,
        signer: Option<Keypair>,
        genesis_block: Block,
        genesis_ledger: Ledger,
        executor: Arc<dyn ConfidentialExecutor>,
    ) -> HotStuff {
        // A replica's lineage owns its base (spec 2026-10-05 §5): the genesis ledger the caller
        // keeps, and any other replica built from it, must not see this one's commits.
        let mut genesis_ledger = genesis_ledger;
        genesis_ledger.detach_shared_sets();
        let genesis_hash = genesis_block.hash();
        assert_eq!(genesis_hash, cfg.genesis_hash, "genesis mismatch");
        let qc = QuorumCertificate::genesis(genesis_hash);
        let epoch_sets = EpochSets::new(cfg.genesis_set.clone());
        Self::resume(cfg, signer, genesis_block, qc, genesis_ledger, None, Vec::new(), epoch_sets, executor)
    }

    /// Resume from a committed head plus persisted safety state and the epoch sets storage holds.
    ///
    /// A signer whose key is not in the current set is kept: it observes — no votes, no proposals
    /// — until an epoch's register admits it again (spec §8), which is how a validator that
    /// unbonded below the minimum, or one that bonded mid-epoch, rejoins.
    ///
    /// `pending` is the certified chain storage kept above the head (audit v5, CON-4: the last
    /// `Action::PersistPending`), in height order. Each block is re-executed on its parent and
    /// put back in the tree — skipping what is at or under the head (a set written before the
    /// commit that moved the head), dropping silently what does not extend a block this replica
    /// holds — so the block the restored `high_qc` or `locked_qc` names is one it holds, and
    /// the next proposal is checked against its own promise instead of a fetch that, after a
    /// whole-fleet restart, no peer can answer. The lock is then restored from the safety state
    /// exactly as before; the high QC too, unless its block is not among the restored blocks —
    /// a ghost by construction, which falls to the highest QC certifying a held block.
    #[allow(clippy::too_many_arguments)]
    pub fn resume(
        cfg: ConsensusConfig,
        signer: Option<Keypair>,
        head: Block,
        head_qc: QuorumCertificate,
        head_ledger: Ledger,
        safety: Option<SafetyState>,
        pending: Vec<Block>,
        epoch_sets: EpochSets,
        executor: Arc<dyn ConfidentialExecutor>,
    ) -> HotStuff {
        // A synced ledger arrives as the old replica's committed ledger plus the synced blocks in
        // its delta; fold them in — the old replica is being replaced, and its tree is dropped
        // with it.
        let mut head_ledger = head_ledger;
        head_ledger.commit_shared_sets();
        let mut epoch_sets = epoch_sets;
        if epoch_sets.get(0).is_none() {
            epoch_sets.insert(0, cfg.genesis_set.clone());
        }
        // A loaded ledger carries neither block height nor block time (`Ledger::from_parts`
        // starts both at 0, and equality ignores them): position it at the head block it was
        // reloaded from, so RPC and the next proposal see the tip's time and — the reason this
        // matters for admission — so `validate`'s `time` window (spec §7 step 5) is measured
        // against the real head height. Without the height, every bundle submitted between a
        // restart and the second new block is refused with `time N is outside [0, 0]`.
        let head_hash = head.hash();
        let head_height = head.height();
        head_ledger.set_height(head_height);
        head_ledger.set_timestamp_ms(head.header.timestamp_ms);
        let mut tree = HashMap::new();
        tree.insert(head_hash, Entry { block: head, ledger_after: head_ledger.clone(), receipts: Vec::new(), qc: Some(head_qc.clone()) });
        // The lock is a promise this replica made to the rest of the set, and it outlives the
        // process (audit v3, CON-1b): a restart that reset the lock to the committed head's QC let
        // this node vote for a branch conflicting with one it was locked on, which is exactly the
        // extra vote a conflicting QC needs. So a persisted `locked_qc`/`high_qc` is restored
        // whenever it is *ahead* of the head's QC, and a stale one is raised to the head — never
        // lowered below it, because nothing under the committed head can be contradicted any more.
        let head_view = tree[&head_hash].block.view();
        let (view, high_qc, locked_qc, last_voted_view, voted, last_proposed_view) = match safety {
            Some(s) => {
                let view = s.view.max(head_qc.view.saturating_add(1));
                let newer = |qc: QuorumCertificate| if qc.view > head_qc.view { qc } else { head_qc.clone() };
                // Votes at or under the head's view are decided; the rest is this replica's word.
                let voted: BTreeMap<u64, Hash> = s.voted.into_iter().filter(|(v, _)| *v > head_view).collect();
                (view, newer(s.high_qc), newer(s.locked_qc), s.last_voted_view, voted, s.last_proposed_view)
            }
            None => (head_qc.view.saturating_add(1), head_qc.clone(), head_qc.clone(), 0, BTreeMap::new(), 0),
        };
        let current = epoch_sets.shared(0).expect("epoch 0 is seeded above");
        let mut hs = HotStuff {
            cfg,
            signer,
            executor,
            covered: None,
            reveals: None,
            verified_qcs: VerifiedQcs::new(VERIFIED_QCS_KEPT),
            view,
            high_qc,
            locked_qc,
            head_qc,
            last_voted_view,
            voted,
            consecutive_timeouts: 0,
            proposed_in_view: false,
            committed_height: head_height,
            committed_hash: head_hash,
            committed_ledger: head_ledger,
            tree,
            orphans: HashMap::new(),
            orphan_count: 0,
            orphan_bytes: 0,
            proposed: BTreeMap::new(),
            not_held: HashMap::new(),
            unobtainable: std::collections::HashSet::new(),
            pending_votes: BTreeMap::new(),
            vote_of: BTreeMap::new(),
            asked: BTreeMap::new(),
            my_ask: 0,
            deferred: BTreeMap::new(),
            last_proposed_view,
            evidence: Vec::new(),
            epoch_sets,
            derived: Mutex::new(HashMap::new()),
            current,
            current_epoch: 0,
        };
        hs.refresh_current_set();
        hs.restore_pending(pending);
        // With every certified block persisted, a persisted high QC whose block is not among
        // them (and not the head) is a ghost by construction — every legitimately certified
        // block above the head is in the set — so it is not restored: the high QC falls to the
        // highest QC certifying a block this replica holds. Restoring it re-created the
        // 2026-09-24 stall at every restart: a high QC on a block nobody held, fetched, failed,
        // fallen back from, and re-announced by every NewView. The lock is not touched — only
        // the not-held quorum releases it.
        if hs.high_qc.view > hs.head_qc.view && !hs.tree.contains_key(&hs.high_qc.block_hash) {
            let held = hs.highest_held_qc();
            tracing::warn!(
                "persisted high QC (view {}) names block {:?}, which is not in the persisted certified chain: \
                 a ghost; resuming on the highest held QC (view {})",
                hs.high_qc.view,
                hs.high_qc.block_hash,
                held.view
            );
            hs.high_qc = held;
            hs.refresh_current_set();
        }
        if let Some(s) = &hs.signer {
            if !hs.current.contains(&s.address()) {
                tracing::info!("{} is not in the current validator set; observing until an epoch admits it", s.address());
            }
        }
        hs
    }

    /// Put the persisted certified chain back in the tree (audit v5, CON-4), each block
    /// re-executed on its parent the way `on_proposal` executes a proposal. The set is this
    /// replica's own write, but it can be stale — a crash between a commit and the rewrite that
    /// follows it leaves one that starts at or under the new head — so a block at or under the
    /// head is skipped, a block whose parent is not held is dropped (never inserted, review
    /// focus 3), and a block that does not re-execute is dropped with a warning: the fetch path
    /// answers for whatever is missing, exactly as before there was a set.
    fn restore_pending(&mut self, pending: Vec<Block>) {
        let mut restored = 0usize;
        for block in pending {
            let hash = block.hash();
            if block.height() <= self.committed_height || self.tree.contains_key(&hash) {
                continue;
            }
            if !self.tree.contains_key(&block.parent()) {
                tracing::info!("pending block {hash:?} (height {}) does not extend a block this replica holds; dropped", block.height());
                continue;
            }
            match self.execute_and_insert(&block, None) {
                Ok(()) => restored += 1,
                Err(e) => tracing::warn!("pending block {hash:?} (height {}) did not re-execute: {e}; dropped", block.height()),
            }
        }
        if restored > 0 {
            self.refresh_current_set();
            tracing::info!(
                "{restored} certified block(s) restored above the head (high QC view {}, lock view {})",
                self.high_qc.view,
                self.locked_qc.view
            );
        }
    }

    // ---- accessors ---------------------------------------------------------

    pub fn view(&self) -> u64 {
        self.view
    }
    pub fn high_qc(&self) -> &QuorumCertificate {
        &self.high_qc
    }
    pub fn locked_qc(&self) -> &QuorumCertificate {
        &self.locked_qc
    }
    /// The view of a quorum certificate this replica holds for `hash`, if any: the high, locked or
    /// head QC, or the `justify` a child in the tree carries for it.
    pub fn certified(&self, hash: &Hash) -> Option<u64> {
        [&self.high_qc, &self.locked_qc, &self.head_qc]
            .iter()
            .find(|qc| qc.block_hash == *hash)
            .map(|qc| qc.view)
            .or_else(|| self.tree.values().map(|e| &e.block.header.justify).find(|qc| qc.block_hash == *hash).map(|qc| qc.view))
    }
    pub fn committed_height(&self) -> u64 {
        self.committed_height
    }
    /// Tests only: how many (view, block) vote collections are held.
    #[cfg(test)]
    pub(super) fn vote_keys(&self) -> usize {
        self.pending_votes.len()
    }
    /// Tests only: how many blocks the orphan pool holds, and their encoded bytes — measured
    /// here, not read from the pool's own counter.
    #[cfg(test)]
    pub(super) fn orphans_held(&self) -> (usize, u64) {
        let blocks = self.orphans.values().flatten().map(|(b, _)| b);
        blocks.fold((0, 0), |(n, bytes), b| (n + 1, bytes + bincode::serialized_size(b).unwrap_or(0)))
    }
    /// The view of the QC that certifies the committed head — the floor under the lock: a
    /// persisted `locked_qc` older than this one is stale, and `resume` raises it to this.
    pub fn committed_qc_view(&self) -> u64 {
        self.head_qc.view
    }

    /// Tests only: put this replica's committed head somewhere the tree does not reach, which is
    /// the position conflicting finality leaves a node in (audit v3).
    #[cfg(test)]
    pub fn force_committed_hash_for_testing(&mut self, hash: Hash) {
        self.committed_hash = hash;
    }

    pub fn committed_hash(&self) -> Hash {
        self.committed_hash
    }
    /// What this replica signs and verifies consensus messages under (audit v4).
    pub fn domain(&self) -> &SigningDomain {
        &self.cfg.domain
    }
    pub fn committed_ledger(&self) -> &Ledger {
        &self.committed_ledger
    }
    pub fn is_validator(&self) -> bool {
        self.signer.is_some()
    }
    pub fn address(&self) -> Option<Address> {
        self.signer.as_ref().map(|k| k.address())
    }

    /// Register the node's covered-bundle record source (block aggregation): the store the
    /// covered-carrying apply path consults for any proposal or candidate carrying an
    /// `Aggregate`. Called once at startup; everything before it keeps the T4 behavior.
    pub fn set_covered_source(&mut self, source: Arc<dyn CoveredSource>) {
        self.covered = Some(source);
    }

    /// Register the node's beacon reveal source (genesis `beacon`). Like the covered source it
    /// does not ride a `resume`: set it again on the fresh replica.
    pub fn set_reveal_source(&mut self, source: Arc<dyn RevealSource>) {
        self.reveals = Some(source);
    }

    /// The covered-bundle records a block's `Aggregate` transactions need, keyed by their
    /// index in it — empty for a block that carries none, so a chain that never aggregates
    /// never consults the source. An aggregate the source cannot cover is the covered-carrying
    /// admission's refusal, at its index. Public for the node's off-loop apply ([`PreApplied`]),
    /// which must hand `apply_block_for_sync` exactly the sidecar the on-loop apply would.
    pub fn covered_sidecar(&self, block: &Block) -> Result<BTreeMap<usize, Vec<CoveredBundle>>, ConsensusError> {
        let mut sidecar = BTreeMap::new();
        for (index, tx) in block.transactions.iter().enumerate() {
            if let crate::types::Action::Aggregate { covers, .. } = &tx.action {
                let records = self.covered.as_ref().and_then(|s| s.covered(covers)).ok_or(BlockError::InvalidTx {
                    index,
                    error: TxError::AggregateNeedsCovered,
                })?;
                sidecar.insert(index, records);
            }
        }
        Ok(sidecar)
    }

    // ---- epochs ------------------------------------------------------------

    /// `epoch(h) = h / epoch_blocks` (spec §8): genesis is epoch 0.
    fn epoch(&self, height: u64) -> u64 {
        height / self.cfg.epoch_blocks.max(1)
    }

    /// Hash of the block the set of `epoch` is derived from: the last block of `epoch - 1` on
    /// the branch ending at `parent`. `None` once it has left the tree, which happens only after
    /// the epoch's first block committed and `epoch_sets` holds the answer.
    fn epoch_start_parent(&self, epoch: u64, parent: &Hash) -> Option<Hash> {
        let mut cur = *parent;
        loop {
            let entry = self.tree.get(&cur)?;
            if self.epoch(entry.block.height()) < epoch {
                return Some(cur);
            }
            cur = entry.block.parent();
        }
    }

    /// The derived-set cache. A poisoned lock only means a panic happened while the cache was
    /// being updated; the cache is pure derived state, so it is taken as it stands.
    fn derived(&self) -> std::sync::MutexGuard<'_, HashMap<(u64, Hash), Arc<ValidatorSet>>> {
        self.derived.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The set a block at `height` extending `parent` is proposed and voted by, shared.
    fn shared_set_for_height(&self, height: u64, parent: &Hash) -> Option<Arc<ValidatorSet>> {
        let epoch = self.epoch(height);
        if epoch == 0 {
            return self.epoch_sets.shared(0);
        }
        let Some(start) = self.epoch_start_parent(epoch, parent) else {
            // The branch no longer reaches the epoch's start: it is committed, and the set was
            // recorded when its first block committed.
            return self.epoch_sets.shared(epoch);
        };
        if let Some(cached) = self.derived().get(&(epoch, start)).cloned() {
            return Some(cached);
        }
        // `epoch_start_parent` only returns hashes it found in the tree.
        let entry = &self.tree[&start];
        let register = entry.ledger_after.derive_next_set(epoch);
        let set = if register.is_empty() {
            // Every validator unbonded below the minimum. Carrying the previous epoch's set
            // forward keeps a block in which they can bond back in; an epoch with no leader is a
            // halt nothing can end (`staking::derive_set` hands this decision here).
            tracing::warn!("epoch {epoch} derives an empty validator set; carrying epoch {} forward", epoch - 1);
            self.shared_set_for_height(entry.block.height(), &entry.block.parent())?
        } else {
            Arc::new(register)
        };
        let mut derived = self.derived();
        // Bounded by the tree already (the key is a block in it), capped again as a backstop.
        if derived.len() < MAX_DERIVED_SETS {
            derived.insert((epoch, start), set.clone());
        }
        Some(set)
    }

    /// The validator set of the epoch a block at `height` extending `parent` belongs to: the
    /// register as of the last block of the previous epoch (spec §8). `None` when this replica
    /// holds neither the branch back to that block nor the epoch's recorded set.
    pub fn set_for_height(&self, height: u64, parent: &Hash) -> Option<ValidatorSet> {
        self.shared_set_for_height(height, parent).map(|s| (*s).clone())
    }

    /// The set of `epoch(high_qc height + 1)`: the one that leads, votes and counts NewView
    /// quorums for the block this replica would build next.
    /// Which epoch [`current_set`](Self::current_set) is the set for. A replica whose head has
    /// moved past a boundary and whose `current_epoch` has not is judging votes, new views and
    /// leaders against a set the chain has left behind (review I3).
    pub fn current_epoch(&self) -> u64 {
        self.current_epoch
    }

    pub fn current_set(&self) -> &ValidatorSet {
        &self.current
    }

    /// Sets of the epochs whose first block has committed, for the node to persist.
    pub fn epoch_sets(&self) -> &EpochSets {
        &self.epoch_sets
    }

    /// The set a vote for `block_hash` is counted in: the set of that block's epoch when this
    /// replica holds the block, and the current set otherwise — a vote for a block we have never
    /// seen carries no epoch of its own, and the current one is the epoch it would be voted in.
    fn set_for_vote(&self, block_hash: &Hash) -> Arc<ValidatorSet> {
        let Some(entry) = self.tree.get(block_hash) else { return self.current.clone() };
        self.shared_set_for_height(entry.block.height(), &entry.block.parent()).unwrap_or_else(|| self.current.clone())
    }

    /// The set a QC is verified against: the set of the epoch the block it certifies belonged to.
    fn set_for_qc(&self, qc: &QuorumCertificate) -> Arc<ValidatorSet> {
        self.set_for_vote(&qc.block_hash)
    }

    /// Whether `qc` verifies in full — every vote's signature and quorum stake — against the set
    /// [`set_for_qc`](Self::set_for_qc) gives it: the set of its block's epoch when this replica
    /// holds the block, the current set otherwise (as a `NewView`'s high QC is judged). For the
    /// node's park rule (compact-blocks spec 2026-10-08 §0), which trusts a header's
    /// `justify.view` only once its certificate is real; `precheck_compact` checks the
    /// certificate's shape alone. Uncached: one verification per caller.
    pub fn justify_verifies(&self, qc: &QuorumCertificate) -> bool {
        qc.verify(&self.cfg.domain, &self.set_for_qc(qc))
    }

    /// Recompute [`current_set`](Self::current_set) after `high_qc` or the tree moved. A
    /// `high_qc` whose block this replica cannot obtain leaves the previous set in place; the
    /// fallback in [`fallback_high_qc`](Self::fallback_high_qc) is what resolves that.
    fn refresh_current_set(&mut self) {
        // A `high_qc` certifying a block we do not hold says nothing about the epoch *its* block
        // sits in — but the committed head does, and it is always in the tree. Before review I3
        // this returned here, and since `resume` now restores a `high_qc` that is often ahead of
        // the head and whose block a fresh replica does not have, `current` stayed at the epoch-0
        // set after every restart and after every sync batch. Harmless while the set never changes,
        // wrong from the first bond or unbond: votes, new views and leaders would all be judged
        // against a set the chain has left behind.
        let anchor = match self.tree.get(&self.high_qc.block_hash) {
            Some(entry) => (entry.block.height(), self.high_qc.block_hash),
            None => (self.committed_height, self.committed_hash),
        };
        let next = anchor.0 + 1;
        let epoch = self.epoch(next);
        match self.shared_set_for_height(next, &anchor.1) {
            Some(set) => {
                self.current = set;
                self.current_epoch = epoch;
            }
            None if epoch != self.current_epoch => tracing::warn!(
                "no validator set for epoch {epoch}: still holding epoch {}'s set, so this replica \
                 cannot admit new views or lead until the epoch's set is known",
                self.current_epoch
            ),
            None => {}
        }
    }

    /// The epoch `current_set` should be for when it is not the epoch it is for — a replica that
    /// resumed past a boundary without the recorded sets. `None` when the two agree, or when the
    /// `high_qc` block is missing and the epoch is simply unknown.
    fn current_set_epoch_gap(&self) -> Option<u64> {
        // The same anchor `refresh_current_set` uses, for the same reason (review I3).
        let height = match self.tree.get(&self.high_qc.block_hash) {
            Some(entry) => entry.block.height(),
            None => self.committed_height,
        };
        let want = self.epoch(height + 1);
        (want != self.current_epoch).then_some(want)
    }

    pub fn leader(&self, view: u64) -> Address {
        self.current.leader(view)
    }
    pub fn is_leader(&self, view: u64) -> bool {
        self.address() == Some(self.leader(view))
    }
    /// The highest block this replica holds, committed or pending. A syncing node asks its peers
    /// for blocks above this rather than above its committed head: the blocks it already holds
    /// but has not committed are exactly the ones whose own proof it is still waiting for, and
    /// re-fetching them forever is how a node that cannot commit a short batch stops making
    /// progress altogether (review C2).
    pub fn pending_tip_height(&self) -> u64 {
        self.tree.values().map(|e| e.block.height()).max().unwrap_or(self.committed_height)
    }

    pub fn has_block(&self, hash: &Hash) -> bool {
        self.tree.contains_key(hash)
    }
    pub fn block(&self, hash: &Hash) -> Option<&Block> {
        self.tree.get(hash).map(|e| &e.block)
    }
    /// The post-state of a block in the tree: what a child's off-loop apply ([`PreApplied`])
    /// clones. `None` when the block is not held — an orphan's parent, or one pruned — and the
    /// child is then delivered plainly.
    pub fn ledger_after(&self, hash: &Hash) -> Option<&Ledger> {
        self.tree.get(hash).map(|e| &e.ledger_after)
    }
    /// The receipts a block in the tree was applied with.
    #[cfg(test)]
    pub(crate) fn receipts(&self, hash: &Hash) -> Option<&[crate::program::CallReceipt]> {
        self.tree.get(hash).map(|e| e.receipts.as_slice())
    }
    /// Crypto agility (issue #213): `key` and `sig` are one scheme's encodings, of the same
    /// scheme, and the tip ledger's policy lets a validator use it in the block at `height`.
    /// Cheap — lengths and a tag byte — so every consensus message is held to it before its
    /// signature is verified. Every key in a validator set entered it under the same policy
    /// (`pq_policy::check_transaction`, `check_genesis`); this is the same rule at the door.
    pub(crate) fn validator_scheme_allowed_at(&self, key: &PublicKey, sig: &Signature, height: u64) -> bool {
        key.scheme().filter(|s| sig.scheme() == Some(*s)).is_some_and(|scheme| {
            self.tip_ledger().pq_policy().allowed(crate::pq_policy::KeyRole::Validator, scheme, height)
        })
    }

    /// [`Self::validator_scheme_allowed_at`] at the height the next block would have — what a
    /// vote, a new-view or a certificate is judged at (none of them names a height).
    pub(crate) fn validator_scheme_allowed(&self, key: &PublicKey, sig: &Signature) -> bool {
        self.validator_scheme_allowed_at(key, sig, self.tip_ledger().height().saturating_add(1))
    }

    /// Every vote of `qc` passes [`Self::validator_scheme_allowed_at`] at the certified block's
    /// height when this replica holds the block, at the next height otherwise.
    fn qc_schemes_allowed(&self, qc: &QuorumCertificate) -> bool {
        let height = self.tree.get(&qc.block_hash).map_or(self.tip_ledger().height().saturating_add(1), |e| e.block.height());
        qc.votes.iter().all(|v| self.validator_scheme_allowed_at(&v.voter, &v.signature, height))
    }

    /// Ledger state on top of the block the next proposal would extend.
    pub fn tip_ledger(&self) -> &Ledger {
        self.tree
            .get(&self.high_qc.block_hash)
            .map(|e| &e.ledger_after)
            .unwrap_or(&self.committed_ledger)
    }
    pub fn safety_state(&self) -> SafetyState {
        SafetyState {
            view: self.view,
            high_qc: self.high_qc.clone(),
            locked_qc: self.locked_qc.clone(),
            last_voted_view: self.last_voted_view,
            voted: self.voted.iter().map(|(view, hash)| (*view, *hash)).collect(),
            last_proposed_view: self.last_proposed_view,
        }
    }

    /// The equivocation evidence detected since the last call (audit v6, STAKE-1), as
    /// `Action::Equivocation`s: `on_proposal` refuses the second block with an error, which
    /// carries no actions, so the node collects the evidence here after every message. Empty on
    /// a chain without `staking.slashing`, where nothing is recorded.
    pub fn take_equivocations(&mut self) -> Vec<Action> {
        std::mem::take(&mut self.evidence)
    }

    /// The blocks `Action::PersistPending` carries (audit v5, CON-4): every block this replica
    /// holds on the chain from the committed head (exclusive) up to the high QC's block, and up
    /// to the locked block when the lock is not on that chain — the same set `evict_for_room`
    /// keeps — in height order, so `resume` can re-execute each on its parent. Empty when
    /// neither certified block is held (the fetch case), which storage writes as "nothing".
    pub fn certified_chain_blocks(&self) -> Vec<Block> {
        let keep = self.certified_chain();
        let mut blocks: Vec<Block> = keep
            .iter()
            .filter(|h| **h != self.committed_hash)
            .filter_map(|h| self.tree.get(h).map(|e| e.block.clone()))
            .collect();
        blocks.sort_by(|a, b| a.height().cmp(&b.height()).then_with(|| a.hash().cmp(&b.hash())));
        blocks
    }

    /// The highest QC this replica holds that certifies a block it holds (audit v5, CON-4): the
    /// head's, the lock's when the locked block is held, and every certificate a tree entry
    /// remembers for its block (a child's `justify`, or a QC that was the high QC). What
    /// `high_qc` falls to when its own block is unobtainable — never blindly the head's: a
    /// replica holding certified pending blocks above its head that fell back to the head's QC
    /// proposed a sibling of the first pending block, which nobody could vote for (chain 14,
    /// 2026-09-24).
    fn highest_held_qc(&self) -> QuorumCertificate {
        let mut best = self.head_qc.clone();
        let candidates = std::iter::once(&self.locked_qc).chain(self.tree.values().filter_map(|e| e.qc.as_ref()));
        for qc in candidates {
            if qc.view > best.view && self.tree.contains_key(&qc.block_hash) {
                best = qc.clone();
            }
        }
        best
    }

    /// Remember `qc` as the certificate of its block, when this replica holds the block. A block
    /// is certified in one view only, so the first one seen is the one.
    fn remember_qc(&mut self, qc: &QuorumCertificate) {
        if let Some(entry) = self.tree.get_mut(&qc.block_hash) {
            if entry.qc.is_none() {
                entry.qc = Some(qc.clone());
            }
        }
    }

    /// This replica's signed word, at its current view, that it does not hold `hash` (audit v4,
    /// CON-4; the view since CN-3), for the node's answer to a by-hash fetch it cannot serve.
    /// `None` without a signer — an observer's word carries no stake — and `None` while the block
    /// sits in the tree or in the orphan pool: a replica holding it, parent or not, does not
    /// attest otherwise (scan 2026-09-27, CN-3 — a lagging validator used to sign for a block it
    /// kept as an orphan).
    ///
    /// Audit v6, CON-4 (the signer side, C3 of the 2026-09-21 design): `None` too for a block this
    /// replica **voted for** (the persisted `voted` record) and for the block it is **locked on**.
    /// A validator that voted for a block and restarted before the block was certified locally
    /// no longer holds it — the pending set keeps certified blocks only — and used to sign that
    /// it did not, the false word the counterexample needs from an honest validator (two
    /// Byzantine keys plus a restart of honest ones released a lock on chain 18's shape). Its
    /// vote is in the certificate; it does not get to say the block is not there.
    pub fn not_held(&self, hash: &Hash) -> Option<NotHeld> {
        if self.tree.contains_key(hash) || self.holds_orphan(hash) {
            return None;
        }
        if self.voted_for(hash) || (self.locked_qc.block_hash == *hash && self.locked_qc.view > self.head_qc.view) {
            return None;
        }
        self.signer.as_ref().map(|k| NotHeld::sign(k, &self.cfg.genesis_hash, hash, self.view))
    }

    /// Whether this replica's persisted record holds a vote for `hash` above the committed head.
    pub fn voted_for(&self, hash: &Hash) -> bool {
        self.voted.values().any(|h| h == hash)
    }

    /// Whether `hash` is a block waiting in the orphan pool for its parent.
    pub fn holds_orphan(&self, hash: &Hash) -> bool {
        self.orphans.values().flatten().any(|(b, _)| b.hash() == *hash)
    }

    /// Whether a not-held signed at `view` is recent enough to count at this replica's view
    /// (scan 2026-09-27, CN-3).
    fn not_held_is_recent(&self, view: u64) -> bool {
        view.saturating_add(NOT_HELD_VIEW_WINDOW) >= self.view
    }

    /// The stake of the current set's validators that have attested not holding `hash`, each
    /// counted once and only while its word is recent ([`NOT_HELD_VIEW_WINDOW`]).
    pub fn not_held_stake(&self, hash: &Hash) -> u128 {
        self.not_held
            .get(hash)
            .map(|signers| {
                signers
                    .iter()
                    .filter(|(_, view)| self.not_held_is_recent(**view))
                    .filter_map(|(a, _)| self.current.get(a))
                    .map(|v| v.stake)
                    .sum()
            })
            .unwrap_or(0)
    }

    /// Record a peer's signed not-held for the locked block (audit v4, CON-4). Counts only an
    /// attestation for the block this replica is locked on above its head and does not hold,
    /// from a validator of the *current* set (a member of an earlier epoch's set counts
    /// nothing), with a signature over this chain's genesis, whose signer's view is above the
    /// locked QC's and within [`NOT_HELD_VIEW_WINDOW`] of this replica's (CN-3). Returns whether
    /// the signers now hold a quorum — strictly more than two thirds of the set's stake.
    ///
    /// **The lock is no longer released on it** (audit v6, CON-4, decision D23). v0.5.4 lowered
    /// the lock on a third of the stake and v0.5.5 on a quorum, and the model still had a
    /// counterexample on chain 18's shape — 26 equal validators, quorum 18: eight Byzantine words
    /// plus three honest validators that lost the block (or two plus a restart of honest ones)
    /// release a lock whose block did certify, and conflicting blocks commit. That is a safety
    /// failure bought with words, and no count of words fixes it while an honest validator that
    /// lost its state can sign a false one. So a quorum here is *evidence for the operator* and
    /// nothing else: it is logged once, and the lock stands until a proposal whose justify
    /// outranks it arrives (`try_vote`'s first disjunct — the protocol's own release), the block
    /// is fetched, or the operator clears the lock offline (`rand-node safety release-lock`,
    /// which refuses to run beside a live node and prints what it gives up).
    ///
    /// What this costs: a validator locked on a block nobody can serve stays silent until one of
    /// those three. Since v0.5.5 every certified block above the head is persisted before the
    /// lock that names it (`Action::PersistPending`), so a lock on a block its own replica does
    /// not hold means lost state, not a restart — the case the automatic release was built for
    /// (chain 14, 2026-09-24) no longer arises from a whole-fleet restart.
    pub fn record_not_held(&mut self, n: &NotHeld) -> bool {
        let locked = self.locked_qc.block_hash;
        // Evidence for any other hash is stale — the lock moved on — or never mattered.
        self.not_held.retain(|h, _| *h == locked);
        if n.hash != locked || self.locked_qc.view <= self.head_qc.view || self.tree.contains_key(&locked) {
            return false;
        }
        if n.view <= self.locked_qc.view || !self.not_held_is_recent(n.view) {
            return false;
        }
        let signer = n.signer.address();
        if !self.current.contains(&signer) || !n.verify(&self.cfg.genesis_hash) {
            return false;
        }
        let had_quorum = self.current.has_quorum(self.not_held_stake(&locked));
        let seen = self.not_held.entry(locked).or_default().entry(signer).or_insert(n.view);
        *seen = (*seen).max(n.view);
        let stake = self.not_held_stake(&locked);
        if !self.current.has_quorum(stake) {
            return false;
        }
        if !had_quorum {
            tracing::error!(
                "locked block {:?} (view {}) is attested unheld by a quorum of the stake. The lock is NOT released \
                 automatically (audit v6, CON-4): it yields to a proposal whose justify outranks it, or to the block \
                 arriving. If this validator stays silent, stop it and run `rand-node safety release-lock`.",
                locked,
                self.locked_qc.view,
            );
        }
        true
    }

    /// Action to arm the timer for the current view. Call once after construction.
    pub fn start(&mut self) -> Vec<Action> {
        let mut out = vec![self.schedule_timeout()];
        self.maybe_ready_to_propose(&mut out);
        out
    }

    /// Liveness escape hatch. If `high_qc` certifies a block this replica cannot obtain
    /// (every peer that had it is gone or unreachable), drop back to the highest QC whose
    /// block is known — the highest certified pending block it holds, else the committed head
    /// (audit v5: it used to be the head unconditionally, which made a leader holding certified
    /// pending blocks propose a sibling of the first of them). Safe: nothing past the head is
    /// committed, so no committed block can be contradicted; replicas locked on the abandoned
    /// branch simply withhold their vote until a newer QC releases their lock.
    /// Returns actions (possibly `ReadyToPropose`); an empty vec means nothing changed.
    ///
    /// The *lock* is not touched here any more (audit v4, CON-4). It used to be lowered on the
    /// same evidence — `MAX_FETCH_ATTEMPTS` failed fetches, each an unsigned `Block(None)` or a
    /// timeout from a peer chosen by an unsigned status — which let eight sybils take back any
    /// honest validator's promise. `high_qc` is liveness state and keeps this fallback; the lock
    /// is not released on anyone's word at all since audit v6 ([`record_not_held`](Self::record_not_held)
    /// only counts the evidence) — it yields to a higher justify, the block arriving, or the
    /// operator's offline override. The whole-fleet-restart case that motivated the old release
    /// is covered by the persisted certified chain (`resume`).
    pub fn fallback_high_qc(&mut self, unobtainable: &Hash) -> Vec<Action> {
        let mut out = Vec::new();
        if self.high_qc.block_hash != *unobtainable || self.tree.contains_key(unobtainable) {
            return out;
        }
        let held = self.highest_held_qc();
        tracing::warn!(
            "high QC (view {}) certifies an unobtainable block {:?}; falling back to the highest held QC (view {}, head view {})",
            self.high_qc.view,
            unobtainable,
            held.view,
            self.head_qc.view
        );
        self.unobtainable.insert(*unobtainable);
        self.high_qc = held;
        self.refresh_current_set();
        self.maybe_ready_to_propose(&mut out);
        out
    }

    // ---- inbound -----------------------------------------------------------

    /// `now_ms` is the replica's wall clock, carried through to proposals so a leader never
    /// stamps a block behind its parent.
    pub fn on_message(&mut self, msg: ConsensusMessage, now_ms: u64) -> Result<Vec<Action>, ConsensusError> {
        match msg {
            ConsensusMessage::Proposal(b) => self.on_proposal(b, now_ms),
            ConsensusMessage::Vote(v) => self.on_vote(v),
            ConsensusMessage::NewView(nv) => self.on_new_view(nv),
        }
    }

    pub fn on_proposal(&mut self, block: Block, now_ms: u64) -> Result<Vec<Action>, ConsensusError> {
        self.on_proposal_with(block, now_ms, None)
    }

    /// [`Self::on_proposal`], with the apply step possibly done already, off the loop
    /// ([`PreApplied`]). Every check before the apply runs here, unchanged and in the same order,
    /// and everything after it too: only the clone, sidecar and apply of the parent's post-state
    /// are replaced, and only when `pre` was computed on this block's parent and that parent is
    /// still in the tree. A `pre` that is not used is dropped; the block is applied as always.
    pub fn on_proposal_with(&mut self, block: Block, now_ms: u64, pre: Option<PreApplied>) -> Result<Vec<Action>, ConsensusError> {
        let mut out = Vec::new();
        let hash = block.hash();
        if self.tree.contains_key(&hash) {
            return Ok(out);
        }
        self.check_before_parent(&block)?;
        // The set of a block's epoch is derived from its branch, so the parent comes first.
        let parent_hash = block.parent();
        if !self.tree.contains_key(&parent_hash) {
            let bytes = self.check_orphan(&block)?;
            self.add_orphan(block, bytes);
            return Err(ConsensusError::UnknownParent(parent_hash));
        }
        self.check_against_parent(&block)?;
        // One block per (view, leader) (audit v4, CON-3). Checked once the signature and the
        // leader are known, so the first block is the leader's own evidence: a second, different
        // one for the same view is an equivocation, refused and logged with both hashes.
        if let Some(first) = self.equivocated(&block, &hash) {
            tracing::warn!(
                view = block.view(),
                proposer = %block.proposer(),
                first = ?first,
                second = ?hash,
                "leader equivocated: a second block for a view it already proposed in"
            );
            // Audit v6, STAKE-1: keep both signed headers as evidence — the first block's,
            // still in the tree, and this one's, whose signature was verified above — for
            // the node to turn into a `SlashEquivocation`. Only on a chain that slashes
            // (elsewhere the pair would be held for nothing), only while the first block is
            // still held (its header and signature are what the tree keeps), bounded.
            let slashes = self.committed_ledger.staking().is_some_and(|s| s.slashing.is_some());
            if slashes && self.evidence.len() < MAX_EVIDENCE_HELD {
                if let Some(entry) = self.tree.get(&first) {
                    let held = crate::types::actions::SignedHeader { header: entry.block.header.clone(), signature: entry.block.signature.clone() };
                    let refused = crate::types::actions::SignedHeader { header: block.header.clone(), signature: block.signature.clone() };
                    let (first, second) = crate::types::actions::SignedHeader::ordered(held, refused);
                    self.evidence.push(Action::Equivocation { first, second });
                }
            }
            return Err(ConsensusError::Equivocation { view: block.view(), first, second: hash });
        }
        let parent_set = self.check_justify_parent(&block)?;
        if !self.qc_schemes_allowed(&block.header.justify)
            || !self.verified_qcs.check(&self.cfg.domain, &block.header.justify, &parent_set)
        {
            return Err(ConsensusError::BadJustify);
        }
        self.check_justify_view(&block)?;
        let parent = &self.tree[&parent_hash];
        // The shielded chain reads no clock: `time` is bounded in block heights (spec §7
        // item 5), so a block's timestamp constrains nothing a replica must agree on. A
        // proposer still never moves it backwards (see `propose`). The one exception is a
        // bridged chain, where block time decides guardian-set expiry and the mint-cap day —
        // `apply_block` below refuses a rewind there with `BlockError::TimestampRewind` and a
        // leap past the parent with `BlockError::TimestampLeap` (B2's step rule), which reach
        // this function's caller as `ConsensusError::Execution` like any other block rule. B2's
        // drift rule is a vote rule, applied at `try_vote` below: never a validity rule.
        // RPL-3: a perps chain's block time is consensus input too (`Ledger::bounds_block_time`).
        let bridged = parent.ledger_after.bounds_block_time();

        // Execute on top of the parent's state. A full tree first sheds what is not on the
        // certified chain (audit v4, CON-3), so a leader's siblings can never crowd out the
        // proposal that extends the high QC.
        if self.tree.len() >= self.cfg.max_tree_blocks {
            self.evict_for_room();
        }
        if self.tree.len() >= self.cfg.max_tree_blocks {
            return Err(ConsensusError::TreeFull);
        }
        // `execute_and_insert` looks the parent up again and refuses with `UnknownParent` if it
        // is gone; that re-lookup, not `evict_for_room`'s choice, is what keeps the apply safe.
        self.execute_and_insert(&block, pre)?;
        self.refresh_current_set();

        // A valid proposal for view v moves us into view v.
        let justify = block.header.justify.clone();
        self.update_high_qc(&justify, &mut out);
        // The block the high QC already named arrived (a fetch, or an orphan's parent): the
        // certified chain is whole again, so persist it (audit v5, CON-4). `update_high_qc`
        // persists on the other order — the QC arriving after the block.
        if self.high_qc.block_hash == hash {
            out.push(Action::PersistPending(self.certified_chain_blocks()));
        }
        // A proposal does not move the view (audit v6, CH-1). Its justify does, when it certifies
        // the view before (`update_high_qc` above entered `justify.view + 1`); a proposal for a
        // view this replica has no evidence for yet is kept — it is valid — and voted for when
        // the replica gets there (`enter_view`). Before, a leader whose turn lay within the
        // eight-view proposal window proposed early, every replica followed it into that view,
        // and the honest leaders between were skipped: the same lever as the NewView, shorter.
        self.update_lock_and_commit(&block, &mut out);
        // B2's vote rule (bridge hardening spec §3): on a bridged chain, no vote for a block
        // more than `MAX_CLOCK_DRIFT_MS` ahead of this replica's clock. The block stays in the
        // tree — it is valid, and a quorum of validators whose clocks agree with it may still
        // certify it. Sync's replay calls the ledger's `apply_block_for_sync` itself and never
        // comes through here.
        if !(bridged && block.header.timestamp_ms > now_ms.saturating_add(super::MAX_CLOCK_DRIFT_MS)) {
            if block.view() > self.view {
                // Ahead of this replica's view (audit v6, CH-1): held, voted for on arrival there.
                self.deferred.entry(block.view()).or_insert(hash);
            } else {
                self.try_vote(&block, &mut out);
            }
        }
        self.maybe_ready_to_propose(&mut out);

        // Children that were waiting for this block.
        if let Some(children) = self.orphans.remove(&hash) {
            self.orphan_count -= children.len();
            self.orphan_bytes -= children.iter().map(|(_, bytes)| bytes).sum::<usize>();
            for (child, _) in children {
                if let Ok(more) = self.on_proposal(child, now_ms) {
                    out.extend(more);
                }
            }
        }
        Ok(out)
    }

    /// `on_proposal`'s refusals that need neither the parent nor any state but the view and the
    /// committed height, in its order: the view range and window, a stale height, the signature.
    fn check_before_parent(&self, block: &Block) -> Result<(), ConsensusError> {
        if block.view() > self.view.saturating_add(MAX_VIEW_AHEAD) {
            return Err(ConsensusError::ViewOutOfRange { view: block.view() });
        }
        // The proposal window (audit v4, CON-3): a block for a view far past this replica's is
        // refused before its signature is even checked, and is not kept as an orphan either —
        // the view moves on QCs and NewViews, and a far-behind replica catches up through sync.
        if block.view() > self.view.saturating_add(PROPOSAL_VIEW_WINDOW) {
            return Err(ConsensusError::ViewTooFarAhead { view: block.view(), current: self.view });
        }
        if block.height() <= self.committed_height {
            return Err(ConsensusError::Stale(block.height()));
        }
        if !self.validator_scheme_allowed_at(&block.header.proposer, &block.signature, block.height())
            || !block.verify_signature(&self.cfg.domain)
        {
            return Err(ConsensusError::BadSignature);
        }
        // A pruned-marker proof (audit v10, CON-101): the marker hashes to the raw transaction's
        // id, so this body has an honest block's hash and the leader's own signature over it;
        // the apply refuses it, but only after it has taken the honest block's place in flight
        // on a node. Refused here on its body — in `on_proposal` and the precheck alike, before
        // the parent is looked up — so the honest copy under the same hash is still taken.
        if let Some(index) = block.pruned_form_index() {
            return Err(BlockError::MarkerFormInProposal { index }.into());
        }
        Ok(())
    }

    /// `on_proposal`'s refusals against the held parent, in its order: the view increases, the
    /// height is the parent's plus one, and the proposer leads the view in the block's epoch.
    /// The parent must be in the tree.
    fn check_against_parent(&self, block: &Block) -> Result<(), ConsensusError> {
        let parent_hash = block.parent();
        let parent = &self.tree[&parent_hash];
        let (parent_height, parent_view) = (parent.block.height(), parent.block.view());
        // Pin the block to its parent before deriving anything from its height: the epoch of an
        // unchecked height is attacker-chosen, and each distinct one would be a fresh register
        // walk and a fresh cache entry keyed on a parent that never leaves the tree.
        if block.view() <= parent_view {
            return Err(ConsensusError::ViewNotIncreasing { block: block.view(), parent: parent_view });
        }
        if block.height() != parent_height + 1 {
            return Err(ConsensusError::BadHeight { block: block.height(), parent: parent_height });
        }
        let Some(set) = self.shared_set_for_height(block.height(), &parent_hash) else {
            return Err(ConsensusError::UnknownEpochSet(self.epoch(block.height())));
        };
        if block.proposer() != set.leader(block.view()) {
            return Err(ConsensusError::WrongLeader(block.view()));
        }
        Ok(())
    }

    /// The block this replica already holds from `block`'s leader for `block`'s view, when it is
    /// not `block` (`hash`): an equivocation. Reads only.
    fn equivocated(&self, block: &Block, hash: &Hash) -> Option<Hash> {
        self.proposed.get(&(block.view(), block.proposer())).copied().filter(|first| first != hash)
    }

    /// `on_proposal`'s justify refusals before the certificate's signatures: it names the
    /// parent, and the parent's epoch set is known — returned, for the certificate check. The
    /// parent must be in the tree.
    fn check_justify_parent(&self, block: &Block) -> Result<Arc<ValidatorSet>, ConsensusError> {
        let parent_hash = block.parent();
        if block.header.justify.block_hash != parent_hash {
            return Err(ConsensusError::JustifyParentMismatch);
        }
        let parent = &self.tree[&parent_hash];
        let (parent_height, grandparent) = (parent.block.height(), parent.block.parent());
        // `justify` certifies the parent, so it is the parent's own epoch that voted for it.
        self.shared_set_for_height(parent_height, &grandparent).ok_or_else(|| ConsensusError::UnknownEpochSet(self.epoch(parent_height)))
    }

    /// `on_proposal`'s last justify refusal, after the certificate's signatures: it is for the
    /// parent's view. The parent must be in the tree.
    fn check_justify_view(&self, block: &Block) -> Result<(), ConsensusError> {
        let parent_view = self.tree[&block.parent()].block.view();
        if block.header.justify.view != parent_view && !block.header.justify.is_genesis() {
            return Err(ConsensusError::BadJustify);
        }
        Ok(())
    }

    /// Whether [`Self::on_proposal`] would get as far as the apply with `block`, for the node's
    /// off-loop apply ([`PreApplied`]): a block refused here is delivered on the loop instead,
    /// so a proposal a cheap check refuses never costs a worker's apply, and a copy of an
    /// honest block's hash that is not that block (a forged signature; GOSSIP-2's repeated tail)
    /// never takes its place. Runs `on_proposal`'s pre-execute refusals through the same code,
    /// reading only — the view range and window, a stale height, the signature, the parent
    /// (`UnknownParent` when it is not held and the block passes `check_orphan`, whose refusal
    /// is returned otherwise; nothing is orphaned), its view and height, the
    /// leader, an equivocation (no evidence kept), the justify's parent and set and view — plus
    /// [`Block::transaction_list_fault`], in place of the apply that would refuse it. Two checks
    /// are left to `on_proposal`: the certificate's signatures (verified there once, through
    /// the verified-QC cache, which this read-only path does not fill) and the tree's room.
    pub fn precheck_proposal(&self, block: &Block) -> Result<(), ConsensusError> {
        self.check_before_parent(block)?;
        // Before the parent, so a block that waits for its parent is screened for it too (the
        // pruned marker form, CON-101, was refused by `check_before_parent` just above).
        match block.transaction_list_fault() {
            None => {}
            Some(_) if block.verify_tx_root() => return Err(BlockError::RepeatedTransaction.into()),
            Some(_) => return Err(BlockError::TxRootMismatch.into()),
        }
        let parent_hash = block.parent();
        if !self.tree.contains_key(&parent_hash) {
            // The orphan checks `on_proposal` runs on such a block (final review I1): a block that
            // waits for its parent must be one the replica would keep as an orphan — a proposer
            // that leads its view in the current or next set, a height and view that can link,
            // the transaction count and byte cap, a justify no larger than a set. Without them a
            // key that leads no view, signing its own header, could take every waiting place.
            self.check_orphan(block)?;
            return Err(ConsensusError::UnknownParent(parent_hash));
        }
        self.check_against_parent(block)?;
        let hash = block.hash();
        if let Some(first) = self.equivocated(block, &hash) {
            return Err(ConsensusError::Equivocation { view: block.view(), first, second: hash });
        }
        self.check_justify_parent(block)?;
        self.check_justify_view(block)
    }

    /// Execute `block` on its parent's state and put it in the tree: the one insertion path,
    /// shared by `on_proposal` and the locked block's restore. The parent must be in the tree.
    /// A `pre` computed on that same parent ([`PreApplied`]) stands in for the clone, sidecar and
    /// apply; any other `pre` is dropped and the block is applied here.
    fn execute_and_insert(&mut self, block: &Block, pre: Option<PreApplied>) -> Result<(), ConsensusError> {
        let hash = block.hash();
        let parent_hash = block.parent();
        let parent = self.tree.get(&parent_hash).ok_or(ConsensusError::UnknownParent(parent_hash))?;
        // `parent` was found just above, so a `pre` on the same hash is a result on this very
        // post-state; any other is dropped.
        let applied = match pre {
            Some(pre) if pre.parent == parent_hash => pre.result,
            _ => {
                let mut ledger = parent.ledger_after.clone();
                let sidecar = self.covered_sidecar(block)?;
                // Every proof is verified here; on a node the executor is its verify cache, which
                // answers a proof the pool already verified (the verified-fold spec, §2).
                ledger.apply_block_for_sync(block, &sidecar, &[], self.executor.as_ref()).map(|receipts| (ledger, receipts))
            }
        };
        let (ledger, receipts) = applied.map_err(Self::apply_error)?;
        self.tree.insert(hash, Entry { block: block.clone(), ledger_after: ledger, receipts, qc: None });
        self.proposed.insert((block.view(), block.proposer()), hash);
        while self.proposed.len() > MAX_PROPOSED_KEYS {
            self.proposed.pop_first();
        }
        // The child's `justify` is the parent's certificate.
        self.remember_qc(&block.header.justify);
        // The block arrived: whatever was attested about not holding it is moot.
        self.not_held.remove(&hash);
        self.unobtainable.remove(&hash);
        Ok(())
    }

    /// How an apply's refusal reaches `on_proposal`'s caller — the one mapping, whether the
    /// apply ran here or off the loop ([`PreApplied`]).
    fn apply_error(e: BlockError) -> ConsensusError {
        ConsensusError::Execution(e)
    }

    pub fn on_vote(&mut self, vote: Vote) -> Result<Vec<Action>, ConsensusError> {
        let mut out = Vec::new();
        let voter = vote.voter_address();
        let set = self.set_for_vote(&vote.block_hash);
        if !set.contains(&voter) {
            return Err(ConsensusError::NotValidator);
        }
        if vote.view > self.view.saturating_add(MAX_VIEW_AHEAD) {
            return Err(ConsensusError::ViewOutOfRange { view: vote.view });
        }
        // Every validator collects votes and assembles QCs locally: relaying
        // votes only through the next leader loses the QC whenever that leader
        // is down, which breaks finality for the whole three-view pipeline.
        if vote.view < self.high_qc.view || vote.view.saturating_add(1) < self.view {
            return Ok(out); // stale
        }
        // The proposal window bounds votes too (scan 2026-09-26, CONS-1): a vote is for a block
        // proposed in its view, and this replica takes no proposal more than
        // `PROPOSAL_VIEW_WINDOW` views ahead either. Before, one validator's key signed votes for
        // views up to `MAX_VIEW_AHEAD` on junk hashes, which nothing pruned, until the map was
        // full and every honest vote for a new block was dropped — no QC formed again. Ignored
        // like a stale vote rather than refused: a replica a few views behind is not a fault.
        if vote.view > self.view.saturating_add(PROPOSAL_VIEW_WINDOW) {
            return Ok(out);
        }
        if !self.validator_scheme_allowed(&vote.voter, &vote.signature) || !vote.verify(&self.cfg.domain) {
            return Err(ConsensusError::BadVote);
        }
        // One counted vote per (view, voter): a second for another block is an equivocation,
        // not a second key. The first stands, as for a leader's second block (CON-3).
        if let Some(first) = self.vote_of.get(&(vote.view, voter)) {
            if *first != vote.block_hash {
                tracing::warn!(
                    view = vote.view,
                    voter = %voter,
                    first = ?first,
                    second = ?vote.block_hash,
                    "validator equivocated: a second vote for a view it already voted in"
                );
                return Ok(out);
            }
        }
        let key = (vote.view, vote.block_hash);
        if self.pending_votes.len() >= MAX_PENDING_VOTE_KEYS && !self.pending_votes.contains_key(&key) {
            tracing::warn!("vote-key bookkeeping full; dropping vote for view {}", vote.view);
            return Ok(out);
        }
        self.vote_of.insert((vote.view, voter), vote.block_hash);
        let votes = self.pending_votes.entry(key).or_default();
        votes.insert(voter, vote);
        let stake: u128 = votes.keys().filter_map(|a| set.get(a)).map(|v| v.stake).sum();
        if set.has_quorum(stake) {
            let qc = QuorumCertificate { view: key.0, block_hash: key.1, votes: votes.values().cloned().collect() };
            self.pending_votes.remove(&key);
            self.consecutive_timeouts = 0;
            self.update_high_qc(&qc, &mut out);
            self.maybe_ready_to_propose(&mut out);
        }
        Ok(out)
    }

    /// A validator's signed wish to enter `nv.view`, with its high QC — the timeout vote of this
    /// pacemaker (audit v6, CH-1; the 2026-09-21 design's B3).
    ///
    /// Before: any one validator's NewView up to `MAX_VIEW_AHEAD` ahead moved this replica to
    /// that view, and the replica echoed it. A validator announced a view it leads, every honest
    /// replica jumped there, and it withheld its proposal; at each of its turns that broke the run
    /// of three consecutive certified views a commit needs — one key stalled every commit, and
    /// with no slashing only a chain cut removed it.
    ///
    /// Now the message is a vote and nothing more. It is recorded as the sender's latest ask
    /// (`asked`, one slot a validator), its high QC is taken (a verified certificate is evidence
    /// in its own right), and [`Self::pace`] applies the two thresholds:
    ///
    /// - **enter** a view when validators holding a quorum — strictly more than two thirds of
    ///   the stake — ask for it or a later one (a timeout certificate: more than a third of the
    ///   stake is honest and has really timed out);
    /// - **join** — sign this replica's own NewView — when more than a third ask for a view past
    ///   its own: at least one of them is honest, so the view really is failing somewhere, and
    ///   a replica that was away catches up to the others' view without timing out through
    ///   every view between.
    ///
    /// No single key moves anyone: a validator's NewView, however far ahead, changes one slot.
    pub fn on_new_view(&mut self, nv: NewView) -> Result<Vec<Action>, ConsensusError> {
        let mut out = Vec::new();
        // Admission and the quorum below are counted in `current`, so a set known to be for the
        // wrong epoch fails closed rather than refusing legitimate senders as non-validators.
        if let Some(epoch) = self.current_set_epoch_gap() {
            return Err(ConsensusError::UnknownEpochSet(epoch));
        }
        let sender = nv.sender_address();
        if !self.current.contains(&sender) {
            return Err(ConsensusError::NotValidator);
        }
        if nv.view < self.view {
            return Ok(out);
        }
        if nv.view > self.view.saturating_add(MAX_VIEW_AHEAD) {
            return Err(ConsensusError::ViewOutOfRange { view: nv.view });
        }
        // Nothing new from this sender: its slot already says as much or more.
        if self.asked.get(&sender).is_some_and(|asked| *asked >= nv.view) {
            return Ok(out);
        }
        if !self.validator_scheme_allowed(&nv.sender, &nv.signature) || !nv.verify(&self.cfg.domain) {
            return Err(ConsensusError::BadNewView);
        }
        let high_qc_set = self.set_for_qc(&nv.high_qc);
        if !self.qc_schemes_allowed(&nv.high_qc) || !self.verified_qcs.check(&self.cfg.domain, &nv.high_qc, &high_qc_set) {
            return Err(ConsensusError::BadJustify);
        }
        self.update_high_qc(&nv.high_qc.clone(), &mut out);
        self.asked.insert(sender, nv.view);
        self.pace(&mut out);
        Ok(out)
    }

    /// The highest view that validators of the current set holding `enough` of its stake have
    /// asked to enter (their latest NewView is for it or a later one); 0 when no view has that
    /// much behind it.
    fn asked_by(&self, enough: impl Fn(&ValidatorSet, u128) -> bool) -> u64 {
        let mut asks: Vec<(u64, u128)> =
            self.asked.iter().filter_map(|(a, view)| self.current.get(a).map(|v| (*view, v.stake))).collect();
        asks.sort_unstable_by_key(|ask| std::cmp::Reverse(ask.0));
        let mut stake = 0u128;
        for (view, s) in asks {
            stake = stake.saturating_add(s);
            if enough(&self.current, stake) {
                return view;
            }
        }
        0
    }

    /// Whether a quorum has asked for this replica's current view or a later one: the timeout
    /// certificate a leader proposes on when it holds no certificate for the view before.
    fn view_has_timeout_quorum(&self) -> bool {
        self.asked_by(|set, stake| set.has_quorum(stake)) >= self.view
    }

    /// Sign and broadcast this replica's NewView for `view`, and count it.
    fn ask_for(&mut self, view: u64, out: &mut Vec<Action>) {
        let Some(key) = &self.signer else { return };
        let me = key.address();
        self.my_ask = view;
        let nv = NewView::sign(&self.cfg.domain, view, self.high_qc.clone(), key);
        // Counted only while this replica is a validator of the set that counts: an observer's
        // key (or one between epochs) asks for nothing.
        if self.current.contains(&me) {
            self.asked.insert(me, view);
        }
        out.push(Action::Broadcast(ConsensusMessage::NewView(nv)));
    }

    /// The pacemaker's two thresholds over `asked` (audit v6, CH-1), to a fixed point: join a
    /// view more than a third is asking for, enter one a quorum is, and let the leader of the
    /// view this leaves the replica in propose if its turn has come.
    fn pace(&mut self, out: &mut Vec<Action>) {
        if self.current_set_epoch_gap().is_some() {
            return;
        }
        // Validators that have left the set hold no slot.
        let current = self.current.clone();
        self.asked.retain(|a, _| current.contains(a));
        let joinable = self.asked_by(|set, stake| set.has_third(stake));
        if joinable > self.view && self.my_ask < joinable && self.signer.as_ref().is_some_and(|k| current.contains(&k.address())) {
            self.ask_for(joinable, out);
        }
        let entered = self.asked_by(|set, stake| set.has_quorum(stake));
        if entered > self.view {
            self.enter_view(entered, out);
            // A view reached on a timeout certificate has no vote to ride to disk on: written
            // here, so a restart does not bring the replica back asking for a view it had left.
            if self.signer.is_some() {
                out.push(Action::PersistSafety(self.safety_state()));
            }
        }
        self.maybe_ready_to_propose(out);
    }

    /// Pacemaker: the timer for `view` fired.
    ///
    /// The replica **stays in its view** (audit v6, CH-1): it signs a NewView asking for the next
    /// one and arms the timer again. It used to enter the next view on its own timer; now it
    /// enters when a quorum has asked ([`Self::pace`]), so the honest replicas change view
    /// together and a replica that is merely slow does not wander off alone. Each further
    /// timeout in the same view asks for one view later still — a different message, so gossip
    /// does not drop it as a repeat, and one that tells a replica that was away how long the
    /// others have been waiting.
    pub fn on_timeout(&mut self, view: u64) -> Vec<Action> {
        let mut out = Vec::new();
        if view != self.view {
            return out; // stale timer
        }
        self.consecutive_timeouts += 1;
        if self.signer.is_some() {
            let ask = self.my_ask.max(self.view).saturating_add(1);
            self.ask_for(ask, &mut out);
        }
        self.pace(&mut out);
        // Still in the view (no quorum has asked yet): wait again, longer. Entering a view arms
        // its own timer.
        if self.view == view {
            out.push(self.schedule_timeout());
        }
        out
    }

    /// Build, sign and locally process a proposal for `view` at wall-clock
    /// `now_ms`. Invalid transactions are skipped rather than failing the
    /// block.
    pub fn propose(
        &mut self,
        view: u64,
        candidates: Vec<Transaction>,
        now_ms: u64,
    ) -> Result<Vec<Action>, ConsensusError> {
        let Some(signer) = &self.signer else { return Err(ConsensusError::NotReady) };
        // `last_proposed_view` (audit v6, STAKE-1): the durable half of `proposed_in_view`. A
        // leader that restarts in the view it proposed in comes back with `proposed_in_view`
        // false and would sign a second, different header for the same view — the evidence
        // `SlashEquivocation` destroys stake on. Persisted below before the proposal leaves.
        if view != self.view || self.proposed_in_view || view <= self.last_proposed_view || !self.is_leader(view) {
            return Err(ConsensusError::NotReady);
        }
        let parent_hash = self.high_qc.block_hash;
        let Some(parent) = self.tree.get(&parent_hash) else {
            return Err(ConsensusError::UnknownParent(parent_hash));
        };
        // Lead the epoch of the block being built, which is the parent's only mid-epoch.
        let height = parent.block.height() + 1;
        match self.shared_set_for_height(height, &parent_hash) {
            Some(set) if set.leader(view) == signer.address() => {}
            _ => return Err(ConsensusError::NotReady),
        }
        // Block time never moves backwards, whatever this leader's clock says:
        // a lagging clock would otherwise produce a block its peers reject. On a bridged chain
        // it never steps more than `MAX_TIMESTAMP_STEP_MS` past the parent either (B2): after a
        // stall the chain's time catches up a step per block instead of leaping.
        let parent_ms = parent.block.header.timestamp_ms;
        let mut timestamp_ms = now_ms.max(parent_ms);
        if parent.ledger_after.bounds_block_time() {
            timestamp_ms = timestamp_ms.min(parent_ms.saturating_add(crate::ledger::MAX_TIMESTAMP_STEP_MS));
        }
        let mut ledger = parent.ledger_after.clone();
        ledger.set_height(parent.block.height() + 1);
        // Select against the time this block will carry, so a validator
        // re-applying it through `apply_block` reaches the same verdict.
        ledger.set_timestamp_ms(timestamp_ms);
        let me = signer.address();
        // The randomness beacon (genesis `beacon`): the block opens with this validator's
        // reveal, applied through the very rule every replica runs on `transactions[0]`. A
        // validator with no commitment in force, or whose node holds no seed that opens it,
        // cannot build a valid block: it misses the slot (the view times out) and keeps voting.
        // The reveal takes one transaction and its bytes out of what the candidates may fill.
        let mut reveal_tx = None;
        let mut candidates = candidates;
        if let Some(beacon) = ledger.beacon() {
            let reveal = beacon.due_commitment(&me, height).and_then(|c| self.reveals.as_ref().and_then(|s| s.reveal(&c)));
            let Some(reveal) = reveal else {
                tracing::warn!("view {view}: no beacon reveal for this validator at height {height} (no commitment in force, or no seed that opens it): missing the slot");
                return Err(ConsensusError::NotReady);
            };
            let tx = Transaction { chain_id: ledger.chain_id(), bundle: None, action: crate::types::Action::BeaconReveal { reveal } };
            if let Err(e) = ledger.apply_block_reveal(Some(&tx), &me) {
                tracing::warn!("view {view}: this validator's beacon reveal does not apply at height {height}: {e}");
                return Err(ConsensusError::NotReady);
            }
            let max_bytes = ledger.max_block_bytes().saturating_sub(tx.encoded_len());
            let mut used = 0usize;
            let mut kept = Vec::with_capacity(candidates.len());
            for c in candidates {
                if kept.len() >= crate::gas::MAX_BLOCK_TXS - 1 {
                    break;
                }
                let len = c.encoded_len();
                if used.saturating_add(len) > max_bytes {
                    continue;
                }
                used += len;
                kept.push(c);
            }
            candidates = kept;
            reveal_tx = Some(tx);
        }
        let mut txs = Vec::with_capacity(candidates.len());
        // The aggregate selection (spec §3.4): at most one `Aggregate` per block — the largest
        // cover set among the candidates that apply, ties to the lowest proof hash. The rest
        // stay pooled for a later block; a cover set the store cannot cover skips its own
        // candidate, never the block.
        let mut aggregates: Vec<(usize, crate::types::Transaction)> = Vec::new();
        let mut ordinary = Vec::new();
        for (i, tx) in candidates.into_iter().enumerate() {
            if matches!(tx.action, crate::types::Action::Aggregate { .. }) {
                aggregates.push((i, tx));
            } else {
                ordinary.push(tx);
            }
        }
        aggregates.sort_by(|(_, a), (_, b)| {
            let (crate::types::Action::Aggregate { covers: ca, proof: pa, .. }, crate::types::Action::Aggregate { covers: cb, proof: pb, .. }) =
                (&a.action, &b.action)
            else {
                unreachable!("filtered above")
            };
            cb.len().cmp(&ca.len()).then_with(|| Hash::digest(pa).cmp(&Hash::digest(pb)))
        });
        // Phase 2 (spec §7.1): the calls' gas, for the controller at the block's end — summed
        // exactly as `apply_block_for_sync` sums its receipts.
        let mut call_gas = 0u64;
        // Candidates apply to the running ledger directly (spec 2026-10-05, plan correction 2): a
        // clone per candidate was 2 000 clones a block. `apply_tx_checked` says how a candidate
        // failed (final review F1). A refusal by validation wrote nothing, so the candidate is
        // skipped for free — the mempool offers contending RPL-2 invokes together and lets this
        // trial apply decide, so refusals are routine. A half-apply (the action step failed after
        // the bundle was written) is undone by rebuilding from the pre-loop ledger and replaying
        // the accepted ones in order. Deterministic, so the replay cannot fail; if it ever did, the
        // block closes with no ordinary transactions rather than a wrong root. On a node the
        // executor is its verify cache, so a candidate's proofs, verified at the pool, are answered
        // from it here rather than verified a second time. Only half-applies count against
        // MAX_PROPOSE_REPLAYS; past it the block closes with what it has.
        let base = ledger.clone();
        let mut replays = 0usize;
        for tx in ordinary {
            match ledger.apply_tx_checked(&tx, &me, self.executor.as_ref()) {
                Ok(receipt) => {
                    call_gas = call_gas.saturating_add(receipt.map_or(0, |r| r.gas_used));
                    txs.push(tx);
                }
                Err(crate::ledger::ApplyFailure::Refused(_)) => continue,
                Err(crate::ledger::ApplyFailure::HalfApplied(_)) => {
                    replays += 1;
                    ledger = base.clone();
                    call_gas = 0;
                    let mut replayed = true;
                    for t in &txs {
                        match ledger.apply_tx(t, &me, self.executor.as_ref()) {
                            Ok(r) => call_gas = call_gas.saturating_add(r.map_or(0, |r| r.gas_used)),
                            Err(_) => {
                                replayed = false;
                                break;
                            }
                        }
                    }
                    if !replayed {
                        ledger = base.clone();
                        call_gas = 0;
                        txs.clear();
                        break;
                    }
                    if replays >= MAX_PROPOSE_REPLAYS {
                        break;
                    }
                }
            }
        }
        // The aggregate's trial apply runs where its place in the block is: after the ordinary
        // transactions, so the proposer's state root is the one every validator recomputes in
        // list order.
        for (_, tx) in aggregates {
            let crate::types::Action::Aggregate { covers, .. } = &tx.action else { unreachable!() };
            let Some(c) = self.covered.as_ref().and_then(|s| s.covered(covers)) else { continue };
            let mut trial = ledger.clone();
            if trial.apply_aggregate(&tx, &c, self.executor.as_ref()).is_ok() {
                ledger = trial;
                txs.push(tx);
                break;
            }
        }
        // The reveal goes first in the list, where the block rule reads it. It was applied
        // before `base` was taken, so no replay above undoes it and none re-applies it.
        if let Some(tx) = reveal_tx {
            txs.insert(0, tx);
        }
        // The same block-end steps `apply_block_for_sync` runs before it recomputes the root.
        let (bytes_used, gas_used) = ledger.block_usage(&txs, call_gas);
        ledger.close_block(height, &me, bytes_used, gas_used, self.executor.as_ref());
        let header = BlockHeader {
            height: parent.block.height() + 1,
            view,
            parent: parent_hash,
            proposer: signer.public_key().clone(),
            timestamp_ms,
            tx_root: Block::tx_root(&txs),
            state_root: ledger.state_root(),
            justify: self.high_qc.clone(),
        };
        let block = Block::sign(&self.cfg.domain, header, txs, signer);
        self.proposed_in_view = true;
        self.last_proposed_view = view;
        // On disk before the broadcast (audit v6, STAKE-1): `PersistSafety` is executed before
        // any later action in its batch, so the proposal never leaves a node that could forget
        // it proposed in this view.
        let mut out = vec![Action::PersistSafety(self.safety_state()), Action::Broadcast(ConsensusMessage::Proposal(block.clone()))];
        // The leader's own clock is "now": its vote on its own block follows B2's drift rule
        // like any validator's. `timestamp_ms` exceeds `now_ms` only when the parent already
        // did (monotonicity), so a leader withholds its own vote only when its clock lags the
        // certified parent by more than the drift bound. `now_ms` is read nowhere else here.
        out.extend(self.on_proposal(block, now_ms)?);
        Ok(out)
    }

    // ---- internals ---------------------------------------------------------

    fn timeout_for(&self) -> Duration {
        let mult = 1u32 << self.consecutive_timeouts.min(10);
        (self.cfg.base_timeout * mult).min(self.cfg.max_timeout)
    }

    fn schedule_timeout(&self) -> Action {
        Action::ScheduleTimeout { view: self.view, duration: self.timeout_for() }
    }

    fn enter_view(&mut self, view: u64, out: &mut Vec<Action>) {
        debug_assert!(view > self.view);
        self.view = view;
        self.proposed_in_view = false;
        // drop stale bookkeeping
        let keep = self.pending_votes.split_off(&(view.saturating_sub(1), Hash::ZERO));
        self.pending_votes = keep;
        self.vote_of.retain(|(v, _), _| *v >= view.saturating_sub(1));
        out.push(self.schedule_timeout());
        // The proposal for this view may have arrived before the evidence for the view did
        // (audit v6, CH-1): it was kept, and gets its vote now.
        let held = self.deferred.remove(&view).and_then(|h| self.tree.get(&h)).map(|e| e.block.clone());
        self.deferred = self.deferred.split_off(&view);
        if let Some(block) = held {
            self.try_vote(&block, out);
        }
    }

    fn update_high_qc(&mut self, qc: &QuorumCertificate, out: &mut Vec<Action>) {
        self.remember_qc(qc);
        // A QC on a block that proved unobtainable is not believed again until the block turns
        // up: raising the high QC to it would only send this replica back to the fetch that
        // already failed everywhere, and — re-announced by every NewView — keep it there.
        if self.unobtainable.contains(&qc.block_hash) && !self.tree.contains_key(&qc.block_hash) {
            return;
        }
        if qc.view > self.high_qc.view {
            self.high_qc = qc.clone();
            self.refresh_current_set();
            // The certified chain grew by a block this replica holds: persist it (audit v5,
            // CON-4). A QC on a block not held persists nothing new — the block arrives through
            // `on_proposal`, which persists then.
            if self.tree.contains_key(&qc.block_hash) {
                out.push(Action::PersistPending(self.certified_chain_blocks()));
            }
        }
        // A certificate for view `q` is a quorum's word that `q` is done (audit v6, CH-1): the
        // one other way into a view besides a timeout certificate, whichever path the QC came
        // by — assembled from votes, a proposal's justify, a NewView's high QC. Every caller has
        // verified it.
        if qc.view.saturating_add(1) > self.view {
            self.enter_view(qc.view.saturating_add(1), out);
        }
    }

    /// Leader of the current view proposes once it holds a QC for view-1 or a
    /// quorum of NewView messages for this view, and knows the block to extend.
    fn maybe_ready_to_propose(&mut self, out: &mut Vec<Action>) {
        // A view already proposed in — in this process or, via `last_proposed_view`, before a
        // restart — is not proposed in again (audit v6, STAKE-1).
        if self.signer.is_none() || self.proposed_in_view || self.view <= self.last_proposed_view || !self.is_leader(self.view) {
            return;
        }
        let have_qc = self.high_qc.view.saturating_add(1) == self.view;
        let have_new_views = self.view_has_timeout_quorum();
        if !(have_qc || have_new_views) {
            return;
        }
        if !self.tree.contains_key(&self.high_qc.block_hash) {
            out.push(Action::FetchBlock(self.high_qc.block_hash));
            return;
        }
        if !out.iter().any(|a| matches!(a, Action::ReadyToPropose { .. })) {
            out.push(Action::ReadyToPropose { view: self.view });
        }
    }

    /// Chained HotStuff lock and three-chain commit rules, evaluated on `b_star`.
    fn update_lock_and_commit(&mut self, b_star: &Block, out: &mut Vec<Action>) {
        // b'' is certified by b*.justify; b' by b''.justify; b by b'.justify.
        let b2_hash = b_star.header.justify.block_hash;
        let Some(b2) = self.tree.get(&b2_hash) else { return };
        let b2_justify = b2.block.header.justify.clone();
        if b2_justify.view > self.locked_qc.view {
            self.locked_qc = b2_justify.clone();
        }
        let b1_hash = b2_justify.block_hash;
        let Some(b1) = self.tree.get(&b1_hash) else { return };
        let b1_justify = b1.block.header.justify.clone();
        let b_hash = b1_justify.block_hash;
        let Some(b) = self.tree.get(&b_hash) else { return };
        // Chained HotStuff commit rule: the QCs certifying b, b1 and b2 must sit in
        // three consecutive views. Parent links are already enforced to equal justify
        // links, so this is a three-chain — but without the view check two forks can
        // ratchet past each other's locks (each new QC's justify outranks the other's
        // lock) and finalize conflicting blocks at the same height.
        let qc_b = b1_justify.view;
        let qc_b1 = b2_justify.view;
        let qc_b2 = b_star.header.justify.view;
        if !consecutive_views(qc_b, qc_b1, qc_b2) {
            return;
        }
        let target_height = b.block.height();
        if target_height <= self.committed_height {
            return;
        }
        // Collect the path from committed head (exclusive) to b (inclusive).
        let mut path: Vec<(Hash, QuorumCertificate)> = Vec::new();
        let mut cur = b_hash;
        let mut cert = b1_justify; // certifies b
        loop {
            let entry = self.tree.get(&cur).expect("ancestor present");
            if entry.block.height() <= self.committed_height {
                break;
            }
            path.push((cur, cert.clone()));
            cert = entry.block.header.justify.clone();
            cur = entry.block.parent();
        }
        if cur != self.committed_hash {
            // b does not descend from our committed head. Every ancestor on this path was in the
            // tree (the walk above would have panicked otherwise), so this is not "we are behind":
            // it is a certified three-chain on a branch that contradicts what this replica has
            // already committed. Ignoring it left the node serving a finality answer it had just
            // been shown to be wrong about, which is how a double-spend against this node's users
            // goes unnoticed. Hand it to the node layer as fatal.
            tracing::error!(
                committed = ?self.committed_hash,
                attempted = ?b_hash,
                "commit path does not reach the committed head: conflicting finality"
            );
            out.push(Action::SafetyViolation { committed: self.committed_hash, attempted: b_hash });
            return;
        }
        path.reverse();
        let mut committed = Vec::with_capacity(path.len());
        for (h, qc) in path {
            let e = &self.tree[&h];
            committed.push(CommittedBlock {
                block: e.block.clone(),
                pruned: Vec::new(),
                qc,
                receipts: e.receipts.clone(),
                // The ledger *after* this block holds exactly this block's deposits:
                // `apply_transactions` clears the list when a block starts.
                deposits: e.ledger_after.deposits().to_vec(),
                aggregates: e.ledger_after.paid_aggregates().to_vec(),
                // And this block's perp input words, which its close left on the same ledger.
                perp_words: e.ledger_after.perp_block_words(),
            });
        }
        // The first block of an epoch fixes that epoch's set for good: record it while its
        // branch is still in the tree, so a later replay can verify its QCs (spec §8).
        let epoch_blocks = self.cfg.epoch_blocks.max(1);
        let mut recorded = Vec::new();
        for cb in &committed {
            let height = cb.block.height();
            if height == 0 || height % epoch_blocks != 0 {
                continue;
            }
            let epoch = self.epoch(height);
            if self.epoch_sets.get(epoch).is_some() {
                continue;
            }
            let Some(set) = self.set_for_height(height, &cb.block.parent()) else {
                // The node persists this for replay; losing it means old QCs become unverifiable.
                tracing::error!("committed block {height} starts epoch {epoch} with no derivable set");
                continue;
            };
            self.epoch_sets.insert(epoch, set.clone());
            recorded.push(Action::RecordEpochSet(epoch, set));
        }
        let head = committed.last().expect("non-empty");
        self.committed_height = head.block.height();
        self.committed_hash = head.block.hash();
        self.head_qc = head.qc.clone();
        self.committed_ledger = self.tree[&self.committed_hash].ledger_after.clone();
        self.epoch_sets.forget_before(self.epoch(self.committed_height).saturating_sub(EPOCH_SETS_KEPT));
        self.prune();
        // The shared sets' commit step (spec 2026-10-05 §5.2), after `prune` so every entry left
        // in the tree descends from the new head and already holds this delta: the committed
        // ledger's delta becomes base, and each survivor drops what the base now has.
        self.committed_ledger.commit_shared_sets();
        for e in self.tree.values_mut() {
            e.ledger_after.absorb_shared_sets();
        }
        self.not_held.clear();
        self.unobtainable.clear();
        self.refresh_current_set();
        out.extend(recorded);
        out.push(Action::Commit(committed));
        // What is certified above the new head, after the prune (audit v5, CON-4) — written
        // after the commit, so a crash between the two leaves a set that starts at the new head.
        out.push(Action::PersistPending(self.certified_chain_blocks()));
    }

    fn prune(&mut self) {
        let h = self.committed_height;
        let keep = self.committed_hash;
        self.tree.retain(|hash, e| *hash == keep || e.block.height() > h);
        self.drop_unreachable();
        self.orphans.retain(|_, v| {
            v.retain(|(b, _)| b.height() > h);
            !v.is_empty()
        });
        self.orphan_count = self.orphans.values().map(|v| v.len()).sum();
        self.orphan_bytes = self.orphans.values().flatten().map(|(_, bytes)| bytes).sum();
        // The equivocation record: entries at or under the committed head's view are decided;
        // a pruned dead branch's entries stay — its leader proposed in those views all the same.
        let head_view = self.tree.get(&keep).map(|e| e.block.view()).unwrap_or(0);
        self.proposed.retain(|(view, _), _| *view > head_view);
        // And this replica's own votes: at or under the head's view they are decided.
        self.voted.retain(|view, _| *view > head_view);
    }

    /// Drop every tree entry that no longer descends from the committed head, and the derived
    /// sets whose epoch-start parent went with them (an epoch whose first block has committed,
    /// so `epoch_sets` answers for it).
    fn drop_unreachable(&mut self) {
        let keep = self.committed_hash;
        let mut alive: std::collections::HashSet<Hash> = std::collections::HashSet::new();
        alive.insert(keep);
        let mut changed = true;
        while changed {
            changed = false;
            for (hash, e) in &self.tree {
                if !alive.contains(hash) && alive.contains(&e.block.parent()) {
                    alive.insert(*hash);
                    changed = true;
                }
            }
        }
        self.tree.retain(|hash, _| alive.contains(hash));
        let tree = &self.tree;
        self.derived().retain(|(_, start), _| tree.contains_key(start));
    }

    /// The blocks a full tree must keep (audit v4, CON-3): the committed head, and the chains
    /// from the high QC's block and the locked block down to it — what the next honest proposal
    /// extends, and what the vote rule checks against. Everything else is uncertified
    /// speculation a peer can re-send.
    fn certified_chain(&self) -> std::collections::HashSet<Hash> {
        let mut keep = std::collections::HashSet::new();
        keep.insert(self.committed_hash);
        for start in [self.high_qc.block_hash, self.locked_qc.block_hash] {
            let mut cur = start;
            while let Some(e) = self.tree.get(&cur) {
                if !keep.insert(cur) {
                    break;
                }
                cur = e.block.parent();
            }
        }
        keep
    }

    /// Make room in a full tree: evict blocks off the certified chain, oldest view first, until
    /// the tree is under `max_tree_blocks` — then whatever descended from an evicted block, since
    /// it no longer reaches the head (their `proposed` entries stay). A tree that is all
    /// certified chain evicts nothing, and the caller refuses with `TreeFull` as before.
    fn evict_for_room(&mut self) {
        let keep = self.certified_chain();
        let mut candidates: Vec<(u64, Hash)> =
            self.tree.iter().filter(|(h, _)| !keep.contains(*h)).map(|(h, e)| (e.block.view(), *h)).collect();
        candidates.sort();
        let mut evicted = 0usize;
        for (_, h) in candidates {
            if self.tree.len() < self.cfg.max_tree_blocks {
                break;
            }
            self.tree.remove(&h);
            evicted += 1;
        }
        if evicted == 0 {
            return;
        }
        self.drop_unreachable();
        tracing::warn!(
            evicted,
            held = self.tree.len(),
            "speculative tree full: evicted off-chain blocks, oldest view first (audit v4 CON-3)"
        );
    }

    fn extends_locked(&self, block: &Block) -> bool {
        let locked_hash = self.locked_qc.block_hash;
        let Some(locked) = self.tree.get(&locked_hash) else {
            // A locked block at or under the committed head's QC is committed (and pruned from the
            // tree): everything we hold descends from the head, so the promise is kept.
            //
            // A locked block *above* it that this replica does not hold is the CON-1b case: the
            // lock was restored from disk by `resume`, or the block was dropped, and this replica
            // cannot tell whether `block` descends from it. Answering "true" there would be voting
            // blind on a promise it cannot check, so it answers false and fetches the block; the
            // vote follows on the replay once the branch is known, or a newer justify releases the
            // lock on its own (`try_vote`'s first disjunct).
            return self.locked_qc.view <= self.head_qc.view;
        };
        let locked_height = locked.block.height();
        let mut cur = block.hash();
        loop {
            if cur == locked_hash {
                return true;
            }
            let Some(e) = self.tree.get(&cur) else { return false };
            if e.block.height() <= locked_height {
                return false;
            }
            cur = e.block.parent();
        }
    }

    fn try_vote(&mut self, block: &Block, out: &mut Vec<Action>) {
        let Some(signer) = &self.signer else { return };
        if block.view() <= self.last_voted_view || block.view() != self.view {
            return;
        }
        // A validator outside this block's epoch observes: its vote would be refused anyway, and
        // it keeps its signer so the next epoch's register can admit it again (spec §8).
        let in_set = self
            .shared_set_for_height(block.height(), &block.parent())
            .is_some_and(|s| s.contains(&signer.address()));
        if !in_set {
            return;
        }
        let safe = block.header.justify.view > self.locked_qc.view || self.extends_locked(block);
        if !safe {
            // Fetch the locked block when the lock is the reason we are silent and we do not hold
            // it: without this a restored lock would stall this replica until a newer QC arrives.
            if !self.tree.contains_key(&self.locked_qc.block_hash) && self.locked_qc.view > self.head_qc.view {
                out.push(Action::FetchBlock(self.locked_qc.block_hash));
            }
            return;
        }
        self.last_voted_view = block.view();
        // The vote's own record (audit v6, CON-4), on disk with `last_voted_view` before the
        // vote leaves: what `not_held` answers from after a restart that lost the block.
        self.voted.insert(block.view(), block.hash());
        while self.voted.len() > MAX_VOTED_KEPT {
            self.voted.pop_first();
        }
        out.push(Action::PersistSafety(self.safety_state()));
        let vote = Vote::sign(&self.cfg.domain, block.view(), block.hash(), signer);
        // Votes are broadcast and every validator assembles the QC locally
        // (see `on_vote`). Relaying only to the next leader would strand the
        // QC — and the finality pipeline behind it — whenever that leader is
        // unreachable. Count our own vote immediately.
        if let Ok(more) = self.on_vote(vote.clone()) {
            out.extend(more);
        }
        out.push(Action::Broadcast(ConsensusMessage::Vote(vote)));
    }

    /// What a block whose parent is unknown must pass before it is kept (scan sweep 2026-09-26,
    /// SW-1), the cheap checks first; returns its encoded size. Its signature is already checked.
    /// Before this, a proposal signed by *any* key — its own header names the key it is checked
    /// against — was kept at any height past the committed head, and one far past it was never
    /// pruned: 256 of them at the transport's size limit pinned the pool and gigabytes with it.
    ///
    /// - A height the speculative tree could reach from the committed head (`max_tree_blocks`),
    ///   and a view above the committed head's: nothing else can ever link.
    /// - A proposer that leads the block's view in the current epoch's set or the next one's
    ///   (CN-5, issue #46: not every recorded set — epoch 0's is kept for ever), recorded or
    ///   derived for blocks in the tree. The set of an
    ///   epoch derived from a block this replica does not hold is not knowable here, so an
    ///   out-of-order block from a validator only that set admits is refused; it arrives again
    ///   through sync, which is how a replica that far behind catches up anyway.
    /// - The block rules `apply_block_for_sync` would refuse it on without state: the
    ///   transaction count, the byte cap (the committed ledger's `max_block_bytes`) and the tx
    ///   root, and a justify with no more votes than the largest known set has validators (the
    ///   justify itself is verified once the parent, and so its epoch, is known).
    fn check_orphan(&self, block: &Block) -> Result<usize, ConsensusError> {
        let head_view = self.tree.get(&self.committed_hash).map_or(0, |e| e.block.view());
        if block.height() > self.committed_height.saturating_add(self.cfg.max_tree_blocks as u64) || block.view() <= head_view {
            return Err(ConsensusError::OrphanOutOfRange { height: block.height(), view: block.view() });
        }
        // Only the current epoch's set and the next one's (CN-5, issue #46). Before, every set in
        // `epoch_sets` counted — and `forget_before` keeps epoch 0 for ever — so a key the chain
        // retired at epoch 1 could still park blocks in the pool as long as the chain ran. An
        // orphan links within `max_tree_blocks` of the committed head, and the head's epoch is at
        // or below `current_epoch`, so a block this replica could ever link is proposed by the
        // current set or — just past a boundary it has not reached — the next one; the recorded
        // or derived set of either, whichever this replica holds. A block from an epoch further
        // on is from a replica this far behind that it catches up through sync, as before.
        let proposer = block.proposer();
        let near = |epoch: u64| epoch == self.current_epoch || epoch == self.current_epoch.saturating_add(1);
        let mut leads = self.current.leader(block.view()) == proposer;
        let mut largest = self.current.len();
        for (_, set) in self.epoch_sets.known().filter(|(e, _)| near(*e)) {
            leads |= set.leader(block.view()) == proposer;
            largest = largest.max(set.len());
        }
        for (_, set) in self.derived().iter().filter(|((e, _), _)| near(*e)) {
            leads |= set.leader(block.view()) == proposer;
            largest = largest.max(set.len());
        }
        if !leads {
            return Err(ConsensusError::WrongLeader(block.view()));
        }
        if block.transactions.len() > crate::gas::MAX_BLOCK_TXS {
            return Err(BlockError::TooManyTransactions.into());
        }
        let max_bytes = self.committed_ledger.max_block_bytes();
        let mut tx_bytes = 0usize;
        for tx in &block.transactions {
            tx_bytes += tx.encoded_len();
            if tx_bytes > max_bytes {
                return Err(BlockError::TooLarge.into());
            }
        }
        if block.header.justify.votes.len() > largest {
            return Err(ConsensusError::BadJustify);
        }
        // The root, and no transaction twice (audit v6, GOSSIP-2): a block with its last
        // transaction repeated has the honest block's root, hash and signature, and the pool
        // dedupes by that hash — kept here, it held the honest orphan's place and then failed
        // to execute when the parent arrived. The pruned marker form (CON-101) is the same
        // shape of forgery — the honest hash over a body the apply refuses — and is refused by
        // `check_before_parent` before this; `transaction_list_fault` names it too.
        match block.transaction_list_fault() {
            None => {}
            Some(fault) if block.verify_tx_root() => {
                tracing::warn!(height = block.height(), view = block.view(), "orphan refused: {fault}");
                return Err(BlockError::RepeatedTransaction.into());
            }
            Some(_) => return Err(BlockError::TxRootMismatch.into()),
        }
        // Bounded by the checks above: the transactions by the byte cap, the header by the vote
        // count.
        Ok(bincode::serialized_size(block).map_or(usize::MAX, |n| n as usize))
    }

    /// Buffer a block whose parent is unknown, already through `check_orphan`. The caller
    /// receives `ConsensusError::UnknownParent(parent)` and is responsible for fetching it
    /// (or batch-syncing); once the parent arrives via `on_proposal` the orphan is replayed.
    ///
    /// Bounded by `max_orphans` and `max_orphan_bytes` (scan sweep 2026-09-26, SW-1), and by
    /// `max_orphans_per_proposer` per proposer (CN-5, issue #46). A full pool
    /// evicts its highest orphans for a strictly lower one, and otherwise refuses the newcomer:
    /// the block an honest replica is missing sits just above its head, and a block far above
    /// it can only be resolved by sync — so filling the pool at far heights, which the first-come
    /// cap rewarded, now buys nothing.
    fn add_orphan(&mut self, block: Block, bytes: usize) {
        if bytes > self.cfg.max_orphan_bytes {
            return;
        }
        let parent = block.parent();
        let hash = block.hash();
        if self.orphans.get(&parent).is_some_and(|v| v.iter().any(|(b, _)| b.hash() == hash)) {
            return;
        }
        // One proposer's share (CN-5, issue #46): at its cap, the proposer's own highest orphan
        // gives way to a strictly lower one — the same rule as the whole pool's — and otherwise
        // the newcomer is refused, so no single key holds more than `max_orphans_per_proposer`.
        let proposer = block.proposer();
        loop {
            let mine: Vec<_> = self
                .orphans
                .iter()
                .flat_map(|(p, v)| v.iter().enumerate().map(move |(i, (b, _))| (b, *p, i)))
                .filter(|(b, _, _)| b.proposer() == proposer)
                .map(|(b, p, i)| ((b.height(), b.view(), b.hash()), p, i))
                .collect();
            let count = mine.len();
            let highest = mine.into_iter().max_by_key(|(key, _, _)| *key);
            if count < self.cfg.max_orphans_per_proposer {
                break;
            }
            let Some(((height, _, _), p, i)) = highest else { return };
            if height <= block.height() {
                return;
            }
            self.remove_orphan_at(&p, i);
        }
        while self.orphan_count >= self.cfg.max_orphans || self.orphan_bytes + bytes > self.cfg.max_orphan_bytes {
            let highest = self
                .orphans
                .iter()
                .flat_map(|(p, v)| v.iter().enumerate().map(move |(i, (b, _))| ((b.height(), b.view(), b.hash()), *p, i)))
                .max_by_key(|(key, _, _)| *key);
            let Some(((height, _, _), p, i)) = highest else { return };
            if height <= block.height() {
                return;
            }
            self.remove_orphan_at(&p, i);
        }
        self.orphans.entry(parent).or_default().push((block, bytes));
        self.orphan_count += 1;
        self.orphan_bytes += bytes;
    }

    /// Drop the `i`th orphan waiting on `parent`, keeping the pool's counters in step.
    fn remove_orphan_at(&mut self, parent: &Hash, i: usize) {
        let v = self.orphans.get_mut(parent).expect("an orphan the caller found");
        let (_, freed) = v.swap_remove(i);
        if v.is_empty() {
            self.orphans.remove(parent);
        }
        self.orphan_count -= 1;
        self.orphan_bytes -= freed;
    }
}
