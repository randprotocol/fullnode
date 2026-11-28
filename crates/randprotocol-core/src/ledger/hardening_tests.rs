//! The hardening fork (monorepo #93, #94, #98, #100): what its tests share.
//!
//! Each rule's own tests sit beside the fixtures of the code it changes (`staking.rs`, `perps.rs`,
//! `tokens.rs`, `program_state.rs`, `bridge_gov.rs`, the ledger's `tests`); here is the one way they
//! all cross the height — through `Ledger::apply_block`, the path a replica runs — and the
//! fixed-seed generator the randomized ones draw from.

use super::{BlockError, Ledger};
use crate::confidential::StubExecutor;
use crate::crypto::{Hash, Keypair};
use crate::types::{Block, BlockHeader, QuorumCertificate, Transaction};

/// The block `txs` make at `height` on top of `l`, proposed and signed by `proposer`, with the
/// state root a replica computes for it (transactions, then the block close). When a
/// transaction does not apply there is no such root: the block is returned under a zero root —
/// what a proposer that ignored the rule would send — and `apply_block` names the transaction.
pub(crate) fn block_of(l: &Ledger, txs: Vec<Transaction>, proposer: &Keypair, height: u64) -> Block {
    let build = |state_root: Hash| {
        let header = BlockHeader {
            height,
            view: height,
            parent: Hash::ZERO,
            proposer: proposer.public_key().clone(),
            timestamp_ms: l.timestamp_ms(),
            tx_root: Block::tx_root(&txs),
            state_root,
            justify: QuorumCertificate::genesis(Hash::ZERO),
        };
        Block::sign(l.signing_domain(), header, txs.clone(), proposer)
    };
    match l.clone().apply_block(&build(Hash::ZERO), &StubExecutor) {
        Err(BlockError::StateRootMismatch { computed, .. }) => build(computed),
        _ => build(Hash::ZERO),
    }
}

/// Apply `txs` to `l` as the block at `height`, the way a replica does: the proposer's
/// signature, the transaction root, every transaction in order, the block close and the state
/// root. `l` is untouched on a refusal.
pub(crate) fn apply_as_block(l: &mut Ledger, txs: Vec<Transaction>, proposer: &Keypair, height: u64) -> Result<(), BlockError> {
    let block = block_of(l, txs, proposer, height);
    l.apply_block(&block, &StubExecutor).map(|_| ())
}

/// A fixed-seed xorshift64 stream: the randomized tests are the same run on every machine.
pub(crate) struct Rng(pub(crate) u64);

impl Rng {
    pub(crate) fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    /// A value in `0..n` (`n > 0`).
    pub(crate) fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }
}

/// The helper itself: a block of valid transactions applies and moves the ledger to its height;
/// a block carrying one that does not apply is refused by index and leaves the ledger untouched.
#[test]
fn a_block_built_by_the_helper_applies_and_a_bad_one_is_refused_by_index() {
    use super::staking::{ValidatorEntry, MIN_STAKE};
    use super::TxError;
    use crate::notes::{Envelope, ShieldedAddress};
    let k = Keypair::from_seed([1; 32]).unwrap();
    let stranger = Keypair::from_seed([9; 32]).unwrap();
    let entry = ValidatorEntry {
        public_key: k.public_key().clone(),
        stake: MIN_STAKE,
        pending: Vec::new(),
        rewards: 0,
        payout: ShieldedAddress { pk: [1; 8], kem_ek: vec![2; crate::notes::KEM_EK_BYTES] },
        nonce: 0,
        activation_epoch: 0,
    };
    let mut l = Ledger::new(7, [11; 8], [(k.address(), entry)].into_iter().collect(), &StubExecutor);
    l.set_faucet(true);
    l.set_height(1);
    let env = || Envelope { kem_ct: vec![1; 8], to_receiver: vec![], to_sender: vec![], body: vec![2; 8] };
    let good = Transaction::mint(7, [5; 8], 1, [6; 8], env(), 1, &k, &StubExecutor);
    let bad = Transaction::mint(7, [5; 8], 1, [7; 8], env(), 1, &stranger, &StubExecutor);
    let before = l.clone();
    assert_eq!(
        apply_as_block(&mut l, vec![good.clone(), bad], &k, 2),
        Err(BlockError::InvalidTx { index: 1, error: TxError::MinterNotValidator(stranger.address()) })
    );
    assert_eq!(l, before);
    assert_eq!(apply_as_block(&mut l, vec![good], &k, 2), Ok(()));
    assert_eq!(l.height(), 2);
    assert_ne!(l.state_root(), before.state_root());
    let mut rng = Rng(7);
    assert!((0..100).all(|_| rng.below(10) < 10));
}
