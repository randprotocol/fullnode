//! Crypto agility (issue #213): which signature scheme each **role** may use, and from which
//! height. `docs/pq-schemes.md` is the prose.
//!
//! Every key that enters state and every signature that authorises something belongs to one
//! [`KeyRole`]. [`PqPolicy::allowed`] says whether a scheme is allowed for a role at a height:
//!
//! - **before activation** (the chain's [`PQ_AGILITY_ACTIVATIONS`] row unset or absent, or a
//!   height below it) only legacy round-3 Dilithium2 anywhere — chain 22 exactly as it runs;
//! - **from activation** Dilithium2, ML-DSA-44, ML-DSA-65 and ML-DSA-87 for every role except
//!   [`KeyRole::MsAuthSigner`], which stays Dilithium2-only: the zkVM's msauth guest verifies only
//!   Dilithium2 until it is rebuilt for ML-DSA and re-vendored.
//!
//! [`check_transaction`] applies it to a whole transaction — one exhaustive walk over every
//! [`Action`] variant (no wildcard: a new variant does not compile until its keys and signatures
//! are classified). The ledger calls it in validity (consensus), ahead of every signature verify;
//! the node calls it at admission before any proof or signature work. [`check_genesis`] holds a
//! genesis file to the policy at height 0. Consensus messages, peer bindings and the private
//! multisig signer set call [`PqPolicy::allowed`] directly.
//!
//! A key or signature whose bytes are no scheme's encoding (`scheme()` is `None`) is not this
//! module's to refuse: the rule that reads it refuses it as it always has (a length check, a
//! failed verify), so every refusal of chain 22 keeps its error.

use crate::crypto::{PublicKey, SigScheme, Signature};
use crate::types::{Action, Transaction};
use serde::{Deserialize, Serialize};

/// Chain 22's genesis hash (hex) — the key of its rows in this module's activation tables.
pub const CHAIN_22_GENESIS: &str = "29d67542941f2eb6f2c1bb68c759926f5d814c9e2c7a934292806a2d98b7e9c0";

/// Chain 22's crypto-agility activation height. `None`: listed, not scheduled — Dilithium2 only,
/// chain 22 byte for byte. **This is the one place it is set** (the `CHAIN_22_HARDENING_HEIGHT`
/// pattern); [`PQ_AGILITY_ACTIVATIONS`] reads it.
pub const CHAIN_22_PQ_AGILITY_HEIGHT: Option<u64> = None;

/// The crypto-agility activation, by genesis hash (hex): `(chain id, genesis hash, height)`. From
/// the height on — the block at it included — the ML-DSA schemes are allowed for every role but
/// [`KeyRole::MsAuthSigner`]. `None` (or no row) is "unscheduled": Dilithium2 only.
///
/// Keyed by the genesis hash rather than the chain id, like `staking::HARDENING_ACTIVATIONS`, so
/// a devnet, a replay or a test chain that reuses an id is not affected: every chain without a
/// row is unscheduled. `Genesis::build` looks the chain's row up once the genesis hash exists
/// ([`PqPolicy::for_genesis`]) into [`crate::Ledger::pq_policy`], and the node's `reload_ledger`
/// restores it. Not consensus state — outside the state root and the ledger's equality — but a
/// consensus rule: every validator must run a build with the same row before the height.
pub const PQ_AGILITY_ACTIVATIONS: [(u64, &str, Option<u64>); 1] = [(22, CHAIN_22_GENESIS, CHAIN_22_PQ_AGILITY_HEIGHT)];

/// The crypto-agility activation height of the chain whose genesis hash is `genesis_hex`, if it
/// has a row and the row's height is set ([`PQ_AGILITY_ACTIVATIONS`]).
pub fn pq_agility_activation(genesis_hex: &str) -> Option<u64> {
    PQ_AGILITY_ACTIVATIONS.iter().find(|(_, h, _)| *h == genesis_hex).and_then(|(_, _, height)| *height)
}

/// What a key does on this chain. Every place a key enters state or signs maps to exactly one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum KeyRole {
    /// A validator's key: its registration, staking actions, faucet mints, beacon commits,
    /// oracle prices, governance votes (`AdmitValidator`, `SetRandPrice`), HotStuff proposals,
    /// votes, QCs, new-views and not-held words, and the headers of equivocation evidence.
    Validator,
    /// A bridge PQ guardian: the co-signature quorum on every attest and bridge governance
    /// message, a rotation's new guardian keys and their possession signatures.
    Guardian,
    /// The bridge pause key: `PauseMints`, `CancelRotation`, a rotation's new pause key and its
    /// possession signature.
    PauseKey,
    /// A signer of a public (register) multisig account: `CreateMultisig`, `MultisigRotate`'s new
    /// set, and the signatures on `MultisigPay` / `MultisigRotate`.
    MultisigSigner,
    /// A signer of a private multisig policy, whose signatures the zkVM msauth guest verifies.
    /// Dilithium2 only at every height until that guest verifies ML-DSA.
    MsAuthSigner,
    /// A user key: a token's `Key` mint authority, a vesting beneficiary or revoker, a perps
    /// trading key.
    Account,
    /// A block aggregator's key: its registration, unbond / withdraw / aggregate signatures and
    /// the signed headers of aggregator equivocation evidence.
    Aggregator,
    /// A validator key signing a network peer binding (`network::wire::PeerBinding`).
    PeerBinding,
}

impl KeyRole {
    /// Every role, for tests and tables.
    pub const ALL: [KeyRole; 8] = [
        KeyRole::Validator,
        KeyRole::Guardian,
        KeyRole::PauseKey,
        KeyRole::MultisigSigner,
        KeyRole::MsAuthSigner,
        KeyRole::Account,
        KeyRole::Aggregator,
        KeyRole::PeerBinding,
    ];
}

/// The scheme policy a ledger (or a node component) runs with: the activation height, nothing
/// else. A chain's ledger takes [`PqPolicy::for_genesis`] (its row in [`PQ_AGILITY_ACTIVATIONS`]);
/// a devnet or a test passes its own ([`PqPolicy::with_activation`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct PqPolicy {
    activation: Option<u64>,
}

impl PqPolicy {
    /// Nothing scheduled: Dilithium2 only, at every height — every chain without a row, and a
    /// ledger before `Genesis::build` has set its chain's policy.
    pub const fn unscheduled() -> PqPolicy {
        PqPolicy { activation: None }
    }

    /// This build's policy for the chain whose genesis hash is `genesis_hex`: its row in
    /// [`PQ_AGILITY_ACTIVATIONS`], unscheduled when it has none.
    pub fn for_genesis(genesis_hex: &str) -> PqPolicy {
        PqPolicy::with_activation(pq_agility_activation(genesis_hex))
    }

    /// A policy activating at `activation` (`None`: never) — a devnet's or a test's.
    pub const fn with_activation(activation: Option<u64>) -> PqPolicy {
        PqPolicy { activation }
    }

    /// The activation height, `None` when unscheduled.
    pub const fn activation(&self) -> Option<u64> {
        self.activation
    }

    /// Whether the block at `height` is at or past the activation height.
    pub fn is_active(&self, height: u64) -> bool {
        self.activation.is_some_and(|a| height >= a)
    }

    /// Whether `scheme` is allowed for `role` in the block at `height`.
    pub fn allowed(&self, role: KeyRole, scheme: SigScheme, height: u64) -> bool {
        match scheme {
            SigScheme::Dilithium2 => true,
            SigScheme::MlDsa44 | SigScheme::MlDsa65 | SigScheme::MlDsa87 => {
                self.is_active(height)
                    && match role {
                        KeyRole::Validator
                        | KeyRole::Guardian
                        | KeyRole::PauseKey
                        | KeyRole::MultisigSigner
                        | KeyRole::Account
                        | KeyRole::Aggregator
                        | KeyRole::PeerBinding => true,
                        // The msauth guest verifies Dilithium2 only (until it is rebuilt).
                        KeyRole::MsAuthSigner => false,
                    }
            }
        }
    }

    /// `key` is allowed for `role` at `height`, or is no scheme's key at all (another rule's to
    /// refuse).
    pub fn check_key(&self, role: KeyRole, key: &PublicKey, height: u64) -> Result<(), PqPolicyError> {
        self.check(role, key.scheme(), Carrier::Key, height)
    }

    /// `sig` is allowed for `role` at `height`, or is no scheme's signature at all.
    pub fn check_signature(&self, role: KeyRole, sig: &Signature, height: u64) -> Result<(), PqPolicyError> {
        self.check(role, sig.scheme(), Carrier::Signature, height)
    }

    /// A raw `Vec<u8>` signature (the bridge's `PqSignature` and possession proofs), read like a
    /// [`Signature`]'s bytes.
    pub fn check_signature_bytes(&self, role: KeyRole, sig: &[u8], height: u64) -> Result<(), PqPolicyError> {
        self.check(role, SigScheme::of_signature(sig), Carrier::Signature, height)
    }

    fn check(&self, role: KeyRole, scheme: Option<SigScheme>, carrier: Carrier, height: u64) -> Result<(), PqPolicyError> {
        match scheme {
            Some(scheme) if !self.allowed(role, scheme, height) => Err(PqPolicyError::NotAllowed {
                role,
                scheme,
                carrier,
                height,
                never: !self.allowed(role, scheme, u64::MAX),
            }),
            Some(_allowed) => Ok(()),
            // No scheme's encoding: left to the rule that has always refused it.
            None => Ok(()),
        }
    }
}

/// Whether a refused scheme was a key's or a signature's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carrier {
    Key,
    Signature,
}

/// A key or signature whose scheme the policy does not allow for its role at the height.
///
/// `never` is true when the policy allows that scheme for that role at **no** height (on chain 22
/// today: every tagged scheme for every role). Such a refusal is a verdict on the bytes against
/// this build's constants, like a length rule — the node's admission caches it and rejects the
/// message (`admission::is_permanent`), which is what chain 22's older builds did to the same
/// bytes under the length or verify rule that refused them. A refusal only because the height is
/// short of a scheduled activation (`never == false`) is not cached: the same bytes become valid.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PqPolicyError {
    #[error("a {scheme} {carrier:?} is not allowed for the {role:?} role at height {height}{}", .never.then_some(" (nor at any height on this chain)").unwrap_or(""))]
    NotAllowed { role: KeyRole, scheme: SigScheme, carrier: Carrier, height: u64, never: bool },
}

impl PqPolicyError {
    /// Whether the policy allows the refused scheme for its role at no height: a permanent
    /// verdict on the bytes (see the type's doc).
    pub fn never(&self) -> bool {
        match self {
            PqPolicyError::NotAllowed { never, .. } => *never,
        }
    }
}

/// The one validity rule of the scheme policy over a transaction (issue #213): every key and
/// signature `tx` carries, classified to its role, must be allowed by `policy` in the block at
/// `height`. Cheap — it parses lengths and a tag byte — so it runs before any verify.
///
/// The `match` names every [`Action`] variant: a new variant does not compile until it is
/// classified here. A shielded bundle carries no key or signature of these schemes (its
/// authorisation is a STARK), so only the action is read.
pub fn check_transaction(policy: &PqPolicy, tx: &Transaction, height: u64) -> Result<(), PqPolicyError> {
    use KeyRole::*;
    let key = |role, k: &PublicKey| policy.check_key(role, k, height);
    let sig = |role, s: &Signature| policy.check_signature(role, s, height);
    let raw = |role, s: &[u8]| policy.check_signature_bytes(role, s, height);
    let quorum = |sigs: &[crate::bridge::PqSignature]| sigs.iter().try_for_each(|s| raw(Guardian, &s.signature));
    let registration = |r: &Option<crate::types::actions::Registration>| match r {
        Some(r) => key(Validator, &r.public_key).and(sig(Validator, &r.signature)),
        None => Ok(()),
    };
    match &tx.action {
        // Nothing signed by a key of these schemes: a bundle, a proof or a public declaration.
        Action::None
        | Action::Deploy { .. }
        | Action::Call { .. }
        | Action::BridgeBurn { .. }
        | Action::TokenBurn { .. }
        | Action::Invoke { .. }
        | Action::InvokeAt { .. }
        | Action::PerpStateProof { .. }
        | Action::MultisigDeposit { .. }
        | Action::BeaconReveal { .. } => Ok(()),
        // A faucet minter is a validator key with a register row.
        Action::Mint { minter, signature, .. } => key(Validator, minter).and(sig(Validator, signature)),
        Action::Bond { registration: r, .. } => registration(r),
        Action::Unbond { signature, .. } | Action::Withdraw { signature, .. } | Action::BeaconCommit { signature, .. } => {
            sig(Validator, signature)
        }
        Action::BridgeAttest { pq_signatures, .. }
        | Action::UnpauseMints { pq_signatures, .. }
        | Action::RegisterBridgedToken { pq_signatures, .. }
        | Action::ListBacking { pq_signatures, .. } => quorum(pq_signatures),
        Action::RegisterAggregator { registration } => {
            key(Aggregator, &registration.public_key).and(sig(Aggregator, &registration.signature))
        }
        Action::UnbondAggregator { signature, .. }
        | Action::WithdrawAggregator { signature, .. }
        | Action::Aggregate { signature, .. } => sig(Aggregator, signature),
        Action::SlashAggregator { a, b } => sig(Aggregator, &a.signature).and(sig(Aggregator, &b.signature)),
        Action::RegisterToken { authority, .. } => match authority {
            crate::ledger::tokens::MintAuthority::Key(k) => key(Account, k),
            crate::ledger::tokens::MintAuthority::None
            | crate::ledger::tokens::MintAuthority::Bridge { .. }
            | crate::ledger::tokens::MintAuthority::Program(_) => Ok(()),
        },
        Action::TokenMint { signature, .. } => sig(Account, signature),
        Action::SetAuthority { new, signature, .. } => {
            new.as_ref().map_or(Ok(()), |k| key(Account, k)).and(sig(Account, signature))
        }
        Action::PauseMints { signature, .. } | Action::CancelRotation { signature, .. } => sig(PauseKey, signature),
        Action::RotatePqGuardians { new_pq_guardians, pq_signatures, .. } => {
            new_pq_guardians.iter().try_for_each(|k| key(Guardian, k)).and(quorum(pq_signatures))
        }
        Action::RotatePauseKey { new_pause_key, pq_signatures, .. } => {
            key(PauseKey, new_pause_key).and(quorum(pq_signatures))
        }
        Action::RotatePqGuardiansV2 { new_pq_guardians, possession, pq_signatures, .. } => new_pq_guardians
            .iter()
            .try_for_each(|k| key(Guardian, k))
            .and(possession.iter().try_for_each(|p| raw(Guardian, p)))
            .and(quorum(pq_signatures)),
        Action::RotatePauseKeyV2 { new_pause_key, possession, pq_signatures, .. } => {
            key(PauseKey, new_pause_key).and(raw(PauseKey, possession)).and(quorum(pq_signatures))
        }
        Action::ClaimVested { signature, .. } | Action::UnbondVested { signature, .. } => sig(Account, signature),
        Action::BondVested { registration: r, signature, .. } => registration(r).and(sig(Account, signature)),
        Action::RevokeVesting { signatures, .. } => signatures.iter().try_for_each(|s| sig(Account, &s.signature)),
        Action::AdmitValidator { candidate, signatures } => key(Validator, candidate)
            .and(signatures.iter().try_for_each(|(k, s)| key(Validator, k).and(sig(Validator, s)))),
        Action::SetRandPrice { votes, .. } => votes.iter().try_for_each(|(k, s)| key(Validator, k).and(sig(Validator, s))),
        Action::SlashEquivocation { first, second } => [first, second]
            .iter()
            .try_for_each(|h| key(Validator, &h.header.proposer).and(sig(Validator, &h.signature))),
        // The trading key enters state unsigned, and chain 22's rules accept any bytes there:
        // refused from activation on only, so no deposit chain 22 admitted is refused before it.
        // (Before activation its account can sign nothing — the signature arms below refuse.)
        Action::PerpDeposit { trading_key } if policy.is_active(height) => key(Account, trading_key),
        Action::PerpDeposit { .. } => Ok(()),
        Action::PerpOrder { signature, .. } | Action::PerpCancel { signature, .. } | Action::PerpWithdraw { signature, .. } => {
            sig(Account, signature)
        }
        Action::PerpOracle { validator, signature, .. } => key(Validator, validator).and(sig(Validator, signature)),
        Action::CreateMultisig { signers, .. } => signers.iter().try_for_each(|k| key(MultisigSigner, k)),
        Action::MultisigPay { signatures, .. } => signatures.iter().try_for_each(|s| sig(MultisigSigner, &s.signature)),
        Action::MultisigRotate { signers, signatures, .. } => signers
            .iter()
            .try_for_each(|k| key(MultisigSigner, k))
            .and(signatures.iter().try_for_each(|s| sig(MultisigSigner, &s.signature))),
    }
}

/// The policy over a genesis file, at height 0: every key it seeds — validators, the bridge's PQ
/// guardians and pause key, vesting beneficiaries and revokers, multisig signers — must be
/// allowed for its role at the genesis block. Under an unscheduled policy (or one activating
/// after 0) that is Dilithium2 only.
pub fn check_genesis(policy: &PqPolicy, g: &crate::genesis::Genesis) -> Result<(), PqPolicyError> {
    use KeyRole::*;
    let key = |role, k: &PublicKey| policy.check_key(role, k, 0);
    g.validators.iter().try_for_each(|v| key(Validator, &v.public_key))?;
    if let Some(b) = &g.bridge {
        b.pq_guardians.iter().try_for_each(|k| key(Guardian, k))?;
        b.pause_key.as_ref().map_or(Ok(()), |k| key(PauseKey, k))?;
    }
    if let Some(v) = &g.vesting {
        for e in &v.entries {
            key(Account, &e.beneficiary)?;
            e.revokers.iter().try_for_each(|k| key(Account, k))?;
        }
    }
    if let Some(m) = &g.multisig {
        for a in &m.accounts {
            a.signers.iter().try_for_each(|k| key(MultisigSigner, k))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
