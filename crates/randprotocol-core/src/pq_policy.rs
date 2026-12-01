//! Crypto agility (issue #213): which signature scheme each **role** may use, and from which
//! height. `docs/pq-schemes.md` is the prose.
//!
//! Every key that enters state and every signature that authorises something belongs to one
//! [`KeyRole`]. [`PqPolicy::allowed`] says whether a scheme is allowed for a role at a height:
//!
//! - **before activation** ([`PQ_AGILITY_HEIGHT`] unset, or a height below it) only legacy
//!   round-3 Dilithium2 anywhere — chain 22 exactly as it runs;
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

/// The crypto-agility activation height: from this block on (the block at it included) the
/// ML-DSA schemes are allowed for every role but [`KeyRole::MsAuthSigner`]. `None` is
/// "unscheduled" — Dilithium2 only, on every chain, which is chain 22 byte for byte.
///
/// **This is the one place it is set** (the `CHAIN_22_HARDENING_HEIGHT` pattern): `Genesis::build`
/// and the node's ledger reload read it into [`crate::Ledger::pq_policy`]. Tests use a
/// [`PqPolicy`] with their own activation instead of a global.
pub const PQ_AGILITY_HEIGHT: Option<u64> = None;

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
/// else. Production builds take [`PqPolicy::current`]; a test passes its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct PqPolicy {
    activation: Option<u64>,
}

impl PqPolicy {
    /// This build's policy: [`PQ_AGILITY_HEIGHT`].
    pub const fn current() -> PqPolicy {
        PqPolicy { activation: PQ_AGILITY_HEIGHT }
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
            Some(scheme) if !self.allowed(role, scheme, height) => {
                Err(PqPolicyError::NotAllowed { role, scheme, carrier, height })
            }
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PqPolicyError {
    #[error("a {scheme} {carrier:?} is not allowed for the {role:?} role at height {height}")]
    NotAllowed { role: KeyRole, scheme: SigScheme, carrier: Carrier, height: u64 },
}

/// [`PqPolicy::allowed`] under this build's policy ([`PqPolicy::current`]).
pub fn allowed(role: KeyRole, scheme: SigScheme, height: u64) -> bool {
    PqPolicy::current().allowed(role, scheme, height)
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
