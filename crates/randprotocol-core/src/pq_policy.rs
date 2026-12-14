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
//!
//! **Level 3** (issue #214): from the chain's [`PQ_LEVEL3_ACTIVATIONS`] height a key that *enters* a custody role —
//! [`Level3Role::Validator`], [`Level3Role::Guardian`], [`Level3Role::PauseKey`], or a signer of a
//! custody multisig account ([`custody_accounts`]) — must be ML-DSA-65 or ML-DSA-87. A key already
//! in state keeps working: refusing it would halt the chain. [`check_new_keys`] is that rule over
//! a transaction (stateful: it asks [`KeysInState`] what is already held), and
//! [`LegacyKeyReport`] lists the legacy keys still holding those roles, for the node's startup
//! warning and `rand_getPqLegacyKeys`.
//!
//! **Custody hybrid** (issue #216): the hybrid ML-DSA-65 + SLH-DSA-SHA2-128s
//! ([`SigScheme::HybridMlDsa65SlhDsa128s`]) is allowed from activation for the custody roles only
//! ([`KeyRole::Guardian`], [`KeyRole::PauseKey`], [`KeyRole::MultisigSigner`]) — never for
//! validators or peer bindings, whose keys and signatures ride in every vote and QC. From
//! the chain's [`PQ_CUSTODY_HYBRID_ACTIVATIONS`] height a key that enters the guardian, pause-key or custody-signer role
//! must be the hybrid; keys already in state keep working, as under level 3.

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

/// Chain 22's level-3 height (issue #214). `None`: listed, not scheduled — no level-3 rule, chain
/// 22 byte for byte. **The one place it is set**; [`PQ_LEVEL3_ACTIVATIONS`] reads it.
pub const CHAIN_22_PQ_LEVEL3_HEIGHT: Option<u64> = None;

/// The level-3 height (issue #214), by genesis hash (hex): `(chain id, genesis hash, height)`, the
/// [`PQ_AGILITY_ACTIVATIONS`] shape. From the height on (the block at it included) a key that
/// enters the validator, PQ guardian or pause-key role, or the signer set of a custody multisig
/// account ([`custody_accounts`]), must be ML-DSA-65 or ML-DSA-87 ([`PqPolicy::level3_scheme`]).
/// Keys already active in those roles are never refused. `None` (or no row) is "unscheduled": no
/// level-3 rule, which is chain 22 byte for byte.
///
/// A set row must be at or after the same genesis's agility row, which must be set (checked at
/// compile time): level 3 needs ML-DSA allowed.
pub const PQ_LEVEL3_ACTIVATIONS: [(u64, &str, Option<u64>); 1] = [(22, CHAIN_22_GENESIS, CHAIN_22_PQ_LEVEL3_HEIGHT)];

/// The level-3 height of the chain whose genesis hash is `genesis_hex`, if it has a row and the
/// row's height is set ([`PQ_LEVEL3_ACTIVATIONS`]).
pub fn pq_level3_activation(genesis_hex: &str) -> Option<u64> {
    PQ_LEVEL3_ACTIVATIONS.iter().find(|(_, h, _)| *h == genesis_hex).and_then(|(_, _, height)| *height)
}

const fn same_str(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

const fn row_height(table: &[(u64, &str, Option<u64>)], genesis: &str) -> Option<u64> {
    let mut i = 0;
    while i < table.len() {
        if same_str(table[i].1, genesis) {
            return table[i].2;
        }
        i += 1;
    }
    None
}

/// Every set row of `later` is at or after the set row of `earlier` for the same genesis hash.
const fn ordered(earlier: &[(u64, &str, Option<u64>)], later: &[(u64, &str, Option<u64>)]) -> bool {
    let mut i = 0;
    while i < later.len() {
        match (row_height(earlier, later[i].1), later[i].2) {
            (_, None) => {}
            (Some(e), Some(l)) if l >= e => {}
            _ => return false,
        }
        i += 1;
    }
    true
}

const _: () = assert!(
    ordered(&PQ_AGILITY_ACTIVATIONS, &PQ_LEVEL3_ACTIVATIONS),
    "a PQ_LEVEL3_ACTIVATIONS row needs its genesis's PQ_AGILITY_ACTIVATIONS row set, at or below it"
);

/// Chain 22's custody-hybrid height (issue #216). `None`: listed, not scheduled — chain 22 byte
/// for byte. **The one place it is set**; [`PQ_CUSTODY_HYBRID_ACTIVATIONS`] reads it.
pub const CHAIN_22_PQ_CUSTODY_HYBRID_HEIGHT: Option<u64> = None;

/// The custody-hybrid height (issue #216), by genesis hash (hex): `(chain id, genesis hash,
/// height)`, the [`PQ_AGILITY_ACTIVATIONS`] shape. From the height on (the block at it included)
/// a key that enters the PQ guardian or pause-key role, or the signer set of a custody multisig
/// account, must be the hybrid ML-DSA-65 + SLH-DSA-SHA2-128s ([`PqPolicy::check_new_key`]).
/// Validators are not held to it (an 11 KB signature per vote). Keys already active in a role are
/// never refused. `None` (or no row) is "unscheduled", which is chain 22 byte for byte.
///
/// A set row must be at or after the same genesis's level-3 row, which must be set (checked at
/// compile time): the hybrid's ML-DSA half is level 3, and the hybrid is allowed only where the
/// agility height is in force.
pub const PQ_CUSTODY_HYBRID_ACTIVATIONS: [(u64, &str, Option<u64>); 1] =
    [(22, CHAIN_22_GENESIS, CHAIN_22_PQ_CUSTODY_HYBRID_HEIGHT)];

/// The custody-hybrid height of the chain whose genesis hash is `genesis_hex`, if it has a row
/// and the row's height is set ([`PQ_CUSTODY_HYBRID_ACTIVATIONS`]).
pub fn pq_custody_hybrid_activation(genesis_hex: &str) -> Option<u64> {
    PQ_CUSTODY_HYBRID_ACTIVATIONS.iter().find(|(_, h, _)| *h == genesis_hex).and_then(|(_, _, height)| *height)
}

const _: () = assert!(
    ordered(&PQ_LEVEL3_ACTIVATIONS, &PQ_CUSTODY_HYBRID_ACTIVATIONS),
    "a PQ_CUSTODY_HYBRID_ACTIVATIONS row needs its genesis's PQ_LEVEL3_ACTIVATIONS row set, at or below it"
);

/// The custody multisig accounts (issue #214) — the treasury and the bridge admin — whose signer
/// sets are held to level 3 from the chain's [`PQ_LEVEL3_ACTIVATIONS`] height. Nothing in a genesis file or in state marks
/// an account as custody (a multisig account is a signer set and a threshold, nothing else), so
/// this build lists them: `(chain id, genesis hash hex, account ids hex)`, keyed by the genesis
/// hash like `staking::HARDENING_ACTIVATIONS`. An id may be listed before its account exists (an
/// id is derived from its salt, threshold and signers, `multisig::account_id`), so a custody
/// account created by `CreateMultisig` is held to level 3 from its creation.
///
/// Chain 22: the treasury, 5 of 6, seeded at genesis (`deploy/genesis-chain22.json`'s only
/// multisig account; `the_custody_table_is_chain_22s_treasury` in the node's `constraint_set`
/// tests derives it from the committed file). Chain 22 has no bridge-admin multisig on this
/// chain: the bridge is governed by the PQ guardian quorum and the pause key, both level-3 roles.
pub const CUSTODY_ACCOUNTS: [(u64, &str, &[&str]); 1] = [(
    22,
    CHAIN_22_GENESIS,
    &[CHAIN_22_TREASURY],
)];

/// Chain 22's treasury multisig account id (5 of 6).
pub const CHAIN_22_TREASURY: &str = "51d02a902e9a4e01499858a0a907cbce7e483d855e59b0fccf45073f7a39439a";

/// The custody accounts this build lists for the chain whose genesis hash is `genesis_hex`
/// ([`CUSTODY_ACCOUNTS`]); empty for every other chain.
pub fn custody_accounts(genesis_hex: &str) -> Vec<[u8; 32]> {
    CUSTODY_ACCOUNTS
        .iter()
        .filter(|(_, h, _)| *h == genesis_hex)
        .flat_map(|(_, _, ids)| ids.iter())
        .map(|id| {
            let mut out = [0u8; 32];
            hex::decode_to_slice(id, &mut out).expect("CUSTODY_ACCOUNTS holds 64-hex ids");
            out
        })
        .collect()
}

/// Chain 22's KEM activation height (issue #217). `None`: listed, not scheduled — ML-KEM-768
/// only, chain 22 byte for byte. **This is the one place it is set** (the
/// [`CHAIN_22_PQ_AGILITY_HEIGHT`] pattern); [`PQ_KEM_ACTIVATIONS`] reads it.
pub const CHAIN_22_PQ_KEM_HEIGHT: Option<u64> = None;

/// The KEM activation (issue #217), by genesis hash (hex): `(chain id, genesis hash, height)`.
/// From the height on — the block at it included — the ledger admits ML-KEM-1024 and
/// X25519+ML-KEM-1024 addresses and envelopes wherever it admits an ML-KEM-768 one that a rule
/// length-checks — note envelopes, mint and payout recipients, vesting claims
/// ([`PqPolicy::kem_allowed`]). `None` (or no row) is "unscheduled": ML-KEM-768 only, and a
/// tagged value keeps the error `main` gave it ([`KemGate::Never`]). Validator and aggregator
/// payout addresses and the bridge fee recipient stay ML-KEM-768 at every height (their
/// preimages are fixed-width; `docs/pq-schemes.md`).
///
/// Keyed by the genesis hash like [`PQ_AGILITY_ACTIVATIONS`], looked up with it by
/// [`PqPolicy::for_genesis`]: a chain without a row is unscheduled. Every row names a chain that
/// has a [`PQ_AGILITY_ACTIVATIONS`] row, and a set KEM height is at or after that chain's set
/// signature height — checked at compile time below. Node-side scanning and trial decryption
/// read every scheme regardless of this table.
pub const PQ_KEM_ACTIVATIONS: [(u64, &str, Option<u64>); 1] = [(22, CHAIN_22_GENESIS, CHAIN_22_PQ_KEM_HEIGHT)];

/// The KEM activation height of the chain whose genesis hash is `genesis_hex`, if it has a row
/// and the row's height is set ([`PQ_KEM_ACTIVATIONS`]).
pub fn pq_kem_activation(genesis_hex: &str) -> Option<u64> {
    PQ_KEM_ACTIVATIONS.iter().find(|(_, h, _)| *h == genesis_hex).and_then(|(_, _, height)| *height)
}

/// Every [`PQ_KEM_ACTIVATIONS`] row has a [`PQ_AGILITY_ACTIVATIONS`] row for the same chain and
/// genesis, and a set KEM height has a set signature height at or below it: the KEM schemes
/// never arrive on a chain before the ML-DSA ones.
const fn kem_rows_follow_agility_rows() -> bool {
    let mut i = 0;
    while i < PQ_KEM_ACTIVATIONS.len() {
        let (chain, genesis, kem) = PQ_KEM_ACTIVATIONS[i];
        let mut found = false;
        let mut j = 0;
        while j < PQ_AGILITY_ACTIVATIONS.len() {
            let (c, g, agility) = PQ_AGILITY_ACTIVATIONS[j];
            if c == chain && same_str(g, genesis) {
                found = true;
                if let Some(k) = kem {
                    match agility {
                        Some(a) if a <= k => {}
                        _ => return false,
                    }
                }
            }
            j += 1;
        }
        if !found {
            return false;
        }
        i += 1;
    }
    true
}

const _: () = assert!(
    kem_rows_follow_agility_rows(),
    "each PQ_KEM_ACTIVATIONS row needs its chain's PQ_AGILITY_ACTIVATIONS row, set at or below it"
);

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

/// Where a block stands against the chain's KEM activation ([`PQ_KEM_ACTIVATIONS`], issue #217;
/// [`PqPolicy::kem_gate`]) — what the
/// rules that read KEM bytes need to know to refuse a tagged key or ciphertext correctly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KemGate {
    /// At or past the activation: the ML-KEM-1024 schemes are admitted.
    Active,
    /// An activation is scheduled and not reached: a tagged value is refused as
    /// `TxError::KemNotAllowed`, a verdict the height changes (never cached).
    Scheduled,
    /// No KEM activation for this chain on this build (its [`PQ_KEM_ACTIVATIONS`] row unset —
    /// `CHAIN_22_PQ_KEM_HEIGHT = None` — or no row): a tagged value can never be admitted, so it
    /// is refused with the error `main` gave it — a size or recipient-key error, a permanent
    /// (cached) verdict.
    Never,
}

impl KemGate {
    /// Whether the tagged schemes are admitted.
    pub const fn is_active(self) -> bool {
        matches!(self, KemGate::Active)
    }
}

/// The scheme policy a ledger (or a node component) runs with: the activation height, the
/// level-3 height, the custody-hybrid height and the KEM activation height, nothing else. A
/// chain's ledger takes [`PqPolicy::for_genesis`] (its rows in [`PQ_AGILITY_ACTIVATIONS`],
/// [`PQ_LEVEL3_ACTIVATIONS`], [`PQ_CUSTODY_HYBRID_ACTIVATIONS`] and [`PQ_KEM_ACTIVATIONS`]); a
/// devnet or a test passes its own ([`PqPolicy::with_activation`], [`PqPolicy::with_level3`],
/// [`PqPolicy::with_hybrid`], [`PqPolicy::with_kem_activation`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct PqPolicy {
    activation: Option<u64>,
    level3: Option<u64>,
    #[serde(default)]
    hybrid: Option<u64>,
    /// The KEM activation (the chain's [`PQ_KEM_ACTIVATIONS`] row); its own height, at or after
    /// the signature one on every listed chain.
    #[serde(default)]
    kem_activation: Option<u64>,
}

impl PqPolicy {
    /// Nothing scheduled: Dilithium2 and ML-KEM-768 only, no level-3 and no custody-hybrid rule,
    /// at every height — every chain without a row, and a ledger before `Genesis::build` has set its
    /// chain's policy.
    pub const fn unscheduled() -> PqPolicy {
        PqPolicy { activation: None, level3: None, hybrid: None, kem_activation: None }
    }

    /// This build's policy for the chain whose genesis hash is `genesis_hex`: its rows in
    /// [`PQ_AGILITY_ACTIVATIONS`], [`PQ_LEVEL3_ACTIVATIONS`], [`PQ_CUSTODY_HYBRID_ACTIVATIONS`] and
    /// [`PQ_KEM_ACTIVATIONS`], each unscheduled when it has none.
    pub fn for_genesis(genesis_hex: &str) -> PqPolicy {
        PqPolicy::with_activation(pq_agility_activation(genesis_hex))
            .with_level3(pq_level3_activation(genesis_hex))
            .with_hybrid(pq_custody_hybrid_activation(genesis_hex))
            .with_kem_activation(pq_kem_activation(genesis_hex))
    }

    /// A policy activating at `activation` (`None`: never), with no level-3, hybrid or KEM
    /// height — a devnet's or a test's. [`PqPolicy::with_kem_activation`] sets the KEM one.
    pub const fn with_activation(activation: Option<u64>) -> PqPolicy {
        PqPolicy { activation, level3: None, hybrid: None, kem_activation: None }
    }

    /// This policy with the level-3 height `level3` (`None`: never). Level 3 is in force only
    /// where the policy is also active ([`PqPolicy::level3_active`]).
    pub const fn with_level3(self, level3: Option<u64>) -> PqPolicy {
        PqPolicy { level3, ..self }
    }

    /// This policy with the custody-hybrid height `hybrid` (`None`: never). In force only where
    /// level 3 is too ([`PqPolicy::hybrid_active`]).
    pub const fn with_hybrid(self, hybrid: Option<u64>) -> PqPolicy {
        PqPolicy { hybrid, ..self }
    }

    /// The custody-hybrid height, `None` when unscheduled.
    pub const fn hybrid(&self) -> Option<u64> {
        self.hybrid
    }

    /// Whether the block at `height` is at or past the custody-hybrid height (and level 3).
    pub fn hybrid_active(&self, height: u64) -> bool {
        self.level3_active(height) && self.hybrid.is_some_and(|h| height >= h)
    }

    /// This policy with the KEM schemes activating at `kem_activation` (`None`: never).
    pub const fn with_kem_activation(self, kem_activation: Option<u64>) -> PqPolicy {
        PqPolicy { kem_activation, ..self }
    }

    /// The KEM activation height, `None` when unscheduled.
    pub const fn kem_activation(&self) -> Option<u64> {
        self.kem_activation
    }

    /// Whether the block at `height` is at or past the KEM activation height.
    pub fn kem_active(&self, height: u64) -> bool {
        self.kem_activation.is_some_and(|a| height >= a)
    }

    /// Where the block at `height` stands against the KEM activation ([`KemGate`]): admitted,
    /// scheduled but not reached, or never on this build (no height set).
    pub fn kem_gate(&self, height: u64) -> KemGate {
        match self.kem_activation {
            None => KemGate::Never,
            Some(a) if height >= a => KemGate::Active,
            Some(_) => KemGate::Scheduled,
        }
    }

    /// Whether the ledger admits `scheme`'s addresses and envelopes in the block at `height`:
    /// ML-KEM-768 always, the ML-KEM-1024 schemes from the KEM activation.
    pub fn kem_allowed(&self, scheme: crate::kem::KemScheme, height: u64) -> bool {
        match scheme {
            crate::kem::KemScheme::MlKem768 => true,
            crate::kem::KemScheme::MlKem1024 | crate::kem::KemScheme::XWingMlKem1024 => self.kem_active(height),
        }
    }

    /// The activation height, `None` when unscheduled.
    pub const fn activation(&self) -> Option<u64> {
        self.activation
    }

    /// The level-3 height, `None` when unscheduled.
    pub const fn level3(&self) -> Option<u64> {
        self.level3
    }

    /// Whether the block at `height` is at or past the activation height.
    pub fn is_active(&self, height: u64) -> bool {
        self.activation.is_some_and(|a| height >= a)
    }

    /// Whether the block at `height` is at or past the level-3 height (and the activation
    /// height, without which no level-3 scheme is allowed at all).
    pub fn level3_active(&self, height: u64) -> bool {
        self.is_active(height) && self.level3.is_some_and(|l| height >= l)
    }

    /// The schemes level 3 accepts for a new key: ML-DSA-65 and ML-DSA-87 (NIST categories 3 and
    /// 5), and the custody hybrid (whose lattice half is ML-DSA-65).
    pub const fn level3_scheme(scheme: SigScheme) -> bool {
        match scheme {
            SigScheme::MlDsa65 | SigScheme::MlDsa87 | SigScheme::HybridMlDsa65SlhDsa128s => true,
            SigScheme::Dilithium2 | SigScheme::MlDsa44 => false,
        }
    }

    /// Whether the custody-hybrid rule holds `role` (issue #216): the guardian, pause-key and
    /// custody-signer roles; not validators.
    pub const fn hybrid_role(role: Level3Role) -> bool {
        match role {
            Level3Role::Guardian | Level3Role::PauseKey | Level3Role::CustodySigner => true,
            Level3Role::Validator => false,
        }
    }

    /// A key entering `role` at `height`: refused when level 3 is in force and the key is of a
    /// scheme below it, and — from the custody-hybrid height — when `role` is a custody role and
    /// the key is not the hybrid. A key of no scheme is another rule's to refuse. Cheap: a length
    /// and a tag byte.
    pub fn check_new_key(&self, role: Level3Role, key: &PublicKey, height: u64) -> Result<(), PqPolicyError> {
        match key.scheme() {
            Some(scheme) if self.level3_active(height) && !Self::level3_scheme(scheme) => {
                Err(PqPolicyError::BelowLevel3 { role, scheme, height })
            }
            Some(scheme) if self.hybrid_active(height) && Self::hybrid_role(role) && !scheme.is_hybrid() => {
                Err(PqPolicyError::NotHybrid { role, scheme, height })
            }
            Some(_) | None => Ok(()),
        }
    }

    /// Whether `scheme` is allowed for `role` in the block at `height`.
    pub fn allowed(&self, role: KeyRole, scheme: SigScheme, height: u64) -> bool {
        match scheme {
            SigScheme::Dilithium2 => true,
            // The custody hybrid (issue #216): the custody roles only. A validator's or a peer
            // binding's key rides in every vote, QC and binding (11 KB a signature), an
            // aggregator signs per block, the msauth guest verifies Dilithium2 only, and an
            // account key gains nothing from custody-grade signatures at that size.
            SigScheme::HybridMlDsa65SlhDsa128s => {
                self.is_active(height)
                    && match role {
                        KeyRole::Guardian | KeyRole::PauseKey | KeyRole::MultisigSigner => true,
                        KeyRole::Validator
                        | KeyRole::MsAuthSigner
                        | KeyRole::Account
                        | KeyRole::Aggregator
                        | KeyRole::PeerBinding => false,
                    }
            }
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
    /// Issue #214: a new key for a level-3 role, of a scheme below level 3.
    #[error("a new {role:?} key must be ml-dsa-65 or ml-dsa-87 from the level-3 height; this one is {scheme} (height {height})")]
    BelowLevel3 { role: Level3Role, scheme: SigScheme, height: u64 },
    /// Issue #216: a new guardian, pause or custody-signer key that is not the hybrid, from the
    /// custody-hybrid height.
    #[error("a new {role:?} key must be hybrid-ml-dsa-65-slh-dsa-128s from the custody-hybrid height; this one is {scheme} (height {height})")]
    NotHybrid { role: Level3Role, scheme: SigScheme, height: u64 },
}

/// The roles level 3 holds (issue #214): who signs for custody. A custody signer is a
/// [`KeyRole::MultisigSigner`] of one of the [`custody_accounts`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Level3Role {
    Validator,
    Guardian,
    PauseKey,
    CustodySigner,
}

/// What [`check_new_keys`] asks the state: whether a key already holds a level-3 role (then it
/// is not new, and is never refused), and the current signers of a custody account.
///
/// **Only an active key holds a role** (review of #214): a validator key with bonded stake, a
/// current PQ guardian, the current pause key. A key that is merely *pending* — in a rotation
/// accepted under the delay and not yet in effect — does not, nor does a register row with no
/// bonded stake (a fully unbonded validator): re-listing the one or re-bonding the other after
/// the level-3 height is a key entering the role, held to level 3 like any other. And a pending
/// rotation that takes effect at or after the level-3 height with a key below level 3 that is not
/// already active in its role is dropped when it would take effect
/// ([`crate::bridge::BridgeState::drop_due_rotations_below_level3`]) — the current keys stay, the
/// chain goes on; the holders resubmit with level-3 keys.
pub trait KeysInState {
    /// Whether `key` is active in `role`: a registered validator's key with bonded stake, a
    /// current PQ guardian, the current pause key — never a pending one. (Custody signers are
    /// asked through [`KeysInState::custody_signers`].)
    fn holds(&self, role: Level3Role, key: &PublicKey) -> bool;
    /// The key of `validator`'s register row, if it has one (bonded or not): what a top-up
    /// `Bond` without a registration brings back into the validator role.
    fn validator_key(&self, validator: &crate::crypto::Address) -> Option<PublicKey>;
    /// `None` when `account` is not a custody account; otherwise its current signers (empty when
    /// the account does not exist yet).
    fn custody_signers(&self, account: &[u8; 32]) -> Option<Vec<PublicKey>>;
}

/// The level-3 rule over a transaction (issue #214): from [`PqPolicy::level3_active`], every key
/// `tx` brings into a level-3 role that the state does not already hold there must be ML-DSA-65
/// or ML-DSA-87. Keys entering a role:
///
/// - **Validator**: a `Bond` / `BondVested` registration's key (a registration is refused for a
///   known validator), the row's key on a top-up of a row with no bonded stake, an
///   `AdmitValidator` candidate;
/// - **Guardian**: every key of a PQ-set rotation (v1 and V2) not in the current set — so a
///   rotation that replaces one guardian re-lists the others unrefused;
/// - **PauseKey**: a pause-key rotation's key, unless it is the current one;
/// - **CustodySigner**: a `CreateMultisig` signer when the id it creates is a custody account,
///   a `MultisigRotate` signer of a custody account who is not one of its current signers.
///
/// Every other key is a signature by a key already in state, or a role level 3 does not hold.
/// The `match` names every [`Action`] variant with no wildcard. Cheap — scheme bytes and set
/// lookups — so it runs before any verify. Nothing at all is read below the level-3 height.
pub fn check_new_keys(policy: &PqPolicy, tx: &Transaction, height: u64, state: &dyn KeysInState) -> Result<(), PqPolicyError> {
    if !policy.level3_active(height) {
        return Ok(());
    }
    use Level3Role::*;
    let new = |role, k: &PublicKey| if state.holds(role, k) { Ok(()) } else { policy.check_new_key(role, k, height) };
    // A registration's key enters the role; a top-up of an existing row brings that row's key
    // back into it, which is new unless the row is bonded (a stake-0 row is not active).
    let bond = |validator: &crate::crypto::Address, r: &Option<crate::types::actions::Registration>| match r {
        Some(r) => new(Validator, &r.public_key),
        None => state.validator_key(validator).map_or(Ok(()), |k| new(Validator, &k)),
    };
    let custody = |account: &[u8; 32], signers: &[PublicKey]| match state.custody_signers(account) {
        Some(current) => signers
            .iter()
            .filter(|k| !current.contains(k))
            .try_for_each(|k| policy.check_new_key(CustodySigner, k, height)),
        None => Ok(()),
    };
    match &tx.action {
        Action::None
        | Action::Deploy { .. }
        | Action::Call { .. }
        | Action::BridgeBurn { .. }
        | Action::TokenBurn { .. }
        | Action::Invoke { .. }
        | Action::InvokeAt { .. }
        | Action::PerpStateProof { .. }
        | Action::MultisigDeposit { .. }
        | Action::BeaconReveal { .. }
        // Signatures by keys already in state (validators, the guardian quorum, the pause key,
        // signers), or keys of roles level 3 does not hold (accounts, aggregators).
        | Action::Mint { .. }
        | Action::Unbond { .. }
        | Action::Withdraw { .. }
        | Action::BeaconCommit { .. }
        | Action::BridgeAttest { .. }
        | Action::UnpauseMints { .. }
        | Action::RegisterBridgedToken { .. }
        | Action::ListBacking { .. }
        | Action::RegisterAggregator { .. }
        | Action::UnbondAggregator { .. }
        | Action::WithdrawAggregator { .. }
        | Action::Aggregate { .. }
        | Action::SlashAggregator { .. }
        | Action::RegisterToken { .. }
        | Action::TokenMint { .. }
        | Action::SetAuthority { .. }
        | Action::PauseMints { .. }
        | Action::CancelRotation { .. }
        | Action::AdmitStake { .. }
        | Action::CancelRotationQuorum { .. }
        | Action::ClaimVested { .. }
        | Action::UnbondVested { .. }
        | Action::RevokeVesting { .. }
        | Action::SetRandPrice { .. }
        | Action::SlashEquivocation { .. }
        | Action::PerpDeposit { .. }
        | Action::PerpDepositRefundable { .. }
        | Action::PerpOrder { .. }
        | Action::PerpCancel { .. }
        | Action::PerpWithdraw { .. }
        | Action::PerpOracle { .. }
        | Action::MultisigPay { .. } => Ok(()),
        Action::Bond { validator, registration: r, .. } | Action::BondVested { validator, registration: r, .. } => bond(validator, r),
        Action::AdmitValidator { candidate, .. } => new(Validator, candidate),
        Action::RotatePqGuardians { new_pq_guardians, .. } | Action::RotatePqGuardiansV2 { new_pq_guardians, .. } => {
            new_pq_guardians.iter().try_for_each(|k| new(Guardian, k))
        }
        Action::RotatePauseKey { new_pause_key, .. } | Action::RotatePauseKeyV2 { new_pause_key, .. } => {
            new(PauseKey, new_pause_key)
        }
        Action::CreateMultisig { salt, signers, threshold } => {
            custody(&crate::ledger::multisig::account_id(tx.chain_id, salt, *threshold, signers), signers)
        }
        Action::MultisigRotate { account, signers, .. } => custody(account, signers),
    }
}

/// One key still holding a level-3 role with a scheme below level 3, or (issue #216) a custody
/// role without the hybrid once the custody-hybrid height is scheduled ([`LegacyKeyReport`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyKey {
    pub role: Level3Role,
    /// Who holds it: a validator's address (base58), `guardian <i>`, `pause key`, or
    /// `<account id hex> signer <i>`.
    pub holder: String,
    /// The key's scheme (`dilithium2`, `ml-dsa-44`, `ml-dsa-65`, …), or `unknown` for bytes of no
    /// scheme.
    pub scheme: String,
    /// What it must rotate to: `level3` (ML-DSA-65/87) or `hybrid` (the custody hybrid).
    #[serde(default = "LegacyKey::level3")]
    pub needs: String,
    /// The key is in a rotation accepted under the delay and not yet in effect, not active in
    /// the role. From the level-3 height such a rotation is dropped when it would take effect
    /// with a key below level 3 (`BridgeState::drop_due_rotations_below_level3`), so a pending
    /// legacy key is one to resubmit, not one that will hold the role.
    #[serde(default)]
    pub pending: bool,
}

impl LegacyKey {
    fn level3() -> String {
        "level3".to_string()
    }
}

/// The legacy keys still active in level-3 roles (issue #214): what must rotate before (or since)
/// the chain's level-3 height. Nothing refuses them; the node logs them at startup once the height is
/// set and serves them as `rand_getPqLegacyKeys` (`rand-node pq-legacy-keys`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyKeyReport {
    /// The height the report was taken at (the tip).
    pub height: u64,
    pub agility_height: Option<u64>,
    pub level3_height: Option<u64>,
    /// Whether level 3 is in force at `height`.
    pub level3_active: bool,
    /// The custody-hybrid height (issue #216).
    #[serde(default)]
    pub hybrid_height: Option<u64>,
    /// Whether the custody-hybrid rule is in force at `height`.
    #[serde(default)]
    pub hybrid_active: bool,
    /// Custody accounts this build lists for the chain, hex (whether or not they exist yet).
    pub custody_accounts: Vec<String>,
    pub keys: Vec<LegacyKey>,
}

impl LegacyKeyReport {
    /// The report over `roles`: each `(role, holder, key)` whose key is below level 3 and — once
    /// the custody-hybrid height is scheduled (before or past it) — each guardian, pause or
    /// custody-signer key that is not the hybrid.
    pub fn new(
        policy: &PqPolicy,
        height: u64,
        custody: &[[u8; 32]],
        roles: impl IntoIterator<Item = (Level3Role, String, PublicKey)>,
    ) -> LegacyKeyReport {
        let hybrid_scheduled = policy.hybrid().is_some();
        let keys = roles
            .into_iter()
            .filter_map(|(role, holder, k)| LegacyKey::of(role, holder, &k, hybrid_scheduled, false))
            .collect();
        LegacyKeyReport {
            height,
            agility_height: policy.activation(),
            level3_height: policy.level3(),
            level3_active: policy.level3_active(height),
            hybrid_height: policy.hybrid(),
            hybrid_active: policy.hybrid_active(height),
            custody_accounts: custody.iter().map(hex::encode).collect(),
            keys,
        }
    }

    /// The report with `pending` — keys in rotations accepted and not yet in effect — added
    /// after the active ones, by the same rule, each marked `pending`.
    pub fn with_pending(mut self, pending: impl IntoIterator<Item = (Level3Role, String, PublicKey)>) -> LegacyKeyReport {
        let hybrid_scheduled = self.hybrid_height.is_some();
        self.keys.extend(pending.into_iter().filter_map(|(role, holder, k)| LegacyKey::of(role, holder, &k, hybrid_scheduled, true)));
        self
    }
}

impl LegacyKey {
    /// The row for `k` holding `role`, or `None` when it needs nothing: below level 3 it needs
    /// `level3` (or `hybrid` in a hybrid role once that height is scheduled); a level-3 key in a
    /// hybrid role that is not the hybrid needs `hybrid` once scheduled.
    fn of(role: Level3Role, holder: String, k: &PublicKey, hybrid_scheduled: bool, pending: bool) -> Option<LegacyKey> {
        let scheme = k.scheme();
        let needs = if !scheme.is_some_and(PqPolicy::level3_scheme) {
            if hybrid_scheduled && PqPolicy::hybrid_role(role) {
                "hybrid"
            } else {
                "level3"
            }
        } else if hybrid_scheduled && PqPolicy::hybrid_role(role) && !scheme.is_some_and(SigScheme::is_hybrid) {
            "hybrid"
        } else {
            return None;
        };
        Some(LegacyKey {
            role,
            holder,
            scheme: scheme.map_or_else(|| "unknown".to_string(), |s| s.to_string()),
            needs: needs.to_string(),
            pending,
        })
    }

    /// `" (pending)"` for a pending key, empty otherwise — the marker the log and the CLI print.
    pub fn pending_marker(&self) -> &'static str {
        if self.pending {
            " (pending)"
        } else {
            ""
        }
    }
}

impl PqPolicyError {
    /// Whether the policy allows the refused scheme for its role at no height: a permanent
    /// verdict on the bytes (see the type's doc).
    ///
    /// A level-3 refusal is never permanent: whether a key is *new* is read off the state (a
    /// pending rotation that finalises makes it an active key, which is then re-listed freely).
    pub fn never(&self) -> bool {
        match self {
            PqPolicyError::NotAllowed { never, .. } => *never,
            PqPolicyError::BelowLevel3 { .. } | PqPolicyError::NotHybrid { .. } => false,
        }
    }
}

/// The one validity rule of the scheme policy over a transaction (issue #213): every key and
/// signature `tx` carries, classified to its role, must be allowed by `policy` in the block at
/// `height`. Cheap — it parses lengths and a tag byte — so it runs before any verify.
///
/// The walk's `match` names every [`Action`] variant: a new variant does not compile until it is
/// classified there. A shielded bundle carries no key or signature of these schemes (its
/// authorisation is a STARK), so only the action is read.
pub fn check_transaction(policy: &PqPolicy, tx: &Transaction, height: u64) -> Result<(), PqPolicyError> {
    walk(tx, policy.is_active(height), &|role, carrier, scheme| policy.check(role, scheme, carrier, height))
}

/// How many custody-hybrid signatures `tx` carries, from its bytes (a tag byte and a length
/// each): what admission weighs a peer's transaction by, since each costs an SLH-DSA verify
/// (issue #216). Zero for every transaction chain 22 has seen.
pub fn hybrid_signatures(tx: &Transaction) -> usize {
    let n = std::cell::Cell::new(0usize);
    let _ = walk::<()>(tx, false, &|_, carrier, scheme| {
        if carrier == Carrier::Signature && scheme.is_some_and(SigScheme::is_hybrid) {
            n.set(n.get() + 1);
        }
        Ok(())
    });
    n.get()
}

/// Every key and signature `tx` carries, with its role, handed to `visit` in order; the first
/// `Err` stops the walk. `perp_trading_key` says whether a `PerpDeposit`'s trading key counts as
/// an account key (from activation only — see the arm).
fn walk<E>(
    tx: &Transaction,
    perp_trading_key: bool,
    visit: &dyn Fn(KeyRole, Carrier, Option<SigScheme>) -> Result<(), E>,
) -> Result<(), E> {
    use KeyRole::*;
    let key = |role, k: &PublicKey| visit(role, Carrier::Key, k.scheme());
    let sig = |role, s: &Signature| visit(role, Carrier::Signature, s.scheme());
    let raw = |role, s: &[u8]| visit(role, Carrier::Signature, SigScheme::of_signature(s));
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
        Action::SetRandPrice { votes, .. } | Action::AdmitStake { signatures: votes, .. } => {
            votes.iter().try_for_each(|(k, s)| key(Validator, k).and(sig(Validator, s)))
        }
        Action::CancelRotationQuorum { pq_signatures, .. } => quorum(pq_signatures),
        Action::SlashEquivocation { first, second } => [first, second]
            .iter()
            .try_for_each(|h| key(Validator, &h.header.proposer).and(sig(Validator, &h.signature))),
        // The trading key enters state unsigned, and chain 22's rules accept any bytes there:
        // refused from activation on only, so no deposit chain 22 admitted is refused before it.
        // (Before activation its account can sign nothing — the signature arms below refuse.)
        // The engine-v2 refundable deposit (v0.8.10, action tag 48) carries its trading key the
        // same way, unsigned: the same rule.
        Action::PerpDeposit { trading_key } | Action::PerpDepositRefundable { trading_key, .. } if perp_trading_key => {
            key(Account, trading_key)
        }
        Action::PerpDeposit { .. } | Action::PerpDepositRefundable { .. } => Ok(()),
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
/// after 0) that is Dilithium2 only. Under a policy at level 3 from block 0, validators, PQ
/// guardians and the pause key must be ML-DSA-65 or -87 as well ([`check_genesis_custody`] holds
/// the custody accounts, which only the genesis hash identifies).
pub fn check_genesis(policy: &PqPolicy, g: &crate::genesis::Genesis) -> Result<(), PqPolicyError> {
    use KeyRole::*;
    let key = |role, k: &PublicKey| policy.check_key(role, k, 0);
    // Level 3 at the genesis block (issue #214): every key a genesis seeds enters its role there.
    let level3 = |role, k: &PublicKey| policy.check_new_key(role, k, 0);
    for v in &g.validators {
        key(Validator, &v.public_key)?;
        level3(Level3Role::Validator, &v.public_key)?;
    }
    if let Some(b) = &g.bridge {
        for k in &b.pq_guardians {
            key(Guardian, k)?;
            level3(Level3Role::Guardian, k)?;
        }
        if let Some(k) = &b.pause_key {
            key(PauseKey, k)?;
            level3(Level3Role::PauseKey, k)?;
        }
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

/// Level 3 over a genesis's custody accounts (issue #214): under a policy at level 3 from block 0,
/// every signer of a genesis multisig account whose id is in `custody` must be ML-DSA-65 or -87.
/// Called by `Genesis::build` once the genesis hash (which keys [`custody_accounts`]) is known.
pub fn check_genesis_custody(policy: &PqPolicy, g: &crate::genesis::Genesis, custody: &[[u8; 32]]) -> Result<(), PqPolicyError> {
    let Some(m) = &g.multisig else { return Ok(()) };
    for a in m.accounts.iter().filter(|a| custody.contains(&a.id(g.chain_id))) {
        a.signers.iter().try_for_each(|k| policy.check_new_key(Level3Role::CustodySigner, k, 0))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
