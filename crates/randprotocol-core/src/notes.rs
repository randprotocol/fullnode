//! Shielded-pool data types shared by the ledger, storage, RPC and wallet: fixed-width words,
//! envelopes, bundles, addresses and the commitment tree. No hash lives here: every Poseidon2
//! evaluation the pool needs is reached through `ConfidentialExecutor`, which keeps this crate
//! free of the zkVM's field-arithmetic crates.

use crate::confidential::ConfidentialExecutor;
use crate::crypto::Hash;
use serde::{Deserialize, Serialize};

pub type Word8 = [u32; 8];
pub const DEPTH: usize = 32;
pub const MAX_ENVELOPE_BYTES: usize = 2048;
/// ML-KEM-768 encapsulation key length (FIPS 203).
pub const KEM_EK_BYTES: usize = 1184;
/// The text prefix of an ML-KEM-768 shielded address — every address issued before issue #217,
/// and the wallet's default.
pub const ADDRESS_PREFIX: &str = "rand1";
/// The text prefix of an ML-KEM-1024 shielded address (issue #217).
pub const ADDRESS_PREFIX_MLKEM1024: &str = "rand2";
/// The text prefix of an X25519 + ML-KEM-1024 hybrid shielded address (issue #217).
pub const ADDRESS_PREFIX_XWING: &str = "rand3";
/// Every shielded-address text prefix, one per KEM scheme (`kem::KemScheme::address_prefix`).
pub const ADDRESS_PREFIXES: [&str; 3] = [ADDRESS_PREFIX, ADDRESS_PREFIX_MLKEM1024, ADDRESS_PREFIX_XWING];
/// The exclusive bound on a note's value: the hidden-asset guest range-checks every input, output,
/// fee and burn amount to **u63** (`emit_range_check_u63`, `randprotocol-zkvm`'s `asm.rs`, applied
/// to all eleven amounts in `guests.rs`'s bundle), so a note worth `MAX_NOTE_VALUE` or more can be
/// committed to the tree but never spent — its value would be counted in a token's `total_supply`
/// (or a backing's `locked`) for ever. Under `tokens.bound_note_value` the ledger refuses to create
/// one, and holds every token's supply below it too, so the sum of an asset's notes is always
/// representable in the guest's domain; the node refuses the same bytes at admission on every
/// chain (`admission::oversized_note`). `1 << 63`, so `value < MAX_NOTE_VALUE` is the rule.
pub const MAX_NOTE_VALUE: u64 = 1 << 63;

/// The memo field sealed with every note on a chain whose genesis sets `envelope_bytes`
/// (spec 2026-09-26 §2.3); mirrors `randprotocol-zkvm`'s `viewing::MEMO_FIELD_BYTES`.
pub const MEMO_FIELD_BYTES: usize = 512;
pub const MEMO_TEXT_MAX_BYTES: usize = MEMO_FIELD_BYTES - 2;
/// Every envelope's exact size under `envelope_bytes`: ML-KEM ciphertext, two wrapped keys, and
/// the sealed `note ‖ memo` body.
pub const MEMO_ENVELOPE_BYTES: usize = 1088 + 60 + 60 + (12 + 112 + MEMO_FIELD_BYTES + 16);

/// Which body a wallet seals: the chain decides, through its genesis `envelope_bytes`
/// (`rand_getLimits`). Chain 14 and every chain without the field stay on `Legacy`, so a wallet
/// that predates the memo can still open everything sent to it there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvelopeFormat { Legacy, Memo }

impl EnvelopeFormat {
    pub fn for_chain(envelope_bytes: Option<u32>) -> EnvelopeFormat {
        if envelope_bytes == Some(MEMO_ENVELOPE_BYTES as u32) { EnvelopeFormat::Memo } else { EnvelopeFormat::Legacy }
    }
}

/// The 32 little-endian bytes of a word octet.
/// Who a note's creator field (`from`) says made it, for a party whose own `pk` is known (audit
/// v14, VK-751).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Creator {
    /// The party itself: a bundle output, whose `from` the bundle proof binds to the spender's
    /// own `pk`.
    Own,
    /// A word the chain fixes ([`CHAIN_CREATORS`]): the note was appended by an action, not by a
    /// spend, and names no creator at all.
    Chain,
    /// Another key's `pk`: someone else's bundle output.
    Other,
}

/// The `from` words the chain itself fixes: zero (a bridge deposit and its fee note, a faucet
/// mint, a genesis alloc, a staking or aggregation payout), `rpl-mint` (a token mint), `rpl2-pay`
/// (a program's or a public multisig's payout) and `rpl3-pay` (a perps withdrawal). No `pk` is
/// one of them: a `pk` is a hash of a key.
pub const CHAIN_CREATORS: [Word8; 4] = [
    [0; 8],
    crate::ledger::tokens::MINT_FROM,
    crate::ledger::program_state::PROGRAM_FROM,
    crate::ledger::perps::PERP_FROM,
];

/// Audit v14, VK-751: what `from` says about who created a note, for the party whose `pk` is
/// `own_pk`. An envelope's sender part opening under a viewing key's `ovk` shows only that
/// whoever sealed it held that key — a delegated prover, an auditor and a node it was imported
/// into all do — so a history row is "sent" only when this is [`Creator::Own`].
pub fn creator_of(from: &Word8, own_pk: &Word8) -> Creator {
    if from == own_pk {
        Creator::Own
    } else if CHAIN_CREATORS.contains(from) {
        Creator::Chain
    } else {
        Creator::Other
    }
}

pub fn word8_to_bytes(w: &Word8) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, x) in w.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&x.to_le_bytes());
    }
    out
}

/// The inverse of [`word8_to_bytes`]; `None` unless `b` is exactly 32 bytes.
pub fn word8_from_bytes(b: &[u8]) -> Option<Word8> {
    if b.len() != 32 {
        return None;
    }
    Some(std::array::from_fn(|i| u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap())))
}

/// 64 lower-case hex characters over the little-endian bytes.
pub fn word8_to_hex(w: &Word8) -> String {
    hex::encode(word8_to_bytes(w))
}

/// The inverse of [`word8_to_hex`]; `None` unless `s` is 64 hex characters.
pub fn word8_from_hex(s: &str) -> Option<Word8> {
    word8_from_bytes(&hex::decode(s).ok()?)
}

/// A `Word8` field as [`word8_to_hex`] text in a human-readable format (a genesis file, an RPC
/// answer) and as its eight words otherwise, so bincode encodes it exactly as a plain `Word8`:
/// `#[serde(with = "crate::notes::word8_hex")]`.
pub mod word8_hex {
    use super::{word8_from_hex, word8_to_hex, Word8};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(w: &Word8, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.serialize_str(&word8_to_hex(w))
        } else {
            w.serialize(s)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Word8, D::Error> {
        if d.is_human_readable() {
            let text = String::deserialize(d)?;
            word8_from_hex(&text).ok_or_else(|| serde::de::Error::custom("expected 64 hex characters"))
        } else {
            Word8::deserialize(d)
        }
    }
}

/// What travels with a created note besides its commitment. The chain checks nothing about it;
/// it exists so the right keys can open the note later (`randprotocol-zkvm`'s vendored `viewing.rs`
/// seals and opens it; this is the same four-part layout).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    #[serde(with = "crate::crypto::wire_bytes")]
    pub kem_ct: Vec<u8>,
    #[serde(with = "crate::crypto::wire_bytes")]
    pub to_receiver: Vec<u8>,
    #[serde(with = "crate::crypto::wire_bytes")]
    pub to_sender: Vec<u8>,
    #[serde(with = "crate::crypto::wire_bytes")]
    pub body: Vec<u8>,
}

impl Envelope {
    /// Total wire size of the four parts.
    pub fn len(&self) -> usize {
        self.kem_ct.len() + self.to_receiver.len() + self.to_sender.len() + self.body.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// How many input and output slots a bundle has: four of each (the hidden-asset bundle,
/// `docs/superpowers/specs/2026-09-19-hidden-asset-bundle-design.md` §3.1). Slots 0–1 carry a
/// **private** asset `A`, slots 2–3 carry RAND; a dummy slot is a zero-amount note, so every
/// bundle — a RAND payment, a token transfer, a burn — publishes exactly four nullifiers and four
/// commitments and nothing on chain says which asset moved.
pub const BUNDLE_SLOTS: usize = 4;

/// A shielded 4-in-4-out hidden-asset bundle (spec §3.6). Every field is public chain data; the
/// asset the bundle moves is not among them.
///
/// Two conservation sums hold inside the proof: `in0 + in1 = out0 + out1 + burn_a` in the private
/// asset `A`, and `in2 + in3 = out2 + out3 + fee + burn_r` in RAND. `burn_asset` is the guest's
/// `A` exactly when `burn_a != 0` and 0 otherwise — a burn names its asset because a burn is a
/// public boundary (the chain must debit that token's supply); a transfer names none.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bundle {
    pub anchor: Word8,
    pub nullifiers: [Word8; BUNDLE_SLOTS],
    pub commitments: [Word8; BUNDLE_SLOTS],
    /// The RAND fee, paid from slots 2–3.
    pub fee: u64,
    /// What leaves the pool of the private asset `A` (slots 0–1): a `TokenBurn`'s or a
    /// `BridgeBurn`'s amount, and 0 on every other action.
    pub burn_a: u64,
    /// What leaves the pool in RAND (slots 2–3) besides the fee: a `Bond`'s stake or a
    /// `RegisterAggregator`'s bond, and 0 on every other action. The only RAND burn the chain
    /// accepts — a RAND burn through `burn_a` (`burn_asset == 0 && burn_a > 0`) is refused.
    pub burn_r: u64,
    /// The asset `burn_a` destroys: `A` when `burn_a != 0`, else 0 (computed by the guest).
    pub burn_asset: u32,
    /// Block height the sender targeted; copied into every output note by the guest.
    pub time: u32,
    /// `envelopes[i]` is sealed against `commitments[i]`.
    pub envelopes: [Envelope; BUNDLE_SLOTS],
    /// `postcard(rand_zkvm::Proof)` of the hidden-asset bundle guest.
    #[serde(with = "crate::crypto::wire_bytes")]
    pub proof: Vec<u8>,
    /// Split authorisation (delegated proving Phase 2, spec
    /// `docs/superpowers/specs/2026-09-28-delegated-proving-design.md` §4.1): the auth
    /// commitment `c = H(AUTH, nk, salt)` the bundle guest v3 folds into its digest and the auth
    /// proof publishes. Public, inside [`crate::types::Transaction::binding`]. `[0; 8]` on every
    /// chain whose genesis names no `hc_auth` (the ledger refuses anything else there).
    pub auth_commit: Word8,
    /// `postcard(rand_zkvm::Proof)` of the auth guest (genesis `hc_auth`), proved against the
    /// transaction's binding and publishing `auth_commit`. Empty on a chain without `hc_auth`.
    /// Never pruned: a sealed (pruned) bundle replaces only `proof` with the marker form, and
    /// keeps this proof, which the sync path verifies as admission does.
    ///
    /// Both fields sit at the end of the struct and are positional on the wire (bincode), so a
    /// build carrying them cannot decode a bundle written without them — a hard fork, which is
    /// why the build that introduces them (v0.6.3) runs chain 17 only.
    #[serde(with = "crate::crypto::wire_bytes")]
    pub auth_proof: Vec<u8>,
}

/// The public preimage of a bundle digest, minus the taint word the verifier fixes to zero —
/// the hidden guest's published fields (spec §3.4), with no asset among them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BundleDigestInput {
    pub anchor: Word8,
    pub nullifiers: [Word8; BUNDLE_SLOTS],
    pub commitments: [Word8; BUNDLE_SLOTS],
    pub fee: u64,
    pub burn_a: u64,
    pub burn_r: u64,
    pub burn_asset: u32,
    pub time: u32,
    /// The bundle's [`Bundle::auth_commit`]. Only the v3 digest
    /// ([`crate::confidential::ConfidentialExecutor::bundle_digest_v3`]) reads it; the v1 digest
    /// (`bundle_digest`) ignores it, so a chain without genesis `hc_auth` hashes as before.
    pub auth_commit: Word8,
}

/// Test helper: widen a two-word note set to a bundle's four slots, deriving the two extra words
/// from the given ones (their last word flipped by a slot tag) — so a test written for two
/// distinct words gets four distinct words, and two distinct pairs get eight. The extra slots
/// stand for the dummy notes an honest bundle carries.
#[cfg(test)]
pub(crate) fn pad4(w: [Word8; 2]) -> [Word8; BUNDLE_SLOTS] {
    let tag = |x: Word8, k: u32| {
        let mut y = x;
        y[7] ^= 0xd0d0_0000 | k;
        y
    };
    [w[0], w[1], tag(w[0], 2), tag(w[1], 3)]
}

/// What a pruned bundle's `proof` field carries (block aggregation, spec §6.2, the 2026-09-13
/// form): this marker then the proof's 32-byte hash. Never a decodable proof, so a pruned
/// record can never be mistaken for a raw one — and 46 bytes stands in for ~1.3 MB. In core
/// (not the node's storage) because the ledger's sync-side apply must recognise the form.
pub const PRUNED_PROOF_MARKER: &[u8] = b"rand-pruned\0";

/// The proof hash a marker-form proof carries, if it is one: `PRUNED_PROOF_MARKER` followed by
/// exactly 32 bytes. Anything longer, shorter or unmarked is not the pruned form.
pub fn pruned_proof_hash(proof: &[u8]) -> Option<crate::crypto::Hash> {
    let tail = proof.strip_prefix(PRUNED_PROOF_MARKER)?;
    Some(crate::crypto::Hash(tail.try_into().ok()?))
}

impl Bundle {
    /// The public fields the bundle digest commits to, in spec order.
    pub fn digest_input(&self) -> BundleDigestInput {
        BundleDigestInput {
            anchor: self.anchor,
            nullifiers: self.nullifiers,
            commitments: self.commitments,
            fee: self.fee,
            burn_a: self.burn_a,
            burn_r: self.burn_r,
            burn_asset: self.burn_asset,
            time: self.time,
            auth_commit: self.auth_commit,
        }
    }
}

/// A shielded address: the note owner field `pk` plus the KEM encapsulation key envelopes are
/// sealed to. Text form: a prefix naming the key's scheme, then base58(pk bytes || kem_ek) —
/// `rand1` for ML-KEM-768 (every address before issue #217, unchanged), `rand2` for ML-KEM-1024,
/// `rand3` for X25519 + ML-KEM-1024 ([`crate::kem::KemScheme::address_prefix`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldedAddress {
    pub pk: Word8,
    pub kem_ek: Vec<u8>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq, Clone)]
pub enum AddressError {
    #[error("shielded address must start with {ADDRESS_PREFIX}")]
    Prefix,
    #[error("shielded address is not base58")]
    Base58,
    #[error("shielded address decodes to {0} bytes, expected {expected}", expected = 32 + KEM_EK_BYTES)]
    Length(usize),
    /// A `rand2` / `rand3` address whose bytes are not that scheme's length (issue #217).
    #[error("{prefix} shielded address decodes to {got} bytes, expected {expected} ({scheme})", prefix = scheme.address_prefix(), expected = 32 + scheme.ek_len())]
    SchemeLength { scheme: crate::kem::KemScheme, got: usize },
    /// The prefix names one KEM scheme and the key is another's (issue #217): `rand1` with an
    /// ML-KEM-1024 key, `rand2` with an ML-KEM-768 one, and so on.
    #[error("shielded address prefix {prefix} is for {named} keys, but its key is {key} (that address starts with {want})", prefix = named.address_prefix(), want = key.address_prefix())]
    PrefixMismatch { named: crate::kem::KemScheme, key: crate::kem::KemScheme },
}

impl ShieldedAddress {
    /// The text form: the prefix of the key's scheme, then base58(`pk` ‖ `kem_ek`). An
    /// ML-KEM-768 address (and a key no scheme reads) is `rand1…`, byte for byte as before.
    #[allow(clippy::inherent_to_string_shadow_display)]
    pub fn to_string(&self) -> String {
        let mut raw = word8_to_bytes(&self.pk).to_vec();
        raw.extend_from_slice(&self.kem_ek);
        let prefix = self.kem_scheme().map_or(ADDRESS_PREFIX, |s| s.address_prefix());
        format!("{prefix}{}", bs58::encode(raw).into_string())
    }

    /// The 32-byte stand-in for this address in a place that has room for 32 bytes and no
    /// more: the `to` field of a bridge transfer payload (spec §10).
    ///
    /// A shielded address is ~1.2 KB — the ML-KEM encapsulation key dominates — and the wire
    /// format guardians sign is fixed at 32 bytes, so a source-chain depositor names its
    /// recipient by this hash and the `BridgeAttest` transaction carries the address itself for
    /// the ledger to check against it. Domain-separated like every other hash here, over
    /// exactly the two fields the address is: `pk` bytes then `kem_ek`.
    pub fn recipient_hash(&self) -> [u8; 32] {
        let mut raw = word8_to_bytes(&self.pk).to_vec();
        raw.extend_from_slice(&self.kem_ek);
        Hash::digest_domain(b"rand-shielded-recipient", &raw).0
    }

    /// The 16-character fingerprint shown beside this address everywhere (spec §2.1).
    pub fn fingerprint(&self) -> crate::fingerprint::Fingerprint {
        let mut raw = word8_to_bytes(&self.pk).to_vec();
        raw.extend_from_slice(&self.kem_ek);
        crate::fingerprint::Fingerprint::of_raw(&raw)
    }

    /// An ML-KEM-768 address (`rand1…`) — the only kind every rule of chain 22 admits, and the
    /// only kind a genesis file, a stored state blob or a payout field parses to. Exactly the
    /// parser of every release before issue #217; [`ShieldedAddress::parse_any`] reads the other
    /// KEM schemes' `rand2` / `rand3` addresses too.
    pub fn parse(s: &str) -> Result<ShieldedAddress, AddressError> {
        let rest = s.strip_prefix(ADDRESS_PREFIX).ok_or(AddressError::Prefix)?;
        let raw = bs58::decode(rest).into_vec().map_err(|_| AddressError::Base58)?;
        if raw.len() != 32 + KEM_EK_BYTES {
            return Err(AddressError::Length(raw.len()));
        }
        Ok(ShieldedAddress { pk: word8_from_bytes(&raw[..32]).unwrap(), kem_ek: raw[32..].to_vec() })
    }

    /// An address under any KEM scheme ([`crate::kem::KemScheme`]): `rand1` + an ML-KEM-768 key,
    /// `rand2` + an ML-KEM-1024 key or `rand3` + a hybrid key. The prefix must name the key's
    /// own scheme — a mismatch is [`AddressError::PrefixMismatch`] — and on a `rand1` address
    /// every refusal is [`ShieldedAddress::parse`]'s. Where the address may be used is the
    /// ledger's question ([`crate::pq_policy::PqPolicy::kem_allowed`]); this only reads it.
    pub fn parse_any(s: &str) -> Result<ShieldedAddress, AddressError> {
        let (named, rest) = crate::kem::KemScheme::ALL
            .into_iter()
            .find_map(|k| s.strip_prefix(k.address_prefix()).map(|rest| (k, rest)))
            .ok_or(AddressError::Prefix)?;
        let raw = bs58::decode(rest).into_vec().map_err(|_| AddressError::Base58)?;
        let key = (raw.len() >= 32).then(|| crate::kem::KemScheme::of_ek(&raw[32..])).flatten();
        match key {
            Some(key) if key == named => {
                Ok(ShieldedAddress { pk: word8_from_bytes(&raw[..32]).unwrap(), kem_ek: raw[32..].to_vec() })
            }
            Some(key) => Err(AddressError::PrefixMismatch { named, key }),
            None if named.is_tagged() => Err(AddressError::SchemeLength { scheme: named, got: raw.len() }),
            None => Err(AddressError::Length(raw.len())),
        }
    }

    /// The KEM scheme this address's `kem_ek` is encoded under, `None` for bytes no scheme
    /// reads.
    pub fn kem_scheme(&self) -> Option<crate::kem::KemScheme> {
        crate::kem::KemScheme::of_ek(&self.kem_ek)
    }
}

/// Whether `kem_ek` is a valid ML-KEM-768 encapsulation key (FIPS 203 §7.2's input check):
/// exactly [`KEM_EK_BYTES`] bytes, and the 1 152-byte `ByteEncode12` of its three polynomials
/// decoding to coefficients below `q = 3329` — the check `ml_kem`'s `EncapsulationKey::new` runs
/// (the node's `address::to_research`, HB-1), restated here because core does not link the KEM.
/// The trailing 32 bytes (`ρ`) are any bytes.
pub fn kem_ek_is_valid(kem_ek: &[u8]) -> bool {
    const Q: u16 = 3329;
    if kem_ek.len() != KEM_EK_BYTES {
        return false;
    }
    kem_ek[..KEM_EK_BYTES - 32].as_chunks::<3>().0.iter().all(|c| {
        let (b0, b1, b2) = (c[0] as u16, c[1] as u16, c[2] as u16);
        (b0 | ((b1 & 0x0f) << 8)) < Q && ((b1 >> 4) | (b2 << 4)) < Q
    })
}

impl std::fmt::Display for ShieldedAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&ShieldedAddress::to_string(self))
    }
}

/// The append-only depth-32 commitment tree as a frontier: the left sibling kept at each
/// level of the rightmost path, plus the empty-subtree digests. `O(DEPTH)` per append and
/// `O(DEPTH)` state, so a chain never materializes its leaves in consensus state. Leaves are
/// `Word8`; `empty[0]` is the all-zero leaf, `empty[d] = H(NODE, empty[d-1], empty[d-1])` —
/// exactly the research crate's `ledger::CommitmentTree`, so a witness built from the
/// `FullTree` below verifies inside the `bundle` guest's `MERKLE_VERIFY`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitmentTree {
    next_index: u64,
    /// `frontier[d]` is the node at depth `d` on the rightmost path that a later right child
    /// will read as its left sibling. Between appends it may still hold a partially padded
    /// subtree root: `append` overwrites `frontier[d]` on every leaf whose bit `d` is 0, so by
    /// the time a leaf with bit `d` = 1 reads it, the left subtree below it is complete.
    frontier: Vec<Option<Word8>>,
    empty: Vec<Word8>,
    root: Word8,
}

fn empty_digests(h: &dyn ConfidentialExecutor) -> Vec<Word8> {
    let mut empty = vec![[0u32; 8]; DEPTH + 1];
    for d in 1..=DEPTH {
        empty[d] = h.node_hash(&empty[d - 1], &empty[d - 1]);
    }
    empty
}

impl CommitmentTree {
    pub fn new(h: &dyn ConfidentialExecutor) -> CommitmentTree {
        let empty = empty_digests(h);
        CommitmentTree { next_index: 0, frontier: vec![None; DEPTH], root: empty[DEPTH], empty }
    }

    /// The root of a tree with no leaves.
    pub fn empty_root(h: &dyn ConfidentialExecutor) -> Word8 {
        empty_digests(h)[DEPTH]
    }

    pub fn root(&self) -> Word8 {
        self.root
    }

    /// The index the next appended leaf gets, i.e. the number of leaves so far.
    pub fn next_index(&self) -> u64 {
        self.next_index
    }

    /// Append `cm` as the next leaf and return its index. Panics if the tree is full (2^32
    /// leaves) — for genesis and tests; the ledger's block paths use [`Self::try_append`].
    pub fn append(&mut self, cm: Word8, h: &dyn ConfidentialExecutor) -> u64 {
        self.try_append(cm, h).expect("commitment tree is full")
    }

    /// How many more leaves the tree holds: `2^DEPTH − next_index`.
    pub fn remaining(&self) -> u64 {
        (1u64 << DEPTH) - self.next_index
    }

    /// HB-3 (2026-09-27 zkVM/ISA review, info): [`Self::append`], but `None` — and no change —
    /// when the tree already holds its 2^32 leaves, where `append`'s `assert!` used to be the
    /// only guard inside block application. The ledger refuses a transaction that could overflow
    /// the tree before it applies anything (`TxError::CommitmentTreeFull`), so on its paths this
    /// is the belt to that check's braces. Unreachable in practice: four billion leaves.
    pub fn try_append(&mut self, cm: Word8, h: &dyn ConfidentialExecutor) -> Option<u64> {
        if self.next_index >= (1u64 << DEPTH) {
            return None;
        }
        let index = self.next_index;
        let mut node = cm;
        let mut pos = index;
        for d in 0..DEPTH {
            if pos & 1 == 0 {
                // `node` is a left child whose right sibling is still empty; it becomes the left
                // sibling of the next leaf's path at this depth.
                self.frontier[d] = Some(node);
                node = h.node_hash(&node, &self.empty[d]);
            } else {
                let left = self.frontier[d].expect("a right child always has a completed left sibling");
                node = h.node_hash(&left, &node);
            }
            pos >>= 1;
        }
        self.root = node;
        self.next_index = index + 1;
        Some(index)
    }

    /// A tree `remaining` leaves short of full, every frontier slot filled — for the ledger's
    /// HB-3 tests, which cannot append four billion leaves to get there.
    #[cfg(test)]
    pub(crate) fn nearly_full_for_tests(remaining: u64, h: &dyn ConfidentialExecutor) -> CommitmentTree {
        let empty = empty_digests(h);
        CommitmentTree { next_index: (1u64 << DEPTH) - remaining, frontier: empty[..DEPTH].iter().map(|e| Some(*e)).collect(), root: empty[DEPTH], empty }
    }
}

/// Every level materialized — the reference for `CommitmentTree` and the witness source for
/// `rand_getWitness` and the cluster tests. `O(leaves)` memory and hashing.
#[derive(Clone, Debug)]
pub struct FullTree {
    levels: Vec<Vec<Word8>>,
    empty: Vec<Word8>,
}

impl FullTree {
    pub fn new(leaves: Vec<Word8>, h: &dyn ConfidentialExecutor) -> FullTree {
        let empty = empty_digests(h);
        let mut levels = vec![leaves];
        for d in 0..DEPTH {
            let cur = &levels[d];
            let next: Vec<Word8> = if cur.is_empty() {
                Vec::new()
            } else {
                cur.chunks(2).map(|p| h.node_hash(&p[0], if p.len() == 2 { &p[1] } else { &empty[d] })).collect()
            };
            levels.push(next);
        }
        FullTree { levels, empty }
    }

    pub fn len(&self) -> usize {
        self.levels[0].len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn root(&self) -> Word8 {
        self.levels[DEPTH].first().copied().unwrap_or(self.empty[DEPTH])
    }

    /// Sibling per level, leaf level first — the layout `notes::bundle_inputs` (in the vendored
    /// research note layer, `randprotocol_zkvm::notes`, arriving in Task 2) expects.
    pub fn path(&self, index: u64) -> Option<[Word8; DEPTH]> {
        if index >= self.len() as u64 {
            return None;
        }
        let mut path = [[0u32; 8]; DEPTH];
        let mut pos = index as usize;
        for (d, sib) in path.iter_mut().enumerate() {
            let s = pos ^ 1;
            *sib = self.levels[d].get(s).copied().unwrap_or(self.empty[d]);
            pos >>= 1;
        }
        Some(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::confidential::StubExecutor;

    #[test]
    fn word8_bytes_are_little_endian_and_roundtrip() {
        let w: Word8 = [1, 2, 3, 4, 5, 6, 7, 0x8000_0000];
        let b = word8_to_bytes(&w);
        assert_eq!(&b[..4], &[1, 0, 0, 0]);
        assert_eq!(&b[28..], &[0, 0, 0, 0x80]);
        assert_eq!(word8_from_bytes(&b), Some(w));
        assert_eq!(word8_from_bytes(&b[..31]), None);
        assert_eq!(word8_from_hex(&word8_to_hex(&w)), Some(w));
        assert_eq!(word8_from_hex("zz"), None);
    }

    #[test]
    fn envelope_len_sums_every_part() {
        let e = Envelope { kem_ct: vec![0; 1088], to_receiver: vec![0; 60], to_sender: vec![0; 60], body: vec![0; 140] };
        assert_eq!(e.len(), 1348);
        assert!(e.len() <= MAX_ENVELOPE_BYTES);
    }

    #[test]
    fn the_memo_envelope_is_1860_bytes_and_the_format_follows_the_chain() {
        assert_eq!(MEMO_ENVELOPE_BYTES, 1088 + 60 + 60 + (12 + 112 + MEMO_FIELD_BYTES + 16));
        assert_eq!(EnvelopeFormat::for_chain(None), EnvelopeFormat::Legacy);
        assert_eq!(EnvelopeFormat::for_chain(Some(1860)), EnvelopeFormat::Memo);
        assert_eq!(EnvelopeFormat::for_chain(Some(2048)), EnvelopeFormat::Legacy);
    }

    /// v0.6.8 (`bridge.fees.recipient`): core's ML-KEM-768 key check is FIPS 203's modulus
    /// check — every 12-bit coefficient below 3 329 — and the length; `ρ` is free.
    #[test]
    fn the_kem_key_check_is_the_modulus_check() {
        assert!(kem_ek_is_valid(&[0; KEM_EK_BYTES]));
        let mut top = vec![0u8; KEM_EK_BYTES];
        // 3 328 (q − 1) in both lanes of the first triple: 0x0d00 | 0xd00 << 12.
        top[..3].copy_from_slice(&[0x00, 0x0d, 0xd0]);
        assert!(kem_ek_is_valid(&top));
        top[0] = 0x01; // 3 329 = q in the first lane
        assert!(!kem_ek_is_valid(&top));
        let mut rho = vec![0u8; KEM_EK_BYTES];
        rho[KEM_EK_BYTES - 32..].fill(0xff);
        assert!(kem_ek_is_valid(&rho), "the seed ρ is any 32 bytes");
        assert!(!kem_ek_is_valid(&[0xff; KEM_EK_BYTES]));
        assert!(!kem_ek_is_valid(&[0; KEM_EK_BYTES - 1]));
    }

    #[test]
    fn shielded_address_roundtrips_and_rejects_bad_input() {
        let a = ShieldedAddress { pk: [9; 8], kem_ek: vec![7; KEM_EK_BYTES] };
        let s = a.to_string();
        assert!(s.starts_with(ADDRESS_PREFIX));
        assert_eq!(ShieldedAddress::parse(&s).unwrap(), a);
        assert_eq!(ShieldedAddress::parse("abc").unwrap_err(), AddressError::Prefix);
        assert_eq!(ShieldedAddress::parse("rand10OIl").unwrap_err(), AddressError::Base58);
        let short = format!("{ADDRESS_PREFIX}{}", bs58::encode([1u8; 40]).into_string());
        assert_eq!(ShieldedAddress::parse(&short).unwrap_err(), AddressError::Length(40));
    }

    /// Issue #217: `parse` stays ML-KEM-768-only (every genesis and state field reads through
    /// it); `parse_any` reads the tagged schemes too, and both agree on a legacy address. Each
    /// scheme has its own visible prefix — `rand1` / `rand2` / `rand3` — and the legacy text is
    /// what it always was.
    #[test]
    fn parse_any_reads_every_kem_scheme_and_parse_only_the_legacy_one() {
        use crate::kem::KemScheme;
        for s in KemScheme::ALL {
            let a = ShieldedAddress { pk: [3; 8], kem_ek: s.encode(&vec![5; s.raw_ek_len()]) };
            let text = a.to_string();
            assert!(text.starts_with(s.address_prefix()), "{s}: {}", &text[..8]);
            assert_eq!(KemScheme::of_address_prefix(&text[..5]), Some(s));
            assert_eq!(ShieldedAddress::parse_any(&text), Ok(a.clone()), "{s}");
            assert_eq!(a.kem_scheme(), Some(s));
            if s.is_tagged() {
                assert_eq!(ShieldedAddress::parse(&text), Err(AddressError::Prefix), "{s}");
            } else {
                assert_eq!(ShieldedAddress::parse(&text), Ok(a), "{s}");
            }
        }
        assert_eq!(ADDRESS_PREFIXES, ["rand1", "rand2", "rand3"]);
        let wrong_tag = format!("{ADDRESS_PREFIX}{}", bs58::encode([[0u8; 32].as_slice(), &[9u8; 1569]].concat()).into_string());
        assert_eq!(ShieldedAddress::parse_any(&wrong_tag), Err(AddressError::Length(32 + 1569)));
        let short = format!("{ADDRESS_PREFIX}{}", bs58::encode([1u8; 20]).into_string());
        assert_eq!(ShieldedAddress::parse_any(&short), Err(AddressError::Length(20)));
        assert_eq!(ShieldedAddress::parse_any("rand4abc"), Err(AddressError::Prefix));
        assert_eq!(ShieldedAddress::parse_any("rand20OIl"), Err(AddressError::Base58));
        let short2 = format!("{ADDRESS_PREFIX_MLKEM1024}{}", bs58::encode([1u8; 20]).into_string());
        assert_eq!(
            ShieldedAddress::parse_any(&short2),
            Err(AddressError::SchemeLength { scheme: KemScheme::MlKem1024, got: 20 })
        );
    }

    /// Issue #217 review: the prefix must agree with the key. `rand1` + a tagged key, `rand2` +
    /// an ML-KEM-768 or hybrid key, `rand3` + an ML-KEM-1024 key are each refused by name —
    /// never read as the key's own scheme — and `parse` refuses all of them as before.
    #[test]
    fn parse_any_refuses_a_prefix_that_disagrees_with_the_key() {
        use crate::kem::KemScheme;
        for key in KemScheme::ALL {
            let raw = [&[4u8; 32][..], &key.encode(&vec![6; key.raw_ek_len()])].concat();
            let body = bs58::encode(&raw).into_string();
            for named in KemScheme::ALL {
                let text = format!("{}{body}", named.address_prefix());
                let got = ShieldedAddress::parse_any(&text);
                if named == key {
                    assert!(got.is_ok(), "{named} {key}");
                } else {
                    assert_eq!(got, Err(AddressError::PrefixMismatch { named, key }), "{named} {key}");
                    let msg = got.unwrap_err().to_string();
                    assert!(msg.contains(named.address_prefix()) && msg.contains(key.address_prefix()), "{msg}");
                }
                if named != KemScheme::MlKem768 || key != KemScheme::MlKem768 {
                    assert!(ShieldedAddress::parse(&text).is_err(), "parse is 768-only: {named} {key}");
                }
            }
        }
        let e = AddressError::PrefixMismatch { named: KemScheme::MlKem768, key: KemScheme::XWingMlKem1024 };
        assert_eq!(
            e.to_string(),
            "shielded address prefix rand1 is for ML-KEM-768 keys, but its key is X25519+ML-KEM-1024 (that address starts with rand3)"
        );
    }

    /// Naive reference: hash every level over the padded leaf list.
    fn naive_root(leaves: &[Word8], h: &dyn ConfidentialExecutor) -> Word8 {
        let mut empty = vec![[0u32; 8]; DEPTH + 1];
        for d in 1..=DEPTH {
            empty[d] = h.node_hash(&empty[d - 1], &empty[d - 1]);
        }
        let mut level: Vec<Word8> = leaves.to_vec();
        for d in 0..DEPTH {
            if level.is_empty() {
                return empty[DEPTH];
            }
            let mut next = Vec::new();
            for pair in level.chunks(2) {
                let r = if pair.len() == 2 { pair[1] } else { empty[d] };
                next.push(h.node_hash(&pair[0], &r));
            }
            level = next;
        }
        level[0]
    }

    fn leaf(i: u32) -> Word8 { [i, i + 1, i + 2, i + 3, 0, 0, 0, 0] }

    #[test]
    fn frontier_tree_matches_the_naive_tree_for_every_size() {
        let h = StubExecutor;
        let mut t = CommitmentTree::new(&h);
        assert_eq!(t.root(), naive_root(&[], &h));
        assert_eq!(t.root(), CommitmentTree::empty_root(&h));
        let mut leaves = Vec::new();
        for i in 0..40u32 {
            let idx = t.append(leaf(i), &h);
            assert_eq!(idx, i as u64);
            leaves.push(leaf(i));
            assert_eq!(t.root(), naive_root(&leaves, &h), "size {}", i + 1);
            assert_eq!(t.next_index(), leaves.len() as u64);
        }
        let bytes = bincode::serialize(&t).unwrap();
        let back: CommitmentTree = bincode::deserialize(&bytes).unwrap();
        assert_eq!(back, t);
    }

    #[test]
    fn full_tree_paths_recompute_the_root() {
        let h = StubExecutor;
        let leaves: Vec<Word8> = (0..13u32).map(leaf).collect();
        let full = FullTree::new(leaves.clone(), &h);
        assert_eq!(full.root(), naive_root(&leaves, &h));
        for (index, l) in leaves.iter().enumerate() {
            let path = full.path(index as u64).unwrap();
            let mut node = *l;
            let mut pos = index;
            for sib in path.iter() {
                node = if pos & 1 == 0 { h.node_hash(&node, sib) } else { h.node_hash(sib, &node) };
                pos >>= 1;
            }
            assert_eq!(node, full.root(), "leaf {index}");
        }
        assert!(full.path(13).is_none());
    }
}
