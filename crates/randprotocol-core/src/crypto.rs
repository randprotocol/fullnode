//! Cryptographic primitives: BLAKE3 hashes, scheme-tagged post-quantum keys and signatures
//! (round-3 Dilithium2, the legacy untagged form; FIPS 204 ML-DSA-44/65/87; and the custody
//! hybrid ML-DSA-65 + FIPS 205 SLH-DSA-SHA2-128s), and 32-byte addresses derived from public keys.
//!
//! **Encoding (issue #213, `docs/pq-schemes.md`).** A [`PublicKey`] or [`Signature`] is a
//! length-prefixed byte vector exactly as before. A key of exactly [`PUBLIC_KEY_LEN`] (1 312)
//! bytes is a legacy round-3 Dilithium2 key and a signature of exactly [`SIGNATURE_LEN`] (2 420)
//! bytes a legacy Dilithium2 signature — scheme id `0x01`, never written as a tag. Every other
//! scheme is `scheme_id (1 byte) ‖ raw bytes`, so its length is never a legacy length and every
//! chain-22 key, signature, address and transaction id is byte for byte what it was. Which
//! scheme a role may use, and from which height, is [`crate::pq_policy`]'s.

use crystals_dilithium::{dilithium2, ml_dsa_44, ml_dsa_65, ml_dsa_87, RandomMode};
use serde::{Deserialize, Serialize};
use slh_dsa::Sha2_128s;
use std::fmt;
use zeroize::Zeroize;

pub const HASH_LEN: usize = 32;
pub const SEED_LEN: usize = 32;
/// A **legacy** (round-3 Dilithium2, untagged) public key's length. A tagged key of another
/// scheme is [`SigScheme::public_key_len`] long; the largest is [`MAX_PUBLIC_KEY_LEN`].
pub const PUBLIC_KEY_LEN: usize = dilithium2::PUBLICKEYBYTES;
/// A **legacy** (round-3 Dilithium2, untagged) signature's length. A tagged signature of another
/// scheme is [`SigScheme::signature_len`] long; the largest is [`MAX_SIGNATURE_LEN`].
pub const SIGNATURE_LEN: usize = dilithium2::SIGNBYTES;
/// The longest encoded public key of any scheme this build knows (ML-DSA-87: 1 + 2 592).
pub const MAX_PUBLIC_KEY_LEN: usize = SigScheme::max_public_key_len();
/// The longest encoded signature of any scheme this build knows (the custody hybrid:
/// 1 + 3 309 + 7 856).
pub const MAX_SIGNATURE_LEN: usize = SigScheme::max_signature_len();
/// The longest encoded public key of a scheme that is not the custody hybrid (ML-DSA-87) — the
/// bound for roles the hybrid is never allowed in (validators, peer bindings; `pq_policy`).
pub const MAX_LATTICE_PUBLIC_KEY_LEN: usize = SigScheme::max_len(false, false);
/// The longest encoded signature of a scheme that is not the custody hybrid (ML-DSA-87: 1 + 4 627):
/// what bounds a validator's vote and every consensus message (`staking::evidence_bound`).
pub const MAX_LATTICE_SIGNATURE_LEN: usize = SigScheme::max_len(true, false);
/// The FIPS 204 context string every ML-DSA signature on this chain is made and verified under
/// (pure mode): `M' = 0x00 ‖ len(ctx) ‖ ctx ‖ M`.
pub const ML_DSA_CONTEXT: &[u8] = b"randprotocol";
/// The context string both halves of the custody hybrid are made and verified under — FIPS 204
/// for the ML-DSA-65 half, FIPS 205 for the SLH-DSA half, pure mode (`M' = 0x00 ‖ len(ctx) ‖
/// ctx ‖ M`). It is not [`ML_DSA_CONTEXT`]: the ML-DSA half is a signature by a raw ML-DSA-65
/// key, so under the plain context it would verify, stripped of its SLH-DSA half, as an
/// ML-DSA-65 signature under a tagged ML-DSA-65 key with the hybrid's first half as its bytes.
/// Under its own context neither half verifies alone under any non-hybrid key. The SLH-DSA half
/// takes the same string: no scheme here signs with SLH-DSA alone today, and one that ever does
/// takes its own context, so the hybrid's half can never be lifted into it either.
pub const HYBRID_CONTEXT: &[u8] = b"randprotocol-hybrid";

/// The hybrid's halves (issue #216): ML-DSA-65's key and signature lengths, then SLH-DSA-SHA2-128s's
/// (FIPS 205 table 2: n = 16, pk 2n, sig 7 856).
pub const HYBRID_ML_DSA_PUBLIC_KEY_LEN: usize = ml_dsa_65::PUBLICKEYBYTES;
pub const HYBRID_ML_DSA_SIGNATURE_LEN: usize = ml_dsa_65::SIGNBYTES;
pub const SLH_DSA_PUBLIC_KEY_LEN: usize = 32;
pub const SLH_DSA_SIGNATURE_LEN: usize = 7_856;
/// The domains the hybrid's two keys are derived under from one 32-byte seed: ML-DSA-65's
/// `ξ = blake3(HYBRID_ML_DSA_DOMAIN ‖ seed)`, SLH-DSA's `SK.seed ‖ SK.prf ‖ PK.seed` the first 48
/// bytes of blake3's XOF over `HYBRID_SLH_DSA_DOMAIN ‖ seed` (whose first 32 are
/// `Hash::digest_domain(HYBRID_SLH_DSA_DOMAIN, seed)`).
pub const HYBRID_ML_DSA_DOMAIN: &[u8] = b"rand-hybrid-mldsa65";
pub const HYBRID_SLH_DSA_DOMAIN: &[u8] = b"rand-hybrid-slhdsa128s";

// ---------------------------------------------------------------------------
// Signature schemes
// ---------------------------------------------------------------------------

/// A signature scheme a key and its signatures belong to (issue #213). The ids are fixed and
/// shared with every later scheme; a signature verifies only under a key of the same scheme.
///
/// Every `match` on it is exhaustive, so a new scheme does not compile until its lengths, its
/// verify arm and its policy (`PqPolicy::allowed`) are given.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SigScheme {
    /// Round-3 CRYSTALS-Dilithium2 — every key and signature on chain 22. Id `0x01`, implicit:
    /// it is the untagged legacy encoding and is never written as a tag.
    Dilithium2,
    /// FIPS 204 ML-DSA-44 (`0x02`), context [`ML_DSA_CONTEXT`].
    MlDsa44,
    /// FIPS 204 ML-DSA-65 (`0x03`), context [`ML_DSA_CONTEXT`].
    MlDsa65,
    /// FIPS 204 ML-DSA-87 (`0x04`), context [`ML_DSA_CONTEXT`].
    MlDsa87,
    /// The custody hybrid (`0x20`, issue #216): ML-DSA-65 + FIPS 205 SLH-DSA-SHA2-128s, both under
    /// the context [`HYBRID_CONTEXT`] (`randprotocol-hybrid`). Key `ML-DSA-65 pk ‖ SLH-DSA pk`, signature `ML-DSA-65 sig ‖
    /// SLH-DSA sig`; it verifies only when **both** halves verify the same message, so a forger
    /// must break a lattice and a hash-based scheme.
    HybridMlDsa65SlhDsa128s,
}

impl SigScheme {
    /// Every scheme this build knows, in id order.
    pub const ALL: [SigScheme; 5] = [
        SigScheme::Dilithium2,
        SigScheme::MlDsa44,
        SigScheme::MlDsa65,
        SigScheme::MlDsa87,
        SigScheme::HybridMlDsa65SlhDsa128s,
    ];

    /// The scheme's one-byte id (Global Constraint 3).
    pub const fn id(self) -> u8 {
        match self {
            SigScheme::Dilithium2 => 0x01,
            SigScheme::MlDsa44 => 0x02,
            SigScheme::MlDsa65 => 0x03,
            SigScheme::MlDsa87 => 0x04,
            SigScheme::HybridMlDsa65SlhDsa128s => 0x20,
        }
    }

    /// The scheme an id names, if this build knows it.
    pub const fn from_id(id: u8) -> Option<SigScheme> {
        match id {
            0x01 => Some(SigScheme::Dilithium2),
            0x02 => Some(SigScheme::MlDsa44),
            0x03 => Some(SigScheme::MlDsa65),
            0x04 => Some(SigScheme::MlDsa87),
            0x20 => Some(SigScheme::HybridMlDsa65SlhDsa128s),
            _ => None,
        }
    }

    /// The legacy scheme: encoded without a tag.
    pub const fn is_legacy(self) -> bool {
        match self {
            SigScheme::Dilithium2 => true,
            SigScheme::MlDsa44 | SigScheme::MlDsa65 | SigScheme::MlDsa87 | SigScheme::HybridMlDsa65SlhDsa128s => false,
        }
    }

    /// The custody hybrid: an SLH-DSA half (≈ 11 KB a signature, a slow verify).
    pub const fn is_hybrid(self) -> bool {
        match self {
            SigScheme::HybridMlDsa65SlhDsa128s => true,
            SigScheme::Dilithium2 | SigScheme::MlDsa44 | SigScheme::MlDsa65 | SigScheme::MlDsa87 => false,
        }
    }

    /// The scheme's raw public key length, without a tag.
    pub const fn raw_public_key_len(self) -> usize {
        match self {
            SigScheme::Dilithium2 => dilithium2::PUBLICKEYBYTES,
            SigScheme::MlDsa44 => ml_dsa_44::PUBLICKEYBYTES,
            SigScheme::MlDsa65 => ml_dsa_65::PUBLICKEYBYTES,
            SigScheme::MlDsa87 => ml_dsa_87::PUBLICKEYBYTES,
            SigScheme::HybridMlDsa65SlhDsa128s => HYBRID_ML_DSA_PUBLIC_KEY_LEN + SLH_DSA_PUBLIC_KEY_LEN,
        }
    }

    /// The scheme's raw signature length, without a tag.
    pub const fn raw_signature_len(self) -> usize {
        match self {
            SigScheme::Dilithium2 => dilithium2::SIGNBYTES,
            SigScheme::MlDsa44 => ml_dsa_44::SIGNBYTES,
            SigScheme::MlDsa65 => ml_dsa_65::SIGNBYTES,
            SigScheme::MlDsa87 => ml_dsa_87::SIGNBYTES,
            SigScheme::HybridMlDsa65SlhDsa128s => HYBRID_ML_DSA_SIGNATURE_LEN + SLH_DSA_SIGNATURE_LEN,
        }
    }

    /// The tag's length in the encoding: 0 for the legacy scheme, 1 for every other.
    const fn tag_len(self) -> usize {
        if self.is_legacy() {
            0
        } else {
            1
        }
    }

    /// The encoded public key length: the raw length, plus one tag byte for a tagged scheme.
    pub const fn public_key_len(self) -> usize {
        self.tag_len() + self.raw_public_key_len()
    }

    /// The encoded signature length: the raw length, plus one tag byte for a tagged scheme.
    pub const fn signature_len(self) -> usize {
        self.tag_len() + self.raw_signature_len()
    }

    const fn max_public_key_len() -> usize {
        Self::max_len(false, true)
    }

    const fn max_signature_len() -> usize {
        Self::max_len(true, true)
    }

    /// The largest encoded signature (`signature`) or key length over every scheme, the hybrid
    /// included or not.
    const fn max_len(signature: bool, with_hybrid: bool) -> usize {
        let mut i = 0;
        let mut m = 0;
        while i < Self::ALL.len() {
            let n = if signature { Self::ALL[i].signature_len() } else { Self::ALL[i].public_key_len() };
            if n > m && (with_hybrid || !Self::ALL[i].is_hybrid()) {
                m = n;
            }
            i += 1;
        }
        m
    }

    /// The scheme of an encoded object of `bytes`, `legacy_len` its legacy length and `len` the
    /// encoded length per scheme. `None` for any other length or an unknown or legacy tag.
    fn parse(bytes: &[u8], legacy_len: usize, len: fn(SigScheme) -> usize) -> Option<SigScheme> {
        if bytes.len() == legacy_len {
            return Some(SigScheme::Dilithium2);
        }
        let scheme = SigScheme::from_id(*bytes.first()?)?;
        (!scheme.is_legacy() && bytes.len() == len(scheme)).then_some(scheme)
    }

    /// The scheme of encoded public key bytes (Global Constraint 2): exactly
    /// [`PUBLIC_KEY_LEN`] bytes is legacy Dilithium2; otherwise a known non-legacy tag followed
    /// by exactly that scheme's raw key. `None` for anything else.
    pub fn of_public_key(bytes: &[u8]) -> Option<SigScheme> {
        Self::parse(bytes, PUBLIC_KEY_LEN, SigScheme::public_key_len)
    }

    /// The scheme of encoded signature bytes, as [`SigScheme::of_public_key`] reads a key's —
    /// also used for the raw `Vec<u8>` signatures of the bridge (`PqSignature`, possession).
    pub fn of_signature(bytes: &[u8]) -> Option<SigScheme> {
        Self::parse(bytes, SIGNATURE_LEN, SigScheme::signature_len)
    }
}

impl fmt::Display for SigScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SigScheme::Dilithium2 => "dilithium2",
            SigScheme::MlDsa44 => "ml-dsa-44",
            SigScheme::MlDsa65 => "ml-dsa-65",
            SigScheme::MlDsa87 => "ml-dsa-87",
            SigScheme::HybridMlDsa65SlhDsa128s => "hybrid-ml-dsa-65-slh-dsa-128s",
        })
    }
}

impl std::str::FromStr for SigScheme {
    type Err = CryptoError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        SigScheme::ALL.into_iter().find(|k| k.to_string() == s).ok_or(CryptoError::UnknownScheme)
    }
}

/// `bytes` with `scheme`'s tag in front, or as they are for the legacy scheme.
fn encode(scheme: SigScheme, raw: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(scheme.tag_len() + raw.len());
    if !scheme.is_legacy() {
        v.push(scheme.id());
    }
    v.extend_from_slice(raw);
    v
}

/// The raw bytes of an encoded object of `scheme` (the tag stripped).
fn raw_of(scheme: SigScheme, bytes: &[u8]) -> &[u8] {
    &bytes[scheme.tag_len()..]
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("invalid length for {kind}: expected {expected}, got {actual}")]
    InvalidLength {
        kind: &'static str,
        expected: usize,
        actual: usize,
    },
    #[error("invalid base58 encoding")]
    InvalidBase58,
    #[error("invalid hex encoding")]
    InvalidHex,
    #[error("key generation failed: {0}")]
    KeyGen(String),
    #[error("unknown signature scheme")]
    UnknownScheme,
}

// ---------------------------------------------------------------------------
// Hash
// ---------------------------------------------------------------------------

/// 32-byte BLAKE3 hash.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Default)]
pub struct Hash(pub [u8; HASH_LEN]);

impl Hash {
    pub const ZERO: Hash = Hash([0u8; HASH_LEN]);

    pub fn digest(data: &[u8]) -> Hash {
        Hash(*blake3::hash(data).as_bytes())
    }

    /// Domain-separated hash: `blake3(domain || data)`.
    pub fn digest_domain(domain: &[u8], data: &[u8]) -> Hash {
        let mut h = blake3::Hasher::new();
        h.update(domain);
        h.update(data);
        Hash(*h.finalize().as_bytes())
    }

    pub fn as_bytes(&self) -> &[u8; HASH_LEN] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn from_hex(s: &str) -> Result<Hash, CryptoError> {
        let s = s.strip_prefix("0x").unwrap_or(s);
        let bytes = hex::decode(s).map_err(|_| CryptoError::InvalidHex)?;
        let arr: [u8; HASH_LEN] = bytes.try_into().map_err(|v: Vec<u8>| CryptoError::InvalidLength {
            kind: "hash",
            expected: HASH_LEN,
            actual: v.len(),
        })?;
        Ok(Hash(arr))
    }

    pub fn is_zero(&self) -> bool {
        *self == Hash::ZERO
    }
}

impl fmt::Debug for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", &self.to_hex()[..16])
    }
}

impl fmt::Display for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

/// Merkle root over a list of hashes (BLAKE3, duplicate-last for odd levels).
/// Empty list hashes to `Hash::ZERO`.
pub fn merkle_root(leaves: &[Hash]) -> Hash {
    if leaves.is_empty() {
        return Hash::ZERO;
    }
    let mut level: Vec<Hash> = leaves.to_vec();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            let last = *level.last().unwrap();
            level.push(last);
        }
        level = level.chunks(2).map(|pair| merkle_node(&pair[0], &pair[1])).collect();
    }
    level[0]
}

/// One inner node of [`merkle_root`]'s tree.
pub(crate) fn merkle_node(left: &Hash, right: &Hash) -> Hash {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(&left.0);
    buf[32..].copy_from_slice(&right.0);
    Hash::digest_domain(b"rand-merkle-node", &buf)
}

// ---------------------------------------------------------------------------
// Address
// ---------------------------------------------------------------------------

/// 32-byte account address = blake3(public key). Rendered as base58.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Default)]
pub struct Address(pub [u8; HASH_LEN]);

impl Address {
    pub const ZERO: Address = Address([0u8; HASH_LEN]);

    pub fn from_public_key(pk: &PublicKey) -> Address {
        Address(Hash::digest_domain(b"rand-address", pk.as_bytes()).0)
    }

    pub fn as_bytes(&self) -> &[u8; HASH_LEN] {
        &self.0
    }

    pub fn to_base58(&self) -> String {
        bs58::encode(self.0).into_string()
    }

    pub fn from_base58(s: &str) -> Result<Address, CryptoError> {
        let bytes = bs58::decode(s).into_vec().map_err(|_| CryptoError::InvalidBase58)?;
        let arr: [u8; HASH_LEN] = bytes.try_into().map_err(|v: Vec<u8>| CryptoError::InvalidLength {
            kind: "address",
            expected: HASH_LEN,
            actual: v.len(),
        })?;
        Ok(Address(arr))
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = self.to_base58();
        write!(f, "{}..{}", &s[..6], &s[s.len() - 4..])
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_base58())
    }
}

impl std::str::FromStr for Address {
    type Err = CryptoError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Address::from_base58(s)
    }
}

// ---------------------------------------------------------------------------
// Public key
// ---------------------------------------------------------------------------

/// A scheme-tagged public key: a legacy round-3 Dilithium2 key (exactly 1 312 bytes, untagged)
/// or `scheme_id ‖ raw key` for every other [`SigScheme`]. Deserializes from any length (serde
/// carries the bytes); [`PublicKey::scheme`] is `None` for bytes that are no scheme's key.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PublicKey(#[serde(with = "serde_bytes_vec")] Vec<u8>);

impl PublicKey {
    /// Accept the encoding of any scheme this build knows (legacy or tagged); refuse anything
    /// else with the legacy length as the expected one, as before.
    pub fn from_bytes(bytes: &[u8]) -> Result<PublicKey, CryptoError> {
        if SigScheme::of_public_key(bytes).is_none() {
            return Err(CryptoError::InvalidLength {
                kind: "public key",
                expected: PUBLIC_KEY_LEN,
                actual: bytes.len(),
            });
        }
        Ok(PublicKey(bytes.to_vec()))
    }

    /// The key's scheme, `None` when its bytes are no scheme's key (only a deserialized key can
    /// be: [`PublicKey::from_bytes`] refuses those).
    pub fn scheme(&self) -> Option<SigScheme> {
        SigScheme::of_public_key(&self.0)
    }

    /// The encoded bytes — what the address and every signed message hash, tag included.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The scheme's raw key bytes, the tag stripped; `None` for a malformed key.
    pub fn raw(&self) -> Option<&[u8]> {
        self.scheme().map(|s| raw_of(s, &self.0))
    }

    pub fn address(&self) -> Address {
        Address::from_public_key(self)
    }

    /// Whether the scheme's own crate takes the raw key — the parse [`PublicKey::verify`] runs
    /// before any signature is checked. `false` for bytes that are no scheme's key.
    pub fn parses(&self) -> bool {
        let Some(scheme) = self.scheme() else { return false };
        let raw = raw_of(scheme, &self.0);
        match scheme {
            SigScheme::Dilithium2 => dilithium2::PublicKey::from_bytes(raw).is_ok(),
            SigScheme::MlDsa44 => ml_dsa_44::PublicKey::from_bytes(raw).is_ok(),
            SigScheme::MlDsa65 => ml_dsa_65::PublicKey::from_bytes(raw).is_ok(),
            SigScheme::MlDsa87 => ml_dsa_87::PublicKey::from_bytes(raw).is_ok(),
            SigScheme::HybridMlDsa65SlhDsa128s => {
                let (ml, slh) = raw.split_at(HYBRID_ML_DSA_PUBLIC_KEY_LEN);
                ml_dsa_65::PublicKey::from_bytes(ml).is_ok() && slh_dsa::VerifyingKey::<Sha2_128s>::try_from(slh).is_ok()
            }
        }
    }

    /// Verify `sig` over `msg` under this key's scheme. Returns false on any malformed input
    /// and whenever the signature's scheme is not the key's: a signature never crosses schemes.
    ///
    /// A hybrid verdict is remembered (issue #216, [`hybrid_verdicts`]): a hybrid verify costs
    /// ~130 µs on an M4 Max (`rand-node bench sig`: the ML-DSA-65 half ~50 µs, the SLH-DSA half
    /// ~80 µs; a memo hit 8 µs), against ~35 µs for Dilithium2, and the same attestation or multisig signature is verified at
    /// admission, at proposal and on every block replay. Only `true` is remembered, keyed by the
    /// key, message and signature bytes, so a cached verdict is exactly the one a verify returns.
    pub fn verify(&self, msg: &[u8], sig: &Signature) -> bool {
        match self.scheme() {
            Some(SigScheme::HybridMlDsa65SlhDsa128s) if sig.scheme() == Some(SigScheme::HybridMlDsa65SlhDsa128s) => {
                hybrid_verdicts::verify(self, msg, sig)
            }
            Some(_) | None => self.verify_uncached(msg, sig),
        }
    }

    /// [`PublicKey::verify`] without the hybrid verdict cache: every call runs the scheme's verify
    /// (benches measure this).
    pub fn verify_uncached(&self, msg: &[u8], sig: &Signature) -> bool {
        let Some(scheme) = self.scheme() else { return false };
        if sig.scheme() != Some(scheme) {
            return false;
        }
        let (pk, sig) = (raw_of(scheme, &self.0), raw_of(scheme, sig.as_bytes()));
        match scheme {
            SigScheme::Dilithium2 => dilithium2::PublicKey::from_bytes(pk).is_ok_and(|pk| pk.verify(msg, sig)),
            SigScheme::MlDsa44 => {
                ml_dsa_44::PublicKey::from_bytes(pk).is_ok_and(|pk| pk.verify(msg, sig, Some(ML_DSA_CONTEXT)))
            }
            SigScheme::MlDsa65 => {
                ml_dsa_65::PublicKey::from_bytes(pk).is_ok_and(|pk| pk.verify(msg, sig, Some(ML_DSA_CONTEXT)))
            }
            SigScheme::MlDsa87 => {
                ml_dsa_87::PublicKey::from_bytes(pk).is_ok_and(|pk| pk.verify(msg, sig, Some(ML_DSA_CONTEXT)))
            }
            SigScheme::HybridMlDsa65SlhDsa128s => verify_hybrid(pk, msg, sig),
        }
    }

    pub fn to_hex(&self) -> String {
        hex::encode(&self.0)
    }

    pub fn from_hex(s: &str) -> Result<PublicKey, CryptoError> {
        let s = s.strip_prefix("0x").unwrap_or(s);
        let bytes = hex::decode(s).map_err(|_| CryptoError::InvalidHex)?;
        PublicKey::from_bytes(&bytes)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({:?})", self.address())
    }
}

// ---------------------------------------------------------------------------
// Signature
// ---------------------------------------------------------------------------

/// A scheme-tagged signature: a legacy Dilithium2 signature (exactly 2 420 bytes, untagged) or
/// `scheme_id ‖ raw signature` for every other [`SigScheme`].
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Signature(#[serde(with = "serde_bytes_vec")] Vec<u8>);

impl Signature {
    /// Accept the encoding of any scheme this build knows; refuse anything else with the legacy
    /// length as the expected one, as before.
    pub fn from_bytes(bytes: &[u8]) -> Result<Signature, CryptoError> {
        if SigScheme::of_signature(bytes).is_none() {
            return Err(CryptoError::InvalidLength {
                kind: "signature",
                expected: SIGNATURE_LEN,
                actual: bytes.len(),
            });
        }
        Ok(Signature(bytes.to_vec()))
    }

    /// The signature's scheme, `None` when its bytes are no scheme's signature.
    pub fn scheme(&self) -> Option<SigScheme> {
        SigScheme::of_signature(&self.0)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// A placeholder of the legacy length, used before a message is signed (and in every
    /// "unsigned" form a signed message is built from, whatever the signer's scheme).
    pub fn empty() -> Signature {
        Signature(vec![0u8; SIGNATURE_LEN])
    }

    /// Whether the bytes are the encoding of some scheme's signature — a bound on its size
    /// ([`MAX_SIGNATURE_LEN`]) before any verify.
    pub fn is_well_formed(&self) -> bool {
        self.scheme().is_some()
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature({}..)", hex::encode(&self.0[..4.min(self.0.len())]))
    }
}

// ---------------------------------------------------------------------------
// The custody hybrid (issue #216)
// ---------------------------------------------------------------------------

impl HybridKeypair {
    /// Both halves from one seed, domain-separated: ML-DSA-65 from
    /// `ξ = blake3(HYBRID_ML_DSA_DOMAIN ‖ seed)`; SLH-DSA-SHA2-128s from `SK.seed ‖ SK.prf ‖ PK.seed`,
    /// the first 48 bytes of blake3's XOF over `HYBRID_SLH_DSA_DOMAIN ‖ seed`.
    fn from_seed(seed: &[u8; SEED_LEN]) -> Result<HybridKeypair, crystals_dilithium::Error> {
        let mut xi = Hash::digest_domain(HYBRID_ML_DSA_DOMAIN, seed).0;
        let ml_dsa = ml_dsa_65::Keypair::generate(Some(&xi));
        xi.zeroize();
        let mut s = [0u8; 48];
        let mut h = blake3::Hasher::new();
        h.update(HYBRID_SLH_DSA_DOMAIN);
        h.update(seed);
        h.finalize_xof().fill(&mut s);
        let slh_dsa = slh_dsa::SigningKey::<Sha2_128s>::slh_keygen_internal(&s[..16], &s[16..32], &s[32..]);
        s.zeroize();
        Ok(HybridKeypair { ml_dsa: ml_dsa?, slh_dsa })
    }
}

/// Both halves of a hybrid signature over `msg` under the raw key `pk`: the cheap parses first,
/// then ML-DSA-65 (~50 µs), and SLH-DSA (the slow half, ~80 µs) only when that passed — ~130 µs
/// in all on an M4 Max (`rand-node bench sig`; `docs/pq-schemes.md` "Measured cost").
fn verify_hybrid(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let (ml_pk, slh_pk) = pk.split_at(HYBRID_ML_DSA_PUBLIC_KEY_LEN);
    let (ml_sig, slh_sig) = sig.split_at(HYBRID_ML_DSA_SIGNATURE_LEN);
    let (Ok(ml_pk), Ok(slh_pk), Ok(slh_sig)) = (
        ml_dsa_65::PublicKey::from_bytes(ml_pk),
        slh_dsa::VerifyingKey::<Sha2_128s>::try_from(slh_pk),
        slh_dsa::Signature::<Sha2_128s>::try_from(slh_sig),
    ) else {
        return false;
    };
    ml_pk.verify(msg, ml_sig, Some(HYBRID_CONTEXT)) && {
        hybrid_verdicts::SLH_VERIFIES.with(|c| c.set(c.get() + 1));
        slh_pk.try_verify_with_context(msg, HYBRID_CONTEXT, &slh_sig).is_ok()
    }
}

/// The SLH-DSA-SHA2-128s half alone: `sig` (7 856 bytes) over `msg` under `pk` (32 bytes), pure
/// FIPS 205 with the hybrid's context [`HYBRID_CONTEXT`]. No consensus rule calls it — a hybrid signature is
/// only ever checked whole ([`PublicKey::verify`]) — it is here so `rand-node bench sig` can time
/// the slow half by itself.
pub fn slh_dsa_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    match (slh_dsa::VerifyingKey::<Sha2_128s>::try_from(pk), slh_dsa::Signature::<Sha2_128s>::try_from(sig)) {
        (Ok(pk), Ok(sig)) => pk.try_verify_with_context(msg, HYBRID_CONTEXT, &sig).is_ok(),
        _ => false,
    }
}

/// The process-wide memo of hybrid verdicts (issue #216). Verifying is a pure function of the
/// key, the message and the signature, so remembering a `true` changes no answer: it saves the
/// SLH-DSA verify when the same guardian co-signature or custody signature is verified again —
/// at admission, in the proposer's trial apply, and in every replica's validation of the block.
/// Bounded and FIFO; a refusal is never remembered (it is cheap to repeat only when the ML-DSA
/// half fails, and a remembered refusal could be a lever).
pub mod hybrid_verdicts {
    use super::{PublicKey, Signature};
    use std::collections::{HashSet, VecDeque};
    use std::sync::{Mutex, OnceLock};

    /// Verdicts held: a 6-guardian attestation is six, a 5-of-6 custody payment five.
    pub const ENTRIES: usize = 4096;

    #[derive(Default)]
    struct Memo {
        seen: HashSet<[u8; 32]>,
        order: VecDeque<[u8; 32]>,
    }

    fn memo() -> &'static Mutex<Memo> {
        static MEMO: OnceLock<Mutex<Memo>> = OnceLock::new();
        MEMO.get_or_init(Mutex::default)
    }

    thread_local! {
        /// SLH-DSA verifies of hybrid signatures this thread has run ([`slh_verifies`]).
        pub(crate) static SLH_VERIFIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// How many hybrid signatures' SLH-DSA halves this thread has verified — what tests (here
    /// and the node's mempool) read to show a memo hit runs none. A thread-local add beside the
    /// ~80 µs SLH-DSA verify it counts.
    pub fn slh_verifies() -> usize {
        SLH_VERIFIES.with(|c| c.get())
    }

    /// `blake3("rand-hybrid-verdict-1" ‖ len ‖ key ‖ len ‖ msg ‖ len ‖ sig)`, lengths `u64` BE.
    fn key_of(pk: &PublicKey, msg: &[u8], sig: &Signature) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"rand-hybrid-verdict-1");
        for part in [pk.as_bytes(), msg, sig.as_bytes()] {
            h.update(&(part.len() as u64).to_be_bytes());
            h.update(part);
        }
        *h.finalize().as_bytes()
    }

    pub(super) fn verify(pk: &PublicKey, msg: &[u8], sig: &Signature) -> bool {
        let k = key_of(pk, msg, sig);
        if memo().lock().map(|m| m.seen.contains(&k)).unwrap_or(false) {
            return true;
        }
        let ok = pk.verify_uncached(msg, sig);
        if ok {
            if let Ok(mut m) = memo().lock() {
                if m.seen.insert(k) {
                    m.order.push_back(k);
                    while m.order.len() > ENTRIES {
                        if let Some(old) = m.order.pop_front() {
                            m.seen.remove(&old);
                        }
                    }
                }
            }
        }
        ok
    }

    /// Verdicts held now.
    pub fn len() -> usize {
        memo().lock().map(|m| m.seen.len()).unwrap_or(0)
    }
}

// ---------------------------------------------------------------------------
// Keypair
// ---------------------------------------------------------------------------

/// The scheme's secret half, boxed: the keypairs are kilobytes and differ in size by scheme.
enum Inner {
    Dilithium2(Box<dilithium2::Keypair>),
    MlDsa44(Box<ml_dsa_44::Keypair>),
    MlDsa65(Box<ml_dsa_65::Keypair>),
    MlDsa87(Box<ml_dsa_87::Keypair>),
    Hybrid(Box<HybridKeypair>),
}

/// The custody hybrid's two secret halves.
struct HybridKeypair {
    ml_dsa: ml_dsa_65::Keypair,
    slh_dsa: slh_dsa::SigningKey<Sha2_128s>,
}

/// A keypair of one [`SigScheme`], deterministically derived from a 32-byte seed. ML-DSA
/// signing is deterministic (FIPS 204's deterministic variant), as round-3 Dilithium2's is, so
/// one key signs one message to one signature.
pub struct Keypair {
    seed: [u8; SEED_LEN],
    inner: Inner,
    public: PublicKey,
}

impl Keypair {
    /// A legacy Dilithium2 keypair — byte for byte the key every existing seed derives.
    pub fn from_seed(seed: [u8; SEED_LEN]) -> Result<Keypair, CryptoError> {
        Keypair::from_seed_with(SigScheme::Dilithium2, seed)
    }

    /// A keypair of `scheme` from `seed` (the scheme's own key generation, `ξ = seed` for
    /// ML-DSA). The same seed gives unrelated keys under different schemes.
    pub fn from_seed_with(scheme: SigScheme, seed: [u8; SEED_LEN]) -> Result<Keypair, CryptoError> {
        let keygen = |e: crystals_dilithium::Error| CryptoError::KeyGen(e.to_string());
        let (inner, raw) = match scheme {
            SigScheme::Dilithium2 => {
                let k = dilithium2::Keypair::generate(Some(&seed)).map_err(keygen)?;
                let raw = k.public.to_bytes().to_vec();
                (Inner::Dilithium2(Box::new(k)), raw)
            }
            SigScheme::MlDsa44 => {
                let k = ml_dsa_44::Keypair::generate(Some(&seed)).map_err(keygen)?;
                let raw = k.public.to_bytes().to_vec();
                (Inner::MlDsa44(Box::new(k)), raw)
            }
            SigScheme::MlDsa65 => {
                let k = ml_dsa_65::Keypair::generate(Some(&seed)).map_err(keygen)?;
                let raw = k.public.to_bytes().to_vec();
                (Inner::MlDsa65(Box::new(k)), raw)
            }
            SigScheme::MlDsa87 => {
                let k = ml_dsa_87::Keypair::generate(Some(&seed)).map_err(keygen)?;
                let raw = k.public.to_bytes().to_vec();
                (Inner::MlDsa87(Box::new(k)), raw)
            }
            SigScheme::HybridMlDsa65SlhDsa128s => {
                let k = HybridKeypair::from_seed(&seed).map_err(keygen)?;
                let vk: &slh_dsa::VerifyingKey<Sha2_128s> = k.slh_dsa.as_ref();
                let mut raw = k.ml_dsa.public.to_bytes().to_vec();
                raw.extend_from_slice(&vk.to_bytes());
                (Inner::Hybrid(Box::new(k)), raw)
            }
        };
        Ok(Keypair { seed, inner, public: PublicKey(encode(scheme, &raw)) })
    }

    pub fn generate() -> Keypair {
        Keypair::generate_with(SigScheme::Dilithium2)
    }

    /// A random keypair of `scheme`.
    pub fn generate_with(scheme: SigScheme) -> Keypair {
        use rand::RngCore;
        let mut seed = [0u8; SEED_LEN];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        Keypair::from_seed_with(scheme, seed).expect("random seed is valid")
    }

    pub fn scheme(&self) -> SigScheme {
        match self.inner {
            Inner::Dilithium2(_) => SigScheme::Dilithium2,
            Inner::MlDsa44(_) => SigScheme::MlDsa44,
            Inner::MlDsa65(_) => SigScheme::MlDsa65,
            Inner::MlDsa87(_) => SigScheme::MlDsa87,
            Inner::Hybrid(_) => SigScheme::HybridMlDsa65SlhDsa128s,
        }
    }

    pub fn seed(&self) -> &[u8; SEED_LEN] {
        &self.seed
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    pub fn address(&self) -> Address {
        self.public.address()
    }

    pub fn sign(&self, msg: &[u8]) -> Signature {
        // The contexts are 12 and 19 bytes, under FIPS 204/205's 255, so signing cannot refuse.
        const CTX: &str = "the context is shorter than 256 bytes";
        let raw = match &self.inner {
            Inner::Dilithium2(k) => k.sign(msg).to_vec(),
            Inner::MlDsa44(k) => k.sign(msg, Some(ML_DSA_CONTEXT), RandomMode::Deterministic).expect(CTX).to_vec(),
            Inner::MlDsa65(k) => k.sign(msg, Some(ML_DSA_CONTEXT), RandomMode::Deterministic).expect(CTX).to_vec(),
            Inner::MlDsa87(k) => k.sign(msg, Some(ML_DSA_CONTEXT), RandomMode::Deterministic).expect(CTX).to_vec(),
            Inner::Hybrid(k) => {
                let mut raw = k.ml_dsa.sign(msg, Some(HYBRID_CONTEXT), RandomMode::Deterministic).expect(CTX).to_vec();
                // FIPS 205's deterministic variant (`opt_rand = PK.seed`): one key, one message,
                // one signature, as every other scheme here.
                let slh = k.slh_dsa.try_sign_with_context(msg, HYBRID_CONTEXT, None).expect(CTX);
                raw.extend_from_slice(&slh.to_bytes());
                raw
            }
        };
        Signature(encode(self.scheme(), &raw))
    }

    /// Derive a 32-byte secret for a sub-purpose (e.g. the libp2p identity key).
    pub fn derive_subkey(&self, purpose: &[u8]) -> [u8; 32] {
        Hash::digest_domain(purpose, &self.seed).0
    }
}

impl Drop for Keypair {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl fmt::Debug for Keypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Keypair({:?})", self.address())
    }
}

// ---------------------------------------------------------------------------
// Keys in fixed-layout preimages
// ---------------------------------------------------------------------------

/// How a list of public keys is written into a **fixed-layout preimage** — a hand-built byte
/// string that is hashed or signed (`multisig::account_id`, the multisig and vesting leaves, the
/// genesis commit's vesting and multisig sections, `bridge::gov`'s `M_rotate_pq`).
///
/// Those layouts were written when every key was 1 312 bytes, so they concatenate keys with no
/// length, sometimes followed by more variable data. With scheme-tagged keys of other lengths
/// (issue #213) two different key lists could give the same bytes: three keys of 1 953 + 1 953
/// bytes split differently from 2 593 + 1 313, or a key's last bytes read as the next field.
///
/// - [`KeyLayout::Legacy`] — every key exactly [`PUBLIC_KEY_LEN`] bytes: keys written raw, back to
///   back, exactly as before, so every chain-22 id, leaf, root, genesis hash and signed message is
///   byte for byte what it was. Fixed-width fields cannot be split two ways.
/// - [`KeyLayout::LengthPrefixed`] — any other key in the list (a tagged key, or bytes of no
///   scheme): each key written as `u32 BE length ‖ bytes`, which is unambiguous for any lengths.
///   Every site that uses this layout **also switches its domain tag** to one that is new, of the
///   same length as the legacy tag and different from it in its last byte (`…-1` → `…-2`, …). The
///   two layouts therefore never meet: a legacy preimage and a length-prefixed one differ at a
///   fixed position before any key, whatever keys either holds — including a crafted
///   1 312-byte "key" that spells out a length-prefixed list.
///
/// Changing these bytes is consensus-visible only for lists holding a non-legacy key, which the
/// scheme policy refuses until the chain's agility height (`pq_policy::PQ_AGILITY_ACTIVATIONS`, unset). `docs/pq-schemes.md`,
/// "Key lists in hashed and signed bytes".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyLayout {
    Legacy,
    LengthPrefixed,
}

impl KeyLayout {
    /// The layout for `keys`: [`KeyLayout::Legacy`] exactly when every key is [`PUBLIC_KEY_LEN`]
    /// bytes (an empty list included).
    pub fn of<'a>(keys: impl IntoIterator<Item = &'a PublicKey>) -> KeyLayout {
        if keys.into_iter().all(|k| k.as_bytes().len() == PUBLIC_KEY_LEN) {
            KeyLayout::Legacy
        } else {
            KeyLayout::LengthPrefixed
        }
    }

    /// Append `key` in this layout: its raw bytes, or `u32 BE length ‖ bytes`.
    pub fn put(self, buf: &mut Vec<u8>, key: &PublicKey) {
        match self {
            KeyLayout::Legacy => {}
            KeyLayout::LengthPrefixed => buf.extend_from_slice(&(key.as_bytes().len() as u32).to_be_bytes()),
        }
        buf.extend_from_slice(key.as_bytes());
    }

    /// `legacy` or `prefixed`: the domain tag the site uses under this layout. The two must be of
    /// equal length and differ (checked in debug builds), so neither is a prefix of the other.
    pub fn domain(self, legacy: &'static [u8], prefixed: &'static [u8]) -> &'static [u8] {
        debug_assert!(legacy.len() == prefixed.len() && legacy != prefixed, "same-length, distinct domain tags");
        match self {
            KeyLayout::Legacy => legacy,
            KeyLayout::LengthPrefixed => prefixed,
        }
    }

    /// The bytes a key takes in this layout (capacity hints).
    pub fn len_of(self, key: &PublicKey) -> usize {
        match self {
            KeyLayout::Legacy => key.as_bytes().len(),
            KeyLayout::LengthPrefixed => 4 + key.as_bytes().len(),
        }
    }
}

/// Two different lists of well-formed keys whose bytes, back to back, are the same (tests):
/// `[D, T]` — a legacy Dilithium2 key `D` whose first byte happens to be ML-DSA-44's tag, then an
/// ML-DSA-44 key `T` — and `[D ‖ T[0], T[1..]]`, an "ML-DSA-44 key" of 1 313 bytes and a "legacy
/// key" of 1 312. Same count, same total length (2 625), different split: exactly what the old
/// back-to-back layout could not tell apart.
#[cfg(test)]
pub(crate) fn split_collision_pair() -> (Vec<PublicKey>, Vec<PublicKey>) {
    let d = (0u32..)
        .map(|i| {
            let mut seed = [0x5Cu8; SEED_LEN];
            seed[..4].copy_from_slice(&i.to_be_bytes());
            Keypair::from_seed(seed).unwrap().public_key().clone()
        })
        .find(|k| k.as_bytes()[0] == SigScheme::MlDsa44.id())
        .expect("one in 256 Dilithium2 keys starts with 0x02");
    let t = Keypair::from_seed_with(SigScheme::MlDsa44, [0x5D; SEED_LEN]).unwrap().public_key().clone();
    let mut first = d.as_bytes().to_vec();
    first.push(t.as_bytes()[0]);
    let a = vec![d, t.clone()];
    let b = vec![PublicKey::from_bytes(&first).unwrap(), PublicKey::from_bytes(&t.as_bytes()[1..]).unwrap()];
    assert_eq!(b[0].scheme(), Some(SigScheme::MlDsa44));
    assert_eq!(b[1].scheme(), Some(SigScheme::Dilithium2));
    let cat = |l: &[PublicKey]| l.iter().flat_map(|k| k.as_bytes().to_vec()).collect::<Vec<u8>>();
    assert_eq!(cat(&a), cat(&b), "the same bytes back to back");
    assert_ne!(a, b);
    (a, b)
}

/// Serialize Vec<u8> as bytes for bincode and as hex for JSON.
/// `#[serde(with = "crate::crypto::wire_bytes")]` for the large byte-vector fields of the
/// transaction types (proofs, envelope parts, attestations) — what the `serde_bytes` crate does,
/// kept local. Non-human-readable formats get a byte string: the CBOR sync wire then carries a
/// proof byte for byte instead of as a sequence of integers (about 1.9x larger), and bincode —
/// the consensus encoding, the transaction id and storage — writes a byte string exactly as it
/// wrote the `Vec<u8>` sequence (a u64 length, then the bytes), so nothing consensus-visible
/// moves (`types::transaction`'s golden test pins it). Human-readable formats keep the plain
/// `Vec<u8>` form, an array of integers both ways, unlike [`serde_bytes_vec`], which hex-encodes.
///
/// The visitor accepts a byte string (borrowed or owned) and a sequence of `u8`. The sequence arm
/// serves self-describing formats (JSON, which writes the array form); the CBOR sync codec
/// (cbor4ii) reads only a byte string here, so a peer still sending the old integer-array form is
/// refused, not decoded — chain 13 starts fresh, so no such peer exists. A sequence's declared
/// length only sizes the first allocation up to 64 KiB: the length is the peer's to choose.
pub mod wire_bytes {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.collect_seq(v)
        } else {
            s.serialize_bytes(v)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a byte string or a sequence of bytes")
            }
            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Vec<u8>, E> {
                Ok(v.to_vec())
            }
            fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<Vec<u8>, E> {
                Ok(v)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<u8>, A::Error> {
                let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(64 * 1024));
                while let Some(b) = seq.next_element::<u8>()? {
                    out.push(b);
                }
                Ok(out)
            }
        }
        if d.is_human_readable() {
            d.deserialize_seq(V)
        } else {
            d.deserialize_byte_buf(V)
        }
    }
}

/// [`wire_bytes`] for an `Option<Vec<u8>>`: `#[serde(with = "crate::crypto::wire_bytes_opt")]`.
///
/// The `Option`'s own tag is serde's — bincode writes the usual `0`/`1` byte — and a `Some`'s
/// payload is encoded byte for byte as [`wire_bytes`] would encode the bare vector, so a field
/// that gains an `Option` wrapper and a field that has one always agree on the bytes inside it.
/// It has no caller since the hidden-asset bundle removed `TokenTransfer` and its memo
/// (`docs/superpowers/specs/2026-09-19-hidden-asset-bundle-design.md` §3.7); it is kept for the
/// memo that returns with allowances, an opaque byte string where the byte-string form is worth
/// having over a sequence of integers.
pub mod wire_bytes_opt {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    /// A borrowed `&[u8]` that serializes through [`super::wire_bytes`], so the `Option` arm below
    /// is the only thing this module adds to that encoding.
    struct Bytes<'a>(&'a [u8]);

    impl Serialize for Bytes<'_> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            super::wire_bytes::serialize(self.0, s)
        }
    }

    /// The owned twin, for the deserializing half.
    struct Owned(Vec<u8>);

    impl<'de> Deserialize<'de> for Owned {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Owned, D::Error> {
            super::wire_bytes::deserialize(d).map(Owned)
        }
    }

    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(bytes) => s.serialize_some(&Bytes(bytes)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        Ok(Option::<Owned>::deserialize(d)?.map(|o| o.0))
    }
}

mod serde_bytes_vec {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &Vec<u8>, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.serialize_str(&hex::encode(v))
        } else {
            s.serialize_bytes(v)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        if d.is_human_readable() {
            let s = String::deserialize(d)?;
            hex::decode(s.strip_prefix("0x").unwrap_or(&s)).map_err(serde::de::Error::custom)
        } else {
            struct V;
            impl<'de> serde::de::Visitor<'de> for V {
                type Value = Vec<u8>;
                fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                    f.write_str("bytes")
                }
                fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Vec<u8>, E> {
                    Ok(v.to_vec())
                }
                fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<Vec<u8>, E> {
                    Ok(v)
                }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<u8>, A::Error> {
                    let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                    while let Some(b) = seq.next_element::<u8>()? {
                        out.push(b);
                    }
                    Ok(out)
                }
            }
            d.deserialize_bytes(V)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keypair_is_deterministic_from_seed() {
        let a = Keypair::from_seed([7u8; 32]).unwrap();
        let b = Keypair::from_seed([7u8; 32]).unwrap();
        assert_eq!(a.public_key(), b.public_key());
        assert_eq!(a.address(), b.address());
        let c = Keypair::from_seed([8u8; 32]).unwrap();
        assert_ne!(a.address(), c.address());
    }

    #[test]
    fn sign_and_verify_roundtrip() {
        let kp = Keypair::from_seed([1u8; 32]).unwrap();
        let sig = kp.sign(b"hello");
        assert_eq!(sig.as_bytes().len(), SIGNATURE_LEN);
        assert!(kp.public_key().verify(b"hello", &sig));
        assert!(!kp.public_key().verify(b"hellp", &sig));
        let other = Keypair::from_seed([2u8; 32]).unwrap();
        assert!(!other.public_key().verify(b"hello", &sig));
        assert!(!kp.public_key().verify(b"hello", &Signature::empty()));
    }

    #[test]
    fn address_base58_roundtrip() {
        let kp = Keypair::from_seed([3u8; 32]).unwrap();
        let s = kp.address().to_base58();
        assert_eq!(Address::from_base58(&s).unwrap(), kp.address());
        assert!(Address::from_base58("not-base58-!!").is_err());
        assert!(Address::from_base58("1111").is_err());
    }

    #[test]
    fn public_key_length_enforced() {
        assert!(PublicKey::from_bytes(&[0u8; 10]).is_err());
        assert!(Signature::from_bytes(&[0u8; 10]).is_err());
        assert!(PublicKey::from_bytes(&[0u8; PUBLIC_KEY_LEN]).is_ok());
    }

    #[test]
    fn bincode_and_json_roundtrip() {
        let kp = Keypair::from_seed([4u8; 32]).unwrap();
        let sig = kp.sign(b"x");
        let pk = kp.public_key().clone();
        let bin = bincode::serialize(&(pk.clone(), sig.clone())).unwrap();
        assert_eq!(bin.len(), 8 + PUBLIC_KEY_LEN + 8 + SIGNATURE_LEN);
        let (pk2, sig2): (PublicKey, Signature) = bincode::deserialize(&bin).unwrap();
        assert_eq!(pk, pk2);
        assert_eq!(sig, sig2);
        let js = serde_json::to_string(&pk).unwrap();
        assert!(js.starts_with("\""));
        let pk3: PublicKey = serde_json::from_str(&js).unwrap();
        assert_eq!(pk, pk3);
    }

    // ── scheme-tagged keys and signatures (issue #213) ──────────────────────────────────────

    /// The legacy encoding, pinned: the seed `[7; 32]` key and its signature over `b"rand"` are
    /// the crate's own round-3 Dilithium2 bytes, untagged, and hash to these values — what every
    /// chain-22 key, address and signature was before scheme tags existed.
    #[test]
    fn legacy_dilithium2_bytes_are_pinned() {
        let kp = Keypair::from_seed([7u8; 32]).unwrap();
        assert_eq!(kp.scheme(), SigScheme::Dilithium2);
        let raw = dilithium2::Keypair::generate(Some(&[7u8; 32])).unwrap();
        assert_eq!(kp.public_key().as_bytes(), &raw.public.to_bytes()[..], "no tag on a legacy key");
        let sig = kp.sign(b"rand");
        assert_eq!(sig.as_bytes(), &raw.sign(b"rand")[..], "no tag on a legacy signature");
        assert_eq!((kp.public_key().as_bytes().len(), sig.as_bytes().len()), (PUBLIC_KEY_LEN, SIGNATURE_LEN));
        assert_eq!(Hash::digest(kp.public_key().as_bytes()).to_hex(), LEGACY_PK_BLAKE3);
        assert_eq!(Hash::digest(sig.as_bytes()).to_hex(), LEGACY_SIG_BLAKE3);
        assert_eq!(kp.address().to_base58(), LEGACY_ADDRESS);
        let bin = bincode::serialize(&(kp.public_key(), &sig)).unwrap();
        assert_eq!(&bin[..8], &(PUBLIC_KEY_LEN as u64).to_le_bytes());
        assert_eq!(&bin[8 + PUBLIC_KEY_LEN..16 + PUBLIC_KEY_LEN], &(SIGNATURE_LEN as u64).to_le_bytes());
        assert_eq!(kp.public_key().scheme(), Some(SigScheme::Dilithium2));
        assert_eq!(sig.scheme(), Some(SigScheme::Dilithium2));
    }

    const LEGACY_PK_BLAKE3: &str = "d6c1d99fc1505a7940649225d556df1084c0fb3fc1128cb5377f8e3ee6ba269c";
    const LEGACY_SIG_BLAKE3: &str = "9276ec3c38d1d5aff23be915a1720444f5a46aa78d2bae71ae56a890956e74aa";
    const LEGACY_ADDRESS: &str = "GmQtLgbbDKKtEcWi4FZ4gY11UuNaLv5156AZxeR5KAaa";

    /// Every scheme's lengths and ids, as Global Constraint 3 fixes them; no tagged length is a
    /// legacy one; the maxima are ML-DSA-87's.
    #[test]
    fn scheme_ids_and_lengths() {
        let table: Vec<_> = SigScheme::ALL.iter().map(|s| (s.id(), s.public_key_len(), s.signature_len())).collect();
        assert_eq!(table, [(0x01, 1312, 2420), (0x02, 1313, 2421), (0x03, 1953, 3310), (0x04, 2593, 4628), (0x20, 1985, 11166)]);
        for s in SigScheme::ALL {
            assert_eq!(SigScheme::from_id(s.id()), Some(s));
            assert_eq!(s.to_string().parse::<SigScheme>(), Ok(s));
            if !s.is_legacy() {
                assert_ne!(s.public_key_len(), PUBLIC_KEY_LEN);
                assert_ne!(s.signature_len(), SIGNATURE_LEN);
            }
        }
        assert_eq!(SigScheme::from_id(0x20), Some(SigScheme::HybridMlDsa65SlhDsa128s));
        assert_eq!(SigScheme::ALL.iter().filter(|s| s.is_hybrid()).count(), 1);
        assert_eq!((MAX_PUBLIC_KEY_LEN, MAX_SIGNATURE_LEN), (2593, 11166));
        assert_eq!((MAX_LATTICE_PUBLIC_KEY_LEN, MAX_LATTICE_SIGNATURE_LEN), (2593, 4628));
    }

    /// A tagged key and signature round-trip through `from_bytes`, hex, bincode and JSON, carry
    /// their id in front, and verify; a key's address hashes the tag too, so it is not the
    /// address of the same raw bytes under another scheme.
    #[test]
    fn tagged_encodings_round_trip_and_verify() {
        for scheme in [SigScheme::MlDsa44, SigScheme::MlDsa65, SigScheme::MlDsa87] {
            let kp = Keypair::from_seed_with(scheme, [9u8; 32]).unwrap();
            let (pk, sig) = (kp.public_key().clone(), kp.sign(b"msg"));
            assert_eq!(kp.scheme(), scheme);
            assert_eq!((pk.as_bytes()[0], sig.as_bytes()[0]), (scheme.id(), scheme.id()));
            assert_eq!((pk.as_bytes().len(), sig.as_bytes().len()), (scheme.public_key_len(), scheme.signature_len()));
            assert_eq!((pk.scheme(), sig.scheme()), (Some(scheme), Some(scheme)));
            assert_eq!(pk.raw().unwrap().len(), scheme.raw_public_key_len());
            assert!(pk.parses());
            assert!(pk.verify(b"msg", &sig));
            assert!(!pk.verify(b"msh", &sig));
            assert_eq!(PublicKey::from_bytes(pk.as_bytes()).unwrap(), pk);
            assert_eq!(PublicKey::from_hex(&pk.to_hex()).unwrap(), pk);
            assert_eq!(Signature::from_bytes(sig.as_bytes()).unwrap(), sig);
            let bin = bincode::serialize(&(pk.clone(), sig.clone())).unwrap();
            assert_eq!(bincode::deserialize::<(PublicKey, Signature)>(&bin).unwrap(), (pk.clone(), sig.clone()));
            let js = serde_json::to_string(&(pk.clone(), sig.clone())).unwrap();
            assert_eq!(serde_json::from_str::<(PublicKey, Signature)>(&js).unwrap(), (pk.clone(), sig.clone()));
            assert_eq!(kp.sign(b"msg"), sig, "deterministic signing");
            assert_ne!(pk.address(), Address(Hash::digest_domain(b"rand-address", pk.raw().unwrap()).0));
            assert_eq!(Keypair::from_seed_with(scheme, [9u8; 32]).unwrap().public_key(), &pk, "deterministic from the seed");
        }
    }

    /// A signature verifies only under a key of its own scheme: not under the same seed's key of
    /// another scheme, not with its tag swapped for another's, and not stripped of its tag (an
    /// ML-DSA-44 signature without the tag is 2 420 bytes — a "legacy" one, which fails).
    #[test]
    fn a_signature_never_crosses_schemes() {
        let keys: Vec<Keypair> = SigScheme::ALL.iter().map(|s| Keypair::from_seed_with(*s, [5u8; 32]).unwrap()).collect();
        for (i, signer) in keys.iter().enumerate() {
            let sig = signer.sign(b"m");
            for (j, other) in keys.iter().enumerate() {
                assert_eq!(other.public_key().verify(b"m", &sig), i == j, "{} sig under {} key", signer.scheme(), other.scheme());
            }
        }
        let k44 = &keys[1];
        let s44 = k44.sign(b"m");
        let stripped = Signature::from_bytes(&s44.as_bytes()[1..]).unwrap();
        assert_eq!(stripped.scheme(), Some(SigScheme::Dilithium2));
        assert!(!k44.public_key().verify(b"m", &stripped));
        assert!(!keys[0].public_key().verify(b"m", &stripped));
        let mut retagged = s44.as_bytes().to_vec();
        retagged[0] = SigScheme::MlDsa65.id();
        assert!(Signature::from_bytes(&retagged).is_err(), "ML-DSA-65's tag on ML-DSA-44's length is no encoding");
    }

    /// FIPS 204 pure mode under the context `randprotocol`: the raw signature verifies under the
    /// crate's own ML-DSA verify with exactly that context — not with none, not with another — so
    /// every ML-DSA signature here is domain-separated from any other use of the same key.
    #[test]
    fn ml_dsa_signs_under_the_randprotocol_context() {
        let seed = [3u8; 32];
        let k44 = Keypair::from_seed_with(SigScheme::MlDsa44, seed).unwrap();
        let raw = ml_dsa_44::Keypair::generate(Some(&seed)).unwrap();
        assert_eq!(k44.public_key().raw().unwrap(), &raw.public.to_bytes()[..]);
        let sig = k44.sign(b"m");
        let rs = &sig.as_bytes()[1..];
        assert!(raw.verify(b"m", rs, Some(b"randprotocol")));
        assert!(!raw.verify(b"m", rs, None));
        assert!(!raw.verify(b"m", rs, Some(b"randprotocoL")));
        let k65 = Keypair::from_seed_with(SigScheme::MlDsa65, seed).unwrap();
        let raw65 = ml_dsa_65::Keypair::generate(Some(&seed)).unwrap();
        let s65 = k65.sign(b"m");
        assert!(raw65.verify(b"m", &s65.as_bytes()[1..], Some(ML_DSA_CONTEXT)) && !raw65.verify(b"m", &s65.as_bytes()[1..], None));
        let k87 = Keypair::from_seed_with(SigScheme::MlDsa87, seed).unwrap();
        let raw87 = ml_dsa_87::Keypair::generate(Some(&seed)).unwrap();
        let s87 = k87.sign(b"m");
        assert!(raw87.verify(b"m", &s87.as_bytes()[1..], Some(ML_DSA_CONTEXT)) && !raw87.verify(b"m", &s87.as_bytes()[1..], None));
        // The crate's deterministic signature with the same context is ours byte for byte.
        let det = raw.sign(b"m", Some(ML_DSA_CONTEXT), RandomMode::Deterministic).unwrap();
        assert_eq!(rs, &det[..]);
    }

    /// Bytes that are no scheme's encoding: refused by `from_bytes` with the legacy length named,
    /// `None` from `scheme()` when they arrive through serde, and never verify.
    #[test]
    fn malformed_encodings_have_no_scheme() {
        for bad in [vec![], vec![0x02], vec![0x01; 1313], vec![0x05; 1313], vec![0x02; 1312 + 2], vec![0x20; 1953]] {
            assert!(SigScheme::of_public_key(&bad).is_none(), "{} bytes", bad.len());
            assert_eq!(
                PublicKey::from_bytes(&bad),
                Err(CryptoError::InvalidLength { kind: "public key", expected: PUBLIC_KEY_LEN, actual: bad.len() })
            );
        }
        let junk: PublicKey = bincode::deserialize(&bincode::serialize(&vec![0x03u8; 1313]).unwrap()).unwrap();
        assert_eq!(junk.scheme(), None);
        assert!(!junk.parses());
        let kp = Keypair::from_seed_with(SigScheme::MlDsa44, [1; 32]).unwrap();
        assert!(!junk.verify(b"m", &kp.sign(b"m")));
        assert!(Signature::from_bytes(&[0x02; 3310]).is_err(), "ML-DSA-65's length under ML-DSA-44's tag");
        assert!(Signature::from_bytes(&[0x01; 2421]).is_err(), "the legacy id is never written as a tag");
    }

    /// [`KeyLayout`]: an all-legacy list (empty included) is written raw under the legacy tag; any
    /// other key switches every key to `u32 length ‖ bytes` and the tag to its twin; the two lists
    /// of [`split_collision_pair`] — one byte string back to back — are told apart.
    #[test]
    fn key_layout_is_legacy_exactly_for_1312_byte_keys() {
        let d = Keypair::from_seed([1; 32]).unwrap().public_key().clone();
        let t = Keypair::from_seed_with(SigScheme::MlDsa65, [1; 32]).unwrap().public_key().clone();
        assert_eq!(KeyLayout::of(&[] as &[PublicKey]), KeyLayout::Legacy);
        assert_eq!(KeyLayout::of(&[d.clone(), d.clone()]), KeyLayout::Legacy);
        assert_eq!(KeyLayout::of(&[d.clone(), t.clone()]), KeyLayout::LengthPrefixed);
        let mut legacy = Vec::new();
        KeyLayout::Legacy.put(&mut legacy, &d);
        assert_eq!(legacy, d.as_bytes(), "raw, as before");
        let mut lp = Vec::new();
        KeyLayout::LengthPrefixed.put(&mut lp, &t);
        assert_eq!(&lp[..4], &1953u32.to_be_bytes());
        assert_eq!(&lp[4..], t.as_bytes());
        assert_eq!((KeyLayout::Legacy.len_of(&t), KeyLayout::LengthPrefixed.len_of(&t)), (1953, 1957));
        assert_eq!(KeyLayout::Legacy.domain(b"x-1", b"x-2"), b"x-1");
        assert_eq!(KeyLayout::LengthPrefixed.domain(b"x-1", b"x-2"), b"x-2");
        let (a, b) = split_collision_pair();
        assert_eq!((KeyLayout::of(&a), KeyLayout::of(&b)), (KeyLayout::LengthPrefixed, KeyLayout::LengthPrefixed));
        let put = |l: &[PublicKey]| {
            let mut v = Vec::new();
            l.iter().for_each(|k| KeyLayout::of(l).put(&mut v, k));
            v
        };
        assert_ne!(put(&a), put(&b));
    }

    // ── the custody hybrid (issue #216) ─────────────────────────────────────────────────────

    const HYBRID: SigScheme = SigScheme::HybridMlDsa65SlhDsa128s;

    /// FIPS 205 SLH-DSA-SHA2-128s key generation against NIST's ACVP vectors (ACVP-Server
    /// `SLH-DSA-keyGen-FIPS205` internalProjection, vsId 53, test group 1, all ten cases, as the
    /// RustCrypto crate ships them): `slh_keygen_internal(SK.seed, SK.prf, PK.seed)` gives `pk`
    /// byte for byte. ACVP publishes no SHA2-128s signature vectors; signing is checked by
    /// [`hybrid_signs_under_the_hybrid_context`] and the pinned digest below.
    #[test]
    fn slh_dsa_sha2_128s_matches_the_acvp_keygen_vectors() {
        const KEYGEN: [(u32, &str, &str, &str, &str); 10] = [
            (1, "2f896d61d9cd9038ca303394fadaa22a", "24ac5ec1d86a989ca2196c3c8632419c", "1a05a42fe300e87b16aee116cb2e2363", "1a05a42fe300e87b16aee116cb2e236358e2c3e62632c9de03d08a535a0eb7e7"),
            (2, "87dd614ea188940d93c7df9943caa283", "cbdf2ccc4940e7007b7b6c799e95e160", "bbaca7b93fec1a097e115f10d18e6611", "bbaca7b93fec1a097e115f10d18e66112aa087f0eeed95be3ab301ebc812406f"),
            (3, "0436b480d04c4c47f5ecd1e4b94f1039", "88c5f804913fac77a96572cdc26f6a92", "f18d59d50b6b13f71821526f3aa800a8", "f18d59d50b6b13f71821526f3aa800a8cde5ccb604485df0c6f14cd64b60979c"),
            (4, "b9341d201d49b337c84e6ac2c26361e1", "f5dcab582f404fe89739df4ec64eccdd", "04519d0d7c1ad543cd1b479602e41784", "04519d0d7c1ad543cd1b479602e417848aeb88695d05f531a8415a4365b62983"),
            (5, "cbcaec354573e8cee1373b7aced67cdc", "683ed4491e17ef1dff9a9163fe7bcf74", "d91e0df4756c799ada2a0cf1b1aada1d", "d91e0df4756c799ada2a0cf1b1aada1d1fddc3692e8909f2185e11654dc84def"),
            (6, "1d92b6cc53e5bb08841b2669f1fb481c", "62db8f494e1bac12a6c6163142842a33", "771c182ffb096207da6476874ebdaf15", "771c182ffb096207da6476874ebdaf158c0143adbd0f66057a5180c96467d31d"),
            (7, "94b11b26e2ec430f413f353fae96c144", "915e7ec84e9c786c895593b859bdb0ed", "d54cc085cb4f4265f8288a9d67ae5806", "d54cc085cb4f4265f8288a9d67ae5806ac638ad976a1fc8e2c7c5b9db2ea0573"),
            (8, "9078f099c6420c6bb1303977029b1e1b", "ac048a4375f3c48862f74a6ccedb5be4", "755e624791fbfd27cd195ce3aa32c62c", "755e624791fbfd27cd195ce3aa32c62cd9030c131ca25c8c442c4ac0b27ae548"),
            (9, "e0c67d9fb2434e27165c861c0f1040ed", "58c13b7f5e9517d000770bd3e88fbdb4", "8cdf5f1cc1aa770a8bafcf1b8c5c843b", "8cdf5f1cc1aa770a8bafcf1b8c5c843ba659b85d99ca18f555b8452f411b519c"),
            (10, "ccae2481cecc4a55aa2afe4874b0ce50", "1984d48423fc2452f24f49b2a68ef9b8", "d66807ecbfd2dc999d274d0d6414afc3", "d66807ecbfd2dc999d274d0d6414afc3dfba899a4f7799cf74e98dc1c82a26ab"),
        ];
        for (tc, sk_seed, sk_prf, pk_seed, pk) in KEYGEN {
            let h = |x: &str| hex::decode(x).unwrap();
            let sk = slh_dsa::SigningKey::<Sha2_128s>::slh_keygen_internal(&h(sk_seed), &h(sk_prf), &h(pk_seed));
            let vk: &slh_dsa::VerifyingKey<Sha2_128s> = sk.as_ref();
            assert_eq!(hex::encode(vk.to_bytes()), pk, "ACVP tcId {tc}");
        }
    }

    /// The hybrid key is `ML-DSA-65 pk ‖ SLH-DSA pk` under tag `0x20`, both halves derived from one
    /// seed under their own domains (ML-DSA-65's `ξ = blake3("rand-hybrid-mldsa65" ‖ seed)`;
    /// SLH-DSA's three seeds the first 48 bytes of blake3's XOF over `"rand-hybrid-slhdsa128s" ‖
    /// seed`, whose first 32 are `Hash::digest_domain`); signing is deterministic; the signature is
    /// `ML-DSA-65 sig ‖ SLH-DSA sig`, each half verifying under the crates' own verify with the
    /// context `randprotocol-hybrid` and neither under the plain `randprotocol` nor without one;
    /// the signature digest is pinned.
    #[test]
    fn hybrid_signs_under_the_hybrid_context() {
        let seed = [0x2a; 32];
        let kp = Keypair::from_seed_with(HYBRID, seed).unwrap();
        let pk = kp.public_key();
        assert_eq!((kp.scheme(), pk.scheme(), pk.as_bytes()[0], pk.as_bytes().len()), (HYBRID, Some(HYBRID), 0x20, 1985));
        assert!(pk.parses());
        let ml = ml_dsa_65::Keypair::generate(Some(&Hash::digest_domain(b"rand-hybrid-mldsa65", &seed).0)).unwrap();
        let mut xof = [0u8; 48];
        let mut h = blake3::Hasher::new();
        h.update(b"rand-hybrid-slhdsa128s");
        h.update(&seed);
        h.finalize_xof().fill(&mut xof);
        assert_eq!(&xof[..32], &Hash::digest_domain(b"rand-hybrid-slhdsa128s", &seed).0, "the XOF extends the domain hash");
        let slh = slh_dsa::SigningKey::<Sha2_128s>::slh_keygen_internal(&xof[..16], &xof[16..32], &xof[32..]);
        let slh_vk: &slh_dsa::VerifyingKey<Sha2_128s> = slh.as_ref();
        assert_eq!(&pk.raw().unwrap()[..1952], &ml.public.to_bytes()[..]);
        assert_eq!(&pk.raw().unwrap()[1952..], &slh_vk.to_bytes()[..]);

        let sig = kp.sign(b"m");
        assert_eq!((sig.scheme(), sig.as_bytes()[0], sig.as_bytes().len()), (Some(HYBRID), 0x20, 11166));
        assert_eq!(kp.sign(b"m"), sig, "deterministic");
        assert!(pk.verify_uncached(b"m", &sig) && !pk.verify_uncached(b"n", &sig));
        let (ml_sig, slh_sig) = sig.as_bytes()[1..].split_at(3309);
        assert_eq!(HYBRID_CONTEXT, b"randprotocol-hybrid");
        assert!(ml.verify(b"m", ml_sig, Some(b"randprotocol-hybrid")));
        assert!(!ml.verify(b"m", ml_sig, Some(ML_DSA_CONTEXT)) && !ml.verify(b"m", ml_sig, None));
        let slh_sig = slh_dsa::Signature::<Sha2_128s>::try_from(slh_sig).unwrap();
        assert!(slh_vk.try_verify_with_context(b"m", b"randprotocol-hybrid", &slh_sig).is_ok());
        assert!(slh_vk.try_verify_with_context(b"m", ML_DSA_CONTEXT, &slh_sig).is_err());
        assert!(slh_vk.try_verify_with_context(b"m", b"", &slh_sig).is_err());
        assert_eq!(Hash::digest(sig.as_bytes()).to_hex(), HYBRID_SIG_BLAKE3, "the pinned hybrid signature");
        assert_eq!(Keypair::from_seed_with(HYBRID, seed).unwrap().public_key(), pk, "deterministic from the seed");
        // Round trips like every tagged encoding.
        assert_eq!(PublicKey::from_hex(&pk.to_hex()).unwrap(), *pk);
        let bin = bincode::serialize(&(pk.clone(), sig.clone())).unwrap();
        assert_eq!(bincode::deserialize::<(PublicKey, Signature)>(&bin).unwrap(), (pk.clone(), sig.clone()));
    }

    const HYBRID_SIG_BLAKE3: &str = "e9e72836a3e75d905e8ad528c22e2dc260480d63f4dc245da862625ba4bc07ed";

    /// Both halves must verify: corrupting either half (or swapping in another key's half, or
    /// presenting the ML-DSA-65 half alone as an ML-DSA-65 signature) fails, and so does a hybrid
    /// signature under the same seed's plain ML-DSA-65 key. The stripped ML-DSA half does not
    /// verify under an ML-DSA-65 key made of the hybrid key's first half either: it is signed
    /// under [`HYBRID_CONTEXT`], every ML-DSA-65 key verifies under [`ML_DSA_CONTEXT`].
    #[test]
    fn a_hybrid_with_one_half_corrupted_fails() {
        let kp = Keypair::from_seed_with(HYBRID, [3; 32]).unwrap();
        let other = Keypair::from_seed_with(HYBRID, [4; 32]).unwrap();
        let (pk, sig) = (kp.public_key(), kp.sign(b"m"));
        assert!(pk.verify_uncached(b"m", &sig));
        for at in [1, 1 + 3308, 1 + 3309, sig.as_bytes().len() - 1] {
            let mut bad = sig.as_bytes().to_vec();
            bad[at] ^= 1;
            assert!(!pk.verify_uncached(b"m", &Signature::from_bytes(&bad).unwrap()), "a flipped byte at {at}");
            assert!(!pk.verify(b"m", &Signature::from_bytes(&bad).unwrap()), "cached path, byte {at}");
        }
        let osig = other.sign(b"m");
        let ml_from_other = [&sig.as_bytes()[..1], &osig.as_bytes()[1..3310], &sig.as_bytes()[3310..]].concat();
        let slh_from_other = [&sig.as_bytes()[..3310], &osig.as_bytes()[3310..]].concat();
        for mixed in [ml_from_other, slh_from_other] {
            assert!(!pk.verify_uncached(b"m", &Signature::from_bytes(&mixed).unwrap()));
        }
        let ml_alone = [&[SigScheme::MlDsa65.id()][..], &sig.as_bytes()[1..3310]].concat();
        let ml_alone = Signature::from_bytes(&ml_alone).unwrap();
        assert_eq!(ml_alone.scheme(), Some(SigScheme::MlDsa65));
        assert!(!pk.verify(b"m", &ml_alone), "half a hybrid is no hybrid signature");
        let ml_key = PublicKey::from_bytes(&[&[SigScheme::MlDsa65.id()][..], &pk.as_bytes()[1..1953]].concat()).unwrap();
        assert!(!ml_key.verify(b"m", &sig), "a hybrid signature never verifies under an ML-DSA-65 key");
        assert!(!ml_key.verify(b"m", &ml_alone), "the stripped half is no ML-DSA-65 signature: another context");
        assert!(!ml_key.verify_uncached(b"m", &ml_alone));
    }

    /// The verdict memo: a second verify of the same key, message and signature runs no SLH-DSA
    /// verify; a different message does; a failure is not remembered.
    #[test]
    fn hybrid_verdicts_are_remembered_only_when_true() {
        let kp = Keypair::from_seed_with(HYBRID, [5; 32]).unwrap();
        let sig = kp.sign(b"cached");
        let count = || hybrid_verdicts::SLH_VERIFIES.with(|c| c.get());
        let n0 = count();
        assert!(kp.public_key().verify(b"cached", &sig));
        assert_eq!(count(), n0 + 1);
        assert!(kp.public_key().verify(b"cached", &sig));
        assert_eq!(count(), n0 + 1, "the second verify is a memo hit");
        assert!(hybrid_verdicts::len() >= 1);
        let mut bad = sig.as_bytes().to_vec();
        *bad.last_mut().unwrap() ^= 1;
        let bad = Signature::from_bytes(&bad).unwrap();
        assert!(!kp.public_key().verify(b"cached", &bad));
        assert!(!kp.public_key().verify(b"cached", &bad));
        assert_eq!(count(), n0 + 3, "a refusal runs every time");
        assert!(!kp.public_key().verify(b"other", &sig), "another message is another verdict");
    }

    #[test]
    fn merkle_root_properties() {
        assert_eq!(merkle_root(&[]), Hash::ZERO);
        let a = Hash::digest(b"a");
        let b = Hash::digest(b"b");
        let c = Hash::digest(b"c");
        assert_eq!(merkle_root(&[a]), a);
        assert_ne!(merkle_root(&[a, b]), merkle_root(&[b, a]));
        assert_eq!(merkle_root(&[a, b, c]), merkle_root(&[a, b, c]));
        assert_ne!(merkle_root(&[a, b, c]), merkle_root(&[a, b]));
    }

    #[test]
    fn hash_hex_roundtrip() {
        let h = Hash::digest(b"z");
        assert_eq!(Hash::from_hex(&h.to_hex()).unwrap(), h);
        assert_eq!(Hash::from_hex(&format!("0x{}", h.to_hex())).unwrap(), h);
        assert!(Hash::from_hex("zz").is_err());
    }
}
