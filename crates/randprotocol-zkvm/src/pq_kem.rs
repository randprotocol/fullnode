//! ML-KEM-1024 and X25519+ML-KEM-1024 for viewing keys and note envelopes (issue #217).
//!
//! **Node-local, not vendored** (`deploy/sync-zkvm.sh` excludes this file). The vendored
//! `viewing.rs` seals and opens ML-KEM-768 envelopes and must stay byte-identical to upstream, so
//! the two new schemes live here and reuse its envelope layout exactly: the same four parts, the
//! same ChaCha20-Poly1305 construction with the 12-byte nonce prefix, the same associated data
//! (`rand-envelope-receiver|sender|body` ‖ `cm`). Only `kem_ct` differs — it is the scheme's tagged
//! ciphertext ([`randprotocol_core::kem::KemScheme`]) — and so only the *receiver* opening needs
//! this module: the sender part (`ovk`) and the body (the transaction key) open with the vendored
//! code unchanged, whatever the KEM.
//!
//! Keys come from the same viewing key as the ML-KEM-768 address, through domain-separated hashes
//! of `kem_seed_at(version)`, so one viewing key has one address per scheme and opens all three:
//!
//! - ML-KEM-1024: `d ‖ z = H("rand-kem-mlkem1024-d", s) ‖ H("rand-kem-mlkem1024-z", s)`;
//! - hybrid: its own ML-KEM-1024 seed under `rand-xwing-1-mlkem-d|z`, and the X25519 secret
//!   `H("rand-xwing-1-x25519", s)`;
//!
//! with `s = kem_seed_at(version)` and `H = Hash::digest_domain`. The hybrid's shared secret is
//! `SHA3-256(ss_mlkem ‖ ss_x25519 ‖ ct_x25519 ‖ pk_x25519 ‖ "rand-xwing-1")` (X-Wing's shape).
//!
//! Nothing here is consensus: no guest reads a `kem_ek` or a `kem_ct` (a note commits to `pk`,
//! never to the KEM key), and which schemes the ledger admits is `pq_policy::PQ_KEM_ACTIVATIONS`'s
//! (by genesis hash).

use crate::notes::{words_to_bytes, Note, ViewingKey, Word8};
use crate::viewing::{self, ScanKey, TxKey};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ml_kem::kem::FromSeed;
use ml_kem::{Decapsulate, KeyExport, MlKem1024};
use rand::Rng;
use randprotocol_core::kem::{
    KemScheme, ML_KEM_1024_CT_BYTES, ML_KEM_1024_EK_BYTES, X25519_BYTES, XWING_LABEL,
};
use randprotocol_core::notes::{Envelope, EnvelopeFormat, ShieldedAddress};
use randprotocol_core::Hash;
use sha3_kem::Digest as _;
use x25519_dalek::{x25519, PublicKey, StaticSecret, X25519_BASEPOINT_BYTES};

type Dk1024 = ml_kem::ml_kem_1024::DecapsulationKey;
type Ek1024 = ml_kem::ml_kem_1024::EncapsulationKey;
type Ct1024 = ml_kem::ml_kem_1024::Ciphertext;
type Ek768 = ml_kem::ml_kem_768::EncapsulationKey;

const AAD_RECEIVER: &[u8] = b"rand-envelope-receiver";
const AAD_SENDER: &[u8] = b"rand-envelope-sender";
const AAD_BODY: &[u8] = b"rand-envelope-body";

fn seed64(dom_d: &[u8], dom_z: &[u8], s: &[u8; 64]) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&Hash::digest_domain(dom_d, s).0);
    out[32..].copy_from_slice(&Hash::digest_domain(dom_z, s).0);
    out
}

/// The ML-KEM-1024 keypair a 64-byte `d ‖ z` seed gives (FIPS 203 `ML-KEM.KeyGen_internal`).
pub fn mlkem1024_from_seed(seed: &[u8; 64]) -> (Dk1024, Ek1024) {
    MlKem1024::from_seed(&ml_kem::Seed::from(*seed))
}

/// The X-Wing-style combiner: `SHA3-256(ss_mlkem ‖ ss_x25519 ‖ ct_x25519 ‖ pk_x25519 ‖ "rand-xwing-1")`.
pub fn xwing_combine(
    ss_mlkem: &[u8; 32],
    ss_x25519: &[u8; 32],
    ct_x25519: &[u8; 32],
    pk_x25519: &[u8; 32],
) -> [u8; 32] {
    let mut h = sha3_kem::Sha3_256::new();
    h.update(ss_mlkem);
    h.update(ss_x25519);
    h.update(ct_x25519);
    h.update(pk_x25519);
    h.update(XWING_LABEL);
    h.finalize().into()
}

/// A decapsulation key of one tagged scheme — what opens that scheme's envelopes as receiver.
/// Not `Clone`: the hybrid's X25519 secret is an `x25519_dalek::StaticSecret`, wiped on drop
/// (`ZeroizeOnDrop`), and a copy would be one more place it lives.
pub enum KemSecret {
    MlKem1024(Box<Dk1024>),
    XWing {
        dk: Box<Dk1024>,
        x_sk: StaticSecret,
        x_pk: [u8; 32],
    },
}

impl KemSecret {
    /// `vk`'s key of `scheme` at KEM key version `version`; `None` for ML-KEM-768, whose keys are
    /// the vendored `ViewingKey::kem_keys_at`.
    pub fn of(vk: &ViewingKey, scheme: KemScheme, version: u32) -> Option<KemSecret> {
        let s = vk.kem_seed_at(version);
        match scheme {
            KemScheme::MlKem768 => None,
            KemScheme::MlKem1024 => {
                let (dk, _) = mlkem1024_from_seed(&seed64(
                    b"rand-kem-mlkem1024-d",
                    b"rand-kem-mlkem1024-z",
                    &s,
                ));
                Some(KemSecret::MlKem1024(Box::new(dk)))
            }
            KemScheme::XWingMlKem1024 => {
                let (dk, _) = mlkem1024_from_seed(&seed64(
                    b"rand-xwing-1-mlkem-d",
                    b"rand-xwing-1-mlkem-z",
                    &s,
                ));
                // The scalar lives in the `StaticSecret` (wiped on drop); the digest's own copy is
                // wiped when `raw` drops.
                let raw = zeroize::Zeroizing::new(Hash::digest_domain(b"rand-xwing-1-x25519", &s).0);
                let x_sk = StaticSecret::from(*raw);
                let x_pk = PublicKey::from(&x_sk).to_bytes();
                Some(KemSecret::XWing {
                    dk: Box::new(dk),
                    x_sk,
                    x_pk,
                })
            }
        }
    }

    /// The scheme this key belongs to.
    pub fn scheme(&self) -> KemScheme {
        match self {
            KemSecret::MlKem1024(_) => KemScheme::MlKem1024,
            KemSecret::XWing { .. } => KemScheme::XWingMlKem1024,
        }
    }

    /// The encoded (tagged) encapsulation key a sender seals to.
    pub fn encapsulation_key(&self) -> Vec<u8> {
        match self {
            KemSecret::MlKem1024(dk) => {
                KemScheme::MlKem1024.encode(&dk.encapsulation_key().to_bytes())
            }
            KemSecret::XWing { dk, x_pk, .. } => KemScheme::XWingMlKem1024
                .encode(&[&dk.encapsulation_key().to_bytes()[..], &x_pk[..]].concat()),
        }
    }

    /// The shared secret in `ct`, or `None` when `ct` is not this key's scheme's ciphertext —
    /// a wrong-scheme ciphertext is refused by its encoding, never decapsulated, never a panic.
    /// A ciphertext of the right scheme under another key yields ML-KEM's implicit-rejection
    /// secret, which then fails the envelope's AEAD.
    pub fn decapsulate(&self, ct: &[u8]) -> Option<[u8; 32]> {
        if KemScheme::of_ct(ct)? != self.scheme() {
            return None;
        }
        let raw = &self.scheme().raw(ct);
        let ml = Ct1024::try_from(&raw[..ML_KEM_1024_CT_BYTES]).ok()?;
        match self {
            KemSecret::MlKem1024(dk) => Some(dk.decapsulate(&ml).into()),
            KemSecret::XWing { dk, x_sk, x_pk } => {
                let ss_m: [u8; 32] = dk.decapsulate(&ml).into();
                let ct_x: [u8; 32] = raw[ML_KEM_1024_CT_BYTES..].try_into().ok()?;
                let ss_x = x_sk.diffie_hellman(&PublicKey::from(ct_x)).to_bytes();
                Some(xwing_combine(&ss_m, &ss_x, &ct_x, x_pk))
            }
        }
    }
}

/// `vk`'s address under `scheme` at KEM key version 0: the same `pk`, the scheme's `kem_ek`.
/// ML-KEM-768 is exactly `address::address_of`.
pub fn address_of(vk: &ViewingKey, scheme: KemScheme) -> ShieldedAddress {
    address_at(vk, scheme, 0)
}

/// `vk`'s address under `scheme` at KEM key version `version`.
pub fn address_at(vk: &ViewingKey, scheme: KemScheme, version: u32) -> ShieldedAddress {
    match KemSecret::of(vk, scheme, version) {
        Some(k) => ShieldedAddress {
            pk: vk.pk(),
            kem_ek: k.encapsulation_key(),
        },
        None => {
            let a = vk.address_at(version);
            ShieldedAddress {
                pk: a.pk,
                kem_ek: a.kem_ek,
            }
        }
    }
}

fn ek1024(raw: &[u8]) -> Result<Ek1024, String> {
    let key = ml_kem::kem::Key::<Ek1024>::try_from(raw)
        .map_err(|_| "ML-KEM-1024 key has the wrong length".to_string())?;
    Ek1024::new(&key).map_err(|_| "kem_ek is not a valid ML-KEM-1024 encapsulation key".to_string())
}

/// Checks that `ek` is a usable encapsulation key of some scheme, as an error rather than the
/// panic inside a KEM a bad key would otherwise reach (the HB-1 rule of `address::to_research`,
/// for every scheme).
pub fn check_ek(ek: &[u8]) -> Result<KemScheme, String> {
    let scheme = KemScheme::of_ek(ek).ok_or_else(|| {
        format!(
            "shielded address kem_ek is {} bytes, which is no KEM scheme's key ({} for ML-KEM-768, {} for ML-KEM-1024, {} for X25519+ML-KEM-1024)",
            ek.len(),
            KemScheme::MlKem768.ek_len(),
            KemScheme::MlKem1024.ek_len(),
            KemScheme::XWingMlKem1024.ek_len()
        )
    })?;
    let raw = scheme.raw(ek);
    match scheme {
        KemScheme::MlKem768 => {
            let key = ml_kem::kem::Key::<Ek768>::try_from(raw)
                .map_err(|_| "kem_ek has the wrong length".to_string())?;
            Ek768::new(&key).map_err(|_| {
                "shielded address kem_ek is not a valid ML-KEM-768 encapsulation key".to_string()
            })?;
        }
        KemScheme::MlKem1024 | KemScheme::XWingMlKem1024 => {
            ek1024(&raw[..ML_KEM_1024_EK_BYTES])?;
        }
    }
    Ok(scheme)
}

/// Encapsulates to `ek` (any scheme) with fresh randomness: the encoded ciphertext and the
/// 32-byte shared secret. An invalid key is an error, never a panic.
pub fn encapsulate(ek: &[u8]) -> Result<(Vec<u8>, [u8; 32]), String> {
    let mut m = [0u8; 32];
    let mut eph = [0u8; 32];
    rand::rng().fill_bytes(&mut m);
    rand::rng().fill_bytes(&mut eph);
    encapsulate_with(ek, &m, &eph)
}

/// [`encapsulate`] with the ML-KEM message `m` and the X25519 ephemeral secret `eph` given —
/// for known-answer tests only; a reused `m` or `eph` breaks the KEM.
pub fn encapsulate_with(
    ek: &[u8],
    m: &[u8; 32],
    eph: &[u8; 32],
) -> Result<(Vec<u8>, [u8; 32]), String> {
    let scheme = check_ek(ek)?;
    let raw = scheme.raw(ek);
    match scheme {
        KemScheme::MlKem768 => {
            let key = ml_kem::kem::Key::<Ek768>::try_from(raw)
                .map_err(|_| "kem_ek has the wrong length".to_string())?;
            let ek = Ek768::new(&key).map_err(|_| "invalid ML-KEM-768 key".to_string())?;
            let (ct, ss) = ek.encapsulate_deterministic(&ml_kem::B32::from(*m));
            Ok((ct.to_vec(), ss.into()))
        }
        KemScheme::MlKem1024 => {
            let (ct, ss) = ek1024(raw)?.encapsulate_deterministic(&ml_kem::B32::from(*m));
            Ok((KemScheme::MlKem1024.encode(&ct), ss.into()))
        }
        KemScheme::XWingMlKem1024 => {
            let (ct, ss_m) = ek1024(&raw[..ML_KEM_1024_EK_BYTES])?
                .encapsulate_deterministic(&ml_kem::B32::from(*m));
            let pk_x: [u8; 32] = raw[ML_KEM_1024_EK_BYTES..]
                .try_into()
                .map_err(|_| "bad X25519 key".to_string())?;
            let ct_x = x25519(*eph, X25519_BASEPOINT_BYTES);
            let ss_x = x25519(*eph, pk_x);
            let ss = xwing_combine(&ss_m.into(), &ss_x, &ct_x, &pk_x);
            debug_assert_eq!(ct_x.len(), X25519_BYTES);
            Ok((
                KemScheme::XWingMlKem1024.encode(&[&ct[..], &ct_x[..]].concat()),
                ss,
            ))
        }
    }
}

fn aad(tag: &[u8], cm: Word8) -> Vec<u8> {
    [tag, &words_to_bytes(&cm)].concat()
}

/// `viewing.rs`'s private `seal`, restated (the call envelope's `aead_seal` precedent): random
/// 12-byte nonce, prepended.
fn aead_seal(key: &[u8; 32], aad: &[u8], pt: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; 12];
    rand::rng().fill_bytes(&mut nonce);
    let ct = ChaCha20Poly1305::new(&Key::from(*key))
        .encrypt(&Nonce::from(nonce), Payload { msg: pt, aad })
        .expect("aead");
    [&nonce[..], &ct].concat()
}

fn aead_open(key: &[u8; 32], aad: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
    if ct.len() < 12 {
        return None;
    }
    let nonce: [u8; 12] = ct[..12].try_into().ok()?;
    ChaCha20Poly1305::new(&Key::from(*key))
        .decrypt(
            &Nonce::from(nonce),
            Payload {
                msg: &ct[12..],
                aad,
            },
        )
        .ok()
}

/// Seals `note` to `to` — an ML-KEM-1024 or hybrid address — in the chain's envelope `format`
/// with `memo`: the vendored envelope's layout with this scheme's ciphertext as `kem_ct`. An
/// ML-KEM-768 address is `address::seal_note_as`'s, not this function's (it refuses one, so the
/// legacy path can never be routed here by mistake and change its bytes).
pub fn seal_as(
    format: EnvelopeFormat,
    sender: &ViewingKey,
    to: &ShieldedAddress,
    note: &Note,
    tx_key: &TxKey,
    memo: &str,
) -> Result<Envelope, String> {
    let scheme = check_ek(&to.kem_ek)?;
    if !scheme.is_tagged() {
        return Err("an ML-KEM-768 address is sealed by the vendored envelope".into());
    }
    let pt = match format {
        EnvelopeFormat::Legacy if !memo.is_empty() => {
            return Err("this chain carries no memo".into())
        }
        EnvelopeFormat::Legacy => note.to_bytes(),
        EnvelopeFormat::Memo => {
            let field = viewing::memo_field(memo).ok_or_else(|| {
                format!(
                    "memo is {} bytes, at most {}",
                    memo.len(),
                    viewing::MEMO_TEXT_MAX_BYTES
                )
            })?;
            [&note.to_bytes()[..], &field[..]].concat()
        }
    };
    let (kem_ct, ss) = encapsulate(&to.kem_ek)?;
    let cm = note.commitment();
    Ok(Envelope {
        kem_ct,
        to_receiver: aead_seal(&ss, &aad(AAD_RECEIVER, cm), &tx_key.0),
        to_sender: aead_seal(&sender.ovk(), &aad(AAD_SENDER, cm), &tx_key.0),
        body: aead_seal(&tx_key.0, &aad(AAD_BODY, cm), &pt),
    })
}

/// Everything a scan needs to open envelopes of every scheme as receiver and sender, derived from
/// a viewing key once (the vendored `ScanKey`'s reason: deriving a KEM keypair costs about as
/// much as the decapsulation it serves). Not `Clone`, like [`KemSecret`].
pub struct ScanKeys {
    legacy: ScanKey,
    mlkem1024: KemSecret,
    xwing: KemSecret,
}

impl ScanKeys {
    /// `vk`'s keys at KEM key version `version`.
    pub fn at(vk: &ViewingKey, version: u32) -> ScanKeys {
        ScanKeys {
            legacy: vk.scan_key_at(version),
            mlkem1024: KemSecret::of(vk, KemScheme::MlKem1024, version).expect("a tagged scheme"),
            xwing: KemSecret::of(vk, KemScheme::XWingMlKem1024, version).expect("a tagged scheme"),
        }
    }

    /// `vk`'s keys at KEM key version 0 — what a scan uses.
    pub fn of(vk: &ViewingKey) -> ScanKeys {
        ScanKeys::at(vk, 0)
    }

    /// The vendored ML-KEM-768 scan key (version and `ovk`).
    pub fn legacy(&self) -> &ScanKey {
        &self.legacy
    }

    /// The transaction key `e`'s receiver part yields under these keys, whatever its KEM: one
    /// decapsulation, of the scheme `kem_ct` names — never a trial of all three. `None` for a
    /// `kem_ct` that is no scheme's ciphertext and for an envelope sealed to someone else.
    pub fn receiver_key(&self, e: &Envelope, cm: Word8) -> Option<TxKey> {
        let ss = match KemScheme::of_ct(&e.kem_ct)? {
            KemScheme::MlKem768 => {
                // The vendored path, byte for byte (it decodes the 1 088-byte ciphertext itself).
                return crate::address::envelope_from_core(e)
                    .head()
                    .receiver_key(cm, &self.legacy);
            }
            KemScheme::MlKem1024 => self.mlkem1024.decapsulate(&e.kem_ct)?,
            KemScheme::XWingMlKem1024 => self.xwing.decapsulate(&e.kem_ct)?,
        };
        Some(TxKey(
            aead_open(&ss, &aad(AAD_RECEIVER, cm), &e.to_receiver)?
                .try_into()
                .ok()?,
        ))
    }

    /// Opens `e` as its receiver: the transaction key, then the note (checked against `cm`).
    pub fn open_as_receiver(&self, e: &Envelope, cm: Word8) -> Option<(TxKey, Note)> {
        let key = self.receiver_key(e, cm)?;
        Some((
            key,
            crate::address::envelope_from_core(e).open_with_tx_key(cm, &key)?,
        ))
    }

    /// Opens `e` as its sender, through `ovk` — the same for every KEM.
    pub fn open_as_sender(&self, e: &Envelope, cm: Word8) -> Option<(TxKey, Note)> {
        crate::address::envelope_from_core(e).open_as_sender_with(cm, &self.legacy)
    }

    /// The transaction key `head`'s receiver part yields under these keys, whatever its KEM
    /// ([`ScanKeys::receiver_key`] on a head alone).
    pub fn head_receiver_key(&self, head: &ScanHead, cm: Word8) -> Option<TxKey> {
        self.receiver_key(&head.as_envelope(), cm)
    }

    /// The transaction key `head`'s sender part yields under this viewing key's `ovk` — the same
    /// for every KEM (the vendored `EnvelopeHead::sender_key`).
    pub fn head_sender_key(&self, head: &ScanHead, cm: Word8) -> Option<TxKey> {
        viewing::EnvelopeHead {
            kem_ct: head.kem_ct.clone(),
            to_receiver: head.to_receiver.clone(),
            to_sender: head.to_sender.clone(),
        }
        .sender_key(cm, &self.legacy)
    }
}

/// A wrapped transaction key: 12-byte nonce ‖ 32-byte key ‖ 16-byte tag (the vendored layout).
const WRAPPED_KEY_BYTES: usize = 12 + 32 + 16;

/// An envelope's scan head as `rand_getScanLeaves` serves it — `kem_ct ‖ to_receiver ‖ to_sender`
/// — under any KEM scheme. The vendored `viewing::EnvelopeHead::from_bytes` reads only the
/// 1 208-byte ML-KEM-768 head; an ML-KEM-1024 head is 1 689 bytes and a hybrid one 1 721 (the
/// scheme's tagged `kem_ct`, then the same two 60-byte wrapped keys).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanHead {
    pub kem_ct: Vec<u8>,
    pub to_receiver: Vec<u8>,
    pub to_sender: Vec<u8>,
}

impl ScanHead {
    /// The length of a `scheme` head.
    pub const fn len_of(scheme: KemScheme) -> usize {
        scheme.ct_len() + 2 * WRAPPED_KEY_BYTES
    }

    /// The head `bytes` are: their length names the scheme, and a tagged scheme's `kem_ct` must
    /// carry its tag. `None` for anything else (never a panic). An ML-KEM-768 head reads exactly
    /// as the vendored `EnvelopeHead::from_bytes` reads it.
    pub fn from_bytes(bytes: &[u8]) -> Option<ScanHead> {
        let scheme = KemScheme::ALL.into_iter().find(|s| bytes.len() == ScanHead::len_of(*s))?;
        let (kem_ct, rest) = bytes.split_at(scheme.ct_len());
        if KemScheme::of_ct(kem_ct) != Some(scheme) {
            return None;
        }
        let (to_receiver, to_sender) = rest.split_at(WRAPPED_KEY_BYTES);
        Some(ScanHead {
            kem_ct: kem_ct.to_vec(),
            to_receiver: to_receiver.to_vec(),
            to_sender: to_sender.to_vec(),
        })
    }

    /// The head of `e`.
    pub fn of(e: &Envelope) -> ScanHead {
        ScanHead {
            kem_ct: e.kem_ct.clone(),
            to_receiver: e.to_receiver.clone(),
            to_sender: e.to_sender.clone(),
        }
    }

    /// `kem_ct ‖ to_receiver ‖ to_sender`.
    pub fn to_bytes(&self) -> Vec<u8> {
        [&self.kem_ct[..], &self.to_receiver, &self.to_sender].concat()
    }

    /// The KEM scheme of this head's `kem_ct`.
    pub fn scheme(&self) -> Option<KemScheme> {
        KemScheme::of_ct(&self.kem_ct)
    }

    fn as_envelope(&self) -> Envelope {
        Envelope {
            kem_ct: self.kem_ct.clone(),
            to_receiver: self.to_receiver.clone(),
            to_sender: self.to_sender.clone(),
            body: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notes::SpendKey;

    fn sha3(b: &[u8]) -> String {
        hex::encode(sha3_kem::Sha3_256::digest(b))
    }

    /// FIPS 203 key generation, known answers: the IETF LAMPS ML-KEM certificate draft's example
    /// keys (seed `00 01 … 3f`), shipped with the `ml-kem` crate as `tests/examples/ML-KEM-*.pub`.
    /// The SHA3-256 of each raw encapsulation key (the SPKI's bit string less its 22-byte DER
    /// header) is pinned here.
    #[test]
    fn ml_kem_keygen_matches_the_lamps_example_keys() {
        let seed: [u8; 64] = core::array::from_fn(|i| i as u8);
        let (_, ek) = mlkem1024_from_seed(&seed);
        let ek = ek.to_bytes();
        assert_eq!(ek.len(), 1568);
        assert_eq!(hex::encode(&ek[..16]), "4b94c29450111191823b3514c9ac1ea3");
        assert_eq!(
            sha3(&ek),
            "61349e5c131a7e116a0463861d7d18663c5627c38c7147ddaadfd48acd7a4535"
        );
        let (_, ek768) = ml_kem::MlKem768::from_seed(&ml_kem::Seed::from(seed));
        let ek768 = ek768.to_bytes();
        assert_eq!(
            hex::encode(&ek768[..16]),
            "298aa10d423c8dda069d02bc59e6cdf0"
        );
        assert_eq!(
            sha3(&ek768),
            "a24e16d8f8f9383a95b77050f4d9fd2f5733eec1d63ef3c23ebf9918173669a7"
        );
    }

    /// Encapsulation and decapsulation agree for ML-KEM-1024, and a deterministic encapsulation
    /// (seed `00 01 … 3f`, `m = 42…42`) is a known answer: the shared secret and the SHA3-256 of
    /// the tagged ciphertext were cross-checked against an independent FIPS 203 implementation
    /// (kyber-py 1.2.0, `ML_KEM_1024._encaps_internal`) on 2026-12-01.
    #[test]
    fn ml_kem_1024_round_trips_and_its_deterministic_vector_is_pinned() {
        let seed: [u8; 64] = core::array::from_fn(|i| i as u8);
        let (dk, ek) = mlkem1024_from_seed(&seed);
        let ek_enc = KemScheme::MlKem1024.encode(&ek.to_bytes());
        let (ct, ss) = encapsulate_with(&ek_enc, &[0x42; 32], &[0; 32]).unwrap();
        assert_eq!(ct.len(), 1569);
        assert_eq!(ct[0], 0x02);
        let k = KemSecret::MlKem1024(Box::new(dk));
        assert_eq!(k.decapsulate(&ct), Some(ss));
        assert_eq!(sha3(&ct), PINNED_1024_CT, "ML-KEM-1024 ciphertext");
        assert_eq!(hex::encode(ss), PINNED_1024_SS, "ML-KEM-1024 shared secret");
        for _ in 0..8 {
            let (ct, ss) = encapsulate(&ek_enc).unwrap();
            assert_eq!(k.decapsulate(&ct), Some(ss));
        }
    }
    const PINNED_1024_CT: &str = "3e085a79c9b5e41ca645ca7d5a43a3d56d2abc8c412e121c05c4dc3152914c6a";
    const PINNED_1024_SS: &str = "dde5bda1124813a06cdcc735df4926b412e014ec3271a3a2fb0340e667183279";

    /// The hybrid combiner over fixed inputs, pinned (the value is Python `hashlib.sha3_256`'s
    /// over the same preimage); and the hybrid KEM round-trips with the
    /// X25519 half computed independently of `encapsulate_with`.
    #[test]
    fn the_xwing_combiner_is_pinned_and_the_hybrid_round_trips() {
        let c = xwing_combine(&[1; 32], &[2; 32], &[3; 32], &[4; 32]);
        let mut pre = Vec::new();
        for b in [1u8, 2, 3, 4] {
            pre.extend_from_slice(&[b; 32]);
        }
        pre.extend_from_slice(b"rand-xwing-1");
        assert_eq!(hex::encode(c), sha3(&pre));
        assert_eq!(hex::encode(c), PINNED_COMBINER);

        let vk = SpendKey([5; 8]).viewing_key();
        let k = KemSecret::of(&vk, KemScheme::XWingMlKem1024, 0).unwrap();
        let ek = k.encapsulation_key();
        assert_eq!(ek.len(), 1601);
        assert_eq!(KemScheme::of_ek(&ek), Some(KemScheme::XWingMlKem1024));
        let eph = [9u8; 32];
        let (ct, ss) = encapsulate_with(&ek, &[7; 32], &eph).unwrap();
        assert_eq!(ct.len(), 1601);
        assert_eq!(k.decapsulate(&ct), Some(ss));
        // The X25519 half by hand: the ciphertext carries eph·G, the secret folds eph·pk.
        let KemSecret::XWing { x_pk, x_sk, .. } = &k else {
            unreachable!()
        };
        assert_eq!(&ct[1 + 1568..], &x25519(eph, X25519_BASEPOINT_BYTES)[..]);
        assert_eq!(
            x25519(eph, *x_pk),
            x_sk.diffie_hellman(&x25519_dalek::PublicKey::from(x25519(eph, X25519_BASEPOINT_BYTES))).to_bytes()
        );
        // Either half alone changes the secret: a hybrid is not its ML-KEM part.
        let ml_only = KemSecret::MlKem1024(match &k {
            KemSecret::XWing { dk, .. } => dk.clone(),
            _ => unreachable!(),
        });
        let mut as_1024 = ct[..1 + 1568].to_vec();
        as_1024[0] = 0x02;
        assert_ne!(ml_only.decapsulate(&as_1024), Some(ss));
        let mut flipped = ct.clone();
        flipped[1 + 1568] ^= 1;
        assert_ne!(k.decapsulate(&flipped), Some(ss));
    }
    const PINNED_COMBINER: &str =
        "7c6a39cabea8668d8cdaf7ef320a93c35624a47136bb74ca78c4669ad18cc773";

    #[test]
    fn a_wrong_scheme_ciphertext_decapsulates_to_nothing_and_never_panics() {
        let vk = SpendKey([6; 8]).viewing_key();
        let k1024 = KemSecret::of(&vk, KemScheme::MlKem1024, 0).unwrap();
        let kx = KemSecret::of(&vk, KemScheme::XWingMlKem1024, 0).unwrap();
        let (ct1024, _) = encapsulate(&k1024.encapsulation_key()).unwrap();
        let (ctx, _) = encapsulate(&kx.encapsulation_key()).unwrap();
        let (ct768, _) = encapsulate(&address_of(&vk, KemScheme::MlKem768).kem_ek).unwrap();
        assert_eq!(ct768.len(), 1088);
        assert_eq!(k1024.decapsulate(&ctx), None);
        assert_eq!(kx.decapsulate(&ct1024), None);
        assert_eq!(k1024.decapsulate(&ct768), None);
        assert_eq!(kx.decapsulate(&ct768), None);
        for junk in [
            vec![],
            vec![2],
            vec![2; 1569 - 1],
            vec![3; 1601 + 1],
            vec![0xff; 1569],
            vec![0xff; 1601],
        ] {
            assert_eq!(k1024.decapsulate(&junk), None);
            assert_eq!(kx.decapsulate(&junk), None);
        }
        // The vendored 768 head refuses a tagged ciphertext the same way (no panic).
        let e = Envelope {
            kem_ct: ct1024,
            to_receiver: vec![0; 60],
            to_sender: vec![0; 60],
            body: vec![0; 140],
        };
        assert_eq!(
            crate::address::envelope_from_core(&e)
                .open_as_receiver(Note::new(vk.pk(), vk.pk(), 1, 0, 1).commitment(), &vk),
            None
        );
    }

    #[test]
    fn an_invalid_key_of_any_scheme_is_an_error_not_a_panic() {
        for s in KemScheme::ALL {
            let mut ek = s.encode(&vec![0xff; s.raw_ek_len()]);
            let e = encapsulate(&ek).unwrap_err();
            assert!(e.contains("not a valid"), "{s}: {e}");
            ek.pop();
            assert!(
                encapsulate(&ek).unwrap_err().contains("no KEM scheme"),
                "{s}"
            );
        }
        assert!(encapsulate(&[]).is_err());
    }

    #[test]
    fn every_scheme_seals_and_opens_as_receiver_sender_and_by_tx_key() {
        let alice = SpendKey([1; 8]).viewing_key();
        let bob = SpendKey([2; 8]).viewing_key();
        let (ka, kb) = (ScanKeys::of(&alice), ScanKeys::of(&bob));
        for scheme in KemScheme::ALL {
            for (format, memo) in [
                (EnvelopeFormat::Legacy, ""),
                (EnvelopeFormat::Memo, "hi"),
                (EnvelopeFormat::Memo, ""),
            ] {
                let to = address_of(&alice, scheme);
                assert_eq!(to.kem_scheme(), Some(scheme));
                let note = Note::new(alice.pk(), bob.pk(), 77, 0, 3);
                let key = TxKey::random();
                let e = crate::address::seal_note_as(format, &bob, &to, &note, &key, memo).unwrap();
                assert_eq!(KemScheme::of_ct(&e.kem_ct), Some(scheme), "{scheme}");
                let base = match format {
                    EnvelopeFormat::Legacy => 1348,
                    EnvelopeFormat::Memo => randprotocol_core::notes::MEMO_ENVELOPE_BYTES,
                };
                assert_eq!(
                    e.len(),
                    base + scheme.envelope_overhead(),
                    "{scheme} {format:?}"
                );
                let cm = note.commitment();
                assert_eq!(ka.open_as_receiver(&e, cm), Some((key, note)), "{scheme}");
                assert_eq!(kb.open_as_receiver(&e, cm), None, "{scheme}: not bob's");
                assert_eq!(
                    kb.open_as_sender(&e, cm),
                    Some((key, note)),
                    "{scheme}: bob sent it"
                );
                assert_eq!(ka.open_as_sender(&e, cm), None);
                let v = crate::address::envelope_from_core(&e);
                assert_eq!(v.open_with_tx_key(cm, &key), Some(note));
                assert_eq!(
                    crate::address::open_memo(&e, cm, &key),
                    (!memo.is_empty()).then(|| memo.to_string())
                );
                // Bound to its commitment.
                assert_eq!(ka.open_as_receiver(&e, [9; 8]), None);
            }
        }
    }

    /// ML-KEM-768 is byte-identical: its address is the vendored one, and a legacy envelope
    /// opens through `ScanKeys` exactly as through the vendored `ScanKey`.
    #[test]
    fn the_legacy_scheme_is_the_vendored_one() {
        let vk = SpendKey([3; 8]).viewing_key();
        let a = address_of(&vk, KemScheme::MlKem768);
        assert_eq!(a, crate::address::address_of(&vk));
        assert_eq!(a.kem_ek, vk.address().kem_ek);
        let note = Note::new(vk.pk(), vk.pk(), 5, 0, 1);
        let key = TxKey([4; 32]);
        let e = crate::address::seal_note(&vk, &a, &note, &key).unwrap();
        assert_eq!(e.kem_ct.len(), 1088);
        let v = crate::address::envelope_from_core(&e);
        assert_eq!(
            ScanKeys::of(&vk).open_as_receiver(&e, note.commitment()),
            v.open_as_receiver(note.commitment(), &vk)
        );
        assert!(
            seal_as(EnvelopeFormat::Legacy, &vk, &a, &note, &key, "").is_err(),
            "never sealed here"
        );
    }

    /// The decapsulation and leaf-open times recorded in `docs/pq-schemes.md` (issue #217).
    /// Ignored: a measurement, not a check. Run in release:
    /// `cargo test --release -p randprotocol-zkvm --lib pq_kem::tests::measure -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn measure_decapsulation_per_scheme() {
        use std::time::Instant;
        const N: u32 = 2_000;
        let vk = SpendKey([5; 8]).viewing_key();
        let t = Instant::now();
        for _ in 0..200 {
            std::hint::black_box(ScanKeys::of(&vk));
        }
        println!(
            "ScanKeys::of (all three keypairs): {:.1} us",
            t.elapsed().as_secs_f64() * 1e6 / 200.0
        );
        let keys = ScanKeys::of(&vk);
        let bob = SpendKey([6; 8]).viewing_key();
        let (dk768, _) = vk.kem_keys_at(0);
        for s in KemScheme::ALL {
            let to = address_of(&vk, s);
            let (ct, _) = encapsulate(&to.kem_ek).unwrap();
            let t = Instant::now();
            for _ in 0..N {
                std::hint::black_box(match s {
                    KemScheme::MlKem768 => {
                        let c = ml_kem::ml_kem_768::Ciphertext::try_from(&ct[..]).unwrap();
                        Some(<[u8; 32]>::from(dk768.decapsulate(&c)))
                    }
                    KemScheme::MlKem1024 => keys.mlkem1024.decapsulate(&ct),
                    KemScheme::XWingMlKem1024 => keys.xwing.decapsulate(&ct),
                });
            }
            let decap = t.elapsed().as_secs_f64() * 1e6 / N as f64;
            let note = Note::new(vk.pk(), bob.pk(), 1, 0, 1);
            let e = crate::address::seal_note(&bob, &to, &note, &TxKey::random()).unwrap();
            let cm = note.commitment();
            let t = Instant::now();
            for _ in 0..N {
                std::hint::black_box(keys.open_as_receiver(&e, cm));
            }
            let open = t.elapsed().as_secs_f64() * 1e6 / N as f64;
            let other = address_of(&bob, s);
            let e2 = crate::address::seal_note(&vk, &other, &note, &TxKey::random()).unwrap();
            let t = Instant::now();
            for _ in 0..N {
                std::hint::black_box(keys.open_as_receiver(&e2, cm));
            }
            let miss = t.elapsed().as_secs_f64() * 1e6 / N as f64;
            println!(
                "{s}: decap {decap:.1} us; receiver open (hit) {open:.1} us; (miss) {miss:.1} us"
            );
        }
    }

    /// Three different keys per viewing key, each version its own.
    #[test]
    fn each_scheme_and_version_has_its_own_key() {
        let vk = SpendKey([8; 8]).viewing_key();
        let mut seen = std::collections::BTreeSet::new();
        for s in KemScheme::ALL {
            for v in 0..3 {
                let a = address_at(&vk, s, v);
                assert_eq!(a.pk, vk.pk());
                assert!(seen.insert(a.kem_ek), "{s} v{v}");
            }
        }
    }

    /// Issue #217 review: the shared address vectors (`randprotocol-core/tests/vectors/
    /// address-sharing.json`, `kem_addresses`) are what spend key `[7; 8]` derives under each KEM
    /// scheme — `rand1` / `rand2` / `rand3` — with their fingerprints.
    #[test]
    fn the_kem_address_vectors_are_spend_key_sevens() {
        let v: serde_json::Value = serde_json::from_str(include_str!(
            "../../randprotocol-core/tests/vectors/address-sharing.json"
        ))
        .unwrap();
        let vk = SpendKey([7; 8]).viewing_key();
        let rows = v["kem_addresses"].as_array().unwrap();
        assert_eq!(rows.len(), 3);
        for (row, s) in rows.iter().zip(KemScheme::ALL) {
            assert_eq!(KemScheme::parse(row["scheme"].as_str().unwrap()), Some(s));
            let a = address_of(&vk, s);
            assert_eq!(a.to_string(), row["address"].as_str().unwrap(), "{s}");
            assert_eq!(a.fingerprint().to_string(), row["fingerprint"].as_str().unwrap(), "{s}");
            assert_eq!(&a.to_string()[..5], s.address_prefix());
        }
    }

    /// Issue #217 review: a scan head of every KEM scheme parses (the vendored parser reads only
    /// the 1 208-byte ML-KEM-768 one, and identically here), and opens as receiver and sender
    /// under the scheme's keys — a stranger's keys open nothing.
    #[test]
    fn scan_heads_of_every_scheme_parse_and_open() {
        let alice = SpendKey([11; 8]).viewing_key();
        let bob = SpendKey([12; 8]).viewing_key();
        let (ka, kb) = (ScanKeys::of(&alice), ScanKeys::of(&bob));
        let stranger = ScanKeys::of(&SpendKey([13; 8]).viewing_key());
        for s in KemScheme::ALL {
            let note = Note::new(alice.pk(), bob.pk(), 77, 0, 3);
            let tx_key = TxKey([21; 32]);
            let to = address_of(&alice, s);
            let e = crate::address::seal_note_as(EnvelopeFormat::Memo, &bob, &to, &note, &tx_key, "hi").unwrap();
            let bytes = ScanHead::of(&e).to_bytes();
            assert_eq!(bytes.len(), ScanHead::len_of(s), "{s}");
            assert_eq!(bytes.len(), [1208, 1689, 1721][s.id() as usize - 1]);
            let h = ScanHead::from_bytes(&bytes).unwrap();
            assert_eq!(h.scheme(), Some(s));
            assert_eq!(
                viewing::EnvelopeHead::from_bytes(&bytes).is_some(),
                !s.is_tagged(),
                "the vendored parser reads only ML-KEM-768 heads"
            );
            let cm = note.commitment();
            assert_eq!(ka.head_receiver_key(&h, cm), Some(tx_key), "{s}");
            assert_eq!(kb.head_sender_key(&h, cm), Some(tx_key), "{s}");
            assert_eq!(stranger.head_receiver_key(&h, cm), None);
            assert_eq!(stranger.head_sender_key(&h, cm), None);
            // A tagged length under the wrong tag, or a truncated head, is no head.
            let mut bad = bytes.clone();
            if s.is_tagged() {
                bad[0] ^= 0x01;
                assert_eq!(ScanHead::from_bytes(&bad), None);
            }
            assert_eq!(ScanHead::from_bytes(&bytes[..bytes.len() - 1]), None);
        }
        assert_eq!(ScanHead::from_bytes(&[]), None);
    }
}
