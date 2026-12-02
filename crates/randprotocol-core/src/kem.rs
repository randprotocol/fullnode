//! KEM agility for viewing keys and note envelopes (issue #217): which key-encapsulation scheme
//! an address's `kem_ek` and an envelope's `kem_ct` belong to, read from their bytes alone.
//! `docs/pq-schemes.md` is the prose.
//!
//! The encoding follows the signature schemes' rule (`crypto::SigScheme`, issue #213):
//!
//! | scheme | id | `kem_ek` | `kem_ct` |
//! |---|---|---|---|
//! | ML-KEM-768 (legacy) | `0x01`, never written | exactly 1 184 bytes, untagged | exactly 1 088 bytes, untagged |
//! | ML-KEM-1024 | `0x02` | `0x02 ‖ ek` (1 + 1 568) | `0x02 ‖ ct` (1 + 1 568) |
//! | X25519 + ML-KEM-1024 | `0x03` | `0x03 ‖ ek₁₀₂₄ ‖ pk_x25519` (1 + 1 568 + 32) | `0x03 ‖ ct₁₀₂₄ ‖ ct_x25519` (1 + 1 568 + 32) |
//!
//! A tagged value's length is never a legacy length, so every byte string ever written stays
//! what it was. The hybrid's shared secret is the X-Wing-style combiner
//! `SHA3-256(ss_mlkem ‖ ss_x25519 ‖ ct_x25519 ‖ pk_x25519 ‖ "rand-xwing-1")`; the KEM arithmetic
//! itself lives in `randprotocol-zkvm`'s `pq_kem` (this crate links no KEM).
//!
//! Nothing here is a validity rule by itself. Which schemes the ledger admits, and from which
//! height, is [`crate::pq_policy::PqPolicy::kem_allowed`] behind
//! the chain's row in [`crate::pq_policy::PQ_KEM_ACTIVATIONS`], keyed by genesis hash (chain 22's
//! `CHAIN_22_PQ_KEM_HEIGHT` unset: ML-KEM-768 only, chain 22 byte for byte).

use serde::{Deserialize, Serialize};

/// A key-encapsulation scheme a shielded address can name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum KemScheme {
    /// FIPS 203 ML-KEM-768: every address and envelope before issue #217, untagged.
    MlKem768,
    /// FIPS 203 ML-KEM-1024, tag `0x02`.
    MlKem1024,
    /// X25519 + ML-KEM-1024, X-Wing-style combiner, tag `0x03`.
    XWingMlKem1024,
}

/// ML-KEM-768's encapsulation key length — `notes::KEM_EK_BYTES`.
pub const ML_KEM_768_EK_BYTES: usize = 1184;
/// ML-KEM-768's ciphertext length.
pub const ML_KEM_768_CT_BYTES: usize = 1088;
/// ML-KEM-1024's encapsulation key length (FIPS 203: 384 k + 32, k = 4).
pub const ML_KEM_1024_EK_BYTES: usize = 1568;
/// ML-KEM-1024's ciphertext length (FIPS 203: 32 (d_u k + d_v), d_u = 11, d_v = 5).
pub const ML_KEM_1024_CT_BYTES: usize = 1568;
/// An X25519 public key or ephemeral share.
pub const X25519_BYTES: usize = 32;
/// The hybrid combiner's domain label.
pub const XWING_LABEL: &[u8] = b"rand-xwing-1";
/// The longest encoded `kem_ek` of any scheme (the hybrid's).
pub const MAX_KEM_EK_BYTES: usize = 1 + ML_KEM_1024_EK_BYTES + X25519_BYTES;
/// The longest encoded `kem_ct` of any scheme (the hybrid's).
pub const MAX_KEM_CT_BYTES: usize = 1 + ML_KEM_1024_CT_BYTES + X25519_BYTES;

impl KemScheme {
    /// Every scheme, legacy first.
    pub const ALL: [KemScheme; 3] = [
        KemScheme::MlKem768,
        KemScheme::MlKem1024,
        KemScheme::XWingMlKem1024,
    ];

    /// The scheme id (Global Constraint 3 of the PQ plan). `0x01` is never written.
    pub const fn id(self) -> u8 {
        match self {
            KemScheme::MlKem768 => 0x01,
            KemScheme::MlKem1024 => 0x02,
            KemScheme::XWingMlKem1024 => 0x03,
        }
    }

    /// Whether values of this scheme carry a tag byte.
    pub const fn is_tagged(self) -> bool {
        !matches!(self, KemScheme::MlKem768)
    }

    /// The raw (untagged) encapsulation key length.
    pub const fn raw_ek_len(self) -> usize {
        match self {
            KemScheme::MlKem768 => ML_KEM_768_EK_BYTES,
            KemScheme::MlKem1024 => ML_KEM_1024_EK_BYTES,
            KemScheme::XWingMlKem1024 => ML_KEM_1024_EK_BYTES + X25519_BYTES,
        }
    }

    /// The raw (untagged) ciphertext length.
    pub const fn raw_ct_len(self) -> usize {
        match self {
            KemScheme::MlKem768 => ML_KEM_768_CT_BYTES,
            KemScheme::MlKem1024 => ML_KEM_1024_CT_BYTES,
            KemScheme::XWingMlKem1024 => ML_KEM_1024_CT_BYTES + X25519_BYTES,
        }
    }

    /// The encoded `kem_ek` length: the raw length, plus one tag byte for a tagged scheme.
    pub const fn ek_len(self) -> usize {
        self.raw_ek_len() + self.is_tagged() as usize
    }

    /// The encoded `kem_ct` length.
    pub const fn ct_len(self) -> usize {
        self.raw_ct_len() + self.is_tagged() as usize
    }

    /// How many bytes longer than an ML-KEM-768 envelope an envelope of this scheme is: the
    /// ciphertext alone grows (the wrapped keys and the body do not depend on the KEM).
    pub const fn envelope_overhead(self) -> usize {
        self.ct_len() - ML_KEM_768_CT_BYTES
    }

    fn of_len(bytes: &[u8], len: fn(KemScheme) -> usize) -> Option<KemScheme> {
        KemScheme::ALL
            .into_iter()
            .find(|s| bytes.len() == len(*s) && (!s.is_tagged() || bytes.first() == Some(&s.id())))
    }

    /// The scheme whose encoding `ek` is (length, and the tag for a tagged scheme); `None` for
    /// bytes that are no scheme's encapsulation key.
    pub fn of_ek(ek: &[u8]) -> Option<KemScheme> {
        KemScheme::of_len(ek, KemScheme::ek_len)
    }

    /// The scheme whose ciphertext encoding `ct` is; `None` for anything else.
    pub fn of_ct(ct: &[u8]) -> Option<KemScheme> {
        KemScheme::of_len(ct, KemScheme::ct_len)
    }

    /// `raw` encoded under this scheme: itself for ML-KEM-768, `id ‖ raw` otherwise.
    pub fn encode(self, raw: &[u8]) -> Vec<u8> {
        if self.is_tagged() {
            let mut out = Vec::with_capacity(1 + raw.len());
            out.push(self.id());
            out.extend_from_slice(raw);
            out
        } else {
            raw.to_vec()
        }
    }

    /// The raw bytes of an encoded value of this scheme (the tag stripped). The caller has
    /// established the scheme with [`KemScheme::of_ek`] / [`KemScheme::of_ct`].
    pub fn raw(self, encoded: &[u8]) -> &[u8] {
        if self.is_tagged() {
            &encoded[1..]
        } else {
            encoded
        }
    }

    /// The visible prefix of this scheme's address text (`notes::ShieldedAddress`): `rand1` for
    /// ML-KEM-768 (every address ever issued, byte for byte), `rand2` for ML-KEM-1024 and `rand3`
    /// for the hybrid, so a person can tell the kind of address apart at a glance and a parser
    /// refuses a prefix that disagrees with the key.
    pub const fn address_prefix(self) -> &'static str {
        match self {
            KemScheme::MlKem768 => crate::notes::ADDRESS_PREFIX,
            KemScheme::MlKem1024 => crate::notes::ADDRESS_PREFIX_MLKEM1024,
            KemScheme::XWingMlKem1024 => crate::notes::ADDRESS_PREFIX_XWING,
        }
    }

    /// The scheme whose address text starts with `prefix` (exactly `rand1`, `rand2` or `rand3`).
    pub fn of_address_prefix(prefix: &str) -> Option<KemScheme> {
        KemScheme::ALL.into_iter().find(|s| s.address_prefix() == prefix)
    }

    /// The scheme's name as the docs and errors print it.
    pub const fn name(self) -> &'static str {
        match self {
            KemScheme::MlKem768 => "ML-KEM-768",
            KemScheme::MlKem1024 => "ML-KEM-1024",
            KemScheme::XWingMlKem1024 => "X25519+ML-KEM-1024",
        }
    }

    /// The scheme a command line names: `ml-kem-768`, `ml-kem-1024` or `x25519-ml-kem-1024`.
    pub fn parse(s: &str) -> Option<KemScheme> {
        match s {
            "ml-kem-768" => Some(KemScheme::MlKem768),
            "ml-kem-1024" => Some(KemScheme::MlKem1024),
            "x25519-ml-kem-1024" => Some(KemScheme::XWingMlKem1024),
            _ => None,
        }
    }
}

impl std::fmt::Display for KemScheme {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_follow_fips_203_and_the_tag_rule() {
        assert_eq!(KemScheme::MlKem768.ek_len(), crate::notes::KEM_EK_BYTES);
        assert_eq!(KemScheme::MlKem768.ct_len(), 1088);
        assert_eq!(KemScheme::MlKem1024.ek_len(), 1569);
        assert_eq!(KemScheme::MlKem1024.ct_len(), 1569);
        assert_eq!(KemScheme::XWingMlKem1024.ek_len(), 1601);
        assert_eq!(KemScheme::XWingMlKem1024.ct_len(), 1601);
        assert_eq!(MAX_KEM_EK_BYTES, 1601);
        assert_eq!(MAX_KEM_CT_BYTES, 1601);
        assert_eq!(KemScheme::MlKem768.envelope_overhead(), 0);
        assert_eq!(KemScheme::MlKem1024.envelope_overhead(), 481);
        assert_eq!(KemScheme::XWingMlKem1024.envelope_overhead(), 513);
        // No tagged length is ever a legacy length.
        for s in [KemScheme::MlKem1024, KemScheme::XWingMlKem1024] {
            assert_ne!(s.ek_len(), ML_KEM_768_EK_BYTES);
            assert_ne!(s.ct_len(), ML_KEM_768_CT_BYTES);
        }
    }

    #[test]
    fn schemes_parse_from_bytes_and_round_trip() {
        for s in KemScheme::ALL {
            let ek = s.encode(&vec![0; s.raw_ek_len()]);
            assert_eq!(KemScheme::of_ek(&ek), Some(s), "{s}");
            assert_eq!(s.raw(&ek).len(), s.raw_ek_len());
            let ct = s.encode(&vec![7; s.raw_ct_len()]);
            assert_eq!(KemScheme::of_ct(&ct), Some(s), "{s}");
            assert_eq!(s.raw(&ct), &vec![7; s.raw_ct_len()][..]);
            assert_eq!(
                KemScheme::parse(&s.name().to_lowercase().replace('+', "-")),
                Some(s)
            );
        }
        // ML-KEM-768 is untagged: its bytes are its encoding, whatever the first byte.
        assert_eq!(KemScheme::MlKem768.encode(&[2; 1184]), vec![2; 1184]);
        assert_eq!(KemScheme::of_ek(&[2; 1184]), Some(KemScheme::MlKem768));
        // A tagged length under the wrong tag, or an unknown length, is no scheme.
        let mut wrong = vec![0u8; 1569];
        wrong[0] = 0x03;
        assert_eq!(KemScheme::of_ek(&wrong), None);
        assert_eq!(KemScheme::of_ct(&wrong), None);
        wrong[0] = 0x01;
        assert_eq!(KemScheme::of_ek(&wrong), None, "0x01 is never written");
        assert_eq!(KemScheme::of_ek(&[]), None);
        assert_eq!(
            KemScheme::of_ek(&[0; 1568]),
            None,
            "an untagged ML-KEM-1024 key is no scheme's"
        );
        assert_eq!(KemScheme::of_ct(&[0; 1184]), None);
    }
}
