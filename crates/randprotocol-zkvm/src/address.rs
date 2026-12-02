//! Bridges the vendored note layer (`notes`, `viewing`) and the node's pure data types.
//!
//! `randprotocol-core` deliberately knows no field arithmetic and no AEAD: its `ShieldedAddress`,
//! `Envelope` and `BundleDigestInput` are plain serialisable records with the same shape as the
//! research crate's `viewing::Address`, `viewing::Envelope` and the hidden-asset digest's
//! preimage (`hidden::HiddenDigestInput`). This module is the one place the two representations meet, so that the
//! vendored files stay byte-identical to upstream across a `deploy/sync-zkvm.sh` resync and
//! nothing node-specific has to be hand-patched into them.

use crate::notes::{Note, ViewingKey};
use crate::viewing::{self, TxKey};
use randprotocol_core::notes::{BundleDigestInput, Envelope, ShieldedAddress, Word8};

/// The address a party publishes: its note-owner field `pk` plus the ML-KEM-768 encapsulation
/// key envelopes are sealed to. Both are derived from the viewing key alone — holding it is
/// enough to compute the address, and never enough to spend (`notes::SpendKey`).
pub fn address_of(vk: &ViewingKey) -> ShieldedAddress {
    let a = vk.address();
    ShieldedAddress { pk: a.pk, kem_ek: a.kem_ek }
}

/// The research crate's `viewing::Address`. `ShieldedAddress` is a plain deserialisable record,
/// so its `kem_ek` can be any length by the time it reaches here — an RPC parameter, a genesis
/// file, a gossiped envelope. ML-KEM-768 encapsulation panics on a wrong-length key, so the
/// length is checked here, once, and reported rather than aborting the node.
///
/// HB-1 (2026-09-27 zkVM/ISA review): so does a key of the right length that is not an
/// encapsulation key — ML-KEM's modulus check refuses a 12-bit coefficient at or past q = 3329,
/// and the vendored `viewing::Envelope::seal` reads it with `.expect("valid encapsulation key")`.
/// Through the faucet (`rand_mint`, sealed on the node's own loop) that was a crash of the node for
/// one request. The same decode `seal` runs is tried here first and refused as an error, so every
/// caller of [`seal_note`]/[`seal_note_as`] — the faucet, the operator commands, the wallet — gets
/// a message, not a panic. The upstream fix is for `Envelope::seal` to return a `Result`
/// (circuits); this file is node-local, `viewing.rs` is vendored and stays byte-identical.
pub fn to_research(a: &ShieldedAddress) -> Result<viewing::Address, String> {
    if a.kem_ek.len() != randprotocol_core::notes::KEM_EK_BYTES {
        return Err(format!(
            "shielded address kem_ek is {} bytes, expected {}",
            a.kem_ek.len(),
            randprotocol_core::notes::KEM_EK_BYTES
        ));
    }
    type Ek = ml_kem::ml_kem_768::EncapsulationKey;
    let key = ml_kem::kem::Key::<Ek>::try_from(&a.kem_ek[..]).map_err(|_| "shielded address kem_ek has the wrong length".to_string())?;
    Ek::new(&key).map_err(|_| "shielded address kem_ek is not a valid ML-KEM-768 encapsulation key".to_string())?;
    Ok(viewing::Address { pk: a.pk, kem_ek: a.kem_ek.clone() })
}

pub fn envelope_to_core(e: &viewing::Envelope) -> Envelope {
    Envelope {
        kem_ct: e.kem_ct.clone(),
        to_receiver: e.to_receiver.clone(),
        to_sender: e.to_sender.clone(),
        body: e.body.clone(),
    }
}

pub fn envelope_from_core(e: &Envelope) -> viewing::Envelope {
    viewing::Envelope {
        kem_ct: e.kem_ct.clone(),
        to_receiver: e.to_receiver.clone(),
        to_sender: e.to_sender.clone(),
        body: e.body.clone(),
    }
}

/// Seals `note` to `to`, with a copy of `tx_key` wrapped under `sender`'s outgoing viewing key.
/// `tx_key` must be fresh per envelope — see `viewing::TxKey`'s doc comment for why that
/// obligation is the wallet's and cannot be enforced here.
///
/// Issue #217: an ML-KEM-1024 or X25519+ML-KEM-1024 address (a tagged `kem_ek`) is sealed by
/// [`crate::pq_kem::seal_as`] in the same layout; an ML-KEM-768 one takes the vendored path, byte
/// for byte as before.
pub fn seal_note(sender: &ViewingKey, to: &ShieldedAddress, note: &Note, tx_key: &TxKey) -> Result<Envelope, String> {
    if is_tagged(to) {
        return crate::pq_kem::seal_as(randprotocol_core::notes::EnvelopeFormat::Legacy, sender, to, note, tx_key, "");
    }
    Ok(envelope_to_core(&viewing::Envelope::seal(sender, &to_research(to)?, note, tx_key)))
}

/// Whether `to`'s `kem_ek` is a tagged scheme's encoding (issue #217) — routed to
/// [`crate::pq_kem`]. Every 1 184-byte key, and every key no scheme reads, stays on the vendored
/// path and its errors.
fn is_tagged(to: &ShieldedAddress) -> bool {
    to.kem_scheme().is_some_and(|s| s.is_tagged())
}

/// Seals `note` to `to` in the chain's envelope `format`, with `memo` (empty for none).
pub fn seal_note_as(
    format: randprotocol_core::notes::EnvelopeFormat,
    sender: &ViewingKey,
    to: &ShieldedAddress,
    note: &Note,
    tx_key: &TxKey,
    memo: &str,
) -> Result<Envelope, String> {
    use randprotocol_core::notes::EnvelopeFormat;
    if is_tagged(to) {
        return crate::pq_kem::seal_as(format, sender, to, note, tx_key, memo);
    }
    let to = to_research(to)?;
    match format {
        EnvelopeFormat::Legacy if !memo.is_empty() => Err("this chain carries no memo".into()),
        EnvelopeFormat::Legacy => Ok(envelope_to_core(&viewing::Envelope::seal(sender, &to, note, tx_key))),
        EnvelopeFormat::Memo => {
            let field = viewing::memo_field(memo)
                .ok_or_else(|| format!("memo is {} bytes, at most {}", memo.len(), viewing::MEMO_TEXT_MAX_BYTES))?;
            Ok(envelope_to_core(&viewing::Envelope::seal_with_memo(sender, &to, note, tx_key, &field)))
        }
    }
}

/// The memo sealed in `e`'s body, opened with that output's transaction key.
pub fn open_memo(e: &Envelope, cm: Word8, key: &TxKey) -> Option<String> {
    envelope_from_core(e).memo(cm, key)
}

/// The public preimage of a hidden-asset bundle digest, in spec §3.4 field order, packaged as the
/// record `randprotocol-core` passes around. `auth_commit` (split authorisation) is zero: the v1
/// digest does not read it; a v3 caller sets the field on the record it gets back.
#[allow(clippy::too_many_arguments)]
pub fn digest_input_of(
    anchor: Word8,
    nullifiers: [Word8; 4],
    commitments: [Word8; 4],
    fee: u64,
    burn_a: u64,
    burn_r: u64,
    burn_asset: u32,
    time: u32,
) -> BundleDigestInput {
    BundleDigestInput { anchor, nullifiers, commitments, fee, burn_a, burn_r, burn_asset, time, auth_commit: [0; 8] }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notes::SpendKey;

    #[test]
    fn memo_field_bytes_agree_between_core_and_the_vendored_viewing_module() {
        assert_eq!(randprotocol_core::notes::MEMO_FIELD_BYTES, viewing::MEMO_FIELD_BYTES);
    }

    #[test]
    fn address_and_envelope_roundtrip_through_the_core_types() {
        let vk = SpendKey::random().viewing_key();
        let a = address_of(&vk);
        assert_eq!(a.pk, vk.pk());
        assert_eq!(a.kem_ek.len(), randprotocol_core::notes::KEM_EK_BYTES);
        assert_eq!(to_research(&a).unwrap(), vk.address());
        // A wrong-length encapsulation key is an error, not a panic inside ML-KEM.
        let short = ShieldedAddress { pk: a.pk, kem_ek: vec![0; 7] };
        assert!(to_research(&short).unwrap_err().contains("7 bytes"));
        // The text form parses back to the same address, so a wallet can hand one out as a string.
        assert_eq!(randprotocol_core::notes::ShieldedAddress::parse(&a.to_string()).unwrap(), a);

        let note = Note::new(vk.pk(), vk.pk(), 7, 0, 3);
        let key = TxKey::random();
        let sealed = seal_note(&vk, &a, &note, &key).unwrap();
        let research = envelope_from_core(&sealed);
        assert_eq!(envelope_to_core(&research), sealed);
        assert_eq!(research.open_as_receiver(note.commitment(), &vk).map(|(_, n)| n), Some(note));
        assert_eq!(research.open_with_tx_key(note.commitment(), &key), Some(note));
    }
}
