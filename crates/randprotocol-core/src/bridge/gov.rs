//! The Rand-only bridge governance messages (bridge hardening spec §9; the bridge repo's
//! `spec/PQ-COSIGNATURE.md` §8 and `daemons/src/pq_gov.rs`, whose vectors pin them): **fixed
//! big-endian layouts, never bincode**, so an auditor or a hardware signer can rebuild each one by
//! hand. None of them ever reaches a source-chain endpoint.
//!
//! ```text
//! M_pause   = b"rand-bridge-pause-1"      ‖ chain_id u64 ‖ nonce u64    (the one genesis pause key)
//! M_unpause = b"rand-bridge-pq-unpause-1" ‖ chain_id u64 ‖ nonce u64    (a PQ guardian quorum)
//! M_list     = b"rand-bridge-pq-list-1"     ‖ chain_id u64 ‖ nonce u64 ‖ token_index u32 ‖ chain u16
//!              ‖ token [32] ‖ decimals u8
//! M_register = b"rand-bridge-pq-register-1" ‖ chain_id u64 ‖ nonce u64 ‖ u8 len ‖ name ‖ u8 len
//!              ‖ symbol ‖ salt [32] ‖ chain u16 ‖ token [32] ‖ decimals u8
//! M_rotate_pq    = b"rand-bridge-pq-rotate-pq-1"    ‖ chain_id u64 ‖ nonce u64 ‖ u32 count ‖ key [1312] …
//! M_rotate_pause = b"rand-bridge-pq-rotate-pause-1" ‖ chain_id u64 ‖ nonce u64 ‖ key [1312]
//! ```
//!
//! A new PQ set holding any key that is not 1 312 bytes (a scheme-tagged key, issue #213) is
//! signed as `b"rand-bridge-pq-rotate-pq-3" ‖ chain_id u64 ‖ nonce u64 ‖ u32 count ‖ (u32 len ‖
//! key)*` (genesis-bound: `…-4`), so keys of different lengths cannot be split two ways.
//!
//! `M_rotate_pq` and `M_rotate_pause` (audit v4, bridge rules v2 — `docs/bridge.md` §21) carry the
//! bridge's `rotation_nonce` and are signed by a PQ guardian quorum of the *current* set; the keys
//! are Dilithium2 public keys, exactly 1 312 raw bytes each, in index order (the count is the
//! number of keys, not a byte length — admission holds every key to that length before the
//! message is built).
//!
//! `M_list` and `M_register` (B4) carry the bridge's `list_nonce` and are signed by a PQ guardian
//! quorum; `decimals` is always the **backing's source** decimals (the bridged token itself is
//! eight on Rand and is not in either message).
//!
//! `M_pause` and `M_unpause` carry the bridge's `pause_nonce` ([`crate::bridge::BridgeState::pause_nonce`]). The pause
//! key signs `M_pause` directly (Dilithium2 over the raw bytes, like a co-signature); the unpause
//! quorum is judged by the co-signature's own five rules
//! ([`crate::bridge::pq::check_pq_structure`], [`crate::bridge::pq::verify_pq_message`]). The two
//! domains differ, so a pause signature is never an unpause signature, whoever holds the key.

/// `M_pause`'s domain tag: 19 ASCII bytes, no terminator.
pub const PAUSE_DOMAIN: &[u8] = b"rand-bridge-pause-1";
/// `M_unpause`'s domain tag: 24 ASCII bytes, no terminator.
pub const UNPAUSE_DOMAIN: &[u8] = b"rand-bridge-pq-unpause-1";
/// `M_list`'s domain tag: 21 ASCII bytes, no terminator.
pub const LIST_DOMAIN: &[u8] = b"rand-bridge-pq-list-1";
/// `M_register`'s domain tag: 25 ASCII bytes, no terminator.
pub const REGISTER_DOMAIN: &[u8] = b"rand-bridge-pq-register-1";
/// `M_rotate_pq`'s domain tag: 26 ASCII bytes, no terminator.
pub const ROTATE_PQ_DOMAIN: &[u8] = b"rand-bridge-pq-rotate-pq-1";
/// `M_rotate_pause`'s domain tag: 29 ASCII bytes, no terminator.
pub const ROTATE_PAUSE_DOMAIN: &[u8] = b"rand-bridge-pq-rotate-pause-1";
/// `M_rotate_pq`'s tag when the new set holds a key that is not 1 312 bytes (issue #213): each key
/// then rides behind a `u32` length. 26 bytes, the last differing from `…-1` and `…-2`.
pub const ROTATE_PQ_DOMAIN_KEYED: &[u8] = b"rand-bridge-pq-rotate-pq-3";
/// [`ROTATE_PQ_DOMAIN_KEYED`]'s genesis-bound form.
pub const ROTATE_PQ_DOMAIN_KEYED_V2: &[u8] = b"rand-bridge-pq-rotate-pq-4";

/// `domain ‖ chain_id (u64 BE) ‖ nonce (u64 BE)` — the head every governance message starts with.
fn head(domain: &[u8], chain_id: u64, nonce: u64) -> Vec<u8> {
    let mut m = Vec::with_capacity(domain.len() + 16);
    m.extend_from_slice(domain);
    m.extend_from_slice(&chain_id.to_be_bytes());
    m.extend_from_slice(&nonce.to_be_bytes());
    m
}

/// `M_pause`: what the genesis `bridge.pause_key` signs to pause minting at `pause_nonce`. It can
/// only pause — there is no message this key signs that unpauses.
pub fn pause_message(chain_id: u64, pause_nonce: u64) -> Vec<u8> {
    head(PAUSE_DOMAIN, chain_id, pause_nonce)
}

/// `M_unpause`: what a PQ guardian quorum signs to lift a pause at `pause_nonce`.
pub fn unpause_message(chain_id: u64, pause_nonce: u64) -> Vec<u8> {
    head(UNPAUSE_DOMAIN, chain_id, pause_nonce)
}

/// `chain u16 ‖ token [32] ‖ decimals u8` — one backing, as both listing messages end.
fn backing_tail(m: &mut Vec<u8>, chain: u16, token: &[u8; 32], decimals: u8) {
    m.extend_from_slice(&chain.to_be_bytes());
    m.extend_from_slice(token);
    m.push(decimals);
}

/// `M_list`: what a PQ guardian quorum signs to add the backing `(chain, token)` — a coin of
/// `decimals` source decimals — to the bridged token at `token_index`, at `list_nonce`.
pub fn list_message(chain_id: u64, list_nonce: u64, token_index: u32, chain: u16, token: &[u8; 32], decimals: u8) -> Vec<u8> {
    let mut m = head(LIST_DOMAIN, chain_id, list_nonce);
    m.extend_from_slice(&token_index.to_be_bytes());
    backing_tail(&mut m, chain, token, decimals);
    m
}

/// `M_register`: what a PQ guardian quorum signs to register a new bridged token `name`/`symbol`
/// (its asset id salted by `salt`) with its first backing `(chain, token)` of `decimals` source
/// decimals, at `list_nonce`. `name` and `symbol` each ride behind a one-byte length, so `None`
/// for either empty or over 255 bytes — neither can be a registrable token anyway
/// (`tokens::check_metadata` holds them to 32 and 12).
#[allow(clippy::too_many_arguments)]
pub fn register_message(
    chain_id: u64,
    list_nonce: u64,
    name: &str,
    symbol: &str,
    salt: &[u8; 32],
    chain: u16,
    token: &[u8; 32],
    decimals: u8,
) -> Option<Vec<u8>> {
    let len = |s: &str| u8::try_from(s.len()).ok().filter(|n| *n > 0);
    let (name_len, symbol_len) = (len(name)?, len(symbol)?);
    let mut m = head(REGISTER_DOMAIN, chain_id, list_nonce);
    m.push(name_len);
    m.extend_from_slice(name.as_bytes());
    m.push(symbol_len);
    m.extend_from_slice(symbol.as_bytes());
    m.extend_from_slice(salt);
    backing_tail(&mut m, chain, token, decimals);
    Some(m)
}

/// `M_rotate_pq`: what a PQ guardian quorum of the current set signs to replace the whole PQ set
/// with `new_pq_guardians` at `rotation_nonce` (bridge rules v2). A `u32` count of keys, then each
/// key's raw bytes in index order — `PublicKey::as_bytes`, 1 312 bytes each for a legacy
/// Dilithium2 set.
///
/// Issue #213: a set holding any key that is not 1 312 bytes (a scheme-tagged key) is written
/// under [`ROTATE_PQ_DOMAIN_KEYED`] (`…-3`) with each key as `u32 BE length ‖ bytes`
/// ([`crate::crypto::KeyLayout`]): back to back, keys of different lengths could be split two
/// ways. The tag differs from `…-1` and `…-2` in its last byte, so such a message is never a
/// legacy one. A legacy set's message is byte for byte what it was.
pub fn rotate_pq_message(chain_id: u64, rotation_nonce: u64, new_pq_guardians: &[crate::crypto::PublicKey]) -> Vec<u8> {
    let layout = crate::crypto::KeyLayout::of(new_pq_guardians);
    let mut m = head(layout.domain(ROTATE_PQ_DOMAIN, ROTATE_PQ_DOMAIN_KEYED), chain_id, rotation_nonce);
    m.extend_from_slice(&(new_pq_guardians.len() as u32).to_be_bytes());
    for k in new_pq_guardians {
        layout.put(&mut m, k);
    }
    m
}

/// `M_rotate_pause`: what a PQ guardian quorum signs to replace the pause key with
/// `new_pause_key` at `rotation_nonce` (bridge rules v2). The key's raw bytes, 1 312 for a legacy
/// key. Unlike `M_rotate_pq` this needs no length (issue #213): the key is the one variable field
/// and the last, so the message's length fixes it, for a tagged key as for a legacy one.
pub fn rotate_pause_message(chain_id: u64, rotation_nonce: u64, new_pause_key: &crate::crypto::PublicKey) -> Vec<u8> {
    let mut m = head(ROTATE_PAUSE_DOMAIN, chain_id, rotation_nonce);
    m.extend_from_slice(new_pause_key.as_bytes());
    m
}

// ── BIND-1 (audit v6, issue #79): the genesis-bound forms ────────────────────────────────────
//
// On a chain whose genesis sets `binding_domain: 1` every governance message carries the genesis
// hash, so a pause, an unpause, a listing or a rotation signed for one chain is a signature on no
// other chain that shares its chain id — a re-cut keeps its guardians and its pause key, and
// before this a quorum's signature for the old chain's nonce `n` was one for the new chain's.
//
// ```text
// M'_x = b"<M_x's domain with its version bumped: …-2>" ‖ genesis [32] ‖ chain_id u64 ‖ nonce u64 ‖ <M_x's tail>
// ```
//
// Still fixed big-endian layouts a hardware signer can rebuild by hand: the v1 message with the
// tag's last digit `2` and the 32-byte genesis hash between the tag and the chain id. Each `_in`
// function is its v1 twin under [`BindingDomain::ChainId`], byte for byte. The mint co-signature
// (`pq::pq_cosign_message`) is NOT among them: the guardian daemons sign it (another repository).
// v0.8.11's second hardening fork closes that half: from its height a co-signature is over
// `pq::pq_cosign_message_bound` (`rand-bridge-pq-cosign-3`, the genesis hash after the tag).

use crate::types::BindingDomain;

/// `M_pause`'s genesis-bound domain tag.
pub const PAUSE_DOMAIN_V2: &[u8] = b"rand-bridge-pause-2";
/// `M_unpause`'s genesis-bound domain tag.
pub const UNPAUSE_DOMAIN_V2: &[u8] = b"rand-bridge-pq-unpause-2";
/// `M_list`'s genesis-bound domain tag.
pub const LIST_DOMAIN_V2: &[u8] = b"rand-bridge-pq-list-2";
/// `M_register`'s genesis-bound domain tag.
pub const REGISTER_DOMAIN_V2: &[u8] = b"rand-bridge-pq-register-2";
/// `M_rotate_pq`'s genesis-bound domain tag.
pub const ROTATE_PQ_DOMAIN_V2: &[u8] = b"rand-bridge-pq-rotate-pq-2";
/// `M_rotate_pause`'s genesis-bound domain tag.
pub const ROTATE_PAUSE_DOMAIN_V2: &[u8] = b"rand-bridge-pq-rotate-pause-2";

/// `v1` as it stands under [`BindingDomain::ChainId`]; under `Genesis`, `v1` with its tag
/// (`tag`, a prefix of it) replaced by `tag_v2 ‖ genesis`.
fn rebind(domain: &BindingDomain, tag: &[u8], tag_v2: &[u8], v1: Vec<u8>) -> Vec<u8> {
    match domain {
        BindingDomain::ChainId => v1,
        BindingDomain::Genesis(genesis) => {
            let mut m = Vec::with_capacity(tag_v2.len() + 32 + v1.len() - tag.len());
            m.extend_from_slice(tag_v2);
            m.extend_from_slice(genesis.as_bytes());
            m.extend_from_slice(&v1[tag.len()..]);
            m
        }
    }
}

/// [`pause_message`] on a chain of `domain`.
pub fn pause_message_in(domain: &BindingDomain, chain_id: u64, pause_nonce: u64) -> Vec<u8> {
    rebind(domain, PAUSE_DOMAIN, PAUSE_DOMAIN_V2, pause_message(chain_id, pause_nonce))
}

/// [`unpause_message`] on a chain of `domain`.
pub fn unpause_message_in(domain: &BindingDomain, chain_id: u64, pause_nonce: u64) -> Vec<u8> {
    rebind(domain, UNPAUSE_DOMAIN, UNPAUSE_DOMAIN_V2, unpause_message(chain_id, pause_nonce))
}

/// [`list_message`] on a chain of `domain`.
pub fn list_message_in(
    domain: &BindingDomain,
    chain_id: u64,
    list_nonce: u64,
    token_index: u32,
    chain: u16,
    token: &[u8; 32],
    decimals: u8,
) -> Vec<u8> {
    rebind(domain, LIST_DOMAIN, LIST_DOMAIN_V2, list_message(chain_id, list_nonce, token_index, chain, token, decimals))
}

/// [`register_message`] on a chain of `domain`.
#[allow(clippy::too_many_arguments)]
pub fn register_message_in(
    domain: &BindingDomain,
    chain_id: u64,
    list_nonce: u64,
    name: &str,
    symbol: &str,
    salt: &[u8; 32],
    chain: u16,
    token: &[u8; 32],
    decimals: u8,
) -> Option<Vec<u8>> {
    let v1 = register_message(chain_id, list_nonce, name, symbol, salt, chain, token, decimals)?;
    Some(rebind(domain, REGISTER_DOMAIN, REGISTER_DOMAIN_V2, v1))
}

/// [`rotate_pq_message`] on a chain of `domain`.
pub fn rotate_pq_message_in(
    domain: &BindingDomain,
    chain_id: u64,
    rotation_nonce: u64,
    new_pq_guardians: &[crate::crypto::PublicKey],
) -> Vec<u8> {
    let (tag, tag_v2) = match crate::crypto::KeyLayout::of(new_pq_guardians) {
        crate::crypto::KeyLayout::Legacy => (ROTATE_PQ_DOMAIN, ROTATE_PQ_DOMAIN_V2),
        crate::crypto::KeyLayout::LengthPrefixed => (ROTATE_PQ_DOMAIN_KEYED, ROTATE_PQ_DOMAIN_KEYED_V2),
    };
    rebind(domain, tag, tag_v2, rotate_pq_message(chain_id, rotation_nonce, new_pq_guardians))
}

/// [`rotate_pause_message`] on a chain of `domain`.
pub fn rotate_pause_message_in(
    domain: &BindingDomain,
    chain_id: u64,
    rotation_nonce: u64,
    new_pause_key: &crate::crypto::PublicKey,
) -> Vec<u8> {
    rebind(domain, ROTATE_PAUSE_DOMAIN, ROTATE_PAUSE_DOMAIN_V2, rotate_pause_message(chain_id, rotation_nonce, new_pause_key))
}

// ── BRG-14 (audit v6, issue #89): the cancel message, and the possession proof ────────────────
//
// ```text
// M_cancel = b"rand-bridge-cancel-rotation-1" ‖ chain_id u64 ‖ nonce u64 ‖ kind u8
// ```
//
// signed by the **current pause key** — the one key held apart from the PQ quorum — to drop the
// pending rotation of `kind` (0 = the PQ set, 1 = the pause key) at the bridge's `rotation_nonce`,
// which the cancel spends. Genesis-bound (`…-2`, the genesis hash between the tag and the chain
// id) like every message above under `binding_domain: 1`.
//
// A proof of possession is not a new message: under `bridge.rotation.needs_possession` each NEW
// key signs the very rotation message the quorum signs — `M_rotate_pq`/`M_rotate_pause` (or their
// genesis-bound forms) — so one file signed by the current quorum and each new holder is the
// whole rotation, and a key nobody holds cannot be rotated in.

/// `M_cancel`'s domain tag: 29 ASCII bytes, no terminator.
pub const CANCEL_ROTATION_DOMAIN: &[u8] = b"rand-bridge-cancel-rotation-1";
/// `M_cancel`'s genesis-bound domain tag.
pub const CANCEL_ROTATION_DOMAIN_V2: &[u8] = b"rand-bridge-cancel-rotation-2";

/// `M_cancel`: what the current pause key signs to drop the pending rotation of `kind` at
/// `rotation_nonce`.
pub fn cancel_rotation_message(chain_id: u64, rotation_nonce: u64, kind: crate::bridge::RotationKind) -> Vec<u8> {
    let mut m = head(CANCEL_ROTATION_DOMAIN, chain_id, rotation_nonce);
    m.push(kind as u8);
    m
}

/// [`cancel_rotation_message`] on a chain of `domain`.
pub fn cancel_rotation_message_in(
    domain: &BindingDomain,
    chain_id: u64,
    rotation_nonce: u64,
    kind: crate::bridge::RotationKind,
) -> Vec<u8> {
    rebind(domain, CANCEL_ROTATION_DOMAIN, CANCEL_ROTATION_DOMAIN_V2, cancel_rotation_message(chain_id, rotation_nonce, kind))
}

// ── v0.8.11's second hardening fork (monorepo #100 item 6): the quorum's cancel ─────────────
//
// ```text
// M_cancel_q  = b"rand-bridge-pq-cancel-rotation-1" ‖ chain_id u64 ‖ nonce u64 ‖ kind u8
// M'_cancel_q = b"rand-bridge-pq-cancel-rotation-2" ‖ genesis [32] ‖ chain_id u64 ‖ nonce u64 ‖ kind u8
// ```
//
// signed by a **PQ guardian quorum** of the current set (the quorum that authorises a rotation,
// judged by the co-signature's rules) to drop the pending rotation of `kind` at the bridge's
// `rotation_nonce`. Fixed-width: every field after the tag has one length, so no length prefix is
// needed (`KeyLayout`'s rule is about variable-length keys). A distinct tag from `M_cancel`: a
// pause-key cancel signature is never a quorum cancel signature, whoever holds the key.

/// `M_cancel_q`'s domain tag: 32 ASCII bytes, no terminator.
pub const CANCEL_ROTATION_QUORUM_DOMAIN: &[u8] = b"rand-bridge-pq-cancel-rotation-1";
/// `M_cancel_q`'s genesis-bound domain tag.
pub const CANCEL_ROTATION_QUORUM_DOMAIN_V2: &[u8] = b"rand-bridge-pq-cancel-rotation-2";

/// `M_cancel_q`: what a PQ guardian quorum signs to drop the pending rotation of `kind` at
/// `rotation_nonce` (`Action::CancelRotationQuorum`).
pub fn cancel_rotation_quorum_message(chain_id: u64, rotation_nonce: u64, kind: crate::bridge::RotationKind) -> Vec<u8> {
    let mut m = head(CANCEL_ROTATION_QUORUM_DOMAIN, chain_id, rotation_nonce);
    m.push(kind as u8);
    m
}

/// [`cancel_rotation_quorum_message`] on a chain of `domain`.
pub fn cancel_rotation_quorum_message_in(
    domain: &BindingDomain,
    chain_id: u64,
    rotation_nonce: u64,
    kind: crate::bridge::RotationKind,
) -> Vec<u8> {
    rebind(
        domain,
        CANCEL_ROTATION_QUORUM_DOMAIN,
        CANCEL_ROTATION_QUORUM_DOMAIN_V2,
        cancel_rotation_quorum_message(chain_id, rotation_nonce, kind),
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::bridge::pq::tests::{hex32, vector_keys, vector_sigs, vectors, verdict};
    use crate::bridge::pq::{check_pq_quorum_message, PqSignature};
    use crate::bridge::BridgeError;
    use crate::crypto::{Keypair, PublicKey, Signature};

    /// The vectors' `governance` section.
    pub(crate) fn governance() -> serde_json::Value {
        vectors()["governance"].clone()
    }

    fn bytes(v: &serde_json::Value) -> Vec<u8> {
        hex::decode(v.as_str().expect("hex")).expect("hex")
    }

    /// Re-signing with the vectors' own seeds reproduces every co-signature byte for byte
    /// (Dilithium2 signing is deterministic), so the node's `Keypair` is the bridge daemons' key.
    fn reproduces(sigs: &[PqSignature], message: &[u8]) {
        let file = vectors();
        let seeds: Vec<[u8; 32]> = file["pq_guardians"].as_array().unwrap().iter().map(|g| hex32(&g["seed"])).collect();
        for s in sigs {
            let key = Keypair::from_seed(seeds[s.index as usize]).unwrap();
            assert_eq!(key.sign(message).as_bytes(), &s.signature[..], "index {}", s.index);
        }
    }

    #[test]
    fn the_pause_messages_are_the_domain_the_chain_id_and_the_nonce() {
        let p = pause_message(0x0102_0304_0506_0708, 9);
        assert_eq!(&p[..19], b"rand-bridge-pause-1");
        assert_eq!(&p[19..27], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&p[27..], &9u64.to_be_bytes());
        let u = unpause_message(0x0102_0304_0506_0708, 9);
        assert_eq!(&u[..24], b"rand-bridge-pq-unpause-1");
        assert_eq!(&u[24..32], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&u[32..], &9u64.to_be_bytes());
        assert_eq!((p.len(), u.len()), (35, 40));
    }

    /// The `pause` vector: its message is exactly [`pause_message`] at the vector's nonce, the
    /// pause key derives from its seed, and the signature verifies — and reproduces byte for byte.
    #[test]
    fn the_pause_vector_reproduces_and_verifies() {
        let file = vectors();
        let chain_id = file["rand_chain_id"].as_u64().unwrap();
        let g = governance();
        let v = &g["pause"];
        let nonce = v["pause_nonce"].as_u64().unwrap();
        let message = pause_message(chain_id, nonce);
        assert_eq!(message, bytes(&v["message"]), "M_pause byte for byte");
        let key = Keypair::from_seed(hex32(&v["pause_key_seed"])).unwrap();
        assert_eq!(key.public_key().to_hex(), v["pause_key"].as_str().unwrap(), "the pause key derives from its seed");
        let sig = Signature::from_bytes(&bytes(&v["signature"])).unwrap();
        assert!(key.public_key().verify(&message, &sig));
        assert_eq!(key.sign(&message), sig, "deterministic signing reproduces the vector");
        // The pause key's signature is over the pause domain only: it verifies for no other nonce,
        // no other chain, and never as an unpause.
        assert!(!key.public_key().verify(&pause_message(chain_id, nonce + 1), &sig));
        assert!(!key.public_key().verify(&pause_message(chain_id + 1, nonce), &sig));
        assert!(!key.public_key().verify(&unpause_message(chain_id, nonce), &sig));
    }

    /// The `unpause` vector: [`unpause_message`] byte for byte, its quorum `ok` under the five rules
    /// (the co-signature's own check, over this message), and every signature reproduced. A quorum
    /// for this message authorises no other nonce and no other chain.
    #[test]
    fn the_unpause_vector_reproduces_and_its_quorum_verifies() {
        let file = vectors();
        let chain_id = file["rand_chain_id"].as_u64().unwrap();
        let keys = vector_keys(&file);
        let g = governance();
        let v = &g["unpause"];
        let nonce = v["pause_nonce"].as_u64().unwrap();
        let message = unpause_message(chain_id, nonce);
        assert_eq!(message, bytes(&v["message"]), "M_unpause byte for byte");
        let sigs = vector_sigs(&v["pq_signatures"]);
        assert_eq!(sigs.len(), 5, "exactly a quorum, lowest indices");
        assert_eq!(verdict(&check_pq_quorum_message(&sigs, &keys, &message)), "ok");
        reproduces(&sigs, &message);
        for other in [unpause_message(chain_id, nonce + 1), unpause_message(chain_id + 1, nonce), pause_message(chain_id, nonce)] {
            assert_eq!(verdict(&check_pq_quorum_message(&sigs, &keys, &other)), "PqBadSignature");
        }
        // The pause key is not a PQ guardian: its signature filed under any index is refused.
        let pause_key = Keypair::from_seed(hex32(&g["pause"]["pause_key_seed"])).unwrap();
        let mut forged = sigs.clone();
        forged[0].signature = pause_key.sign(&message).as_bytes().to_vec();
        assert_eq!(check_pq_quorum_message(&forged, &keys, &message), Err(BridgeError::PqBadSignature { index: 0 }));
        assert!(!keys.iter().any(|k: &PublicKey| k == pause_key.public_key()));
    }

    #[test]
    fn the_listing_messages_are_laid_out_byte_for_byte() {
        let l = list_message(0x0102_0304_0506_0708, 9, 0x0a0b_0c0d, 0x0e0f, &[0x11; 32], 6);
        assert_eq!(&l[..21], b"rand-bridge-pq-list-1");
        assert_eq!(&l[21..29], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&l[29..37], &9u64.to_be_bytes());
        assert_eq!(&l[37..41], &[0x0a, 0x0b, 0x0c, 0x0d]);
        assert_eq!(&l[41..43], &[0x0e, 0x0f]);
        assert_eq!(&l[43..75], &[0x11; 32]);
        assert_eq!((l[75], l.len()), (6, 76));
        let r = register_message(7, 1, "Shielded USD", "zUSD", &[0x5a; 32], 2, &[0x22; 32], 18).unwrap();
        assert_eq!(&r[..25], b"rand-bridge-pq-register-1");
        assert_eq!(&r[25..33], &7u64.to_be_bytes());
        assert_eq!(&r[33..41], &1u64.to_be_bytes());
        assert_eq!(r[41], 12);
        assert_eq!(&r[42..54], b"Shielded USD");
        assert_eq!(r[54], 4);
        assert_eq!(&r[55..59], b"zUSD");
        assert_eq!(&r[59..91], &[0x5a; 32]);
        assert_eq!(&r[91..93], &2u16.to_be_bytes());
        assert_eq!(&r[93..125], &[0x22; 32]);
        assert_eq!((r[125], r.len()), (18, 126));
        // A one-byte length cannot carry an empty or a 256-byte field.
        assert_eq!(register_message(7, 1, "", "zUSD", &[0; 32], 2, &[0; 32], 6), None);
        assert_eq!(register_message(7, 1, "x", &"y".repeat(256), &[0; 32], 2, &[0; 32], 6), None);
        assert!(register_message(7, 1, &"n".repeat(255), "y", &[0; 32], 2, &[0; 32], 6).is_some());
    }

    /// The `register` and `list` vectors: each message byte for byte from the vector's own fields,
    /// each quorum `ok` under the five rules and reproduced signature by signature — and a quorum
    /// for one message authorises no other: not the other kind, not another nonce, not another
    /// field of the same kind.
    #[test]
    fn the_listing_vectors_reproduce_and_their_quorums_verify() {
        let file = vectors();
        let chain_id = file["rand_chain_id"].as_u64().unwrap();
        let keys = vector_keys(&file);
        let g = governance();

        let v = &g["register"];
        let (nonce, chain, decimals) =
            (v["list_nonce"].as_u64().unwrap(), v["chain"].as_u64().unwrap() as u16, v["decimals"].as_u64().unwrap() as u8);
        let (name, symbol) = (v["name"].as_str().unwrap(), v["symbol"].as_str().unwrap());
        let (salt, token) = (hex32(&v["salt"]), hex32(&v["token"]));
        let register = register_message(chain_id, nonce, name, symbol, &salt, chain, &token, decimals).unwrap();
        assert_eq!(register, bytes(&v["message"]), "M_register byte for byte");
        let register_sigs = vector_sigs(&v["pq_signatures"]);
        assert_eq!(register_sigs.len(), 5);
        assert_eq!(verdict(&check_pq_quorum_message(&register_sigs, &keys, &register)), "ok");
        reproduces(&register_sigs, &register);

        let v = &g["list"];
        let (nonce_l, index, chain_l, decimals_l) = (
            v["list_nonce"].as_u64().unwrap(),
            v["token_index"].as_u64().unwrap() as u32,
            v["chain"].as_u64().unwrap() as u16,
            v["decimals"].as_u64().unwrap() as u8,
        );
        let token_l = hex32(&v["token"]);
        let list = list_message(chain_id, nonce_l, index, chain_l, &token_l, decimals_l);
        assert_eq!(list, bytes(&v["message"]), "M_list byte for byte");
        let list_sigs = vector_sigs(&v["pq_signatures"]);
        assert_eq!(list_sigs.len(), 5);
        assert_eq!(verdict(&check_pq_quorum_message(&list_sigs, &keys, &list)), "ok");
        reproduces(&list_sigs, &list);

        // One message's quorum is no other message's.
        let bad = |sigs: &[PqSignature], m: Vec<u8>| verdict(&check_pq_quorum_message(sigs, &keys, &m));
        assert_eq!(bad(&register_sigs, list.clone()), "PqBadSignature");
        assert_eq!(bad(&list_sigs, register.clone()), "PqBadSignature");
        assert_eq!(bad(&list_sigs, list_message(chain_id, nonce_l + 1, index, chain_l, &token_l, decimals_l)), "PqBadSignature");
        assert_eq!(bad(&list_sigs, list_message(chain_id + 1, nonce_l, index, chain_l, &token_l, decimals_l)), "PqBadSignature");
        assert_eq!(bad(&list_sigs, list_message(chain_id, nonce_l, index + 1, chain_l, &token_l, decimals_l)), "PqBadSignature");
        assert_eq!(bad(&list_sigs, list_message(chain_id, nonce_l, index, chain_l, &token_l, decimals_l + 1)), "PqBadSignature");
        assert_eq!(
            bad(&register_sigs, register_message(chain_id, nonce, name, "zUSDC", &salt, chain, &token, decimals).unwrap()),
            "PqBadSignature"
        );
        assert_eq!(
            bad(&register_sigs, register_message(chain_id, nonce, name, symbol, &[0; 32], chain, &token, decimals).unwrap()),
            "PqBadSignature"
        );
        assert_eq!(bad(&register_sigs, unpause_message(chain_id, nonce)), "PqBadSignature");
    }

    /// Audit v4 (bridge rules v2): the two rotation messages, byte for byte. `M_rotate_pq` is the
    /// domain, the chain id, the bridge's `rotation_nonce`, a `u32` count and every new PQ key's
    /// 1 312 raw bytes in index order; `M_rotate_pause` is the domain, the chain id, the nonce and
    /// the new pause key's 1 312 bytes. What `rand-bridge-gov pq-rotate-pq`/`pq-rotate-pause` must
    /// reproduce (`docs/bridge.md` §21).
    #[test]
    fn the_rotation_messages_are_fixed_bytes_over_the_nonce_and_the_raw_keys() {
        let keys: Vec<PublicKey> = (0..2u8).map(|i| Keypair::from_seed([0x40 + i; 32]).unwrap().public_key().clone()).collect();
        let m = rotate_pq_message(0x0102_0304_0506_0708, 5, &keys);
        assert_eq!(&m[..26], b"rand-bridge-pq-rotate-pq-1");
        assert_eq!(&m[26..34], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&m[34..42], &5u64.to_be_bytes());
        assert_eq!(&m[42..46], &2u32.to_be_bytes());
        assert_eq!(&m[46..46 + 1312], keys[0].as_bytes());
        assert_eq!(&m[46 + 1312..46 + 2 * 1312], keys[1].as_bytes());
        assert_eq!(m.len(), 46 + 2 * 1312);
        assert_eq!(ROTATE_PQ_DOMAIN.len(), 26);
        // An empty set is still a well-formed message (validate refuses it on the length rule).
        assert_eq!(rotate_pq_message(7, 0, &[]).len(), 46);

        let p = rotate_pause_message(0x0102_0304_0506_0708, 5, &keys[1]);
        assert_eq!(&p[..29], b"rand-bridge-pq-rotate-pause-1");
        assert_eq!(&p[29..37], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&p[37..45], &5u64.to_be_bytes());
        assert_eq!(&p[45..], keys[1].as_bytes());
        assert_eq!(p.len(), 45 + 1312);
        assert_eq!(ROTATE_PAUSE_DOMAIN.len(), 29);
        // Neither is the other, nor a message of another kind at the same nonce.
        assert_ne!(rotate_pq_message(7, 1, &keys[1..]), rotate_pause_message(7, 1, &keys[1]));
        assert_ne!(&rotate_pq_message(7, 1, &keys)[..24], &unpause_message(7, 1)[..24]);
    }

    /// Issue #213: a new PQ set holding a key that is not 1 312 bytes is `…-3` (`…-4` bound to
    /// the genesis) with every key behind a `u32` length, so the two sets of
    /// `split_collision_pair` — the same count and the same bytes back to back — are two messages
    /// (back to back they were one). A legacy set is `…-1` / `…-2` byte for byte as before, and a
    /// tagged pause key needs no length: it is the message's last field.
    #[test]
    fn a_tagged_pq_set_is_length_prefixed_under_its_own_tag() {
        let (a, b) = crate::crypto::split_collision_pair();
        let (ma, mb) = (rotate_pq_message(22, 5, &a), rotate_pq_message(22, 5, &b));
        assert_ne!(ma, mb);
        let old = |l: &[PublicKey]| {
            let mut m = head(ROTATE_PQ_DOMAIN, 22, 5);
            m.extend_from_slice(&(l.len() as u32).to_be_bytes());
            l.iter().for_each(|k| m.extend_from_slice(k.as_bytes()));
            m
        };
        assert_eq!(old(&a), old(&b), "the ambiguity this fixes");
        assert_eq!(&ma[..26], b"rand-bridge-pq-rotate-pq-3");
        assert_eq!(&ma[26..42], &old(&a)[26..42], "chain id and nonce as before");
        assert_eq!(&ma[42..46], &2u32.to_be_bytes());
        assert_eq!(&ma[46..50], &(a[0].as_bytes().len() as u32).to_be_bytes());
        assert_eq!(&ma[50..50 + a[0].as_bytes().len()], a[0].as_bytes());
        assert_eq!(ma.len(), 46 + 8 + 1312 + 1313);
        assert_eq!((ROTATE_PQ_DOMAIN_KEYED.len(), ROTATE_PQ_DOMAIN_KEYED_V2.len()), (26, 26));
        let g = BindingDomain::Genesis(crate::crypto::Hash([0xb; 32]));
        let bound = rotate_pq_message_in(&g, 22, 5, &a);
        assert_eq!(&bound[..26], b"rand-bridge-pq-rotate-pq-4");
        assert_eq!(&bound[26..58], &[0xb; 32]);
        assert_eq!(&bound[58..], &ma[26..]);
        assert_eq!(rotate_pq_message_in(&BindingDomain::ChainId, 22, 5, &a), ma);
        assert_ne!(rotate_pq_message_in(&g, 22, 5, &b), bound);
        // Legacy: unchanged in both bindings.
        let legacy: Vec<PublicKey> = (0..2u8).map(|i| Keypair::from_seed([0x40 + i; 32]).unwrap().public_key().clone()).collect();
        assert_eq!(rotate_pq_message(22, 5, &legacy), old(&legacy));
        assert_eq!(&rotate_pq_message_in(&g, 22, 5, &legacy)[..26], b"rand-bridge-pq-rotate-pq-2");
        // The pause key: the bytes after the head are the key, whatever its length.
        let t = Keypair::from_seed_with(crate::crypto::SigScheme::MlDsa65, [3; 32]).unwrap().public_key().clone();
        let p = rotate_pause_message(22, 5, &t);
        assert_eq!((&p[..29], &p[45..]), (ROTATE_PAUSE_DOMAIN, t.as_bytes()));
    }

    /// Every vector of the `governance` section, counted: the four kinds the bridge repo ships
    /// (register, list, unpause, pause), so a kind silently dropped from the file fails here.
    #[test]
    fn the_governance_section_has_exactly_the_four_kinds() {
        let g = governance();
        let mut kinds: Vec<&str> = g.as_object().unwrap().keys().map(String::as_str).collect();
        kinds.sort();
        assert_eq!(kinds, ["list", "pause", "register", "unpause"]);
    }

    /// BIND-1: every governance message, genesis-bound. Under `ChainId` each `_in` function is its
    /// v1 twin byte for byte (what the bridge repo's vectors pin); under `Genesis` it is the `-2`
    /// tag, the 32-byte genesis hash, then the v1 message's own bytes after its tag — so a quorum's
    /// or the pause key's signature for one genesis is none for another with the same chain id.
    #[test]
    fn the_genesis_bound_governance_messages_are_the_v1_layout_behind_the_genesis_hash() {
        use crate::crypto::Hash;
        let keys: Vec<PublicKey> = (0..2u8).map(|i| Keypair::from_seed([0x40 + i; 32]).unwrap().public_key().clone()).collect();
        let v0 = BindingDomain::ChainId;
        let (ga, gb) = (BindingDomain::Genesis(Hash([0xa; 32])), BindingDomain::Genesis(Hash([0xb; 32])));
        let all = |d: &BindingDomain| -> Vec<Vec<u8>> {
            vec![
                pause_message_in(d, 7, 9),
                unpause_message_in(d, 7, 9),
                list_message_in(d, 7, 9, 3, 2, &[0x11; 32], 6),
                register_message_in(d, 7, 9, "Shielded USD", "zUSD", &[0x5a; 32], 2, &[0x22; 32], 18).unwrap(),
                rotate_pq_message_in(d, 7, 9, &keys),
                rotate_pause_message_in(d, 7, 9, &keys[1]),
            ]
        };
        let v1 = vec![
            pause_message(7, 9),
            unpause_message(7, 9),
            list_message(7, 9, 3, 2, &[0x11; 32], 6),
            register_message(7, 9, "Shielded USD", "zUSD", &[0x5a; 32], 2, &[0x22; 32], 18).unwrap(),
            rotate_pq_message(7, 9, &keys),
            rotate_pause_message(7, 9, &keys[1]),
        ];
        assert_eq!(all(&v0), v1, "the chain-id domain is today's messages");
        let tags: [(&[u8], &[u8]); 6] = [
            (PAUSE_DOMAIN, PAUSE_DOMAIN_V2),
            (UNPAUSE_DOMAIN, UNPAUSE_DOMAIN_V2),
            (LIST_DOMAIN, LIST_DOMAIN_V2),
            (REGISTER_DOMAIN, REGISTER_DOMAIN_V2),
            (ROTATE_PQ_DOMAIN, ROTATE_PQ_DOMAIN_V2),
            (ROTATE_PAUSE_DOMAIN, ROTATE_PAUSE_DOMAIN_V2),
        ];
        let (on_a, on_b) = (all(&ga), all(&gb));
        for (i, (tag, tag_v2)) in tags.iter().enumerate() {
            assert_eq!(tag_v2.len(), tag.len(), "kind {i}: the tag keeps its length, only its version digit moves");
            assert_eq!(&tag_v2[..tag.len() - 1], &tag[..tag.len() - 1]);
            assert_eq!(tag_v2[tag.len() - 1], b'2');
            let m = &on_a[i];
            assert_eq!(&m[..tag.len()], *tag_v2, "kind {i}");
            assert_eq!(&m[tag.len()..tag.len() + 32], &[0xa; 32], "kind {i}: the genesis hash follows the tag");
            assert_eq!(&m[tag.len() + 32..], &v1[i][tag.len()..], "kind {i}: then the v1 message's own bytes");
            assert_ne!(on_a[i], on_b[i], "kind {i}: two genesis hashes, one chain id");
            assert_ne!(on_a[i], v1[i]);
        }
        assert_eq!(register_message_in(&ga, 7, 9, "", "zUSD", &[0; 32], 2, &[0; 32], 6), None);
        // A signature over one chain's message verifies under no other's.
        let key = Keypair::from_seed([9; 32]).unwrap();
        let sig = key.sign(&pause_message_in(&ga, 7, 9));
        assert!(key.public_key().verify(&pause_message_in(&ga, 7, 9), &sig));
        assert!(!key.public_key().verify(&pause_message_in(&gb, 7, 9), &sig));
        assert!(!key.public_key().verify(&pause_message(7, 9), &sig));
    }

    /// BRG-14: `M_cancel` byte for byte — the domain, the chain id, the rotation nonce, the kind
    /// byte — its genesis-bound twin behind the hash, and no kind's message is the other's.
    #[test]
    fn the_cancel_message_is_fixed_bytes_over_the_nonce_and_the_kind() {
        use crate::bridge::RotationKind;
        let m = cancel_rotation_message(0x0102_0304_0506_0708, 5, RotationKind::PqGuardians);
        assert_eq!(&m[..29], b"rand-bridge-cancel-rotation-1");
        assert_eq!(&m[29..37], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&m[37..45], &5u64.to_be_bytes());
        assert_eq!((m[45], m.len()), (0, 46));
        assert_eq!(cancel_rotation_message(7, 5, RotationKind::PauseKey)[45], 1);
        assert_ne!(cancel_rotation_message(7, 5, RotationKind::PauseKey), cancel_rotation_message(7, 5, RotationKind::PqGuardians));
        assert_ne!(cancel_rotation_message(7, 6, RotationKind::PqGuardians), cancel_rotation_message(7, 5, RotationKind::PqGuardians));
        let g = BindingDomain::Genesis(crate::crypto::Hash([0xa; 32]));
        let b = cancel_rotation_message_in(&g, 7, 5, RotationKind::PqGuardians);
        assert_eq!(&b[..29], b"rand-bridge-cancel-rotation-2");
        assert_eq!(&b[29..61], &[0xa; 32]);
        assert_eq!(&b[61..], &cancel_rotation_message(7, 5, RotationKind::PqGuardians)[29..]);
        assert_eq!(cancel_rotation_message_in(&BindingDomain::ChainId, 7, 5, RotationKind::PqGuardians), cancel_rotation_message(7, 5, RotationKind::PqGuardians));
        assert_eq!((RotationKind::from_byte(0), RotationKind::from_byte(1), RotationKind::from_byte(2)), (Some(RotationKind::PqGuardians), Some(RotationKind::PauseKey), None));
    }
}
