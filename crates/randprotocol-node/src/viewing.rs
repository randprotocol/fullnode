//! Node-side viewing-key imports: the Zcash `z_importviewingkey` analogue
//! (`docs/rpc-comparison.md` §4), and the per-transaction disclosure check behind
//! `rand_checkTransaction` (Monero's `check_tx_proof` analogue).
//!
//! This is the one deliberate exception to the chain's "the node never holds a key" property,
//! and it is worth stating exactly what changes and what does not. An operator may hand this
//! node a **viewing key** (`nk`) over RPC; the node then trial-decrypts leaves on that key's
//! behalf and serves the matches — which is what a block explorer (RandScan) runs a node *for*.
//! What the RPC layer has no type for is a *spend* key: nothing here can move value, and the
//! key that arrives is the one whose owning wallet can already see everything it discloses.
//! Imports live **in memory only** — no viewing key is ever written to this node's disk — so a
//! restart clears them and the explorer re-imports (see `docs/rpc.md`).
//!
//! The scan is lazy and incremental: import only records the key and where to start, and each
//! `rand_getViewingNotes` call advances the cursor by at most [`MAX_SCAN_ROWS`] leaves, so one
//! request can never make the node re-walk unbounded history. The trial decryption itself is the
//! wallet's own logic (`randprotocol_client::wallet::classify`) restated against a bare `ViewingKey`:
//! an envelope opens as *receiver* through the KEM decapsulation key, as *sender* through the
//! outgoing viewing key, and an opening whose note names another `pk` is garbage someone sealed
//! to a public address, not a note of this party's.

use crate::storage::{Storage, StorageError};
use randprotocol_core::notes::{creator_of, Creator, Envelope, Word8};
use randprotocol_core::{Action, Transaction};
use randprotocol_zkvm::address::envelope_from_core;
use randprotocol_zkvm::notes::{Note, ViewingKey};
use randprotocol_zkvm::pq_kem::ScanKeys;
use randprotocol_zkvm::viewing::TxKey;
use std::collections::BTreeMap;

/// The most viewing keys one node holds at once. Every import costs a trial decryption per new
/// leaf for as long as it is held, so the cap is what keeps an unauthenticated RPC port from
/// turning the node into a scanning oracle for an unbounded set of keys. 64 is generous for an
/// explorer node watching the keys its operator cares about; a restart clears them all.
pub const MAX_VIEWING_KEYS: usize = 64;

/// The most leaves one `rand_getViewingNotes` call trial-decrypts. Each costs an ML-KEM-768
/// decapsulation plus up to two AEAD opens, so this bounds one request at well under a second of
/// work; a rescan longer than the cap completes over several calls, with the reply's
/// `scanned_index`/`complete` saying how far it got.
///
/// Issue #217: the cap is also a **cost** budget. A leaf sealed under ML-KEM-1024 or the hybrid
/// costs more to try than an ML-KEM-768 one ([`leaf_cost`]), and one call spends at most
/// `MAX_SCAN_ROWS × leaf_cost(ML-KEM-768)` — exactly today's bound on a chain of 768 leaves,
/// fewer leaves when the costlier schemes appear.
pub const MAX_SCAN_ROWS: u64 = 10_000;

/// What trying one leaf costs, in tenths of an ML-KEM-768 leaf (issue #217): one decapsulation
/// of the scheme its `kem_ct` names (never all three) plus the AEAD opens. From the release-mode
/// decapsulation times in `docs/pq-schemes.md` (Apple M4 Max, `pq_kem`'s ignored `measure` test),
/// rounded up: per leaf tried and not opened, ML-KEM-768 ≈ 21 µs, ML-KEM-1024 ≈ 32 µs (×1.6),
/// the hybrid ≈ 53 µs (×2.6). A `kem_ct` no scheme reads costs nothing to refuse but is charged
/// as a 768 leaf, so junk cannot stretch a call.
pub fn leaf_cost(e: &Envelope) -> u64 {
    use randprotocol_core::kem::KemScheme;
    match KemScheme::of_ct(&e.kem_ct) {
        Some(KemScheme::MlKem768) | None => LEAF_COST_768,
        Some(KemScheme::MlKem1024) => 16,
        Some(KemScheme::XWingMlKem1024) => 26,
    }
}

/// [`leaf_cost`] of an ML-KEM-768 leaf — the unit [`MAX_SCAN_ROWS`] was set in.
pub const LEAF_COST_768: u64 = 10;

/// What one leaf turned out to be for an imported key — the two rows of
/// `randprotocol_zkvm::viewing::Role` a party's own key can produce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// A note this party owns: the envelope opened as receiver and the note names the party.
    Received,
    /// A note this party created for someone else — history only: opened through `ovk`, and
    /// the note's creator field is this party's `pk` (audit v14, VK-751).
    Sent,
    /// The envelope's sender part opens through this party's `ovk`, but the note's creator field
    /// is a word the chain fixes (a deposit, a mint, a payout): whoever submitted that action
    /// sealed it, which may be this party or anyone else holding the viewing key. Never counted
    /// as sent (audit v14, VK-751).
    SentUnverified,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Received => "received",
            Role::Sent => "sent",
            Role::SentUnverified => "sent_unverified",
        }
    }
}

/// One matched leaf, in tree order.
#[derive(Clone, Debug)]
pub struct ViewingNote {
    pub index: u64,
    pub cm: Word8,
    pub height: u64,
    pub role: Role,
    pub note: Note,
    /// The memo sealed with this note, on a chain whose genesis carries `envelope_bytes`
    /// (spec 2026-09-26 §2.4); `None` on the legacy shape and whenever no memo was written.
    pub memo: Option<String>,
}

/// One imported viewing key and its scan state.
///
/// `Debug` is written by hand and prints no key material: the registry ends up in node logs and in
/// panic output, and an `nk` there is the key itself (audit v3, VK-2). `Drop` zeroises it for the
/// same reason — a freed import should not leave the key lying in the heap.
///
/// Not `Clone` (audit v6, VK-1): a copy is a second key, and a second set of the wallet's notes
/// and memos, that nothing would wipe. An import is reached through its registry handle only.
pub struct Import {
    pub vk: ViewingKey,
    /// Leaves appended below this height are never tried: the cursor starts at
    /// `Storage::first_note_at_or_after` of it.
    pub rescan_from_height: u64,
    /// The next leaf index to trial-decrypt; every leaf at or below it has been tried.
    pub scanned_index: u64,
    /// Every leaf that matched, in tree order.
    pub notes: Vec<ViewingNote>,
}

impl std::fmt::Debug for Import {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Import")
            .field("vk", &"<redacted>")
            .field("rescan_from_height", &self.rescan_from_height)
            .field("scanned_index", &self.scanned_index)
            .field("notes", &self.notes.len())
            .finish()
    }
}

impl Drop for Import {
    fn drop(&mut self) {
        // Overwrite through a volatile write so the compiler cannot elide the store on a value
        // that is about to die (audit v3, VK-2).
        for w in self.vk.nk.iter_mut() {
            // SAFETY: `w` is a `&mut u32` into `self.vk.nk`, so the pointer is non-null, aligned,
            // valid for a `u32` write and exclusively borrowed; `u32` has no drop glue, so
            // overwriting it without reading is sound.
            unsafe { std::ptr::write_volatile(w, 0) };
        }
        // And what the key opened (audit v6, VK-1): every matched note — who owns it, who made
        // it, how much, of what, and the randomness that opens its commitment — and every memo.
        // Removing a viewing key used to wipe the key and leave the wallet's history it had
        // decrypted lying in freed heap.
        wipe_notes(&mut self.notes);
    }
}

/// Overwrite every matched note and memo in place, then leave the list empty.
fn wipe_notes(notes: &mut Vec<ViewingNote>) {
    use zeroize::Zeroize;
    for n in notes.iter_mut() {
        n.cm.zeroize();
        n.note.pk.zeroize();
        n.note.from.zeroize();
        n.note.amount.zeroize();
        n.note.asset.zeroize();
        n.note.time.zeroize();
        n.note.r.zeroize();
        n.index.zeroize();
        n.height.zeroize();
        if let Some(memo) = n.memo.as_mut() {
            memo.zeroize();
        }
    }
    notes.clear();
}

/// The registry's map key for a viewing key: `blake3("rand-viewing-registry-id-1" ‖ nk)`, a one-way
/// id (issue #65). A `BTreeMap` frees a removed entry's key without overwriting it, so were the
/// key `nk` itself, a removed viewing key would stay in the heap after `remove`; keyed by this
/// id, the secret lives only inside the [`Import`], whose `Drop` zeroises it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct KeyId([u8; 32]);

impl KeyId {
    fn of(nk: &Word8) -> KeyId {
        // The byte form is a copy of the key: wiped once hashed.
        let bytes = zeroize::Zeroizing::new(randprotocol_core::notes::word8_to_bytes(nk));
        KeyId(randprotocol_core::Hash::digest_domain(b"rand-viewing-registry-id-1", &bytes[..]).0)
    }
}

/// Every key this node holds, keyed by a one-way id of the viewing key ([`KeyId`], issue #65),
/// never by `nk` itself. In memory only, by design:
/// a viewing key on disk would be a new secret-at-rest this node has never had, and the
/// operator's orchestration already knows which keys to re-import after a restart.
///
/// Each import sits behind its own lock, and the registry's lock is held only long enough to look
/// one up (audit v3, VK-1). A scan trial-decrypts up to [`MAX_SCAN_ROWS`] leaves, and while it ran
/// under the registry's write lock it also blocked `publish_status` — which the node loop calls on
/// every pass — so one scan stalled consensus for its whole duration. `count` is published beside
/// the map for exactly that reader.
#[derive(Default)]
pub struct Registry {
    keys: BTreeMap<KeyId, std::sync::Arc<std::sync::Mutex<Import>>>,
    count: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registry").field("keys", &self.keys.len()).finish()
    }
}

/// The registry is at [`MAX_VIEWING_KEYS`] and the key is not already in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("this node already holds the maximum of {MAX_VIEWING_KEYS} viewing keys")]
pub struct RegistryFull;

impl Registry {
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Record `nk` for scanning from `start_index` (the first leaf at or after
    /// `rescan_from_height`). Returns `true` when the key is new. Re-importing a key already
    /// held is a no-op — `false`, and the cursor is *not* reset: a rescan from an earlier
    /// height is a restart plus re-import, since imports are in-memory by design.
    pub fn import(&mut self, nk: Word8, rescan_from_height: u64, start_index: u64) -> Result<bool, RegistryFull> {
        let id = KeyId::of(&nk);
        if self.keys.contains_key(&id) {
            return Ok(false);
        }
        if self.keys.len() >= MAX_VIEWING_KEYS {
            return Err(RegistryFull);
        }
        self.keys.insert(
            id,
            std::sync::Arc::new(std::sync::Mutex::new(Import {
                vk: ViewingKey { nk },
                rescan_from_height,
                scanned_index: start_index,
                notes: Vec::new(),
            })),
        );
        self.count.store(self.keys.len(), std::sync::atomic::Ordering::Relaxed);
        Ok(true)
    }

    /// The import's own lock. Take the registry's lock to get this, drop it, then scan under the
    /// import's lock alone (audit v3, VK-1).
    pub fn handle(&self, nk: &Word8) -> Option<std::sync::Arc<std::sync::Mutex<Import>>> {
        self.keys.get(&KeyId::of(nk)).cloned()
    }

    /// Forget a key: it stops being scanned, its slot is freed, and its `nk` is zeroised when the
    /// last holder of the import drops it (audit v3, VK-2). `false` when the key was not held.
    pub fn remove(&mut self, nk: &Word8) -> bool {
        let gone = self.keys.remove(&KeyId::of(nk)).is_some();
        if gone {
            self.count.store(self.keys.len(), std::sync::atomic::Ordering::Relaxed);
        }
        gone
    }

    /// The map's keys as bytes — what a heap dump of the map's nodes would show (issue #65).
    #[cfg(test)]
    fn map_keys(&self) -> Vec<Vec<u8>> {
        self.keys.keys().map(|k| k.0.to_vec()).collect()
    }

    /// The live key count, readable without taking the registry's lock — what the node loop's
    /// `publish_status` reads (audit v3, VK-1).
    pub fn count(&self) -> std::sync::Arc<std::sync::atomic::AtomicUsize> {
        self.count.clone()
    }
}

/// What one leaf is for `vk`, with no I/O — the node-side restatement of
/// `randprotocol_client::wallet::classify`, which takes a whole wallet (a spend key) and so cannot be
/// reused here.
///
/// The ownership check matters exactly as it does for the wallet: an envelope opening is not
/// proof of ownership, nor of authorship (audit v14, VK-751, below). Anyone can seal an envelope to a published `kem_ek` carrying a note owned
/// by some other `pk` — a shielded address is public by design — and such a row is garbage, not
/// a receipt: the bundle guest forces every input's owner to the derived `pk_self`, so no proof
/// can ever spend it.
pub fn classify(vk: &ViewingKey, cm: Word8, envelope: &Envelope) -> Option<(Role, Note, Option<String>)> {
    classify_with(&ScanKeys::of(vk), vk.pk(), cm, envelope)
}

/// [`classify`] under keys derived once ([`ScanKeys`], every KEM scheme: issue #217) — what a
/// scan opening leaf after leaf calls. `pk` is the viewing key's own.
pub fn classify_with(keys: &ScanKeys, pk: Word8, cm: Word8, envelope: &Envelope) -> Option<(Role, Note, Option<String>)> {
    let env = envelope_from_core(envelope);
    if let Some((key, note)) = keys.open_as_receiver(envelope, cm) {
        if note.pk == pk {
            return Some((Role::Received, note, env.memo(cm, &key)));
        }
    }
    // Still worth the sender path: an envelope this party sealed for someone else opens through
    // `ovk`, not through the KEM, so the two openings are independent.
    // That opening shows only that whoever sealed the envelope held this viewing key — and a
    // delegated prover, an auditor and this very node all hold it (audit v14, VK-751). The
    // note's creator field says who made it: this party (the bundle proof binds `from` to the
    // spender's `pk`), nobody the chain can name (an action's note, `from` a chain-fixed word),
    // or another key — which is not a row of this party's at all.
    if let Some((key, note)) = keys.open_as_sender(envelope, cm) {
        let role = match creator_of(&note.from, &pk) {
            Creator::Own => Role::Sent,
            Creator::Chain => Role::SentUnverified,
            Creator::Other => return None,
        };
        return Some((role, note, env.memo(cm, &key)));
    }
    None
}

/// Trial-decrypt up to `max_rows` leaves past `import`'s cursor and record the matches. One
/// forward read of the (dense, gapless) notes family; leaves below the rescan floor are never
/// reached because the cursor started past them.
pub fn advance(storage: &Storage, import: &mut Import, max_rows: u64) -> Result<(), StorageError> {
    let next = storage.notes_count()?;
    // Defensive: `truncate_to` deletes a suffix of the family, so a chain rebuilt past the
    // cursor would otherwise leave it pointing past the end forever. (Truncation happens at
    // startup, before the RPC serves; this costs one compare.)
    if import.scanned_index > next {
        import.scanned_index = next;
    }
    let want = (next - import.scanned_index).min(max_rows);
    if want == 0 {
        return Ok(());
    }
    // Issue #217: the keys of every KEM scheme, derived once for the call, and the cost budget
    // (`leaf_cost`): `max_rows` ML-KEM-768 leaves' worth. The first leaf is always tried, so a
    // call always makes progress.
    let keys = ScanKeys::of(&import.vk);
    let pk = import.vk.pk();
    let mut budget = max_rows.saturating_mul(LEAF_COST_768);
    let first = import.scanned_index;
    for (index, row) in storage.notes_from(first, want as usize)? {
        let cost = leaf_cost(&row.envelope);
        if cost > budget && index != first {
            break;
        }
        budget = budget.saturating_sub(cost);
        if let Some((role, note, memo)) = classify_with(&keys, pk, row.cm, &row.envelope) {
            import.notes.push(ViewingNote { index, cm: row.cm, height: row.height, role, note, memo });
        }
        import.scanned_index = index + 1;
    }
    Ok(())
}

/// One envelope of a transaction that `key` opened, with the commitment it is bound to.
#[derive(Clone, Debug)]
pub struct Opening {
    /// Which of the transaction's envelope sets this came from: `"bundle"` (its bundle's four
    /// output slots), `"deposit"` (a `BridgeAttest`'s deposit envelope), `"token_mint"` (a
    /// `TokenMint`'s minted note), `"initial_mint"` (a `RegisterToken`'s initial mint),
    /// `"payout"` (a note an RPL-2 `Invoke` paid out) or `"mint"` (a faucet mint's one envelope).
    pub output: &'static str,
    /// The slot inside `output`: a bundle's output slot, or a payout's place in its transition
    /// (pays, then mints). Meaningless for every other output, each of which carries exactly
    /// one envelope.
    pub slot: u8,
    /// The on-chain commitment the opened note commits to — what makes the disclosure a proof
    /// rather than a claim: `open_with_tx_key` authenticates the note *and* checks it against
    /// this leaf, so a key that opens an envelope lifted from another transaction yields
    /// nothing.
    pub cm: Word8,
    pub note: Note,
    /// The memo sealed with this output, on a chain whose genesis carries `envelope_bytes`;
    /// `None` on the legacy shape and whenever no memo was written.
    pub memo: Option<String>,
}

/// Every envelope of `tx` that `key` opens — the whole of `rand_checkTransaction`'s
/// disclosure semantics. The envelopes tried are exactly the ones a living `TxKey` can exist
/// for: the bundle outputs (sealed by the sender, who may hand the key over), a bridge deposit
/// (sealed by the depositor), a `TokenMint`'s note and a `RegisterToken`'s initial mint (sealed
/// by the minter or the creator), and a faucet mint's. A withdraw's and a genesis alloc's
/// envelopes are sealed inside the node under keys that are dropped at once (`seal_deposit`,
/// `sealed_withdraw_note`), so no `TxKey` for them can ever be presented and they are not tried.
///
/// `derived` is the chain-computed commitments of the action's derived notes — a
/// `BridgeAttest`'s deposit, a `TokenMint`'s note, a `RegisterToken`'s initial mint, each one
/// note, or the up to four an RPL-2 `Invoke` pays out, in payout order — which the wire does not
/// carry and the caller computes as the notes index appended them (`rpc`'s `derived_note_cms`);
/// empty for any other action, for a rotation (which deposits nothing), for a registration
/// without an initial mint, and on a chain whose registry does not hold the asset.
pub fn disclosed(tx: &Transaction, derived: &[Word8], key: &TxKey) -> Vec<Opening> {
    let derived_cm = derived.first().copied();
    let mut out = Vec::new();
    let mut try_env = |output: &'static str, slot: u8, cm: Word8, e: &Envelope| {
        let env = envelope_from_core(e);
        if let Some(note) = env.open_with_tx_key(cm, key) {
            let memo = env.memo(cm, key);
            out.push(Opening { output, slot, cm, note, memo });
        }
    };
    if let Some(b) = &tx.bundle {
        for (i, (cm, e)) in b.commitments.iter().zip(&b.envelopes).enumerate() {
            try_env("bundle", i as u8, *cm, e);
        }
    }
    match &tx.action {
        Action::BridgeAttest { envelope, .. } => {
            if let Some(cm) = derived_cm {
                try_env("deposit", 0, cm, envelope);
            }
        }
        Action::TokenMint { envelope, .. } => {
            if let Some(cm) = derived_cm {
                try_env("token_mint", 0, cm, envelope);
            }
        }
        Action::RegisterToken { initial: Some(m), .. } => {
            if let Some(cm) = derived_cm {
                try_env("initial_mint", 0, cm, &m.envelope);
            }
        }
        // A faucet mint carries its one commitment and envelope on the wire.
        Action::Mint { cm, envelope, .. } => try_env("mint", 0, *cm, envelope),
        // RPL-2: one envelope per payout, each against its own derived commitment — the i-th
        // payout (pays, then mints) against the i-th. The caller sealed them, so a `TxKey` for
        // each can exist. A short list opens only as far as it goes.
        Action::Invoke { transition, .. } | Action::InvokeAt { transition, .. } => {
            for (i, (p, cm)) in transition.payouts().zip(derived).enumerate() {
                try_env("payout", i as u8, *cm, &p.envelope);
            }
        }
        _ => {}
    }
    out
}

/// Test helpers shared with `rpc.rs`'s tests: real viewing keys, real notes, real sealed
/// envelopes — the fixtures in `storage` only carry placeholder envelopes, which open for
/// nobody.
#[cfg(test)]
pub(crate) mod testkit {
    use super::*;
    use randprotocol_zkvm::address::{address_of, seal_note};
    use randprotocol_zkvm::notes::SpendKey;

    pub(crate) fn key_vk(n: u8) -> ViewingKey {
        SpendKey([n as u32; 8]).viewing_key()
    }

    /// A note owned by `owner`'s key, created by `sender`'s, worth `amount`.
    pub(crate) fn note_for(owner: &ViewingKey, sender: &ViewingKey, amount: u64) -> Note {
        Note::new(owner.pk(), sender.pk(), amount, 0, 0)
    }

    /// `sender` seals `note` to its owner's address under `key` — what a wallet does per output.
    pub(crate) fn sealed_to(sender: &ViewingKey, owner: &ViewingKey, note: &Note, key: &TxKey) -> Envelope {
        seal_note(sender, &address_of(owner), note, key).expect("a real encapsulation key seals")
    }

    /// The key's `nk` as the 64-hex parameter the RPC takes.
    pub(crate) fn nk_hex(vk: &ViewingKey) -> String {
        randprotocol_core::notes::word8_to_hex(&vk.nk)
    }
}

#[cfg(test)]
mod tests {
    /// Audit v6, VK-1: removing an import wipes what it holds, not only the key. The wipe is
    /// what `Drop` runs; here it is run on a list still in scope so the result can be read.
    #[test]
    fn a_removed_imports_notes_and_memos_are_wiped() {
        use super::*;
        let note = |n: u32| ViewingNote {
            index: n as u64,
            cm: [n; 8],
            height: 9,
            role: Role::Received,
            note: Note { pk: [1; 8], from: [2; 8], amount: 5_000, asset: 1, time: 3, r: [4; 8] },
            memo: Some("rent, September".into()),
        };
        let mut notes = vec![note(1), note(2)];
        // Keep a view of the first note's storage to read after the wipe.
        let first: *const ViewingNote = notes.as_ptr();
        wipe_notes(&mut notes);
        assert!(notes.is_empty());
        // SAFETY: `clear` keeps the allocation, so `first` still points at the (now logically
        // dropped, physically present) first element's bytes; only plain integers are read.
        let (pk, amount, r) = unsafe { ((*first).note.pk, (*first).note.amount, (*first).note.r) };
        assert_eq!((pk, amount, r), ([0; 8], 0, [0; 8]), "the note's words were overwritten before the list was emptied");
    }

    use super::*;
    use crate::storage::fixtures::{self, alloc_note, bundle_fee, genesis_with, key, make_block};
    use crate::storage::Storage;
    use testkit::{key_vk, note_for, sealed_to as sealed};
    use randprotocol_core::confidential::StubExecutor;
    use randprotocol_zkvm::address::{address_of, seal_note};
    use randprotocol_zkvm::notes::SpendKey;

    fn alice() -> ViewingKey {
        key_vk(1)
    }
    fn bob() -> ViewingKey {
        key_vk(2)
    }

    #[test]
    fn classify_tells_received_from_sent_from_strangers() {
        let carol = SpendKey([3; 8]).viewing_key();
        let note = note_for(&alice(), &bob(), 500);
        let cm = note.commitment();

        // Alice receives it: sealed to her, naming her pk. The legacy format carries no memo.
        let env = sealed(&bob(), &alice(), &note, &TxKey([7; 32]));
        assert_eq!(classify(&alice(), cm, &env), Some((Role::Received, note, None)));
        // Bob sent it: his `ovk` opens the sender wrap even though it names Alice.
        assert_eq!(classify(&bob(), cm, &env), Some((Role::Sent, note, None)));
        // Carol has no key in it at all.
        assert_eq!(classify(&carol, cm, &env), None);
        // And the same envelope against a different commitment opens for nobody: the AEAD binds
        // it to its own leaf.
        assert_eq!(classify(&alice(), [9; 8], &env), None);
    }

    /// Task 6 review fix round 1, item 4: `classify` reports the memo for both roles a key can
    /// classify, on an envelope sealed in the memo-carrying format.
    #[test]
    fn classify_reports_the_memo_for_both_received_and_sent() {
        use randprotocol_core::notes::EnvelopeFormat;
        use randprotocol_zkvm::address::seal_note_as;

        let note = note_for(&alice(), &bob(), 500);
        let cm = note.commitment();
        let env = seal_note_as(EnvelopeFormat::Memo, &bob(), &address_of(&alice()), &note, &TxKey([7; 32]), "x").unwrap();

        // Alice receives it: the memo opens for her through the KEM path.
        assert_eq!(classify(&alice(), cm, &env), Some((Role::Received, note, Some("x".to_string()))));
        // Bob sent it: the same memo opens for him too, through `ovk`.
        assert_eq!(classify(&bob(), cm, &env), Some((Role::Sent, note, Some("x".to_string()))));
    }

    /// Audit v14, VK-751: the sender part opening under a key's `ovk` shows only that whoever
    /// sealed it held the viewing key. Mallory holds Alice's (she proved for her, audited her, or
    /// runs the node it was imported into) and plants payments in Alice's history: an output of
    /// her own bundle — `from` is Mallory's `pk`, as the bundle proof binds it — whose sender
    /// part she wraps under Alice's key. It is no row of Alice's, in either envelope format, and
    /// stays the receipt it is for its payee.
    #[test]
    fn vk751_a_holder_of_the_viewing_key_cannot_plant_a_sent_row() {
        use randprotocol_core::notes::EnvelopeFormat;
        use randprotocol_zkvm::address::seal_note_as;
        let mallory = SpendKey([66; 8]).viewing_key();
        let alices_copy = ViewingKey { nk: alice().nk };
        let planted = note_for(&bob(), &mallory, 1_000_000);
        let cm = planted.commitment();
        for format in [EnvelopeFormat::Legacy, EnvelopeFormat::Memo] {
            let env = seal_note_as(format, &alices_copy, &address_of(&bob()), &planted, &TxKey([7; 32]), "").unwrap();
            // The envelope does open under Alice's key as sender — that was the whole test before.
            assert!(envelope_from_core(&env).open_as_sender(cm, &alice()).is_some());
            assert_eq!(classify(&alice(), cm, &env), None, "not a row of Alice's: another key created the note");
            assert!(matches!(classify(&bob(), cm, &env), Some((Role::Received, n, _)) if n == planted), "Bob's receipt is untouched");
        }
        // Planted on Alice herself: sealed to her, owned by her, sender part under her own key.
        // It is a receipt (she does own the note) and only that.
        let to_alice = note_for(&alice(), &mallory, 5);
        let env = sealed(&alices_copy, &alice(), &to_alice, &TxKey([8; 32]));
        assert_eq!(classify(&alice(), to_alice.commitment(), &env), Some((Role::Received, to_alice, None)));
        // And a genuine payment of Alice's is still sent.
        let paid = note_for(&bob(), &alice(), 500);
        assert_eq!(classify(&alice(), paid.commitment(), &sealed(&alice(), &bob(), &paid, &TxKey([9; 32]))), Some((Role::Sent, paid, None)));
    }

    /// Audit v14, VK-751: the notes an action appends carry a `from` word the chain fixes, not
    /// their submitter's `pk` — a bridge deposit and a faucet mint (zero), a token mint
    /// (`rpl-mint`), a program's or a multisig's payout (`rpl2-pay`), a perps withdrawal
    /// (`rpl3-pay`) — and the wallet that submits one seals the envelope under its own key. So
    /// the wallet that relayed a deposit or minted a token still opens the leaf as sender, and
    /// nothing in the note says it was that wallet rather than another holder of the viewing
    /// key: the row is kept, under its own role, never as `sent`.
    #[test]
    fn vk751_a_relayed_deposit_a_mint_and_a_payout_are_sent_unverified_not_sent_and_not_dropped() {
        use randprotocol_core::ledger::{perps::PERP_FROM, program_state::PROGRAM_FROM, tokens::MINT_FROM};
        for (what, from) in [("a deposit or faucet mint", [0u32; 8]), ("a token mint", MINT_FROM), ("a payout", PROGRAM_FROM), ("a perps withdrawal", PERP_FROM)] {
            let note = Note::new(bob().pk(), from, 700, 2, 9);
            let env = sealed(&alice(), &bob(), &note, &TxKey([7; 32]));
            assert_eq!(classify(&alice(), note.commitment(), &env), Some((Role::SentUnverified, note, None)), "{what}: the submitter's row");
            assert_eq!(classify(&bob(), note.commitment(), &env), Some((Role::Received, note, None)), "{what}: the recipient's");
            // To the submitter itself (a deposit to one's own address): the receipt, as before.
            let own = Note::new(alice().pk(), from, 700, 2, 9);
            let env = sealed(&alice(), &alice(), &own, &TxKey([8; 32]));
            assert_eq!(classify(&alice(), own.commitment(), &env), Some((Role::Received, own, None)), "{what}: to oneself");
        }
        assert_eq!((Role::Sent.as_str(), Role::SentUnverified.as_str(), Role::Received.as_str()), ("sent", "sent_unverified", "received"));
    }

    #[test]
    fn classify_rejects_a_note_sealed_to_us_but_owned_by_another_key() {
        // Anyone can encapsulate to a published kem_ek; the note inside names someone else.
        let stranger = SpendKey([9; 8]).viewing_key();
        let not_alices = note_for(&bob(), &stranger, 500);
        let env = seal_note(&stranger, &address_of(&alice()), &not_alices, &TxKey([8; 32])).unwrap();
        assert_eq!(classify(&alice(), not_alices.commitment(), &env), None);
    }

    #[test]
    fn the_registry_caps_imports_and_a_reimport_is_a_noop() {
        let mut reg = Registry::default();
        for i in 0..MAX_VIEWING_KEYS {
            let nk = [i as u32 + 1; 8];
            assert!(reg.import(nk, 0, 0).unwrap(), "import {i} is new");
        }
        assert_eq!(reg.len(), MAX_VIEWING_KEYS);
        // The 65th distinct key is refused...
        assert_eq!(reg.import([0xbeef; 8], 0, 0), Err(RegistryFull));
        // ...but a key already held is a no-op, even at the cap — and it does not reset the
        // cursor or the rescan floor.
        reg.handle(&[1; 8]).unwrap().lock().unwrap().scanned_index = 42;
        assert_eq!(reg.import([1; 8], 99, 7), Ok(false));
        {
            let held = reg.handle(&[1; 8]).unwrap();
            let held = held.lock().unwrap();
            assert_eq!((held.scanned_index, held.rescan_from_height), (42, 0));
        }
        assert_eq!(reg.len(), MAX_VIEWING_KEYS);
    }

    /// Audit v3, VK-1: a scan holds its own key's lock, not the registry's. While one key is being
    /// scanned another can be imported, the count reads, and a different key scans — none of which
    /// was true while the scan held the registry's write lock, which also blocked the node loop's
    /// `publish_status` and so stalled consensus for the scan's whole duration.
    #[test]
    fn a_scan_does_not_hold_the_registry_lock() {
        let mut reg = Registry::default();
        reg.import([1; 8], 0, 0).unwrap();
        let count = reg.count();
        let scanning = reg.handle(&[1; 8]).unwrap();
        let _held = scanning.lock().unwrap();
        assert_eq!(reg.import([2; 8], 0, 0), Ok(true), "another key imports while key 1 scans");
        assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 2, "the count reads without the lock");
        let other = reg.handle(&[2; 8]).unwrap();
        assert!(other.try_lock().is_ok(), "a second key scans while the first is scanning");
    }

    /// Audit v3, VK-2: a key can be given back, which frees its slot at the cap.
    #[test]
    fn remove_frees_a_slot_at_the_cap() {
        let mut reg = Registry::default();
        for i in 0..MAX_VIEWING_KEYS as u32 {
            reg.import([i; 8], 0, 0).unwrap();
        }
        assert_eq!(reg.import([0xbeef; 8], 0, 0), Err(RegistryFull));
        assert!(reg.remove(&[0; 8]), "the key was held");
        assert!(!reg.remove(&[0; 8]), "and is not held twice");
        assert_eq!(reg.count().load(std::sync::atomic::Ordering::Relaxed), MAX_VIEWING_KEYS - 1);
        assert_eq!(reg.import([0xbeef; 8], 0, 0), Ok(true), "the freed slot takes a new key");
    }

    /// Issue #65: the registry's map is keyed by a one-way id of `nk`, never by `nk` itself, so
    /// the secret lives only inside the `Import` that `Drop` zeroises. A map key dropped by
    /// `remove` is freed without being overwritten; if it were `nk`, a removed key would linger
    /// in the heap. The lookups every caller makes — by `nk` — are unchanged.
    #[test]
    fn the_registry_map_never_holds_nk_as_a_key() {
        let mut reg = Registry::default();
        let (alice, bob) = ([0x1111_2222; 8], [0x3333_4444; 8]);
        let bytes = |nk: &Word8| randprotocol_core::notes::word8_to_bytes(nk).to_vec();
        assert_eq!(reg.import(alice, 0, 0), Ok(true));
        assert_eq!(reg.import(bob, 0, 0), Ok(true));
        assert!(reg.handle(&alice).is_some() && reg.handle(&bob).is_some(), "found by nk while held");
        assert_eq!(reg.handle(&alice).unwrap().lock().unwrap().vk.nk, alice, "and it is alice's import");
        assert_eq!(reg.import(alice, 0, 0), Ok(false), "a re-import is still recognised");
        for k in reg.map_keys() {
            assert!(k != bytes(&alice) && k != bytes(&bob), "a map key is a raw viewing key");
        }
        assert!(reg.remove(&alice));
        assert!(reg.handle(&alice).is_none() && reg.handle(&bob).is_some());
        for k in reg.map_keys() {
            assert!(k != bytes(&alice) && k != bytes(&bob), "a map key is a raw viewing key");
        }
    }

    /// Audit v3, VK-2: neither the registry nor an import prints key material. Both end up in node
    /// logs and in panic output.
    #[test]
    fn neither_the_registry_nor_an_import_prints_a_key() {
        let mut reg = Registry::default();
        reg.import([0xdead; 8], 0, 0).unwrap();
        assert!(!format!("{reg:?}").contains("57005"), "registry Debug printed nk: {reg:?}");
        let held = reg.handle(&[0xdead; 8]).unwrap();
        let printed = format!("{:?}", held.lock().unwrap());
        assert!(!printed.contains("57005"), "import Debug printed nk: {printed}");
    }

    /// A chain with two blocks: block 1 pays Alice 500 and Bob 700 (one bundle each, sealed by
    /// Bob and Alice respectively); block 2 pays Alice 900. Returns the pieces the assertions
    /// read.
    fn chain_with_sealed_notes() -> (tempfile::TempDir, Storage, Note, Note, Note) {
        let gs = genesis_with(7, vec![alloc_note(20, 1_000)]);
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        storage.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();

        let alice_note_1 = note_for(&alice(), &bob(), 500);
        let bob_note = note_for(&bob(), &alice(), 700);
        let mut b1_bundle = fixtures::bundle(
            &ledger,
            [[31; 8], [32; 8]],
            [alice_note_1.commitment(), bob_note.commitment()],
            bundle_fee(),
        );
        b1_bundle.envelopes[0] = sealed(&bob(), &alice(), &alice_note_1, &TxKey([11; 32]));
        b1_bundle.envelopes[1] = sealed(&alice(), &bob(), &bob_note, &TxKey([12; 32]));
        let tx1 = randprotocol_core::confidential::StubExecutor::bound(Transaction::shielded(gs.chain_id, b1_bundle, Action::None));
        let b1 = make_block(&gs.block, &mut ledger, vec![tx1], &key(1));
        storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();

        let alice_note_2 = note_for(&alice(), &bob(), 900);
        let mut b2_bundle = fixtures::bundle(&ledger, [[33; 8], [34; 8]], [alice_note_2.commitment(), [44; 8]], bundle_fee());
        b2_bundle.envelopes[0] = sealed(&bob(), &alice(), &alice_note_2, &TxKey([13; 32]));
        b2_bundle.envelopes[1] = fixtures::env(9);
        let tx2 = randprotocol_core::confidential::StubExecutor::bound(Transaction::shielded(gs.chain_id, b2_bundle, Action::None));
        let b2 = make_block(&b1, &mut ledger, vec![tx2], &key(1));
        storage.commit(std::slice::from_ref(&b2), &ledger, &[], &StubExecutor).unwrap();

        (dir, storage, alice_note_1, bob_note, alice_note_2)
    }

    #[test]
    fn advance_finds_the_imported_keys_notes_and_nobody_elses() {
        let (_d, storage, alice_note_1, bob_note, alice_note_2) = chain_with_sealed_notes();

        // Alice: her two receipts, and the note she sent Bob — three rows, in tree order.
        let mut import = Import { vk: alice(), rescan_from_height: 0, scanned_index: 0, notes: Vec::new() };
        advance(&storage, &mut import, MAX_SCAN_ROWS).unwrap();
        assert_eq!(import.scanned_index, storage.notes_count().unwrap());
        let got: Vec<(u64, Role, Note)> = import.notes.iter().map(|n| (n.index, n.role, n.note)).collect();
        // Leaf 0 is the genesis alloc, whose placeholder envelope opens for nobody.
        assert_eq!(
            got,
            vec![(1, Role::Received, alice_note_1), (2, Role::Sent, bob_note), (5, Role::Received, alice_note_2)]
        );
        // Heights came from the rows.
        assert_eq!(import.notes[0].height, 1);
        assert_eq!(import.notes[2].height, 2);

        // Bob: the mirror image — he sent the 500 and the 900 and owns the 700.
        let mut bobs = Import { vk: bob(), rescan_from_height: 0, scanned_index: 0, notes: Vec::new() };
        advance(&storage, &mut bobs, MAX_SCAN_ROWS).unwrap();
        let got: Vec<(u64, Role, Note)> = bobs.notes.iter().map(|n| (n.index, n.role, n.note)).collect();
        assert_eq!(got, vec![(1, Role::Sent, alice_note_1), (2, Role::Received, bob_note), (5, Role::Sent, alice_note_2)]);
    }

    #[test]
    fn advance_respects_the_rescan_floor_and_is_bounded_per_call() {
        let (_d, storage, _n1, _n2, alice_note_2) = chain_with_sealed_notes();

        // From height 2 the block-1 notes are never tried: the cursor starts at the first leaf
        // of that height, and only the 900 shows.
        let start = storage.first_note_at_or_after(2).unwrap();
        assert_eq!(start, 5, "one genesis leaf, then block 1's four");
        let mut import = Import { vk: alice(), rescan_from_height: 2, scanned_index: start, notes: Vec::new() };
        advance(&storage, &mut import, MAX_SCAN_ROWS).unwrap();
        assert_eq!(import.notes.len(), 1);
        assert_eq!((import.notes[0].index, import.notes[0].note), (5, alice_note_2));

        // A per-call bound stops mid-tree and picks up where it stopped: one leaf per call here,
        // so the nine leaves take nine calls and the tenth finds nothing new.
        let mut slow = Import { vk: alice(), rescan_from_height: 0, scanned_index: 0, notes: Vec::new() };
        for calls in 1..=9 {
            advance(&storage, &mut slow, 1).unwrap();
            assert_eq!(slow.scanned_index, calls, "one leaf per call");
        }
        advance(&storage, &mut slow, 1).unwrap();
        assert_eq!(slow.notes.len(), 3, "the same three rows, gathered incrementally");
    }

    /// Issue #217: one block whose four outputs are sealed under the three KEM schemes — Alice
    /// receives under ML-KEM-768, ML-KEM-1024 and the hybrid, Bob under the hybrid — on a chain
    /// without `envelope_bytes` (the at-most rule admits each). A scan opens every scheme: Alice
    /// finds her three receipts and the note she sent Bob, Bob his receipt and the three he sent.
    /// The per-call budget charges each leaf its scheme's cost.
    fn chain_with_mixed_kem_notes() -> (tempfile::TempDir, Storage, [Note; 4]) {
        use randprotocol_core::kem::KemScheme;
        use randprotocol_zkvm::pq_kem;
        let gs = genesis_with(7, vec![alloc_note(20, 1_000)]);
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        storage.init_genesis(&gs).unwrap();
        let mut ledger = gs.ledger.clone();
        let notes = [
            note_for(&alice(), &bob(), 100),
            note_for(&alice(), &bob(), 200),
            note_for(&alice(), &bob(), 300),
            note_for(&bob(), &alice(), 400),
        ];
        let to = [
            pq_kem::address_of(&alice(), KemScheme::MlKem768),
            pq_kem::address_of(&alice(), KemScheme::MlKem1024),
            pq_kem::address_of(&alice(), KemScheme::XWingMlKem1024),
            pq_kem::address_of(&bob(), KemScheme::XWingMlKem1024),
        ];
        let mut b = fixtures::bundle(&ledger, [[51; 8], [52; 8]], [notes[0].commitment(), notes[1].commitment()], bundle_fee());
        for (i, n) in notes.iter().enumerate() {
            b.commitments[i] = n.commitment();
            let sender = if i == 3 { alice() } else { bob() };
            b.envelopes[i] = seal_note(&sender, &to[i], n, &TxKey([60 + i as u8; 32])).unwrap();
        }
        // The stub proof binds the commitments just replaced: re-make it (`fixtures::bundle`'s
        // own last step).
        use randprotocol_core::confidential::ConfidentialExecutor as _;
        let d = StubExecutor.bundle_digest(&b.digest_input());
        b.proof = StubExecutor::make_bundle_proof(&fixtures::HC, &d, &[0; 8]);
        let tx = randprotocol_core::confidential::StubExecutor::bound(Transaction::shielded(gs.chain_id, b, Action::None));
        let b1 = make_block(&gs.block, &mut ledger, vec![tx], &key(1));
        storage.commit(std::slice::from_ref(&b1), &ledger, &[], &StubExecutor).unwrap();
        (dir, storage, notes)
    }

    #[test]
    fn a_scan_opens_notes_under_every_kem_scheme() {
        let (_d, storage, notes) = chain_with_mixed_kem_notes();
        let mut a = Import { vk: alice(), rescan_from_height: 0, scanned_index: 0, notes: Vec::new() };
        advance(&storage, &mut a, MAX_SCAN_ROWS).unwrap();
        let got: Vec<(u64, Role, Note)> = a.notes.iter().map(|n| (n.index, n.role, n.note)).collect();
        assert_eq!(
            got,
            vec![
                (1, Role::Received, notes[0]),
                (2, Role::Received, notes[1]),
                (3, Role::Received, notes[2]),
                (4, Role::Sent, notes[3]),
            ]
        );
        let mut b = Import { vk: bob(), rescan_from_height: 0, scanned_index: 0, notes: Vec::new() };
        advance(&storage, &mut b, MAX_SCAN_ROWS).unwrap();
        let got: Vec<(u64, Role)> = b.notes.iter().map(|n| (n.index, n.role)).collect();
        assert_eq!(got, vec![(1, Role::Sent), (2, Role::Sent), (3, Role::Sent), (4, Role::Received)]);
        // A stranger opens none of them.
        let mut c = Import { vk: key_vk(3), rescan_from_height: 0, scanned_index: 0, notes: Vec::new() };
        advance(&storage, &mut c, MAX_SCAN_ROWS).unwrap();
        assert!(c.notes.is_empty());
    }

    #[test]
    fn the_per_call_budget_charges_each_leaf_its_schemes_cost() {
        let (_d, storage, _notes) = chain_with_mixed_kem_notes();
        let costs: Vec<u64> = storage.notes_from(0, 10).unwrap().iter().map(|(_, r)| leaf_cost(&r.envelope)).collect();
        assert_eq!(costs, vec![LEAF_COST_768, LEAF_COST_768, 16, 26, 26], "placeholder, 768, 1024, hybrid, hybrid");
        // Two 768 leaves' budget (20): from leaf 1, the 768 leaf (10) fits and the 1024 one (16)
        // does not; then the 1024 leaf alone; then a hybrid leaf, tried although it is over the
        // budget because a call always makes progress.
        let mut a = Import { vk: alice(), rescan_from_height: 0, scanned_index: 1, notes: Vec::new() };
        for want in [2, 3, 4, 5] {
            advance(&storage, &mut a, 2).unwrap();
            assert_eq!(a.scanned_index, want);
        }
        assert_eq!(a.notes.len(), 4, "the same rows as one unbounded call");
        // With only ML-KEM-768 leaves the budget is exactly `max_rows` leaves, as before.
        let (_d2, legacy, ..) = chain_with_sealed_notes();
        let mut l = Import { vk: alice(), rescan_from_height: 0, scanned_index: 0, notes: Vec::new() };
        advance(&legacy, &mut l, 3).unwrap();
        assert_eq!(l.scanned_index, 3);
    }

    #[test]
    fn disclosed_opens_exactly_the_slots_the_key_sealed() {
        let ledger = genesis_with(7, vec![]).ledger;
        let alice_note = note_for(&alice(), &bob(), 500);
        let change = note_for(&bob(), &bob(), 9_500);
        let payment_key = TxKey([21; 32]);
        let change_key = TxKey([22; 32]);
        let mut bundle = fixtures::bundle(
            &ledger,
            [[31; 8], [32; 8]],
            [alice_note.commitment(), change.commitment()],
            bundle_fee(),
        );
        bundle.envelopes[0] = sealed(&bob(), &alice(), &alice_note, &payment_key);
        bundle.envelopes[1] = seal_note(&bob(), &address_of(&bob()), &change, &change_key).unwrap();
        let tx = randprotocol_core::confidential::StubExecutor::bound(Transaction::shielded(7, bundle, Action::None));

        // The payment key discloses the payment and nothing else.
        let opened = disclosed(&tx, &[], &payment_key);
        assert_eq!(opened.len(), 1);
        assert_eq!((opened[0].output, opened[0].slot), ("bundle", 0));
        assert_eq!((opened[0].cm, opened[0].note), (alice_note.commitment(), alice_note));
        // The change key discloses the change, and a wrong key nothing at all.
        assert_eq!(disclosed(&tx, &[], &change_key).len(), 1);
        assert!(disclosed(&tx, &[], &TxKey([99; 32])).is_empty());

        // A bridge attestation's deposit envelope opens against the chain-computed commitment —
        // and does not open against anything else, so a key lifted from another transaction
        // authenticates for nobody.
        let deposit = note_for(&alice(), &bob(), 1_000);
        let deposit_key = TxKey([23; 32]);
        let attest = Transaction {
            chain_id: 7,
            bundle: None,
            action: Action::BridgeAttest {
                attestation: vec![9; 64],
                recipient: address_of(&alice()),
                r: [5; 8],
                time: 4,
                asset: 1,
                envelope: sealed(&bob(), &alice(), &deposit, &deposit_key),
                pq_signatures: Vec::new(),
            },
        };
        let opened = disclosed(&attest, &[deposit.commitment()], &deposit_key);
        assert_eq!(opened.len(), 1);
        assert_eq!(opened[0].output, "deposit");
        assert_eq!(opened[0].note, deposit);
        assert!(disclosed(&attest, &[], &deposit_key).is_empty(), "no commitment, no opening");
        assert!(disclosed(&attest, &[[6; 8]], &deposit_key).is_empty(), "the AEAD binds the real one");
    }

    /// A `TokenMint`'s envelope and a registration's initial-mint envelope are sealed by the
    /// minter, who can hand over the `TxKey`: each opens against the chain-computed commitment,
    /// and against nothing else.
    #[test]
    fn a_token_mint_and_an_initial_mint_disclose_their_note() {
        use randprotocol_core::ledger::tokens::MintAuthority;
        use randprotocol_core::types::actions::InitialMint;
        let note = Note { from: randprotocol_core::ledger::tokens::MINT_FROM, asset: 2, ..note_for(&alice(), &bob(), 700) };
        let k = TxKey([41; 32]);
        let env = sealed(&bob(), &alice(), &note, &k);
        let mint = Transaction {
            chain_id: 7,
            bundle: None,
            action: Action::TokenMint {
                asset: 2,
                amount: 700,
                recipient: address_of(&alice()),
                r: note.r,
                time: note.time,
                envelope: env.clone(),
                nonce: 0,
                signature: randprotocol_core::Keypair::generate().sign(b"x"),
            },
        };
        let opened = disclosed(&mint, &[note.commitment()], &k);
        assert_eq!(opened.len(), 1);
        assert_eq!((opened[0].output, opened[0].cm), ("token_mint", note.commitment()));
        assert_eq!(opened[0].note, note);
        assert!(disclosed(&mint, &[], &k).is_empty(), "no commitment, no opening");
        assert!(disclosed(&mint, &[[6; 8]], &k).is_empty(), "the AEAD binds the real one");
        assert!(disclosed(&mint, &[note.commitment()], &TxKey([42; 32])).is_empty());

        let register = Transaction {
            chain_id: 7,
            bundle: None,
            action: Action::RegisterToken {
                name: "T".into(),
                symbol: "T".into(),
                decimals: 0,
                authority: MintAuthority::None,
                initial: Some(InitialMint { amount: 700, recipient: address_of(&alice()), r: note.r, time: note.time, envelope: env }),
                salt: [0; 32],
                index: 2,
            },
        };
        let opened = disclosed(&register, &[note.commitment()], &k);
        assert_eq!(opened.len(), 1);
        assert_eq!((opened[0].output, opened[0].note), ("initial_mint", note));
        assert!(disclosed(&register, &[[6; 8]], &k).is_empty());
    }

    /// RPL-2: each payout of an invoke carries its own envelope, opened against its own derived
    /// commitment and reported as `payout` with its place in the transition (pays, then mints).
    #[test]
    fn an_invokes_payouts_disclose_their_notes_by_slot() {
        use randprotocol_core::ledger::program_state::{Inflow, Payout, Transition, PROGRAM_FROM};
        let paid = Note { from: PROGRAM_FROM, ..note_for(&alice(), &bob(), 300) };
        let minted = Note { from: PROGRAM_FROM, asset: 2, ..note_for(&bob(), &alice(), 40) };
        let (k0, k1) = (TxKey([51; 32]), TxKey([52; 32]));
        let payout = |note: &Note, to: &ViewingKey, key: &TxKey| Payout {
            asset: note.asset,
            amount: note.amount,
            recipient: address_of(to),
            r: note.r,
            envelope: sealed(&bob(), to, note, key),
        };
        let tx = Transaction {
            chain_id: 7,
            bundle: None,
            action: Action::Invoke {
                program: randprotocol_core::Hash([7; 32]),
                proof: Vec::new(),
                input_envelope: None,
                transition: Transition {
                    reads: vec![],
                    writes: vec![],
                    inflow: Inflow::None,
                    pays: vec![payout(&paid, &alice(), &k0)],
                    mints: vec![payout(&minted, &bob(), &k1)],
                },
            },
        };
        let derived = [paid.commitment(), minted.commitment()];
        let opened = disclosed(&tx, &derived, &k0);
        assert_eq!(opened.len(), 1);
        assert_eq!((opened[0].output, opened[0].slot, opened[0].cm), ("payout", 0, paid.commitment()));
        assert_eq!(opened[0].note, paid);
        let opened = disclosed(&tx, &derived, &k1);
        assert_eq!(opened.len(), 1);
        assert_eq!((opened[0].output, opened[0].slot, opened[0].note), ("payout", 1, minted));
        assert!(disclosed(&tx, &derived, &TxKey([53; 32])).is_empty());
        // Each envelope is bound to its own leaf: the other payout's commitment opens nothing,
        // and a list that stops short opens only as far as it goes.
        assert!(disclosed(&tx, &[derived[1], derived[0]], &k0).is_empty());
        assert!(disclosed(&tx, &[], &k0).is_empty());
        assert!(disclosed(&tx, &derived[..1], &k1).is_empty());
        assert_eq!(disclosed(&tx, &derived[..1], &k0).len(), 1);
    }

    #[test]
    fn a_faucet_mint_discloses_its_one_note() {
        // A mint carries its commitment and envelope on the wire, like a bundle's outputs, so the
        // key its minter sealed under discloses it — the `rand tx-key` a recipient prints.
        // A faucet note has no sender: the ledger derives its commitment with `from` zero.
        let note = Note { from: [0; 8], ..note_for(&alice(), &bob(), 100) };
        let k = TxKey([31; 32]);
        let ex = randprotocol_zkvm::executor::ZkExecutor::new(randprotocol_zkvm::machine::FriProfile::Test);
        let env = sealed(&bob(), &alice(), &note, &k);
        let mint = Transaction::mint(7, note.pk, note.time, note.r, env, 100, &randprotocol_core::Keypair::generate(), &ex);
        let opened = disclosed(&mint, &[], &k);
        assert_eq!(opened.len(), 1);
        assert_eq!((opened[0].output, opened[0].slot, opened[0].cm), ("mint", 0, note.commitment()));
        assert_eq!(opened[0].note, note);
        assert!(disclosed(&mint, &[], &TxKey([32; 32])).is_empty());
    }
}
