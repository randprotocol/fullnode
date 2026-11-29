//! RPL-3 (final fix wave, I8): the multi-chunk `perp_digest` pinned host-side with the real
//! Poseidon2. `randprotocol-core`'s `golden_vectors` owns `block_words` and `segment` in the
//! shared `perps-v1.json` but cannot name this crate's executor; this test owns the three digest
//! entries beside them, each `perp_digest(PERP_BLOCK, w)` over the deterministic sequence
//! `w[i] = (i as u32).wrapping_mul(2654435761)`:
//!
//! - `digest_4000` — exactly one chunk (`DIGEST_CHUNK_WORDS`);
//! - `digest_4001` — one word into the second chunk;
//! - `digest_8001` — three chunks, the third one word long: the three-chunk boundary, inside the guest's 8 192-word block buffer.
//!
//! durian.market's guest computes the same digest in echo mode; its check compares against these.
//! Regenerate with `PERPS_WRITE_VECTORS=1 cargo test -p randprotocol-zkvm --test perps_vectors`
//! (it rewrites only these three keys).

use randprotocol_core::ledger::perps::{domain, perp_digest, DIGEST_CHUNK_WORDS};
use randprotocol_zkvm::executor::ZkExecutor;
use randprotocol_zkvm::machine::FriProfile;

const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../randprotocol-core/tests/vectors/perps-v1.json");

/// The pinned word sequence: `i · 2654435761 mod 2^32` (Knuth's multiplicative hash constant),
/// so every word differs and none is zero past the first.
fn words(n: usize) -> Vec<u32> {
    (0..n).map(|i| (i as u32).wrapping_mul(2654435761)).collect()
}

fn digests() -> serde_json::Map<String, serde_json::Value> {
    let zk = ZkExecutor::new(FriProfile::Test);
    let mut m = serde_json::Map::new();
    for n in [4000usize, 4001, 8001] {
        m.insert(format!("digest_{n}"), serde_json::json!(perp_digest(&zk, domain::BLOCK, &words(n))));
    }
    m
}

#[test]
fn the_multi_chunk_digests_are_pinned_with_the_real_poseidon2() {
    assert_eq!(DIGEST_CHUNK_WORDS, 4000, "4000 and 4001 are the chunk boundary");
    let ours = digests();
    let read = || -> serde_json::Map<String, serde_json::Value> {
        serde_json::from_str(&std::fs::read_to_string(PATH).expect("perps-v1.json exists")).unwrap()
    };
    if std::env::var("PERPS_WRITE_VECTORS").is_ok() {
        let mut map = read();
        map.extend(ours.clone());
        std::fs::write(PATH, serde_json::to_string_pretty(&serde_json::Value::Object(map)).unwrap()).unwrap();
    }
    let on_disk = read();
    for (k, v) in &ours {
        assert_eq!(on_disk.get(k), Some(v), "perps-v1.json's {k} is stale or missing");
    }
    // Three distinct digests: the length word and the chunking both move it.
    assert_ne!(ours["digest_4000"], ours["digest_4001"]);
    assert_ne!(ours["digest_4001"], ours["digest_8001"]);
}

/// Engine v2 fork: the contract's vector for the two new inputs (durian.market
/// docs/perp-engine-v2-node-interface.md §2), built with the ledger's own `PerpInput::words` and
/// hashed with the real Poseidon2 — the block digest a node records for a fork block with an
/// `Upgrade { pool: 0x12_3456_789a }`, a `RefundableDeposit` and its `Close`.
#[test]
fn the_engine_v2_contract_vector_is_the_ledgers_digest() {
    use randprotocol_core::ledger::perps::{PerpInput, PerpPrice};
    let account: [u32; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
    let request: [u32; 8] = [11, 12, 13, 14, 15, 16, 17, 18];
    let mut w = Vec::new();
    PerpInput::Upgrade { pool: 0x12_3456_789a }.words(&mut w);
    PerpInput::RefundableDeposit { account, amount: 500_000_000, request }.words(&mut w);
    PerpInput::Close { height: 140_001, time_ms: 1_700_000_000_000, medians: vec![PerpPrice { market: 0, price: 2_000_000_000 }] }
        .words(&mut w);
    assert_eq!(
        w,
        vec![
            6, 878082202, 18, //
            7, 1, 2, 3, 4, 5, 6, 7, 8, 500000000, 0, 11, 12, 13, 14, 15, 16, 17, 18, //
            5, 140001, 0, 3487918080, 395, 1, 0, 2000000000, 0,
        ],
        "the contract's words"
    );
    let zk = ZkExecutor::new(FriProfile::Test);
    let d = perp_digest(&zk, domain::BLOCK, &w);
    assert_eq!(randprotocol_core::notes::word8_to_hex(&d), "b35e84bb30f7de08e66f734853d86b434242af338e95b9480b9e386385abb8e8");
}
