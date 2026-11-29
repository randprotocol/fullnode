mod common;
use randprotocol_core::confidential::{ConfidentialError, ConfidentialExecutor};
use randprotocol_core::program::{program_id, ProgramRecord};
use randprotocol_zkvm::executor::{prove, ZkExecutor};
use randprotocol_zkvm::guests;
use randprotocol_zkvm::machine::{Backend, FriProfile};
use std::sync::OnceLock;

fn record(p: &randprotocol_zkvm::isa::Program) -> ProgramRecord {
    let ex = ZkExecutor::new(FriProfile::Test);
    let code_hash = ex.check_program(p.base_pc, &p.words).unwrap();
    ProgramRecord {
        id: program_id(p.base_pc, &p.words),
        base_pc: p.base_pc,
        words: p.words.clone(),
        code_hash,
        deployed_at: 0,
        public_digest: None,
        public_len: 0,
    }
}

/// One proof shared by every test (proving takes ~20 s).
fn shared() -> &'static (Vec<u8>, [u32; 8], u8) {
    static P: OnceLock<(Vec<u8>, [u32; 8], u8)> = OnceLock::new();
    P.get_or_init(|| prove(FriProfile::Test, &guests::private_payment(1000), &[400, 250, 300, 75], &[], None, Backend::Cpu, None).unwrap())
}

#[test]
fn verifies_a_real_proof_and_reports_outputs() {
    let p = guests::private_payment(1000);
    let (proof, outputs, tier) = shared();
    let ex = ZkExecutor::new(FriProfile::Test);
    let rec = record(&p);
    let out = ex.verify_call(&rec, proof).unwrap();
    assert_eq!((out.keccak_log_height, out.sha256_log_height), (0, 0), "fib calls no hash syscall");
    assert_eq!(out.gas_max(), randprotocol_core::gas::gas_max(out.tier, 0, 0));
    // Constraint set 8: a proof made under the default options declares the header's ceiling.
    assert_eq!(out.gas_limit, randprotocol_core::gas::gas_max(out.tier, out.keccak_log_height, out.sha256_log_height));
    assert_eq!(ex.decode_call(&rec, proof).unwrap().gas_limit, out.gas_limit);
    assert_eq!(ex.bundle_gas_limit(proof).unwrap(), Some(out.gas_limit), "bundle_gas_limit decodes any canonical proof");
    assert_eq!(out.tier, *tier);
    assert_eq!(out.outputs, *outputs);
    assert_eq!(out.outputs[0], 1, "sum 1025 >= 1000 -> transfer");
    assert_eq!(out.outputs[1], 0);
    assert_eq!(out.outputs[2], 1025 - 1000, "pays the surplus");
    assert_eq!(ex.cached_keys(), 1);
    ex.warm(&rec);
    // `warm` precomputes the keys for tiers 10, 12 and 14 (the tiers real guests land on;
    // warming every tier would build the Poseidon2 chip's 2^22-row preprocessed table on a
    // 2-vCPU validator at deploy time) crossed with the input-height classes a call can still be
    // pooled with. Since COV-2 / INT-6 that is one class: the prover floors every private table at
    // `MIN_PRIVATE_TABLE_LOG_HEIGHT` (2^7 rows, so the hiding PCS's 80 queries + 2 OOD points
    // never outnumber its random rows), the pool refuses a call below it, and a 4-word call —
    // `private_payment`, verified above at tier 10 — lands exactly on the floor. Warming the old
    // `input::MIN_LOG_HEIGHT` class too would spend three key builds and three cache slots per
    // program on a shape no call can use. 3 tiers * 1 class = 3 combinations; the (tier 10,
    // floored input) key is already cached from the verify above and is reused, not
    // double-counted, so three cached keys in total.
    assert_eq!(
        ex.cached_keys(),
        3,
        "warm precomputes keys for tiers 10, 12, 14 at the floored input height, reusing the cached one"
    );
    let t = std::time::Instant::now();
    ex.verify_call(&rec, proof).unwrap();
    assert!(t.elapsed().as_millis() < 500, "cached verify took {:?}", t.elapsed());
}

#[test]
fn rejects_wrong_program_tampered_bytes_and_wrong_profile() {
    let p = guests::private_payment(1000);
    let (proof, _, _) = shared();
    let ex = ZkExecutor::new(FriProfile::Test);
    let other = guests::private_payment(1001);
    assert!(matches!(ex.verify_call(&record(&other), proof), Err(ConfidentialError::InvalidProof(_))));
    let mut bad = proof.clone();
    let mid = bad.len() / 2;
    bad[mid] ^= 1;
    assert!(ex.verify_call(&record(&p), &bad).is_err());
    assert_eq!(ex.verify_call(&record(&p), b"nope"), Err(ConfidentialError::MalformedProof));
    let prod = ZkExecutor::new(FriProfile::Production);
    assert!(prod.verify_call(&record(&p), proof).is_err(), "a test-profile proof must not pass a production verifier");
}

#[test]
fn check_program_rejects_bad_words() {
    let ex = ZkExecutor::new(FriProfile::Test);
    assert!(matches!(ex.check_program(0, &[0xffff_ffff]), Err(ConfidentialError::BadInstruction { index: 0, .. })));
    assert!(ex.check_program(0, &[0x13]).is_ok());
    assert!(ex.check_program(2, &[0x13]).is_err(), "base_pc must be word aligned");
    assert!(ex.check_program(0, &[]).is_err());
}

/// ZH4 (2026-09-12 zk audit, ours not `research`'s): `base_pc + 4*len` must not wrap the u32 pc
/// space, or `instr_at`/`Program::pc_of` could never address the tail of the program. Two words
/// at `u32::MAX - 3` puts the last word's address one past the wrap; one word lands exactly on
/// it and still fits.
#[test]
fn zh4_rejects_a_program_that_wraps_the_u32_pc_space() {
    let ex = ZkExecutor::new(FriProfile::Test);
    assert!(ex.check_program(u32::MAX - 3, &[0x13, 0x13]).is_err(), "two words wraps");
    assert!(ex.check_program(u32::MAX - 3, &[0x13]).is_ok(), "one word exactly fits");
}

#[test]
fn private_payment_emits_no_transfer_below_threshold() {
    let (_, outputs, _) = prove(FriProfile::Test, &guests::private_payment(2000), &[400, 250, 300, 75], &[], None, Backend::Cpu, None).unwrap();
    assert_eq!(outputs, [0; 8]);
}

/// `prove` names the backend it runs on; `Backend::Cpu` is the same proof the other tests verify.
#[test]
fn prove_takes_a_backend_and_cpu_is_unchanged() {
    let p = guests::private_payment(1000);
    let (proof, outputs, tier) =
        prove(FriProfile::Test, &p, &[400, 250, 300, 75], &[], None, randprotocol_zkvm::machine::Backend::Cpu, None).unwrap();
    let ex = ZkExecutor::new(FriProfile::Test);
    let out = ex.verify_call(&record(&p), &proof).unwrap();
    assert_eq!((out.outputs, out.tier), (outputs, tier));
}

/// A program deployed with a public input (the call limits, spec §5): `verify_call` compares the
/// proof's `pv::PUB0..7` with the record's deploy-time digest, never re-hashing any words.
#[test]
fn a_call_is_checked_against_the_records_public_digest() {
    use randprotocol_zkvm::machine::Machine;
    let m = Machine::new(FriProfile::Test);
    let p = guests::public_echo();
    let public = [11u32, 22, 33, 44];
    let ex = ZkExecutor::new(FriProfile::Test);
    assert_eq!(ex.public_digest(&public), randprotocol_zkvm::hash::public_digest(&public));
    let with = ProgramRecord {
        id: randprotocol_core::program::program_id_with_public(p.base_pc, &p.words, &public),
        public_digest: Some(ex.public_digest(&public)),
        public_len: public.len() as u32,
        ..record(&p)
    };
    let (proof, exec) = m.prove(&p, &[], &public, None).unwrap();
    let proof = proof.to_bytes();
    let out = ex.verify_call(&with, &proof).expect("proved with the program's public input");
    assert_eq!(out.outputs, exec.outputs);
    let public_values = |r: Result<_, ConfidentialError>| match r {
        Err(ConfidentialError::InvalidProof(e)) => e == "PublicValues",
        _ => false,
    };
    // Other words, and the empty input, against the same program.
    let (other, _) = m.prove(&p, &[], &[11, 22, 33, 45], None).unwrap();
    assert!(public_values(ex.verify_call(&with, &other.to_bytes())));
    // A record without a digest takes only the empty input: the same proof is refused.
    assert!(public_values(ex.verify_call(&record(&p), &proof)));
    // The empty input against a program deployed with one (a guest that never reads its public
    // segment still commits to it, so the empty-input proof is a different statement).
    let f = guests::fib(10);
    let fib_with = ProgramRecord { public_digest: Some(ex.public_digest(&public)), public_len: public.len() as u32, ..record(&f) };
    let (empty, _) = m.prove(&f, &[], &[], None).unwrap();
    assert!(public_values(ex.verify_call(&fib_with, &empty.to_bytes())));
    let (committed, _) = m.prove(&f, &[], &public, None).unwrap();
    assert!(ex.verify_call(&fib_with, &committed.to_bytes()).is_ok());
}

/// A program deployed without a public input keeps its old id and still verifies `&[]` proofs.
#[test]
fn a_program_without_a_public_input_keeps_its_id_and_its_empty_input_proofs() {
    let p = guests::private_payment(1000);
    let rec = record(&p);
    assert_eq!(rec.id, randprotocol_core::program::program_id_with_public(p.base_pc, &p.words, &[]));
    assert_eq!(rec.public_digest, None);
    let (proof, outputs, _) = shared();
    assert_eq!(ZkExecutor::new(FriProfile::Test).verify_call(&rec, proof).unwrap().outputs, *outputs);
}

/// `warm` precomputes the verifier key a call against a program with a public input needs: the
/// public table's height follows the record's `public_len`, so after warming, a call's verify
/// builds no new key.
#[test]
fn a_program_with_a_public_input_is_warmed() {
    use randprotocol_zkvm::machine::Machine;
    let p = guests::public_echo();
    // Past 128 words: constraint set 7 floors the public table at 2^7 rows, so any shorter segment
    // shares the empty segment's height class (nine words did through constraint set 6).
    let public: Vec<u32> = (1..=200u32).map(|i| i * 11).collect();
    let ex = ZkExecutor::new(FriProfile::Test);
    let rec = ProgramRecord {
        public_digest: Some(ex.public_digest(&public)),
        public_len: public.len() as u32,
        ..record(&p)
    };
    let (proof, _) = Machine::new(FriProfile::Test).prove(&p, &[], &public, Some(randprotocol_zkvm::machine::Tier(10))).unwrap();
    assert_eq!(proof.public_log_height, randprotocol_zkvm::tables::public::public_log_height(public.len()));
    assert_ne!(proof.public_log_height, randprotocol_zkvm::tables::public::public_log_height(0), "a class of its own");
    ex.warm(&rec);
    let warmed = ex.cached_keys();
    ex.verify_call(&rec, &proof.to_bytes()).unwrap();
    assert_eq!(ex.cached_keys(), warmed, "the call's key was already warm");
}

/// Canonical proof decoding (final review): `postcard::from_bytes` ignores trailing bytes and
/// accepts overlong varints, so the executor re-encodes and compares. An honest proof passes; the
/// same proof with one trailing byte, or with its leading `tier` varint re-encoded overlong,
/// decodes to the same `Proof` and is still refused, as `MalformedProof`.
#[test]
fn a_call_proof_must_be_canonically_encoded() {
    let p = guests::private_payment(1000);
    let (proof, outputs, _) = shared();
    let ex = ZkExecutor::new(FriProfile::Test);
    let rec = record(&p);
    assert_eq!(ex.verify_call(&rec, proof).unwrap().outputs, *outputs, "the honest encoding passes");
    assert!(randprotocol_zkvm::executor::decode_canonical(proof).is_ok());

    let mut trailing = proof.clone();
    trailing.push(0);
    assert!(postcard::from_bytes::<randprotocol_zkvm::machine::Proof>(&trailing).is_ok(), "postcard alone accepts it");
    assert_eq!(ex.verify_call(&rec, &trailing), Err(ConfidentialError::MalformedProof));

    // `Proof.tier` is the first field, a `usize` varint; an honest tier is < 128, one byte.
    assert!(proof[0] < 0x80);
    let mut overlong = vec![proof[0] | 0x80, 0x00];
    overlong.extend_from_slice(&proof[1..]);
    let decoded = postcard::from_bytes::<randprotocol_zkvm::machine::Proof>(&overlong).expect("postcard alone accepts it");
    assert_eq!(decoded.to_bytes(), *proof, "the same proof, differently encoded");
    assert_eq!(ex.verify_call(&rec, &overlong), Err(ConfidentialError::MalformedProof));
}

/// The early reject (final review): a call whose declared public-table height is not the one the
/// record's `public_len` implies is refused as `PublicValues` before `Machine::verify`, so it builds
/// no verifier key.
#[test]
fn a_call_with_the_wrong_public_height_is_refused_before_verify() {
    use randprotocol_zkvm::machine::Machine;
    use randprotocol_zkvm::tables::public::public_log_height;
    // Past 128 words, for the same reason as `a_program_with_a_public_input_is_warmed`: four words
    // declare the empty segment's height since constraint set 7's 2^7 floor.
    let public: Vec<u32> = (1..=200u32).collect();
    let f = guests::fib(10);
    let ex = ZkExecutor::new(FriProfile::Test);
    let with = ProgramRecord { public_digest: Some(ex.public_digest(&public)), public_len: public.len() as u32, ..record(&f) };
    assert_ne!(public_log_height(0), public_log_height(public.len()), "the test needs two height classes");
    let (empty, _) = Machine::new(FriProfile::Test).prove(&f, &[], &[], None).unwrap();
    assert_eq!(empty.public_log_height, public_log_height(0));
    let before = ex.cached_keys();
    assert_eq!(
        ex.verify_call(&with, &empty.to_bytes()),
        Err(ConfidentialError::InvalidProof("PublicValues".into()))
    );
    assert_eq!(ex.cached_keys(), before, "no verifier key was built for the refused call");
}

/// The program-height pin (deep scan 2026-09-24, zkvm): a call proof's `program_log_height` is
/// exactly what the prover derives from the deployed program's word count
/// (`program_log_height(record.words.len())`, `Machine::prove`), so any other declared height
/// is a proof over a different program table — refused before `Machine::verify`, which would
/// otherwise build (and cache, evicting an honest one) a verifier key for the junk height and
/// only then fail on the batch.
#[test]
fn a_call_with_the_wrong_program_height_is_refused_before_verify() {
    use randprotocol_zkvm::machine::Machine;
    use randprotocol_zkvm::tables::program::program_log_height;
    let f = guests::fib(10);
    let ex = ZkExecutor::new(FriProfile::Test);
    let rec = record(&f);
    let (mut proof, _) = Machine::new(FriProfile::Test).prove(&f, &[], &[], None).unwrap();
    assert_eq!(proof.program_log_height, program_log_height(rec.words.len()), "the prover's own rule");
    ex.verify_call(&rec, &proof.to_bytes()).expect("the honest header verifies");
    let before = ex.cached_keys();
    // One class up, with `degree_bits` edited to match (the program instance is first in
    // `chips()` order; `+ 1` is the hiding config's `is_zk`, already folded into the entry).
    proof.program_log_height += 1;
    proof.batch.degree_bits[0] += 1;
    let err = ex.verify_call(&rec, &proof.to_bytes()).expect_err("a different program table");
    assert!(matches!(err, ConfidentialError::InvalidProof(_)), "{err}");
    assert_eq!(ex.cached_keys(), before, "no verifier key was built for the refused call ({err})");
}

/// The input-height bound (same scan): a call's private-input width is unknown to the chain,
/// but it is bounded by the tier — every input word costs a quarter of a digest cycle, so at
/// tier `t` the input table never honestly exceeds `2^(t+2)` rows (`executor::
/// max_input_log_height`). A declaration past that is refused before any key is built.
#[test]
fn a_call_with_an_input_height_past_the_tiers_bound_is_refused_before_verify() {
    use randprotocol_zkvm::executor::max_input_log_height;
    use randprotocol_zkvm::machine::{Machine, Tier};
    let f = guests::fib(10);
    let ex = ZkExecutor::new(FriProfile::Test);
    let rec = record(&f);
    let (mut proof, _) = Machine::new(FriProfile::Test).prove(&f, &[], &[], Some(Tier(10))).unwrap();
    let bound = max_input_log_height(Tier(10));
    assert!(bound < randprotocol_zkvm::tables::input::MAX_LOG_HEIGHT, "the flat range alone would admit it");
    ex.verify_call(&rec, &proof.to_bytes()).expect("the honest header verifies");
    let before = ex.cached_keys();
    // The input instance is eighth in `chips()` order (program, cpu, memory, alu, range,
    // nibble, poseidon2, input, …).
    let delta = bound + 1 - proof.input_log_height;
    proof.input_log_height = bound + 1;
    proof.batch.degree_bits[7] += delta as usize;
    let err = ex.verify_call(&rec, &proof.to_bytes()).expect_err("past what tier 10 can read");
    assert!(matches!(err, ConfidentialError::InvalidProof(_)), "{err}");
    assert_eq!(ex.cached_keys(), before, "no verifier key was built for the refused call ({err})");
}

/// The tier cap (same scan, the load-bearing half): a legal tier-20 header — every range check
/// satisfiable from public data, `degree_bits` consistent — used to reach `Machine::verify`,
/// which built the tier-20 verifier key (216 s and 6.5 GB at the production profile) before
/// looking at a single byte of STARK data. A call above `MAX_CALL_TIER` is refused as
/// `CallTierTooHigh` before any key is built, in well under a second.
#[test]
fn a_call_declaring_a_tier_above_the_cap_is_refused_before_any_key_is_built() {
    use randprotocol_zkvm::executor::MAX_CALL_TIER;
    use randprotocol_zkvm::machine::{Machine, Tier};
    use randprotocol_zkvm::tables::cpu::pv;
    let f = guests::fib(10);
    let ex = ZkExecutor::new(FriProfile::Test);
    let rec = record(&f);
    let m = Machine::new(FriProfile::Test);
    let (mut proof, _) = m.prove(&f, &[], &[], None).unwrap();
    assert!(proof.tier.0 as u8 <= MAX_CALL_TIER, "fib(10) lands under the cap");
    let before = ex.cached_keys();
    // The header an attacker submits: tier 20, everything else honest and self-consistent —
    // the public value the tier check reads, the memory floor the range check demands, and the
    // degree bits `verify` compares.
    proof.tier = Tier(20);
    proof.public_values[pv::TIER] = 20;
    proof.mem_log_height = Tier(20).min_mem_log_height();
    proof.batch.degree_bits = m.log_ext_degrees_pub(
        proof.tier,
        proof.program_log_height,
        proof.input_log_height,
        proof.keccak_log_height,
        proof.sha256_log_height,
        proof.public_log_height,
        proof.mem_log_height,
    );
    let t = std::time::Instant::now();
    let err = ex.verify_call(&rec, &proof.to_bytes()).expect_err("tier 20 is above the cap");
    assert_eq!(err, ConfidentialError::CallTierTooHigh { tier: 20, max: MAX_CALL_TIER });
    assert_eq!(ex.cached_keys(), before, "no verifier key was built for the refused call");
    assert!(t.elapsed().as_secs() < 1, "refused in {:?}, not after a key build", t.elapsed());
}

/// And the honest side of the three pins: a real proof at its own tier, program height and
/// input height still verifies, building exactly its one key.
#[test]
fn an_honest_call_proof_still_verifies_under_the_header_pins() {
    use randprotocol_zkvm::machine::Machine;
    let f = guests::fib(10);
    let ex = ZkExecutor::new(FriProfile::Test);
    let rec = record(&f);
    let (proof, exec) = Machine::new(FriProfile::Test).prove(&f, &[], &[], None).unwrap();
    let out = ex.verify_call(&rec, &proof.to_bytes()).expect("honest");
    assert_eq!(out.outputs, exec.outputs);
    assert_eq!(out.tier, proof.tier.0 as u8);
    assert_eq!(ex.cached_keys(), 1, "the honest key, and only it");
}

/// The keccak cap (same scan, second half): the tier cap alone still admitted a tier-14 header
/// declaring `keccak_log_height = 19` (the tier's own honest bound), whose key is 2^19 rows of
/// 99 preprocessed columns — measured with the harness below at 209 s and 10 GB together with
/// the sha256 table's 2^20, worse than the tier-20 header the finding started from. A call's
/// keccak height is capped at `MAX_CALL_KECCAK_LOG_HEIGHT`, refused before any key is built.
#[test]
fn a_call_with_a_keccak_height_past_the_call_cap_is_refused_before_verify() {
    use randprotocol_zkvm::executor::MAX_CALL_KECCAK_LOG_HEIGHT;
    use randprotocol_zkvm::machine::{Machine, Tier};
    let p = guests::keccak_demo(b"hi");
    let ex = ZkExecutor::new(FriProfile::Test);
    let rec = record(&p);
    let m = Machine::new(FriProfile::Test);
    // Tier 12, so the tier's own bound (`klh <= t + 5`) admits the height the cap refuses.
    let (mut proof, _) = m.prove(&p, &[], &[], Some(Tier(12))).unwrap();
    // One block, floored at 128 rows by the prover's private-data floor (circuits COV-2 / INT-6;
    // was 5) — still far under the call cap, so the honest header verifies below.
    assert_eq!(proof.keccak_log_height, 7, "one permutation, floored at 128 rows");
    let over = MAX_CALL_KECCAK_LOG_HEIGHT + 1;
    assert!(
        over <= Tier(12).max_keccak_log_height().min(randprotocol_zkvm::tables::keccak::MAX_LOG_HEIGHT),
        "the test needs a height only the call cap refuses"
    );
    ex.verify_call(&rec, &proof.to_bytes()).expect("the honest header verifies");
    let before = ex.cached_keys();
    proof.keccak_log_height = over;
    proof.batch.degree_bits = m.log_ext_degrees_pub(
        proof.tier,
        proof.program_log_height,
        proof.input_log_height,
        proof.keccak_log_height,
        proof.sha256_log_height,
        proof.public_log_height,
        proof.mem_log_height,
    );
    let err = ex.verify_call(&rec, &proof.to_bytes()).expect_err("past the call cap");
    assert!(matches!(err, ConfidentialError::InvalidProof(_)), "{err}");
    assert_eq!(ex.cached_keys(), before, "no verifier key was built for the refused call ({err})");
}

/// And the sha256 table's cap, `MAX_CALL_SHA256_LOG_HEIGHT`, on identical terms.
#[test]
fn a_call_with_a_sha256_height_past_the_call_cap_is_refused_before_verify() {
    use randprotocol_zkvm::executor::MAX_CALL_SHA256_LOG_HEIGHT;
    use randprotocol_zkvm::machine::{Machine, Tier};
    let p = guests::sha256_demo();
    let ex = ZkExecutor::new(FriProfile::Test);
    let rec = record(&p);
    let m = Machine::new(FriProfile::Test);
    let (mut proof, _) = m.prove(&p, &[], &[], Some(Tier(12))).unwrap();
    // One block plus one padding block since the private-data floor (COV-2 / INT-6; was 6).
    assert_eq!(proof.sha256_log_height, 7, "one compression, floored at 128 rows");
    let over = MAX_CALL_SHA256_LOG_HEIGHT + 1;
    assert!(over <= Tier(12).max_sha256_log_height(), "the test needs a height only the call cap refuses");
    ex.verify_call(&rec, &proof.to_bytes()).expect("the honest header verifies");
    let before = ex.cached_keys();
    proof.sha256_log_height = over;
    proof.batch.degree_bits = m.log_ext_degrees_pub(
        proof.tier,
        proof.program_log_height,
        proof.input_log_height,
        proof.keccak_log_height,
        proof.sha256_log_height,
        proof.public_log_height,
        proof.mem_log_height,
    );
    let err = ex.verify_call(&rec, &proof.to_bytes()).expect_err("past the call cap");
    assert!(matches!(err, ConfidentialError::InvalidProof(_)), "{err}");
    assert_eq!(ex.cached_keys(), before, "no verifier key was built for the refused call ({err})");
}

/// Constraint set 9 (private multisig phase 4, spec §4.2): the keccak cap's sibling. A modq table
/// is the msauth guest's alone, so a call, a hardened call, an invoke and a state proof declaring
/// one are refused by header before any key is built — otherwise any caller could make a
/// validator build modq-bearing call keys, the DoS the call tier cap closed. The proof here is an
/// honest tier-10 one-NTT run (`executor::fixtures`), so only the modq rule refuses it.
#[test]
fn a_call_declaring_a_modq_table_is_refused_before_verify() {
    use randprotocol_zkvm::executor::fixtures::one_modq_ntt_program;
    use randprotocol_zkvm::machine::{Machine, ProveOptions, Tier};
    let p = one_modq_ntt_program();
    let ex = ZkExecutor::new(FriProfile::Test);
    let rec = record(&p);
    let (proof, _) = Machine::new(FriProfile::Test).prove_with_options(&p, &[], &[], Some(Tier(10)), ProveOptions::default()).unwrap();
    assert_eq!(proof.modq_log_height, 10);
    let bytes = proof.to_bytes();
    let modq = |r: Result<randprotocol_core::program::CallOutcome, ConfidentialError>| match r {
        Err(ConfidentialError::InvalidProof(why)) => assert!(why.contains("declares no modq table"), "{why}"),
        other => panic!("{:?}", other.map(|o| o.tier)),
    };
    modq(ex.verify_call(&rec, &bytes));
    modq(ex.verify_call_hardened(&rec, &bytes, &[0; 8]));
    modq(ex.decode_call_hardened(&rec, &bytes, &[0; 8]));
    modq(ex.verify_invoke(&rec, &bytes, &[0; 8]));
    modq(ex.verify_perp(&p.digest(), 14, &[], &bytes));
    assert_eq!(ex.cached_keys(), 0, "no verifier key was built for a modq-bearing call");
}

/// Measurement, not a check (`#[ignore]`d): builds one call verifier key at the *production*
/// profile and prints its wall time — run under `/usr/bin/time -l` for the peak RSS. The shape
/// comes from `RAND_KEY_SHAPE="tier,plh,ilh,klh,slh,pubh"`, so the worst admissible header under
/// `MAX_CALL_TIER` can be costed without proving anything (the deep scan's tier-20 number,
/// 216 s / 6.5 GB, was measured this way).
#[test]
#[ignore]
fn measure_a_call_verifier_key_build_at_the_production_profile() {
    use randprotocol_zkvm::machine::{Machine, Tier};
    let shapes = std::env::var("RAND_KEY_SHAPE").unwrap_or_else(|_| "14,14,3,0,0,2".into());
    let m = Machine::new(FriProfile::Production);
    // Several shapes separated by `;` are built in order in the one process, so the process's
    // peak RSS then also shows what the key cache *retains* per key, not only a build's peak.
    for shape in shapes.split(';') {
        let v: Vec<u8> = shape.split(',').map(|x| x.trim().parse().unwrap()).collect();
        assert_eq!(v.len(), 6, "tier,plh,ilh,klh,slh,pubh");
        let t = std::time::Instant::now();
        let _ = m.verifier_key(Tier(v[0] as usize), v[1], v[2], v[3], v[4], v[5]);
        println!("verifier key {shape}: {:.1?} ({} cached)", t.elapsed(), m.cached_keys());
    }
}

/// A record of `len` words at `base_pc` 0 with no public input — all `warm` reads of it is the
/// word count (the program table's height) and `public_len`, so the words need not decode.
fn synthetic_record(len: usize, public_len: u32) -> ProgramRecord {
    let words = vec![0u32; len];
    ProgramRecord {
        id: program_id(0, &words),
        base_pc: 0,
        words,
        code_hash: vec![0; 32],
        deployed_at: 0,
        public_digest: None,
        public_len,
    }
}

/// The smallest program with program-table log height `h` (`program_log_height(len)` is the log of
/// `max(len + 1, 128)` rounded up to a power of two since constraint set 7's floor — `max(len + 1,
/// 16)` before it — so `h = 7` is every length up to 127 and each `h ≥ 8` starts at `2^(h−1)` words).
fn words_for_log_height(h: u8) -> usize {
    if h <= 7 {
        1
    } else {
        1 << (h - 1)
    }
}

/// CPUV-1 / ZKV-10: the bundle verifier key survives every program shape a deploy can warm after
/// it. `Machine`'s key cache is a 64-entry FIFO (`get` does not refresh an entry), `warm` builds
/// 3 tiers × 2 input heights = 6 keys per new (program height, public height) pair, and the
/// bundle's key went in first at startup, so eleven deploys of new shapes pushed it out and the
/// next bundle not already in the verified set paid a tier-14 key build inside consensus (~3.3 s
/// at the production profile). The bundle guest now has a `Machine` of its own, which program
/// shapes never touch.
///
/// Audit v6 HB-4: since constraint set 7 (#54) the cache is a 64-key LRU, and the timing check at
/// the end alone stayed green with the bundle key built into the shared program-key `Machine`
/// (the mutation control `CPUV-1` in `scripts/mutation-controls.sh`): these shapes no longer
/// overflow it. So the separation is asserted directly — the bundle key is in the bundle's own
/// cache (`cached_bundle_keys`) and never in the program cache (`cached_keys`), before and after
/// the program shapes.
#[test]
fn the_bundle_key_survives_eleven_program_shapes_warmed_after_it() {
    let ex = ZkExecutor::new(FriProfile::Test);
    let empty = ex.cached_keys();
    ex.warm_bundle();
    assert_eq!(ex.cached_bundle_keys(), 1, "warm_bundle builds the bundle key in the bundle's own Machine");
    assert_eq!(ex.cached_keys(), empty, "the bundle key went into the shared program-key cache");
    // Twelve distinct (program height, public height) pairs. Constraint set 7 floors both tables
    // at 2^7, so program heights 4–6 no longer exist; the public height supplies the second axis.
    for h in 7u8..=12 {
        for public_len in [0u32, 200] {
            let rec = synthetic_record(words_for_log_height(h), public_len);
            assert_eq!(randprotocol_zkvm::tables::program::program_log_height(rec.words.len()), h);
            ex.warm(&rec);
        }
    }
    let programs = ex.cached_keys();
    assert!(programs > empty, "the program shapes were warmed into the program cache");
    let t = std::time::Instant::now();
    ex.warm_bundle();
    let took = t.elapsed();
    assert!(took.as_millis() < 100, "the bundle key was rebuilt ({took:?}): evicted by the program shapes");
    assert_eq!(ex.cached_bundle_keys(), 1, "still exactly the one bundle key");
    assert_eq!(ex.cached_keys(), programs, "a bundle warm touched the program cache");
}

/// CPUV-1 (b): warm-ups are serialised node-wide. `warm_new_programs` spawns a blocking task per
/// deploy-carrying commit and the startup warm runs beside them, so without a lock several key
/// builds ran at once (six overlapping peaked at 1.58 GB on a 2 GB droplet). At most one `warm` or
/// `warm_bundle` body runs at a time now, whichever thread calls it.
#[test]
fn concurrent_warms_never_build_in_parallel() {
    let ex = ZkExecutor::new(FriProfile::Test);
    std::thread::scope(|s| {
        for h in 5u8..=8 {
            let ex = &ex;
            s.spawn(move || ex.warm(&synthetic_record(words_for_log_height(h), 0)));
        }
        s.spawn(|| ex.warm_bundle());
    });
    assert_eq!(ex.peak_concurrent_warms(), 1, "two warm-ups ran their key builds at once");
}

/// Constraint set 8 (spec 2026-09-28 §3.2, §9, task B5): the wallet declares its own limit. A
/// call proved with `gas_limit: Some(exact + 5)` publishes exactly that in `pv::GAS`, and the
/// chain's verifier reads it back as `CallOutcome::gas_limit` — the value the ledger charges.
/// `exact` is the dry run's (`dry_run_call`), which is `gas::gas_of` over the emulator's run.
#[test]
fn a_call_proved_with_a_declared_limit_publishes_exactly_it() {
    use randprotocol_zkvm::executor::{dry_run_call, prove_call};
    use randprotocol_zkvm::tables::cpu::pv;
    let p = guests::private_payment(1000);
    let inputs = [400, 250, 300, 75];
    let run = dry_run_call(&p, &inputs, &[]).unwrap();
    let exec = randprotocol_zkvm::emulator::execute(&p, &inputs, &[], 1 << 22).unwrap();
    assert_eq!(run.gas, randprotocol_zkvm::gas::gas_of(&p, &inputs, &[], &exec.events), "the dry run's gas is gas_of");
    let (bytes, _, tier, _) = prove_call(
        FriProfile::Test,
        &p,
        &inputs,
        &[],
        None,
        Backend::Cpu,
        randprotocol_zkvm::call_envelope::FALLBACK_MAX_CALL_INPUT_WORDS,
        Some(run.gas + 5),
    )
    .unwrap();
    assert_eq!(tier, run.tier, "the dry run picks the prover's tier");
    let proof = randprotocol_zkvm::executor::decode_canonical(&bytes).unwrap();
    assert_eq!(proof.public_values[pv::GAS], run.gas + 5);
    let out = ZkExecutor::new(FriProfile::Test).verify_call(&record(&p), &bytes).unwrap();
    assert_eq!(out.gas_limit, run.gas + 5, "the chain charges the declared limit");
}

// ──────── Audit v6 ZKV-5 (issue #95): the digest-prefix rows are metered at 1, not at 3 ────────
//
// Constraint set 8's meter (`tables/cpu.rs`'s `GAS` column, `gas::gas_of`) weighs every cpu row
// at 1 and adds `+2` on a `POSEIDON2` absorb row (`IS_HASH`) for the permutation it pulls into
// the poseidon2 table. The digest-prefix rows — `IS_DIGEST` (the program's `hc`), `IS_INDIGEST`
// (the salt row and `H_IN`) and `IS_PUBDIGEST` (`H_PUB`) — each pull one permutation too (they
// are in the AIR's `is_hash_or_digest`, which gates the `POSEIDON2` lookup, and
// `build_traces_inner` counts them against `Tier::poseidon2_height`), yet the first-row pin is
// `GAS = 1` and `w_next` adds the surcharge on `n(IS_HASH)` alone. So a run's metered gas is
// `2 · prefix_rows` below its permutation-weighted figure. Pricing accuracy only: a Call pays
// `gas_price · GAS_LIMIT`, and `gas_max`'s `2^(t−2)` term bounds every permutation a tier can
// hold, prefix or absorb, so the ceiling still holds. The fix is in the AIR (`w_next` and the
// first-row pin) and in `gas_of`, which moves every verifier key — constraint set 9. The chain
// cannot price it in the meantime: the input-digest rows depend on the private input's length,
// which the salted `H_IN` keeps private by design. These tests pin the under-count so the
// re-vendor that fixes it goes red here and the pin is updated knowingly, never silently.
mod zkv5_digest_row_gas_pin {
    use randprotocol_zkvm::emulator::{execute, HashRow};
    use randprotocol_zkvm::gas::{gas_max, gas_of, POSEIDON2_ABSORB_GAS};
    use randprotocol_zkvm::guests;
    use randprotocol_zkvm::hash::{input_digest_row_count, public_digest_row_count};
    use randprotocol_zkvm::isa::Program;
    use randprotocol_zkvm::machine::{build_traces_salted, FriProfile, Machine, Tier};
    use randprotocol_zkvm::tables::cpu::{col, pv};
    use randprotocol_zkvm::tables::F;
    use p3_field::PrimeCharacteristicRing;

    /// The three digest regions' rows, in trace order: the program's, the salt row plus the
    /// private input's, the public segment's — every one a permutation (`hash::program_digest`,
    /// `input_digest`, `public_digest` each run the sponge once per row).
    fn prefix_rows(p: &Program, n_in: usize, n_pub: usize) -> usize {
        p.digest_rows() + input_digest_row_count(n_in) + public_digest_row_count(n_pub)
    }

    /// What the meter leaves off: `POSEIDON2_ABSORB_GAS − 1 = 2` per prefix row.
    fn under_count(p: &Program, n_in: usize, n_pub: usize) -> u64 {
        (POSEIDON2_ABSORB_GAS - 1) * prefix_rows(p, n_in, n_pub) as u64
    }

    fn private_payment_run() -> (Program, Vec<u32>, randprotocol_zkvm::emulator::Execution) {
        let p = guests::private_payment(1000);
        let inputs = vec![400, 250, 300, 75];
        let e = execute(&p, &inputs, &[], 10_000).unwrap();
        (p, inputs, e)
    }

    /// `gas_of` charges the prefix at one per row: its total is the prefix count plus one per
    /// cycle plus `+2` per absorb row — and nothing for the prefix's own permutations. The
    /// permutation-weighted figure (what constraint set 9's meter reads) is `2 · prefix` more
    /// and still under the header's ceiling.
    #[test]
    fn gas_of_weighs_the_digest_prefix_at_one_per_row() {
        let (p, inputs, e) = private_payment_run();
        let prefix = prefix_rows(&p, inputs.len(), 0);
        assert_eq!(prefix, p.digest_rows() + 2 + 1, "4 input words: the salt row and one block; an empty public segment: its header block");
        let absorbs = e.events.iter().filter(|ev| matches!(ev.hash_row, Some(HashRow::Absorb { .. }))).count() as u64;
        let gas = gas_of(&p, &inputs, &[], &e.events);
        assert_eq!(gas, (prefix + e.events.len()) as u64 + absorbs * (POSEIDON2_ABSORB_GAS - 1), "ZKV-5: the prefix rows weigh 1 each");
        let corrected = gas + under_count(&p, inputs.len(), 0);
        assert_eq!(corrected - gas, 2 * prefix as u64);
        assert!(corrected <= gas_max(Tier(10), 0, 0), "the ceiling's 2^(t−2) term covers every permutation a tier holds, prefix rows included");
    }

    /// The shipped guests' numbers, so the size of the under-count is on record: bundle guest v3
    /// (2 854 words, 1 212 private words, no public segment) pays 1 019 prefix rows and so is
    /// metered 2 038 gas under its permutation-weighted figure; the auth guest (159 words, 16
    /// private words) pays `40 + (1 + 4) + 1 = 46` prefix rows, 92 gas. Both pay a flat, pinned
    /// `GAS_LIMIT` (`bundle_gas_limit`, `auth_gas_limit_pin`), so neither is priced by this at
    /// all — only a Call is.
    #[test]
    fn the_shipped_guests_under_count_is_on_record() {
        let b = guests::bundle_hidden_v3();
        assert_eq!(b.len(), 2_854);
        assert_eq!(prefix_rows(&b, randprotocol_zkvm::hidden::hidden_input_v3::COUNT, 0), 714 + (1 + 303) + 1);
        assert_eq!(under_count(&b, randprotocol_zkvm::hidden::hidden_input_v3::COUNT, 0), 2_038);
        let a = guests::auth();
        let a_prefix = a.digest_rows() + (1 + 4) + 1;
        assert_eq!(prefix_rows(&a, randprotocol_zkvm::auth::auth_input::COUNT, 0), a_prefix);
        assert_eq!(under_count(&a, randprotocol_zkvm::auth::auth_input::COUNT, 0), 2 * a_prefix as u64);
        assert_eq!((a.len(), a_prefix, under_count(&a, randprotocol_zkvm::auth::auth_input::COUNT, 0)), (159, 46, 92), "the auth guest's size moved: re-pin");
    }

    /// The AIR agrees with `gas_of`, row for row: the honest trace's `GAS` column reads `i + 1`
    /// on prefix row `i`; a trace that weighs each prefix row at its permutation (`3 · (i + 1)`
    /// on prefix row `i`, every later row `2 · prefix` higher, the halt limbs moved to match) is
    /// what constraint set 9's meter produces — and constraint set 8's AIR refuses it. When the
    /// re-vendor lands this test goes red at `rejects`: that is the pin firing.
    #[test]
    fn the_air_refuses_a_trace_that_weighs_its_digest_rows_at_their_permutation() {
        let m = Machine::new(FriProfile::Test);
        let (p, inputs, e) = private_payment_run();
        let prefix = prefix_rows(&p, inputs.len(), 0);
        let gas = gas_of(&p, &inputs, &[], &e.events);
        let bump = under_count(&p, inputs.len(), 0);
        let limit = gas + bump;
        let w = col::WIDTH;

        // Honest under constraint set 8: the limit carries `2 · prefix` of slack, and verifies.
        let honest = build_traces_salted(&p, &inputs, &[], [0; 4], &e, Tier(10), limit).unwrap();
        for r in 0..=prefix {
            let row = &honest.cpu.values[r * w..(r + 1) * w];
            let is_prefix = row[col::IS_DIGEST] + row[col::IS_INDIGEST] + row[col::IS_PUBDIGEST];
            assert_eq!(is_prefix, if r < prefix { F::ONE } else { F::ZERO }, "the prefix is exactly the first `prefix` rows");
            if r < prefix { assert_eq!(row[col::GAS], F::from_u64(r as u64 + 1), "ZKV-5: prefix row {r} metered at 1"); }
        }
        assert!(m.verify(&p.digest(), &m.prove_traces(&p, &honest, Tier(10))).is_ok());

        // The permutation-weighted meter, written over the honest trace.
        let mut forged = build_traces_salted(&p, &inputs, &[], [0; 4], &e, Tier(10), limit).unwrap();
        let rows = forged.cpu.values.len() / w;
        for r in 0..rows {
            let add = if r < prefix { 2 * (r as u64 + 1) } else { bump };
            forged.cpu.values[r * w + col::GAS] += F::from_u64(add);
        }
        let halt = (0..rows).find(|&r| forged.cpu.values[r * w + col::SYS_HALT] == F::ONE).unwrap();
        assert_eq!(forged.cpu.values[halt * w + col::GAS], F::from_u64(limit), "GAS == GAS_LIMIT on the halt row: the limbs are zero");
        for k in 0..4 { forged.cpu.values[halt * w + col::GD0 + k] = F::ZERO; }
        assert_eq!(forged.public_values[pv::GAS], F::from_u64(limit));
        assert!(
            super::common::rejects(|| m.verify(&p.digest(), &m.prove_traces(&p, &forged, Tier(10)))),
            "constraint set 8's AIR accepted a digest prefix weighed at 3 per row: the ZKV-5 fix has landed — update this pin and `gas_of`'s callers"
        );
    }
}

/// `rand perp prove --cuda`: the backend path takes `ProveOptions` like the CPU path does, so a
/// state proof proved on the device declares the canonical shape (the tier's full `t + 2`
/// poseidon2 height) the chain pins keys for, and verifies on the CPU verifier. Upstream's
/// `prove_with` built the backend's traces under the default options, i.e. the smallest admitted
/// poseidon2 height — a shape no pinned key covers. Runs on the mock driver
/// (`cargo test -p randprotocol-zkvm --features mock-cuda --test executor backend_options`).
#[cfg(feature = "mock-cuda")]
#[test]
fn backend_options_give_a_cuda_proof_the_canonical_poseidon2_height_and_the_cpu_proofs_shape() {
    use randprotocol_zkvm::machine::{Machine, ProveOptions};
    let dir = std::env::temp_dir().join("rand-zkvm-cuda-mock-executor");
    std::fs::create_dir_all(&dir).unwrap();
    let ptx = dir.join("k.ptx");
    std::fs::write(&ptx, "// mock").unwrap();
    std::env::set_var("RAND_ZKVM_PTX", &ptx);

    let m = Machine::new(FriProfile::Test);
    let p = guests::fib(10);
    let tier = m.prove(&p, &[], &[], None).unwrap().0.tier;
    let canonical = tier.max_poseidon2_log_height();
    let opts = ProveOptions { poseidon2_log_height: Some(canonical), ..Default::default() };

    let (default_cuda, _) = m.prove_with(Backend::Cuda, &p, &[], &[], Some(tier)).unwrap();
    assert!(default_cuda.poseidon2_log_height < canonical, "the default options must declare less than t + 2 for this test to show anything");

    let (cuda, _) = m.prove_with_backend_options(Backend::Cuda, &p, &[], &[], Some(tier), opts).unwrap();
    let (cpu, _) = m.prove_with_backend_options(Backend::Cpu, &p, &[], &[], Some(tier), opts).unwrap();
    assert_eq!(cuda.poseidon2_log_height, canonical);
    assert_eq!(cuda.poseidon2_log_height, cpu.poseidon2_log_height);
    assert_eq!(cuda.tier, cpu.tier);
    assert_eq!(
        (cuda.program_log_height, cuda.input_log_height, cuda.keccak_log_height, cuda.sha256_log_height, cuda.modq_log_height, cuda.public_log_height),
        (cpu.program_log_height, cpu.input_log_height, cpu.keccak_log_height, cpu.sha256_log_height, cpu.modq_log_height, cpu.public_log_height),
    );
    assert_eq!(cuda.batch.degree_bits, cpu.batch.degree_bits);
    m.verify(&p.digest(), &cuda).unwrap();
}
