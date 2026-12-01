# Post-quantum upgrade after the Nov 2026 structured-lattice results

Spec: fullnode issues #218 (tracker), #213, #214, #215, #216, #217 on randprotocol/fullnode.
Read the issue for your task with `gh issue view <n> -R randprotocol/fullnode` — it is the spec.
Background: CIRG Statement 1 (https://cirg.org/statements/1/) — a galactic quantum attack on
Module-LWE; not practical against ML-DSA/ML-KEM at n = 256, but we sit at the smallest level
(Dilithium2), run round-3 Dilithium rather than FIPS 204, and have no crypto agility.

## Global Constraints

1. **Nothing activates by itself.** Every consensus change is gated by a height constant of type
   `Option<u64>` set to `None` (unscheduled), the same pattern as
   `CHAIN_22_HARDENING_HEIGHT` in `crates/randprotocol-core/src/ledger/staking.rs`. With every
   new height `None`, a node built from the branch must accept and produce byte-identical blocks,
   state roots and transaction ids to `origin/main` on chain 22. Existing golden/encoding tests
   must pass unchanged.
2. **Legacy encoding is untouched.** `PublicKey` and `Signature` stay length-prefixed byte
   vectors with the same serde. A key of exactly 1312 bytes is legacy round-3 Dilithium2; a
   signature of exactly 2420 bytes is legacy Dilithium2. Every new scheme is encoded as
   `scheme_id (1 byte) || raw bytes`, so its length never equals a legacy length.
   Address stays `blake3("rand-address" || pk bytes)` — tagged keys get distinct addresses.
3. **Scheme ids (fixed, shared by every task):**
   `0x01` Dilithium2 round 3 (implicit/legacy, never written as a tag) ·
   `0x02` ML-DSA-44 (FIPS 204) · `0x03` ML-DSA-65 · `0x04` ML-DSA-87 ·
   `0x20` hybrid ML-DSA-65 + SLH-DSA-SHA2-128s (both must verify).
   KEM ids: `0x01` ML-KEM-768 (legacy, untagged 1184-byte ek) · `0x02` ML-KEM-1024 ·
   `0x03` X25519 + ML-KEM-1024 hybrid.
4. **FIPS 204 signing context** for every new ML-DSA scheme: `ctx = b"randprotocol"` (pure mode).
   A signature verifies only against a key of the same scheme id.
5. **Use `crystals-dilithium` 2.0's own `ml_dsa_44` / `ml_dsa_65` / `ml_dsa_87` modules** (already
   a dependency). Any new crate (SLH-DSA, ML-KEM-1024 if not in `ml-kem` 0.3, x25519) is pinned
   with `=x.y.z`, and must pass the repo's supply-chain checks (cargo-deny/audit config, if
   present). Read `AGENTS.md` first and follow it (CHANGELOG entries, doc updates, test
   conventions).
6. **Exhaustive matches, no wildcards**, wherever a function walks transaction/action variants
   for key or signature checks, so a new variant fails to compile until it is classified.
7. **No proof-heavy tests.** Do not run tests that need the 34 GB fixtures or > ~16 GB RAM
   (the harness kills them). Run `cargo test -p randprotocol-core`, the relevant
   `randprotocol-node` / `randprotocol-msig` / `randprotocol-client` tests, and
   `cargo clippy --workspace --all-targets -- -D warnings` (or whatever CI runs — check
   `.github/workflows`). Report exact commands and pass counts.
8. **Never push, never open PRs, never merge.** Commit on your branch only. The controller pushes.
   Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
9. Multisig thresholds in examples/tests for treasury and bridge admin are **5-of-6**.

## Branch layout

- Worktree `~/rand-worktrees/fullnode-pq-sig`: Task 1 on `feat/pq-agility` (from origin/main),
  Task 2 on `feat/pq-mldsa65` (from Task 1's head), Task 3 on `feat/pq-hybrid-custody`
  (from Task 2's head).
- Worktree `~/rand-worktrees/fullnode-pq-kem`: Task 4 on `feat/pq-mlkem1024` (from Task 1's head).
- Worktree `~/rand-worktrees/circuits-pq-msauth` (repo randprotocol/zkp-circuits): Task 5 on
  `feat/mldsa65-msauth` (from org/main).

### Task 1: Crypto agility — scheme-tagged keys and signatures, role policy, activation height (#213)

Worktree `~/rand-worktrees/fullnode-pq-sig`, branch `feat/pq-agility`.

1. In `crates/randprotocol-core/src/crypto.rs` add `pub enum SigScheme { Dilithium2, MlDsa44,
   MlDsa65, MlDsa87 }` with the ids from Global Constraint 3 (leave room for `0x20`; Task 3 adds
   it). `PublicKey::scheme()`, `Signature::scheme()` parse per Global Constraint 2.
   `PublicKey::from_bytes` / `Signature::from_bytes` accept legacy and every tagged length;
   `verify` dispatches on scheme, returns false on scheme mismatch. `Keypair::from_seed_with(scheme,
   seed)`; existing `Keypair::from_seed` stays Dilithium2 and byte-identical. Keep
   `PUBLIC_KEY_LEN`/`SIGNATURE_LEN` meaning legacy lengths, add per-scheme length fns, and fix
   every caller that hard-codes 1312/2420 or calls `dilithium2::` directly (e.g.
   `ledger/multisig.rs::check_signers`) to go through the scheme API.
2. New module `crates/randprotocol-core/src/pq_policy.rs`: `pub const PQ_AGILITY_HEIGHT:
   Option<u64> = None;` `pub enum KeyRole { Validator, Guardian, PauseKey, MultisigSigner,
   MsAuthSigner, Account, PeerBinding }` (adjust names to what exists; every place a key enters
   state or signs must map to a role) and `fn allowed(role, scheme, height) -> bool`.
   Before activation: only Dilithium2 anywhere. After: Dilithium2, ML-DSA-44, ML-DSA-65,
   ML-DSA-87 for every role except `MsAuthSigner` (Dilithium2 only — the zkVM guest verifies
   only Dilithium2 until Task 5 lands and is re-vendored).
3. One exhaustive validity function (Global Constraint 6) that, given a transaction and the
   block height, refuses any key or signature whose scheme the policy does not allow for its
   role. Call it in ledger validity (consensus) and in node admission/mempool before any
   expensive verify. Also apply it to: genesis loading (genesis keys must be Dilithium2 or allowed
   at height 0), HotStuff votes/QCs (validator keys), peer bindings, bridge guardian and pause-key
   rotations, multisig create/rotate.
4. Wire/size brakes: anything that sizes buffers from the legacy lengths (mempool weights, vote
   cache estimates, RPC limits, network codec limits) must accept the largest scheme
   (ML-DSA-87: pk 2592+1, sig 4627+1) without changing behaviour for legacy sizes.
5. Tests: legacy round-trip byte-identical (pin a hex vector of an existing key/sig);
   tagged encodings round-trip; mismatched scheme fails verify; FIPS 204 KAT or crate
   self-consistency for 44/65/87 with ctx `randprotocol`; policy refuses tagged keys/sigs at
   `PQ_AGILITY_HEIGHT = None` and at heights below an activation (use a test-only override,
   e.g. a `#[cfg(test)]` parameter or a policy struct passed in, not a mutable global);
   accepts them after; a mixed Dilithium2 + ML-DSA-65 validator set forms a valid QC in the
   consensus tests when activated; admission refuses a disallowed scheme before verifying.
6. Docs: a section in `docs/consensus.md` (or a new `docs/pq-schemes.md`) describing ids,
   encoding, roles, activation. CHANGELOG entry under Unreleased.

### Task 2: FIPS 204 ML-DSA-65 for validators, guardians and treasury; tooling (#214)

Worktree `~/rand-worktrees/fullnode-pq-sig`, branch `feat/pq-mldsa65` from Task 1's head.

1. `pq_policy`: `pub const PQ_LEVEL3_HEIGHT: Option<u64> = None;` From that height, **new** keys
   entering the Validator, Guardian, PauseKey roles, and the signer sets of the custody multisig
   accounts (treasury and bridge admin — find how genesis/state identifies them; if nothing
   does, add an explicit custody-account list to the policy/genesis and document it) must be
   ML-DSA-65 or ML-DSA-87 (Task 3 will add the hybrid). Keys already in state are NOT refused
   (that would halt the chain); instead the node logs a startup warning listing legacy keys still
   active in those roles after the height, and an RPC/CLI report lists them.
2. CLI: `rand-node keygen --scheme {dilithium2,ml-dsa-44,ml-dsa-65,ml-dsa-87}` (default stays
   dilithium2 until activation is scheduled; document it); key files record the scheme;
   validator/guardian/multisig rotation commands accept tagged keys; `bridge_gov_tool` signs with
   any key file's scheme. Client crate (`randprotocol-client`) signing paths follow the key file.
3. Measure and record in the report (and in `docs/pq-schemes.md`): verify time per signature for
   Dilithium2 vs ML-DSA-65 (criterion or a simple bench example, release mode), QC byte size for
   100 validators each scheme, and confirm mempool/block brakes still hold. Re-check the
   verify cache (`verify_auth`) keys by scheme.
4. Tests: policy at `PQ_LEVEL3_HEIGHT` refuses a new legacy validator/guardian/custody signer key,
   accepts ML-DSA-65, leaves existing legacy keys working; keygen/rotation CLI tests for the new
   flag; legacy CLI output unchanged.
5. CHANGELOG + docs.

### Task 3: Hybrid ML-DSA-65 + SLH-DSA-SHA2-128s for custody (#216)

Worktree `~/rand-worktrees/fullnode-pq-sig`, branch `feat/pq-hybrid-custody` from Task 2's head.

1. Add SLH-DSA (FIPS 205) via a pinned, maintained Rust crate (RustCrypto `slh-dsa` preferred);
   parameter set SLH-DSA-SHA2-128s; context `randprotocol`.
2. `SigScheme::HybridMlDsa65SlhDsa128s` = id `0x20`. Key raw bytes = ML-DSA-65 pk (1952) ||
   SLH-DSA pk (32). Signature raw bytes = ML-DSA-65 sig (3309) || SLH-DSA sig (7856). Verifies
   only if BOTH verify over the same message. Keypair derives both from one 32-byte seed with
   domain-separated derivation (`Hash::digest_domain(b"rand-hybrid-mldsa65", seed)` and
   `b"rand-hybrid-slhdsa128s"`).
3. `pq_policy`: `pub const PQ_CUSTODY_HYBRID_HEIGHT: Option<u64> = None;` From that height new
   Guardian, PauseKey and custody-multisig signer keys must be the hybrid scheme. Validators are
   NOT required to be hybrid (size per vote). Same no-halt rule as Task 2 for keys already in state.
4. Admission cost: SLH-DSA verify is slow; make sure the guardian attestation re-verify path in
   `mempool.rs` and the verify cache cover it, and per-peer budgets account for the larger
   signature. Measure verify time and attestation size (6 guardians) and record them.
5. `keygen --scheme hybrid-ml-dsa-65-slh-dsa-128s`; bridge guardian tooling and multisig
   signing handle it. Bump the PQ co-sign domain to `rand-bridge-pq-cosign-2` ONLY for
   hybrid-scheme signatures after activation, keep `-1` for legacy (no change while `None`).
6. Tests: KAT/self-consistency; hybrid with one half corrupted fails; policy gating; a 5-of-6
   custody multisig with hybrid keys; a 6-guardian hybrid attestation verifies.
7. CHANGELOG + docs.

### Task 4: ML-KEM-1024 and X25519+ML-KEM-1024 for viewing keys and notes (#217)

Worktree `~/rand-worktrees/fullnode-pq-kem`, branch `feat/pq-mlkem1024` from Task 1's head.

1. Find every place the ML-KEM-768 encapsulation key, ciphertext and shared secret are used:
   `crates/randprotocol-zkvm/src/address.rs`, note/call envelopes, `crates/randprotocol-node/src/
   viewing.rs`, `rpc.rs` address limit, faucet mint, scan heads, any consensus length check on
   envelopes or commitments that bind the ciphertext. Determine whether ciphertext length/format
   is consensus-visible (validity rule, in-circuit commitment, transaction id) and say so in the
   report.
2. Add `KemScheme { MlKem768 (legacy untagged), MlKem1024 (0x02), XWingX25519MlKem1024 (0x03) }`
   with tagged encoding per Global Constraint 2/3 for the encapsulation key and the ciphertext.
   Hybrid combiner: X-Wing style — shared secret = SHA3-256(ss_mlkem || ss_x25519 || ct_x25519 ||
   pk_x25519 || b"rand-xwing-1"). Use `ml-kem` 0.3's `MlKem1024` and pinned `x25519-dalek`.
3. Gate with `pq_policy::PQ_KEM_HEIGHT: Option<u64> = None` for anything consensus-visible;
   node-side scanning/decryption accepts all schemes regardless.
4. `rand_getViewingNotes` / scanning / trial decryption handle all three; the per-call leaf cap
   accounts for the higher cost. Measure decapsulation time per scheme and record.
5. Tests: KATs for ML-KEM-1024; hybrid round-trip; wrong-scheme decap fails cleanly (no panic);
   invalid 1024 key is an error not a panic (extend the existing faucet test); legacy 768
   byte-identical; viewing decrypt over mixed notes.
6. Docs (`docs/shielded.md` / `docs/pq-schemes.md`) + CHANGELOG. Note that wallet support lives
   in the clients repo (follow-up, not this task).

### Task 5: FIPS 204 ML-DSA-65 verifier for msauth in the zkVM guest (#215)

Worktree `~/rand-worktrees/circuits-pq-msauth` (randprotocol/zkp-circuits), branch
`feat/mldsa65-msauth` from org/main. Read the repo's `AGENTS.md`/README first.

1. Locate `dilithium-core` (the Dilithium2 verifier with `K = L = 4` hard-coded in
   `src/params.rs`) and the msauth guest + MODQ chip usage. Make the parameter set generic
   (const generics or a `Params` trait) for Dilithium2-round-3, ML-DSA-44 and ML-DSA-65, with
   FIPS 204 encoding (64-byte `tr`, context string `randprotocol`, `c~` length per level).
   Dilithium2 output must stay bit-identical (existing guest image hash unchanged for the
   Dilithium2 path).
2. Add an ML-DSA-65 verify entry/guest variant usable by msauth with the scheme id from Global
   Constraint 3 in the leaf preimage for new leaves; existing leaves unchanged.
3. Host-side KAT tests for ML-DSA-44/65 verify against `crystals-dilithium` 2.0 `ml_dsa_*`
   signatures with ctx `randprotocol`, plus Dilithium2 regression.
4. Execute (not prove) the guest on ML-DSA-65 and Dilithium2 inputs and record cycle counts and
   MODQ op counts per verify. Do NOT run proofs needing > 16 GB. Estimate tier for M_MAX = 3.
5. If rebuilding the compiled guest binary needs the pinned toolchain and it is available, build
   it and update the provenance/sha files; otherwise document the exact build command and leave
   the binary for the controller. Docs + changelog per repo convention.
