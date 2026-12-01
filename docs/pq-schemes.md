# Signature schemes and crypto agility

Issue #213 (tracker #218). Every key and signature on chain 22 is round-3 CRYSTALS-Dilithium2.
This document describes how a key or signature says which scheme it belongs to, which scheme
each role may use, and the height from which the ML-DSA schemes are allowed. Nothing here is
active on any chain: the activation height is unset, so chain 22 runs exactly as before.
The KEM schemes for shielded addresses and note envelopes (issue #217) have their own height
and are described in [KEM schemes](#kem-schemes-viewing-keys-and-note-envelopes).

Code: `crates/randprotocol-core/src/crypto.rs` (`SigScheme`, `PublicKey`, `Signature`,
`Keypair`) and `crates/randprotocol-core/src/pq_policy.rs` (`PQ_AGILITY_ACTIVATIONS`, `KeyRole`,
`PqPolicy`, `check_transaction`, `check_genesis`).

## Scheme ids

| id | scheme | key bytes (encoded) | signature bytes (encoded) |
|---|---|---|---|
| `0x01` | Dilithium2, round 3 (legacy) | 1 312 | 2 420 |
| `0x02` | ML-DSA-44 (FIPS 204) | 1 + 1 312 | 1 + 2 420 |
| `0x03` | ML-DSA-65 (FIPS 204) | 1 + 1 952 | 1 + 3 309 |
| `0x04` | ML-DSA-87 (FIPS 204) | 1 + 2 592 | 1 + 4 627 |
| `0x20` | ML-DSA-65 + SLH-DSA-SHA2-128s hybrid (FIPS 204 + FIPS 205), custody roles only | 1 + 1 952 + 32 | 1 + 3 309 + 7 856 |

The ids are fixed and shared by every later task. The KEM ids (`0x01` ML-KEM-768, the untagged
1 184-byte encapsulation key; `0x02` ML-KEM-1024; `0x03` X25519 + ML-KEM-1024) are a separate
table, described in [KEM schemes](#kem-schemes-viewing-keys-and-note-envelopes) below.

## Encoding

`PublicKey` and `Signature` are length-prefixed byte vectors, as before. The serde form does not
change: bincode writes a `u64` length and then the bytes, and JSON writes hex.

- A key of exactly 1 312 bytes is a legacy Dilithium2 key, and a signature of exactly 2 420 bytes
  is a legacy Dilithium2 signature. Id `0x01` is never written as a tag.
- Every other scheme is `scheme_id (1 byte) ‖ raw bytes`. Its length is never a legacy length,
  so the length and the first byte identify the scheme.
- Bytes that are neither form belong to no scheme. `PublicKey::from_bytes` and
  `Signature::from_bytes` refuse them. A deserialized value can still hold them, and then
  `scheme()` is `None` and `verify` returns `false`.

The address is still `blake3("rand-address" ‖ key bytes)`, computed over the encoded key with
its tag. The same raw key under two scheme ids gives two different addresses.

Every chain-22 key, signature, address, transaction id, block and state root is byte-identical.
`crypto::tests::legacy_dilithium2_bytes_are_pinned` pins a legacy key and signature, and the
existing golden tests and `tests/fixtures/pq-cosignatures.json` pass unchanged.

## Signing and verification

- A signature verifies only under a key of the same scheme id. `PublicKey::verify` returns
  `false` when the two scheme ids differ. An ML-DSA-44 signature with its tag removed is 2 420
  bytes and reads as a legacy signature, but it does not verify under any key.
- ML-DSA uses FIPS 204 pure mode with the context string `ctx = b"randprotocol"`. The signed
  message is `M' = 0x00 ‖ 12 ‖ "randprotocol" ‖ M`, built by the `crystals-dilithium` 2.0
  `ml_dsa_*` modules. Signing is deterministic, as round-3 Dilithium2 is, so one key signs one
  message to one signature.
- `Keypair::from_seed(seed)` is still a Dilithium2 key, byte-identical to before.
  `Keypair::from_seed_with(scheme, seed)` derives a key of another scheme; for ML-DSA, `ξ = seed`.

## Roles

Every place where a key enters state or signs belongs to one role. `check_transaction` walks
every `Action` variant in one `match` with no wildcard, so a new variant does not compile until
its keys and signatures are given a role.

| role | keys and signatures |
|---|---|
| `Validator` | `Registration` (`Bond`, `BondVested`), `Unbond`, `Withdraw`, faucet `Mint` (minter), `BeaconCommit`, `PerpOracle`, `AdmitValidator` (candidate and voters), `SetRandPrice` voters, `SlashEquivocation` headers; HotStuff proposals, votes, QCs, new-views; genesis validators |
| `Guardian` | every `PqSignature` quorum (`BridgeAttest`, `UnpauseMints`, `RegisterBridgedToken`, `ListBacking`, rotations), new PQ guardian keys and their possession signatures; genesis `pq_guardians` |
| `PauseKey` | `PauseMints`, `CancelRotation`, a new pause key and its possession signature; genesis `pause_key` |
| `MultisigSigner` | `CreateMultisig` and `MultisigRotate` signer sets, `MultisigPay` / `MultisigRotate` signatures; genesis multisig signers |
| `MsAuthSigner` | private multisig (msauth) policy signers (`randprotocol-msig`, `Policy::pks`) |
| `Account` | a token's `Key` mint authority (`RegisterToken`, `SetAuthority`, `TokenMint`), vesting beneficiary and revokers (`ClaimVested`, `RevokeVesting`, `BondVested`, `UnbondVested`; genesis entries), perps trading key (`PerpDeposit`, `PerpOrder`, `PerpCancel`, `PerpWithdraw`) |
| `Aggregator` | `RegisterAggregator`, `UnbondAggregator`, `WithdrawAggregator`, `Aggregate`, `SlashAggregator` headers |
| `PeerBinding` | a validator key that signs a network peer binding |

## Policy and activation

The activation height is keyed by genesis hash, like the hardening fork's
`staking::HARDENING_ACTIVATIONS`: `pq_policy::PQ_AGILITY_ACTIVATIONS: [(chain id, genesis hash,
Option<u64>)]`. Chain 22's row reads `CHAIN_22_PQ_AGILITY_HEIGHT: Option<u64> = None`, the only
place its height is set. A chain without a row — a devnet, a replay, a test chain reusing an id —
is unscheduled. `Genesis::build` looks the row up once the genesis hash exists
(`PqPolicy::for_genesis`) and puts it in the ledger (`Ledger::pq_policy`); the node's
`reload_ledger` restores it. Like the hardening height, it is not part of the state root, the
ledger's equality or the genesis hash. The genesis file itself is validated under
`PqPolicy::unscheduled()` (Dilithium2 only), since no row can name a hash that does not exist yet.

- **Before activation** (unset, or below the height): only Dilithium2, for every role.
- **From the activation height** (that block included): Dilithium2, ML-DSA-44, ML-DSA-65 and
  ML-DSA-87 for every role except `MsAuthSigner`. That role stays Dilithium2 only, because the
  zkVM msauth guest verifies only Dilithium2 until it is rebuilt and re-vendored.

A devnet or a test sets its own activation with
`Genesis::build_with_policy(executor, PqPolicy::with_activation(Some(h)))` or
`Ledger::set_pq_policy`. Neither uses a mutable global.

### Where the policy is enforced

- **Ledger validity (consensus).** `Ledger::validate_inner` calls `check_transaction` at the
  block's height (`Ledger::validate`, and block apply), right after the whole-transaction size cap and before any signature or proof
  work. Bytes that belong to no scheme are not the policy's to refuse. The rule that has always
  refused them (a length check or a failed verify) still does, with the same error.
- **Admission.** `Mempool::precheck` runs the same check before any other gate, and
  `Ledger::validate_for_admission` (the mempool's `insert`, the verify worker) runs the ledger's,
  both at the **next** block's height (tip + 1), where the transaction would land — the height
  HotStuff judges votes and new-views at and the node judges peer bindings at. With the
  activation at tip + 1, a tagged key is admitted at the tip. A refusal
  (`TxError::SchemeNotAllowed`) carries `never`: whether the chain's policy allows that scheme
  for that role at no height. `admission::is_permanent` caches exactly those (`Reject`, the peer
  penalised). On chain 22 that is every tagged key or signature, which keeps the verdict the
  builds before the policy gave the same bytes (a cached length or verify refusal, e.g.
  `Staking::BadCandidateKey`, `Beacon::BadSignature`, `Price::BadVote`). A refusal only because
  the height is short of a scheduled activation is `Ignore`, not cached: the bytes become valid.
- **Genesis.** `Genesis::validate` calls `check_genesis` at height 0. It covers validators, PQ
  guardians, the pause key, vesting beneficiaries and revokers, and multisig signers.
- **HotStuff.** Proposals (at the block's height), votes and new-views (at the next height), and
  the votes of every QC are checked by `HotStuff::validator_scheme_allowed[_at]` before their
  signatures. The gossip precheck rejects a key or signature that is malformed, uses two
  different schemes, or uses a scheme this build never allows validators. It ignores one that is
  allowed only from a later height.
- **Peer bindings.** `PeerBindings::offer` checks the binding key's scheme for the `PeerBinding`
  role in the same way: `Reject` for a scheme never allowed, `Ignore` for one allowed only later.
- **Private multisig.** `randprotocol-msig` refuses a policy signer key of any scheme the
  `MsAuthSigner` role is not allowed.

The perps trading key (`PerpDeposit`) enters state unsigned, and chain 22's rules accept any
bytes there. It is therefore checked only from activation, so that no deposit chain 22 admitted
is refused before the height. Before activation, an account with a tagged key cannot sign
anything, because its order signatures are refused.

### Sizes

Buffers sized by bytes (mempool charges, the RPC body limit, gossip and sync wire limits) already
count real encoded lengths and have room for ML-DSA-87. The consensus cap on `SlashEquivocation`
(`staking::MAX_EVIDENCE_BYTES`, 1 MiB) does not fit two headers of 100 ML-DSA-87 votes each
(about 1.46 MB). From the activation height it is `MAX_EVIDENCE_BYTES_PQ` (2 MiB), checked at
compile time against `staking::evidence_bound()`. Below the height it is 1 MiB, as before.

## Level 3 (issue #214)

CIRG Statement 1 recommends the highest security level each application can support, and names
the smallest lattice sets as the first exposed. Level 3 moves the roles that hold custody or run
consensus to NIST category 3 or 5. Code: `pq_policy::PQ_LEVEL3_ACTIVATIONS`, `PqPolicy::with_level3`,
`check_new_keys`, `KeysInState`, `LegacyKeyReport`, `CUSTODY_ACCOUNTS`,
`BridgeState::drop_due_rotations_below_level3`.

The level-3 height is the second height, keyed by genesis hash like the first:
`pq_policy::PQ_LEVEL3_ACTIVATIONS: [(chain id, genesis hash, Option<u64>)]`, chain 22's row
`CHAIN_22_PQ_LEVEL3_HEIGHT: Option<u64> = None`, every chain without a row unscheduled. A set row
must be at or after the same genesis's agility row, which must be set (a compile-time check over
both tables), and it is in force only where the agility height is too. `PqPolicy::for_genesis`
reads both rows; like the agility height it is held in `Ledger::pq_policy`, outside the state
root, equality and genesis hash. A devnet or a test sets its own with
`PqPolicy::with_activation(Some(a)).with_level3(Some(l))`.

From the level-3 height (that block included), a key that **enters** one of these roles must be
ML-DSA-65 or ML-DSA-87:

| role | where a key enters it |
|---|---|
| Validator | a `Bond` or `BondVested` registration, a top-up `Bond` / `BondVested` of a register row with no bonded stake (the row's key), an `AdmitValidator` candidate; genesis validators |
| Guardian | every key of `RotatePqGuardians` / `RotatePqGuardiansV2`; genesis `pq_guardians` |
| PauseKey | `RotatePauseKey` / `RotatePauseKeyV2`; genesis `pause_key` |
| CustodySigner | `CreateMultisig` whose id is a custody account, `MultisigRotate` of a custody account; genesis signers of a custody account |

A key already **active** in its role is not new and is **never refused**: refusing it would halt
the chain. A validator key whose register row has bonded stake, a key in the current PQ guardian
set, the current pause key, and a current signer of the custody account all pass. Two things do
**not** count as active (review of #214):

- **A pending rotation's key.** A key in a PQ-set or pause-key rotation accepted under the delay
  and not yet in effect does not hold the role, so re-listing it after the height is a new key.
  And a rotation accepted *before* the height (when the rule did not bind) that comes due at or
  after it, and would seat a key below level 3 that is not already active in its role, is
  **dropped** at that block's end (`BridgeState::drop_due_rotations_below_level3`, run by
  `Ledger::close_block` before `activate_due_rotations`): the pending row is cleared, the current
  keys stay, no rotation nonce is spent. Rotations come due by block *time*, not height, so the
  height a rotation will finalise at is unknown when it is submitted, and the rule cannot be
  applied at submission; dropping is the outcome that neither seats a legacy key after the height
  nor makes a block fail (which would halt the chain). The holders see such keys in the report,
  marked pending, and resubmit with level-3 keys. A rotation due below the height is seated as
  before.
- **A register row with no bonded stake.** A fully unbonded validator (stake 0, its unbonding
  rows aside) is not active, so a top-up `Bond` after the height that would bring its legacy key
  back into the set is a new key and refused. It is a transaction refusal, never a block failure:
  the validator registers a new ML-DSA-65/87 key instead (a validator key cannot rotate). So a rotation that
replaces one guardian, or one of the treasury's six signers, re-lists the others unrefused, and
the legacy keys keep signing (votes, QCs, the guardian quorum, the treasury's 5 of 6) until they
are rotated out. A candidate admitted by vote before the height but registering after it is a new
key at registration. Only signatures by keys already in state, and roles level 3 does not hold
(accounts, aggregators, ordinary multisig signers, peer bindings), are untouched.

The rule is `check_new_keys`, one `match` over every `Action` variant with no wildcard. It runs in
`Ledger::validate_inner` right after `check_transaction`, before any signature or proof, and reads
nothing below the height. Its refusal is `PqPolicyError::BelowLevel3 { role, scheme, height }`. It
is not cached as permanent at admission, because state decides it.

### Custody accounts

Nothing in a genesis file or in state marks a multisig account as custody. An account is a signer
list and a threshold, nothing else. So this build lists them in `pq_policy::CUSTODY_ACCOUNTS`:
`(chain id, genesis hash, account ids)`, keyed by the genesis hash like
`staking::HARDENING_ACTIVATIONS`. `Genesis::build` reads the row into `Ledger::custody_accounts`
(outside the root), and the node's `reload_ledger` restores it. An id can be listed before its
account exists, because `multisig::account_id` is derived from the salt, threshold and signers. A
custody account opened later by `CreateMultisig` is therefore held from its creation.

- **Chain 22:** one row, the treasury `51d02a902e9a4e01499858a0a907cbce7e483d855e59b0fccf45073f7a39439a`
  (5 of 6, the only multisig account in `deploy/genesis-chain22.json`).
  `constraint_set::tests::the_custody_table_is_chain_22s_treasury` derives the id from the
  committed file.
- **Bridge admin:** chain 22 has no bridge-admin multisig account. The bridge is governed by the PQ
  guardian quorum and the pause key, which are level-3 roles themselves. A bridge-admin account
  created later is added to the row by its id. Treasury and bridge-admin sets are 5 of 6.
- **A new chain:** its row is added once its genesis hash is known, as the hardening height is.

### The report

The legacy keys still in level-3 roles are listed by `Ledger::pq_legacy_keys`. A key is listed
when its scheme is below ML-DSA-65 (Dilithium2, ML-DSA-44), or when its bytes are no scheme's. The
list covers registered validators with stake bonded or unbonding, the current PQ guardians and
pause key, and the current signers of each custody account — then the keys of the pending PQ-set
and pause-key rotations, each marked **pending** (`LegacyKey::pending`; `(pending)` in the log and
the CLI, `"pending": true` in the RPC). It is available in three places:

- the node's startup log: one warning line per key, every start, once a level-3 height is set
  (before or past it), and nothing while it is unset;
- `rand_getPqLegacyKeys` (operator listener, [`docs/rpc.md`](rpc.md#rand_getpqlegacykeys));
- `rand-node pq-legacy-keys [--json]`.

### Migration

1. Schedule the chain's agility row (`CHAIN_22_PQ_AGILITY_HEIGHT`, F): ML-DSA is accepted for
   every role, and Dilithium2 still is.
2. Schedule its level-3 row (`CHAIN_22_PQ_LEVEL3_HEIGHT`, F or later): new validator, guardian,
   pause and custody keys must be ML-DSA-65 or -87. Let any pending legacy rotation come due (or
   cancel it) before the height, or it is dropped when it comes due.
3. Rotate with the existing actions. Validators re-register under new keys (`rand-node keygen
   --scheme ml-dsa-65`). Guardians and the pause key use `rand-node bridge-gov rotate-pq|rotate-pause`
   with ML-DSA-65 key files. Treasury signers use `rand-node multisig rotate`, keeping 5 of 6.
   `rand-node pq-legacy-keys` shows what is left.
4. A later fork (F2) refuses Dilithium2 for those roles outright. That is not built.

## Custody hybrid (issue #216)

Level 3 rests custody on one assumption: module lattices. The custody hybrid adds a second,
unrelated one — SLH-DSA (FIPS 205), whose security rests only on its hash function — for the keys
that hold value: the bridge's PQ guardians, its pause key, and the custody multisig signers. A
forgery has to break both ML-DSA-65 and SLH-DSA-SHA2-128s.

**Encoding.** Scheme id `0x20`. The key is `0x20 ‖ ML-DSA-65 pk (1 952) ‖ SLH-DSA pk (32)`, 1 985
bytes; the signature is `0x20 ‖ ML-DSA-65 sig (3 309) ‖ SLH-DSA sig (7 856)`, 11 166 bytes. Fixed
lengths, so the split is unambiguous. Both halves must verify: `PublicKey::verify` parses both
halves first (no signature work), verifies the ML-DSA-65 half (~50 µs), and runs the SLH-DSA verify
only when that passed. Both are pure mode with their own context, `ctx = "randprotocol-hybrid"`
(`crypto::HYBRID_CONTEXT`), and signing is deterministic (SLH-DSA signs with `opt_rand = PK.seed`,
FIPS 205 §10.2.1), so one key signs one message to one signature.

*Why a context of its own.* The ML-DSA half is an ordinary ML-DSA-65 signature by a raw ML-DSA-65
key. Under the plain `randprotocol` context, a hybrid signature stripped of its SLH-DSA half and
re-tagged `0x03` would verify under the ML-DSA-65 key `0x03 ‖ (the hybrid key's first half)` — a
signature by a custody key, valid without the hash-based half, under a key anyone can write down.
Nothing in consensus lists such a key today, but the rule "a forger must break both" should not
rest on that. Under `randprotocol-hybrid` the half verifies under no plain ML-DSA key
(`crypto::tests::a_hybrid_with_one_half_corrupted_fails` asserts it). The SLH-DSA half takes the
same context: no scheme here signs with SLH-DSA alone, and if one ever does it takes its own
context, so the hybrid's half cannot be lifted into it either; one string for both halves keeps
the construction one rule.

**Keys.** One 32-byte seed derives both halves under their own domains:

- ML-DSA-65: `ξ = blake3_domain("rand-hybrid-mldsa65", seed)` (`Hash::digest_domain`);
- SLH-DSA-SHA2-128s: the first 48 bytes of blake3's XOF over `"rand-hybrid-slhdsa128s" ‖ seed`
  are `SK.seed ‖ SK.prf ‖ PK.seed` (16 bytes each), fed to `slh_keygen_internal` (FIPS 205 Alg. 18).

The two halves share no key material, and neither is the seed's plain ML-DSA-65 key.

**Crate.** RustCrypto `slh-dsa = "=0.2.0-rc.5"` (pure Rust, `default-features = false`,
`alloc`, `zeroize`). 0.1.0, the only non-prerelease, depends on prerelease `signature` 2.3 and
`hybrid-array` 0.2 and lacks the FIPS 205 context API; 0.2.0-rc.5 adds no crate to the lock beyond
itself (`sha2`, `hmac`, `digest`, `hybrid-array`, `signature`, `zerocopy`… are already there). It
passes `cargo deny check bans licenses sources` (with the `zeroize` feature on, so the
SLH-DSA signing key's `SK.seed` and `SK.prf` are wiped on drop, as `Keypair` already wipes its
seed); `cargo deny check advisories` and `cargo audit`
report only the three advisories the base already carries (`curve25519-dalek` RUSTSEC-2026-0620
on 4.1.3 and 5.0.0, `snow` RUSTSEC-2026-0626), none in `slh-dsa`'s tree. Its key generation is
checked against NIST's ACVP `SLH-DSA-keyGen-FIPS205` vectors (vsId 53, SHA2-128s, all ten cases:
`crypto::tests::slh_dsa_sha2_128s_matches_the_acvp_keygen_vectors`). ACVP publishes no SHA2-128s
signature vectors, so signing is checked by verifying each half with the crate's own verify, with
under `randprotocol-hybrid` and not under `randprotocol` or no context, and by a pinned digest of
our deterministic signature (`hybrid_signs_under_the_hybrid_context`).

**Policy.** A third height, keyed by genesis hash like the others:
`pq_policy::PQ_CUSTODY_HYBRID_ACTIVATIONS`, chain 22's row
`CHAIN_22_PQ_CUSTODY_HYBRID_HEIGHT: Option<u64> = None`, a set row at or after the same genesis's
level-3 row (compile-time check over both tables; in force only where level 3 is). Held in
`Ledger::pq_policy`, outside the state root, equality and genesis hash; a test sets its own with
`.with_hybrid(Some(h))`.

- The hybrid scheme is allowed from the agility height for the `Guardian`, `PauseKey` and
  `MultisigSigner` roles only. Never for `Validator`, `PeerBinding`, `Aggregator`, `Account` or
  `MsAuthSigner` (the msauth guest verifies Dilithium2 only). It counts as level 3.
- From the custody-hybrid height (that block included), a key that **enters** the Guardian,
  PauseKey or CustodySigner role must be the hybrid. `check_new_keys` refuses anything else with
  `PqPolicyError::NotHybrid { role, scheme, height }` (a legacy key there is still
  `BelowLevel3`). Keys already in state are never refused, as at level 3; validators stay at
  level 3 and are not required to be hybrid.
- The legacy-key report lists, once a custody-hybrid height is scheduled, every guardian, pause
  and custody key that is not the hybrid, with `"needs": "hybrid"` (level-3 entries carry
  `"needs": "level3"`). `rand_getPqLegacyKeys` adds `hybrid_height` and `hybrid_active`;
  `rand-node pq-legacy-keys` marks those lines `(needs hybrid)` and names the height; the startup
  log warns under a `pq custody hybrid:` prefix. While the height is unset nothing of this prints.

**Bridge co-signatures.** A guardian holding the hybrid co-signs
`M₂ = "rand-bridge-pq-cosign-2" ‖ rand_chain_id ‖ mu` (`bridge::pq::pq_cosign_message_for`). Every
non-hybrid co-signature is over `-1` exactly as before. Because the scheme policy refuses a hybrid
signature until activation, every chain-22 co-signature is over `-1`. Rule 4
(`verify_pq_signatures`) first checks, for every signature, that it is one scheme's encoding of
the **same scheme as its key** — no signature work — and refuses the list (`PqBadSignature
{ index }`) before any verify if one is not; then it verifies each. So a hybrid co-signature with
its SLH-DSA half stripped (a well-formed ML-DSA-65 encoding, though under the hybrid context it
verifies under no ML-DSA-65 key) costs no SLH-DSA verify. The bridge
repository's guardian daemons must sign `-2` with a hybrid key before a hybrid set is rotated in.

**Cost at admission.**

- *Verdict memo.* `crypto::hybrid_verdicts`: a process-wide, bounded (4 096 entries, FIFO) set
  of `blake3("rand-hybrid-verdict-1" ‖ len ‖ key ‖ len ‖ msg ‖ len ‖ sig)` for hybrid verifies that
  returned `true`. A refusal is never remembered. The pool's re-verdicts already verify no PQ
  co-signature (`Mempool::still_applies` compares the bridge's `rotation_nonce`, BRG-12); the
  proposer's trial apply and every replica's validation of the block verify the same triple
  again and hit the memo. `mempool::tests::a_pooled_hybrid_attestation_runs_its_slh_dsa_verifies_once`.
- *Per-peer budget.* A gossiped transaction costs `1 + 0.5 × (hybrid signatures)` of the
  per-peer allowance (`admission::transaction_cost`, `HYBRID_SIGNATURE_COST`; burst 16, 4/s),
  capped at the burst. Exactly 1 for every transaction without one, so for all of chain 22. A
  six-guardian hybrid attestation costs 4. The 11 KB signatures are already charged by the frame
  byte meter and the pool's byte accounting.
- `SlashEquivocation`'s evidence bound counts only lattice lengths (`MAX_LATTICE_*`), since a
  validator can never hold the hybrid. `MAX_SIGNATURE_LEN` is now 11 166.

**Tools.** `rand-node keygen --scheme hybrid-ml-dsa-65-slh-dsa-128s`; the file names its scheme
like any tagged key. `bridge-gov … sign` (quorum and possession lines) and `multisig … sign` sign
with it. The msauth signer refuses it by name.

### Migration to the hybrid

1. Level 3 is scheduled and in force (above).
2. Schedule the chain's custody-hybrid row (`CHAIN_22_PQ_CUSTODY_HYBRID_HEIGHT`, at or after level 3). The report and log list the custody
   keys that are not hybrid.
3. Each guardian and the pause-key holder runs `rand-node keygen --scheme
   hybrid-ml-dsa-65-slh-dsa-128s`; the guardians rotate with `rand-node bridge-gov rotate-pq` (the
   current quorum signs, each new key signs possession), and the daemons switch to cosign `-2`.
   Treasury signers rotate with `rand-node multisig rotate`, keeping 5 of 6.

## Key files and tools

`rand-node keygen --scheme {dilithium2,ml-dsa-44,ml-dsa-65,ml-dsa-87,hybrid-ml-dsa-65-slh-dsa-128s}`. The default is
`dilithium2`, and its file (`seed`, `address`, `public_key`) and output are byte-identical to
earlier builds. Any other scheme adds `"scheme": "<name>"` to the file and a `scheme:` line to the
output. The key is the seed under that scheme. A file that names a scheme must carry the public key
its seed derives under it, or every reader refuses it. Every key-file reader follows the file's
scheme:

- the node's own key (`NodeConfig::scheme`);
- `address`, `register`, `unbond`, `withdraw`, `admit`, `price`, `multisig … sign`;
- `bridge-gov … sign`, including possession lines;
- the wallet's token-authority and perps trading keys (`wallet::load_authority_key`).

The private multisig signer (`msauth`) refuses a non-Dilithium2 key file by name. Public keys
given as hex (`--new-key`, `--signer`, `--candidate`) may be of any scheme. A binary older than
this field ignores `scheme` and derives the seed's Dilithium2 key, which is a different key and
address. Do not hand an ML-DSA key file to one.

## Measured cost

Measured with `rand-node bench sig --iters 2000 --validators 100 --qc-rounds 50` (release build,
Apple M4 Max, 16 cores, 2026-12-01). Sign and verify are the median of 2 000 rounds on one thread.
The QC is 100 equal-stake votes, encoded with bincode as it travels in a block header (each vote
carries its voter's key and signature). QC verify is consensus's parallel path, median of 50; it
varied by up to 2× between runs on a loaded machine.

| scheme | pk B | sig B | sign µs | verify µs | vote B | QC of 100, B | QC of 100 verify, ms |
|---|---|---|---|---|---|---|---|
| dilithium2 | 1 312 | 2 420 | 95 | 32 | 3 788 | 378 848 | 6.7 |
| ml-dsa-44 | 1 313 | 2 421 | 87 | 31 | 3 790 | 379 048 | 6.5 |
| ml-dsa-65 | 1 953 | 3 310 | 154 | 51 | 5 319 | 531 948 | 9.2 (one run 19.6) |
| ml-dsa-87 | 2 593 | 4 628 | 205 | 92 | 7 277 | 727 748 | 12.5–14.9 |

- **Verify:** ML-DSA-65 is 1.6× Dilithium2 per signature (51 vs 32 µs) and ML-DSA-87 is 2.9×.
  For 100 validators ML-DSA-65 adds about 2 ms of single-thread verify per QC (5.1 vs 3.2 ms).
  That is small against the 56 ms acceptance budget of the hot-path work. Quorum-sized (67-vote)
  QCs measured 3.0 / 4.7 / 6.0 ms verify for Dilithium2 / ML-DSA-65 / ML-DSA-87.
- **QC size:** 100 votes grow from 379 KB to 532 KB (+40 %) under ML-DSA-65, and to 728 KB under
  ML-DSA-87. The issue's 242 → 331 KB counts signatures alone. A QC also carries each voter's key.
  A quorum QC of 67 votes is 254 / 356 / 488 KB.
- **Brakes:** `max_block_bytes` counts transactions only, so a header's QC rides in the headroom.
  - Gossip allows `max_block_bytes + 1 MiB`. That fits a 100-vote QC of any scheme. The headroom
    runs out at about 276 Dilithium2, 197 ML-DSA-65 or 144 ML-DSA-87 votes.
  - Sync budgets 2 MiB for a block's two QCs and its receipts. Two 100-vote ML-DSA-65 QCs are
    1.06 MB, and two ML-DSA-87 QCs are 1.46 MB.
  - Chain 22 runs 25 validators, so it is far inside all of these. The mempool and the block cap
    weigh transactions by their encoded bytes, so a tagged signature is charged what it weighs.
  - The vote cache's per-entry estimate (about 3.8 KB) becomes 5.3 KB under ML-DSA-65.
- **Verify caches distinguish schemes.** `VerifiedQcs` keys a QC by its bincode bytes and the
  validator set's, which include every tagged key and signature.
  The proof verdict cache (`verify_cache.rs`, `verify_auth`) keys an auth verdict by the
  transaction's binding. The binding keeps every key and signature of the action in its encoded,
  tagged form. Test: `verify_cache::tests::a_keys_scheme_is_in_the_auth_key`.

### The custody hybrid

`rand-node bench sig --iters 200 --validators 100 --qc-rounds 20` (release, Apple M4 Max,
2026-12-01). Verify here is without the verdict memo (`verify_uncached`); the hybrid signs 8
messages (sign is about 80 ms each) and verifies 200 times across them. "6 guardians" is six
co-signatures over one attestation digest, bincode-encoded as `Vec<PqSignature>`, all six verified
on one thread (median of 20). The same run's lattice rows are within run-to-run noise of the table
above.

| scheme | pk B | sig B | sign µs | verify µs | 6 guardians, B | 6 guardians verify, ms |
|---|---|---|---|---|---|---|
| dilithium2 | 1 312 | 2 420 | 128 | 37 | 14 582 | 0.18 |
| ml-dsa-65 | 1 953 | 3 310 | 144 | 49 | 19 922 | 0.30 |
| ml-dsa-87 | 2 593 | 4 628 | 186 | 83 | 27 830 | 0.50 |
| hybrid-ml-dsa-65-slh-dsa-128s | 1 985 | 11 166 | 78 543 | 129 | 67 058 | 0.78 |

- **SLH-DSA-SHA2-128s alone** (`crypto::slh_dsa_verify` on the hybrid's second half): 83 µs
  verify. The hybrid verify (129 µs) is the ML-DSA-65 half (~50 µs) plus that. A verdict-memo hit
  is 8 µs. A re-run after the move to the `randprotocol-hybrid` context (2026-12-02) gave 128.8 µs
  hybrid, 76.5 µs SLH-DSA half, 8.0 µs memo hit: the code comments round these to ~130 / ~80 /
  ~50 µs.
- **Six guardians:** a hybrid attestation's co-signatures are 67 KB, 4.6× Dilithium2's 14.6 KB,
  and verify in 0.8 ms uncached, 4.3× Dilithium2's 0.18 ms. That ratio sets
  `HYBRID_SIGNATURE_COST` (1 + 6 × 0.5 = 4).
- **Sign** is about 80 ms, the "s" (small) parameter set's price for its 7.9 KB signature. Only
  guardians, the pause key and custody signers sign with it, offline or a few times per
  attestation; nothing on the consensus path does.
- The hybrid has no QC row: no validator may hold it.

## Key lists in hashed and signed bytes

Several preimages were laid out by hand when every key was 1 312 bytes. They write public keys
back to back with no length, some followed by more variable data. With keys of several lengths,
two different lists could give the same bytes. `crypto::split_collision_pair` (tests) builds two
lists of the same count and the same 2 625 bytes: a Dilithium2 key whose first byte is `0x02`
followed by an ML-DSA-44 key, and the same bytes split as a 1 313-byte "ML-DSA-44 key" and a
1 312-byte "legacy key". Under the old layout both lists gave one multisig id. A collision like
this would let the same guardian signatures authorise a different key set, or make two signer
sets share one account.

`crypto::KeyLayout` fixes every such site the same way:

- **Every key in the list is exactly 1 312 bytes:** the keys are written raw, back to back,
  under the old domain tag. The bytes are the same as before, so every chain-22 id, leaf, state
  root, genesis hash and signed message is unchanged. Fixed-width keys can be split only one way.
- **Any other key in the list** (a tagged key, or bytes of no scheme): every key of the list is
  written `u32 BE length ‖ bytes`, and the site switches to a **new domain tag of the same length
  that differs from the old one in its last byte**. A length-prefixed list can be parsed only one
  way. Because the tag differs at a fixed position before any key, a length-prefixed preimage
  never equals a legacy one. That holds even against a crafted 1 312-byte "key" that spells out
  a length-prefixed list, since the leading tag still differs. A single marker byte inside the
  layout would not give this, because a legacy key's bytes are arbitrary.

| site | legacy tag (unchanged) | tag with a non-legacy key |
|---|---|---|
| `multisig::account_id` | `rand-multisig-id-1` | `rand-multisig-id-2` |
| multisig register leaf (`Account::leaf`) | `rand-multisig-leaf-1` | `rand-multisig-leaf-2` |
| vesting register leaf (beneficiary, revokers) | `rand-vesting-leaf-2` | `rand-vesting-leaf-3` |
| genesis commit (vesting and multisig sections) | `rand-genesis-2` | `rand-genesis-3` |
| `bridge::gov` `M_rotate_pq` | `rand-bridge-pq-rotate-pq-1` / `-2` (genesis-bound) | `rand-bridge-pq-rotate-pq-3` / `-4` |

The genesis switch is one decision for the file: a non-legacy key anywhere in the vesting or
multisig sections length-prefixes every key of both sections and hashes the commit under
`rand-genesis-3`.

These sites need no change, because the key is the last and only variable field, so the
message's length fixes it: `M_rotate_pause`, and the perps account leaf (`rand-perp-account-1`,
trading key last). Every other key list is serialized with bincode, which writes a `u64` length
before each key. That covers the bridge state root, the token registry, `multisig_rotate_message`,
the genesis validators and bridge sections, and every transaction id.

Only lists holding a non-legacy key are encoded differently. The scheme policy refuses such lists
until the agility height, which is unset, so no chain-22 byte moves. Tests:
`crypto::tests::key_layout_is_legacy_exactly_for_1312_byte_keys`,
`multisig::tests::a_signer_list_split_differently_is_another_id_and_leaf`,
`vesting::tests::revoker_lists_split_differently_are_two_leaves`,
`genesis::tests::genesis_key_lists_split_differently_are_two_chains`,
`bridge::gov::tests::a_tagged_pq_set_is_length_prefixed_under_its_own_tag`. The legacy bytes are
pinned by the multisig id and root vectors, a vesting root vector, the bridge vectors and
`tests/fixtures/pq-cosignatures.json`.

The bridge repository's guardian daemons build `M_rotate_pq` too. They must adopt the `-3`/`-4`
form before a tagged guardian set is rotated in.

## KEM schemes: viewing keys and note envelopes

Issue #217 (tracker #218). Every shielded address and note envelope on chain 22 uses ML-KEM-768.
This section describes ML-KEM-1024 and an X25519 + ML-KEM-1024 hybrid for new addresses and
envelopes. As with the signature schemes, nothing is active: the KEM activation is keyed by
genesis hash (`pq_policy::PQ_KEM_ACTIVATIONS`), chain 22's row `CHAIN_22_PQ_KEM_HEIGHT` is
`None`, and every chain without a row is unscheduled, so chain 22 runs exactly as before.

Code: `crates/randprotocol-core/src/kem.rs` (`KemScheme`, encodings, address prefixes),
`crates/randprotocol-core/src/pq_policy.rs` (`PQ_KEM_ACTIVATIONS`, `PqPolicy::kem_allowed`),
`crates/randprotocol-zkvm/src/pq_kem.rs` (keys, encapsulation, sealing and opening; node-local,
not vendored) and `crates/randprotocol-node/src/viewing.rs` (scanning).

### Ids and encoding

| id | scheme | `kem_ek` (encoded) | `kem_ct` (encoded) | envelope growth |
|---|---|---|---|---|
| `0x01` | ML-KEM-768 (legacy, FIPS 203) | 1 184, untagged | 1 088, untagged | — |
| `0x02` | ML-KEM-1024 (FIPS 203) | 1 + 1 568 | 1 + 1 568 | +481 B |
| `0x03` | X25519 + ML-KEM-1024 | 1 + 1 568 + 32 | 1 + 1 568 + 32 | +513 B |

The rule is the signature rule: a legacy value is untagged, every other scheme is
`id ‖ raw`, and no tagged length equals a legacy length. For the hybrid, the raw key is the
ML-KEM-1024 key followed by the X25519 public key, and the raw ciphertext is the ML-KEM-1024
ciphertext followed by the X25519 ephemeral share. The shared secret is

    SHA3-256(ss_mlkem ‖ ss_x25519 ‖ ct_x25519 ‖ pk_x25519 ‖ "rand-xwing-1")

which has the shape of X-Wing: a break of ML-KEM alone still leaves X25519 against a classical
attacker, and a break of X25519 alone still leaves ML-KEM-1024.

### Address text: `rand1`, `rand2`, `rand3`

An address is a prefix naming its key's scheme, then base58(`pk` ‖ `kem_ek`):

| prefix | scheme | longest text | example (spend key `[7; 8]`, shortened) |
|---|---|---|---|
| `rand1` | ML-KEM-768 | 1 666 characters | `rand1D3aBiWg7r2VXfi7…` |
| `rand2` | ML-KEM-1024 | 2 192 characters | `rand25u6swpfBcwpdKE2…` |
| `rand3` | X25519 + ML-KEM-1024 | 2 236 characters | `rand32TPxEcDH2oZEfm7…` |

`rand1` is every address ever issued, byte for byte: an ML-KEM-768 address's text did not change
(`KemScheme::address_prefix`). The full examples and their fingerprints are the `kem_addresses`
rows of `crates/randprotocol-core/tests/vectors/address-sharing.json`. The text form never enters
a signed message, a transaction id or a state root (those hash the `pk` and `kem_ek` bytes), so
the prefix is a display and parsing rule only. The RPC address limit (`rpc.rs`,
`MAX_ADDRESS_CHARS`) is 2 400.

`ShieldedAddress::parse` reads only `rand1` ML-KEM-768 addresses, exactly as every earlier
release did. Every genesis field and stored state blob reads through it, so nothing that was
refused before is accepted now. `ShieldedAddress::parse_any` reads all three, and requires the
prefix to agree with the key: `rand1` with an ML-KEM-1024 key, `rand2` with an ML-KEM-768 or
hybrid key, and so on, is refused as `AddressError::PrefixMismatch` ("shielded address prefix
rand1 is for ML-KEM-768 keys, but its key is X25519+ML-KEM-1024 (that address starts with
rand3)"). A `rand1` string gets exactly `parse`'s refusals. `parse_any` is what `rand_mint`,
`randpay:` links and the wallet's recipients use.

### Wallet (`randprotocol-client`)

- **Default `rand1`, at every height.** `rand address` prints the ML-KEM-768 address, as before,
  whether or not the connected chain has a KEM height. `rand address --kem ml-kem-1024` or
  `--kem hybrid` prints the same wallet's `rand2` / `rand3` address on request (with a note on
  stderr that a chain admits it only from its KEM height). Nothing defaults to them.
- **Sending: `rand2` and `rand3` accepted.** `rand send`, contacts, `randpay:` links, `rand
  bridge-mint --to`, token mints, payouts, the faucet and `multisig-private --to` / `--expect-to`
  read any scheme's address (`parse_any`), and seal to it in the scheme's envelope
  (`address::seal_note_as` routes a tagged key to `pq_kem::seal_as`). Whether the chain admits it
  is the ledger's rule: before the KEM height the node refuses the transaction. A call's
  auditor stays `rand1` only, since call-input envelopes are ML-KEM-768. A contact name may not
  start with `rand1`, `rand2`, `rand3` or `randpay:`.
- **Receiving: all three.** `wallet::classify` and `output_keys` open envelopes through
  `pq_kem::ScanKeys` (derived once per wallet), so a note sent to the wallet's `rand2` or `rand3`
  address is found like one sent to its `rand1` address, with its memo. `rand_getScanLeaves`
  heads of every scheme (1 208 / 1 689 / 1 721 bytes) parse through `pq_kem::ScanHead`
  (`ScanLeaf::parsed_head`); the vendored `EnvelopeHead::from_bytes` reads only the 1 208-byte
  one.
- **QR codes.** A `randpay:` link is a level-M QR code (version 40, 2 331 bytes). Beside the
  longest address and `amount=1`, measured (`qr.rs` tests):

  | address | unreserved-ASCII memo | percent-encoded memo (spaces, punctuation, non-ASCII) |
  |---|---|---|
  | `rand1` | 510 bytes (the memo cap) | 214 bytes |
  | `rand2` | 116 bytes | 38 bytes (19 `é`) |
  | `rand3` | 66 bytes | 22 bytes (11 `é`) |

  The bare `rand2` / `rand3` link fits. A link that does not fit is refused with the same sentence
  as before ("This link is too long for a QR code; share or copy it instead.").

### Keys

One viewing key has one address per scheme. All three come from `kem_seed_at(version)` (64
bytes; the existing ML-KEM-768 seed), with `H = Hash::digest_domain`:

- ML-KEM-768: the seed itself, as before (the vendored `ViewingKey::kem_keys_at`).
- ML-KEM-1024: `d ‖ z = H("rand-kem-mlkem1024-d", s) ‖ H("rand-kem-mlkem1024-z", s)`.
- Hybrid: its own ML-KEM-1024 seed under `rand-xwing-1-mlkem-d` / `-z`, and the X25519 secret
  `H("rand-xwing-1-x25519", s)`.

The envelope layout is the same for every scheme. Only `kem_ct` changes. The receiver wrap is
ChaCha20-Poly1305 under the KEM shared secret, the sender wrap is under `ovk`, and the body is
under the transaction key, all with the same associated data as before. So the sender path, the
transaction-key disclosure (`rand_checkTransaction`) and memos work unchanged for every scheme.
Only the receiver opening dispatches on the scheme, and the scheme comes from the `kem_ct`
encoding, so a scan runs one decapsulation per leaf, not three.

### Is it consensus-visible?

Yes, but only through byte lengths. No circuit or guest reads a `kem_ek` or a `kem_ct`:

- A note commits to its owner's `pk`, never to the KEM key (`mint_commitment`, the bundle
  guest).
- The hidden-asset bundle digest has no envelope field.
- The call-input envelope is bound to its call by AEAD outside the circuit.
- Signed messages hash an envelope with `envelope_digest`, which takes any length.
- Transaction ids cover the envelope bytes, which is a property of the bytes and not a rule.

So nothing has to change in the circuits or in a guest. The validity rules that do see the KEM
are these:

1. **The note-envelope size** (`Ledger::check_note_envelope`): exactly `envelope_bytes` (1 860 on
   chain 22), or at most 2 048 on a chain without that genesis field. From the chain's KEM
   height (its `PQ_KEM_ACTIVATIONS` row), an
   envelope whose `kem_ct` is a tagged ciphertext gets exactly its scheme's growth (+481 / +513)
   on top of either bound. While a height is scheduled and not reached, a tagged envelope that
   only the growth would make valid is refused as `TxError::KemNotAllowed`. The node does not
   cache that refusal, because the height later makes the same bytes valid. With no height on the
   build (`KemGate::Never`: the row unset — `CHAIN_22_PQ_KEM_HEIGHT = None` — or no row) the
   same envelope keeps `main`'s
   size error (`EnvelopeSize` / `EnvelopeTooLarge`), a permanent verdict that is cached and
   penalises the relaying peer, exactly as before. Any other size error is unchanged.
   *Pre-existing, not new:* on a chain **without** `envelope_bytes`, a tagged envelope with the
   original note-only body (1 829 / 1 861 bytes) already fits the 2 048-byte bound and was
   always admitted. The ledger never read `kem_ct`. Chain 22 sets `envelope_bytes`, so this does
   not apply there.
2. **Recipient keys that a rule length-checks.** These are `TokenMint` and `RegisterToken`
   initial-mint recipients, multisig and RPL-2 payouts, perps withdraw recipients and vesting
   claim recipients (`tokens::check_recipient_under`, `vesting::check_to`). They take a tagged
   key from the height. While a height is scheduled and not reached they refuse one as
   `KemNotAllowed` (not cached); with no height on the build they refuse it as `main` did
   (`Token(BadRecipientKey)` / `Vesting(BadRecipient)`, permanent and cached).
   A `BridgeAttest` recipient has no key-length rule: the guardians sign `recipient_hash`
   (over `pk` ‖ `kem_ek`, any length) and only the deposit's note envelope is size-checked, so a
   deposit to a `rand3` address works from the height (the envelope is then admitted at its
   hybrid size); the wallet also rebuilds a deposit note from public fields without opening it.
3. **Kept at ML-KEM-768 at every height:** validator payout addresses (`staking::check_bond`),
   aggregator payout addresses (`aggregation::check_register`) and the bridge fee recipient
   (`genesis::check_bridge`). Their preimages are fixed-width (the v2 validator leaf, the
   aggregator state bytes, `BridgeFees::commit_bytes`), and a longer key there needs a
   length-prefixed layout first. Call-input envelopes (`call_envelope.rs`, the auditor's key) also
   stay ML-KEM-768: they do not support the new schemes, and a `rand2`/`rand3` auditor is
   refused (by the wallet, and by `address::to_research` as an error).

Which of the three a block is in is `PqPolicy::kem_gate(height)` → `KemGate::{Active, Scheduled,
Never}`, derived from the chain's row in `pq_policy::PQ_KEM_ACTIVATIONS: [(chain id, genesis
hash, Option<u64>)]`. That table has the shape of `PQ_AGILITY_ACTIVATIONS`: chain 22's row reads
`CHAIN_22_PQ_KEM_HEIGHT: Option<u64> = None`, the only place its height is set, and a chain
without a row is unscheduled (`Never`). A compile-time check requires every KEM row to name a chain
that has an agility row, with a set KEM height at or after that chain's set signature height, so
the KEM schemes never arrive before ML-DSA. The KEM height is held in `PqPolicy` next to the
signature, level-3 and custody-hybrid heights: `PqPolicy::for_genesis` reads all four rows in
`Genesis::build`, `reload_ledger` restores them, and they sit outside the root, the equality and the genesis hash. A test or devnet
sets it with `PqPolicy::with_kem_activation(Some(h))`.

Heights are judged as the signature policy judges them. Block apply and `Ledger::validate` use the
block's own height (`Ledger::kem_gate`). Admission on the tip's ledger uses the next block's
height (`Ledger::kem_gate_for_admission`, tip + 1): `Ledger::validate_for_admission` (mempool
insert, verify worker), the pool's re-checks (`perps::still_applies`,
`perps::state_proof_segment_on`), an aggregate's pre-screen and admission
(`Ledger::preflight_aggregate`, `Ledger::validate_aggregate_for_admission`) and the faucet's
pre-check in `rand_mint`. So a transaction offered in the block before the KEM height that is
valid in the activation block is admitted, not ignored for one block.

### Node-side scanning

Scanning reads every scheme at every height. `rand_getViewingNotes` (`viewing::advance`) derives
the keys of all three schemes once per call (`pq_kem::ScanKeys`, about 0.1–0.17 ms). For each
leaf it decapsulates only under the scheme that leaf's `kem_ct` names. `rand_getScanLeaves`
already served heads of any length (a wallet parses them with `pq_kem::ScanHead`). `rand_checkTransaction` needs no change, because it works
with the transaction key.

The per-call cap `MAX_SCAN_ROWS` (10 000 leaves) is also a cost budget. A leaf costs
`viewing::leaf_cost`: 10 for ML-KEM-768, 16 for ML-KEM-1024 and 26 for the hybrid, in tenths of
an ML-KEM-768 leaf. One call spends at most 10 000 × 10. On a chain of 768 leaves that is exactly
the old bound. A call always tries at least one leaf.

### Measured KEM cost

Release build on an Apple M4 Max, from `pq_kem::tests::measure_decapsulation_per_scheme`. Run it
with `cargo test --release -p randprotocol-zkvm --lib pq_kem::tests::measure -- --ignored --nocapture`.
Each figure is the median of three runs of 2 000 iterations.

| scheme | decapsulation | leaf tried, not ours (decap + failed AEAD) | leaf opened as receiver | × ML-KEM-768 |
|---|---|---|---|---|
| ML-KEM-768 | 20.6 µs | 20.8 µs | 26.1 µs | 1.0 |
| ML-KEM-1024 | 31.3 µs | 31.6 µs | 36.7 µs | 1.5 |
| X25519 + ML-KEM-1024 | 52.6 µs | 52.5 µs | 57.7 µs | 2.5 |

A full call of 10 000 ML-KEM-768 leaves is about 0.21 s of decapsulation. The same budget covers
about 6 250 ML-KEM-1024 leaves or 3 850 hybrid leaves. The X25519 half (curve25519-dalek with
the portable backend) costs about as much as the ML-KEM-1024 decapsulation itself.

### Tests

- `pq_kem::tests::ml_kem_keygen_matches_the_lamps_example_keys`: ML-KEM-1024 and ML-KEM-768 key
  generation from seed `00…3f` against the IETF LAMPS example keys shipped with `ml-kem`.
- `ml_kem_1024_round_trips_and_its_deterministic_vector_is_pinned`: a deterministic
  ML-KEM-1024 encapsulation. Its shared secret and ciphertext hash were cross-checked against
  kyber-py 1.2.0, an independent implementation.
- `the_xwing_combiner_is_pinned_and_the_hybrid_round_trips`: the combiner value, cross-checked
  against Python `hashlib.sha3_256`.
- Further tests cover wrong-scheme decapsulation (`None`, no panic), invalid keys of every scheme
  (an error, no panic; `a_faucet_mint_to_an_invalid_ml_kem_key_is_an_error_not_a_panic` now
  covers ML-KEM-1024 and the hybrid), ML-KEM-768 identical to the vendored path, a mixed-scheme
  scan (`viewing::tests::a_scan_opens_notes_under_every_kem_scheme`), the per-call budget, and
  the ledger and admission gates (`KemNotAllowed` uncached while a height is scheduled; `main`'s
  cached `Reject` with none: `admission_rejects_and_caches_a_kem_envelope_with_no_kem_height_as_main_did`).
- Addresses: `rand1` / `rand2` / `rand3` vectors (`kem_addresses` in `address-sharing.json`,
  derived in `pq_kem::tests::the_kem_address_vectors_are_spend_key_sevens`), prefix-mismatch
  refusal (`notes::tests::parse_any_refuses_a_prefix_that_disagrees_with_the_key`).
- Wallet: `wallet::tests::scan_opens_notes_sent_to_every_kem_address_of_this_wallet`, scan heads
  of every scheme (`pq_kem::tests::scan_heads_of_every_scheme_parse_and_open`), `rand address
  --kem` (`cli_scripts`), contacts and recipients of every scheme, and the QR budgets.

### Not in this change

- **The clients repository's wallets** (extension, web, mobile) and the "re-key and move" flow
  from #217. `randprotocol-client` (`rand`) supports all three schemes as described above.
- The bridge relayer and `randbridge.org`: a `rand3` deposit needs their address parser to read
  `rand2` / `rand3` (`parse_any`) before it can compute `recipient_hash`.
- The randscan WASM scanner.
- Delegated-prover pairing (`randprotocol-prover`), which still uses ML-KEM-768. It is
  off-chain.

