# Signature schemes and crypto agility

Issue #213 (tracker #218). Every key and signature on chain 22 is round-3 CRYSTALS-Dilithium2.
This document describes how a key or signature says which scheme it belongs to, which scheme
each role may use, and the height from which the ML-DSA schemes are allowed. Nothing here is
active on any chain: the activation height is unset, so chain 22 runs exactly as before.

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
| `0x20` | reserved: ML-DSA-65 + SLH-DSA-SHA2-128s hybrid | — | — |

The ids are fixed and shared by every later task. The KEM ids (`0x01` ML-KEM-768, the untagged
1 184-byte encapsulation key; `0x02` ML-KEM-1024; `0x03` X25519 + ML-KEM-1024) are a separate
table and are not used yet.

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
