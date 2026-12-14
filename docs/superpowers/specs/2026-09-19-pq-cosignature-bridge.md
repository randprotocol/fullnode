<!-- Verbatim copy of randprotocol/bridge spec/PQ-COSIGNATURE.md at 7bc57f9 (bridge PR #23, branch feat/pq-cosign-genesis) — the co-signature format both repos implement. Do not edit here; change it in the bridge repo first and re-copy. -->
# The Dilithium2 co-signature on Rand mints

Status: **proposed 2026-09-19** for the chain-14 cut (the user's decision, from the 18 September
design review's option C). Normative once the fullnode spec adopts it verbatim. It adds a second,
post-quantum authorisation to everything the Rand ledger accepts from the guardians. **It changes
nothing in `ATTESTATION.md`, in the 39 shared vectors, or in any deployed endpoint**: the
co-signatures travel *beside* the attestation, and only the Rand ledger verifies them.

**Version 2 (2026-12-15, monorepo #97):** §9 adds the genesis-bound co-signature `M3`
(`rand-bridge-pq-cosign-3`), which a Rand node verifies instead of `M1` from a scheduled height on
(fullnode v0.8.11, a height-gated fork; the height is set per chain). §3's `M1` is unchanged, as are
`vectors/pq-cosignatures.json` and every layout of §8; the `M3` vectors are a separate file (§9.6).

## 1. Scope

Every `BridgeAttest` on Rand — a deposit (transfer payload, `to_chain = 1`) and a guardian-set
rotation (payload 2) alike — must carry, in addition to the attestation's ECDSA quorum, a quorum of
Dilithium2 signatures by the same guardians. Releases on the source chains stay classical: their
loss is bounded by custody and caps, and those chains have no lattice verifier.

## 2. Keys

- Scheme: **Dilithium2, round 3**, exactly the parameter set of `crystals_dilithium::dilithium2`
  (crate `crystals-dilithium` 2.0) that the Rand node already uses for validator keys — *not*
  ML-DSA-44. Public key 1,312 bytes, signature 2,420 bytes.
- A guardian's PQ key is derived from a 32-byte seed: `dilithium2::Keypair::generate(Some(seed))`,
  as `randprotocol_core::crypto::Keypair::from_seed` does. The guardian holds the seed.
- Genesis: `bridge.pq_guardians` is a list of `n` public keys (hex), **index-aligned with
  `bridge.guardians`**: `pq_guardians[i]` belongs to the operator of `guardians[i]`. Both lists have
  the same length. Keys are unique; a key of the wrong length is refused at genesis validation.
- PQ keys are generated **on the operator's host** and never leave it; only the public key is sent.

## 3. What is signed

(Below a chain's switch height. From it on, `M3` of §9 replaces `M1`.)

```
M = "rand-bridge-pq-cosign-1"     23 bytes, ASCII, no terminator
  ‖ rand_chain_id                  u64, big-endian — the Rand chain's `chain_id` (`rand_chainId`)
  ‖ mu                             32 bytes — keccak256(keccak256(body)), ATTESTATION.md §3.3
```

`M` is 63 bytes. Signing is **deterministic** (`randomized = false`, which is what
`dilithium2::SecretKey::sign` does), so a vector reproduces byte for byte.

- `mu` is the same digest the ECDSA quorum signs, over the same wire body: one body, two quorums.
- `rand_chain_id` is there on purpose. An attestation does not name its network
  (`ATTESTATION.md` §3.5), so a testnet ECDSA attestation verifies on mainnet if guardian keys are
  shared. The co-signature does name it: **a testnet co-signature never verifies on a mainnet Rand
  chain**, whatever keys were reused. It costs the guardian one configuration value, which it
  cross-checks against `rand_chainId` at start.
- The guardian-set index is **not** in `M`, exactly as it is not in `mu`: a co-signature stays valid
  across an ECDSA-set rotation, so in-flight deposits need no re-signing.

## 4. The field in `BridgeAttest`

```rust
pub struct PqSignature {
    pub index: u8,            // position in bridge.pq_guardians
    pub signature: Vec<u8>,   // exactly 2,420 bytes
}

Action::BridgeAttest { attestation, recipient, r, time, asset, envelope,
                       pq_signatures: Vec<PqSignature> }   // new, last field
```

Encoded by the ledger's bincode like the rest of the action (it is inside the transaction binding,
so it cannot be stripped or swapped on a copy). Rules, all enforced at admission:

1. `pq_signatures.len() >= quorum(n)` with `quorum(n) = n * 2 / 3 + 1` and `n = pq_guardians.len()`
   — the same formula as the ECDSA quorum — and `<= n`.
2. Indices strictly increasing, each `< n` (so no signer counts twice).
3. Every `signature.len() == 2420`.
4. Every signature verifies `M` under `pq_guardians[index]`. One failure refuses the transaction; a
   relayer therefore sends exactly a quorum of signatures it has verified itself.
5. The PQ signers need **not** be the same indices as the ECDSA signers: each quorum is counted on
   its own, so one guardian with a broken PQ signer does not cost the ECDSA quorum its liveness.

Cost: five signatures are 12,100 bytes plus five index bytes and the length prefixes. The
attestation size cap (`MAX_ATTESTATION_BYTES`) is unchanged; the transaction's own size limit must
admit the extra ~12.2 KB.

Order of checks on Rand: the cheap structural rules (1–3) before any signature work; then the
existing attestation checks; then the Dilithium verifications. Errors: `PqNoQuorum`, `PqIndexOrder`,
`PqIndexOutOfRange`, `PqBadSignatureLength`, `PqBadSignature`.

## 5. Rotation

Chain 14 fixes `pq_guardians` in genesis. A `GuardianSetUpgrade` (payload 2) rotates the **ECDSA**
set on every chain, as today, and on Rand it must itself carry a PQ quorum by the *current* PQ set.
It does not change the PQ set: payload 2 has no room for 1,312-byte keys and the deployed endpoints
must keep accepting it unchanged. Rotating PQ keys is a Rand-only governance message (the deferred
payload id 3), to be specified with it. Until then a guardian that is rotated out of the ECDSA set
keeps a PQ key that counts — so an ECDSA rotation that removes an operator should be followed by the
PQ rotation as soon as that exists, and the launch set should be chosen with that in mind.

## 6. Guardian API and relayer

`GET /v1/signature/{emitter_chain}/{sequence}` gains, for bodies addressed to Rand:

```json
{ "message": { … }, "guardian": "<20-byte hex>", "signature": { "r": …, "s": …, "v": … },
  "pq_signature": "<4840 hex chars>" }
```

The relayer reads `pq_guardians` and the chain id from the Rand node, maps each guardian's ECDSA
address to its index, verifies `pq_signature` over `M` under `pq_guardians[index]`, keeps the lowest
`quorum(n)` indices (from a chain's switch height on, `pq_signature_bound` over `M3`: §9.4), and
passes them to the wallet:
`rand bridge-mint @attestation.hex --pq @pq.json --to <rand1…>` with
`pq.json = [{"index": 0, "signature": "<hex>"}, …]`.

## 7. Vectors

`vectors/pq-cosignatures.json` (generator: `tools/vectors`, consumed by the fullnode and the
daemons): six test seeds (`seed_i = keccak256("rand-bridge-pq-test-guardian" ‖ u8(i))`), their
public keys, a test `rand_chain_id`, and for each existing *ok* vector addressed to Rand the message
`M`, all six signatures, and the expected verdict; negatives: four of six, a repeated index, an
index out of range, a 2,419-byte signature, a signature by the wrong index, the right signatures
under another `rand_chain_id`, a co-signature over a different `mu`. The 39 attestation vectors are
untouched.

## 8. Rand-only governance messages (agreed 2026-09-19)

Chain 14 also takes three messages that never reach a source-chain endpoint and are not attestation
payloads, so `bridge-codec` and the deployed contracts stay byte-stable. All integers big-endian,
no length prefixes unless stated. The authoritative text is the fullnode's
`docs/superpowers/specs/2026-09-19-bridge-hardening-design.md` §9–§10; this is the signer's copy.

| message | bytes | signed by |
|---|---|---|
| pause minting | `"rand-bridge-pause-1" ‖ rand_chain_id u64 ‖ pause_nonce u64` | the one genesis Dilithium2 `pause_key` — it can pause, never unpause |
| unpause | `"rand-bridge-pq-unpause-1" ‖ rand_chain_id u64 ‖ pause_nonce u64` | a PQ guardian quorum (`PqSignature` list, the five rules of §4) |
| list a backing | `"rand-bridge-pq-list-1" ‖ rand_chain_id u64 ‖ list_nonce u64 ‖ token_index u32 ‖ chain u16 ‖ token [32] ‖ decimals u8` | a PQ guardian quorum |
| register a bridged token | `"rand-bridge-pq-register-1" ‖ rand_chain_id u64 ‖ list_nonce u64 ‖ u8 len ‖ name ‖ u8 len ‖ symbol ‖ salt [32] ‖ chain u16 ‖ token [32] ‖ decimals u8` | a PQ guardian quorum |

`pause` and `unpause` share `pause_nonce`; `list` and `register` share `list_nonce`; each is the
ledger's current value and moves on acceptance. `rand_getBridgeState` serves `mint_paused`,
`pause_nonce`, `list_nonce`, `pause_key` and `pq_guardians`, so a signing tool never guesses.

**Order when adding a coin: list it on Rand first, `setToken` on the endpoint second.** The other
order opens a window in which a lock succeeds on the endpoint and its attestation is refused
`UnlistedToken` on Rand — the funds are safe in custody but stuck until the listing lands.

**The genesis-bound form (chain 20 onward; BRG-901).** A chain cut with `binding_domain: 1` in its
genesis (chain 20 was the first; chain 21, genesis `ca76c2766ed6090ac6ba5dad86b724dd5d2b80c0edfaed287cd8b129e663ca9a`,
is live) verifies none of the layouts above. It verifies each with the tag's version digit at `2`
and the 32-byte genesis hash between the tag and the chain id, the tail unchanged:

| message | bytes |
|---|---|
| pause minting | `"rand-bridge-pause-2" ‖ genesis [32] ‖ rand_chain_id u64 ‖ pause_nonce u64` |
| unpause | `"rand-bridge-pq-unpause-2" ‖ genesis [32] ‖ rand_chain_id u64 ‖ pause_nonce u64` |
| list a backing | `"rand-bridge-pq-list-2" ‖ genesis [32] ‖ rand_chain_id u64 ‖ list_nonce u64 ‖ token_index u32 ‖ chain u16 ‖ token [32] ‖ decimals u8` |
| register a bridged token | `"rand-bridge-pq-register-2" ‖ genesis [32] ‖ rand_chain_id u64 ‖ list_nonce u64 ‖ u8 len ‖ name ‖ u8 len ‖ symbol ‖ salt [32] ‖ chain u16 ‖ token [32] ‖ decimals u8` |

A pause signature or a quorum made for one chain then verifies on no re-cut that keeps the chain id,
the guardians and the pause key. **Which form a chain takes is decided by its chain id, never by
what a node claims:** chains 14–19 (cut without the field) take the chain-id form above, every
other chain id the genesis-bound form. The genesis hash itself is safe to take from a node
(`rand_getGenesisHash`, after `rand_chainId` is checked): a lie there makes the signature valid on
the chain the liar described and on no other. The fullnode's builders are
`crates/randprotocol-core/src/bridge/gov.rs` (`*_message_in`); the daemons' are
`daemons/src/pq_gov.rs`, pinned byte for byte by `daemons/tests/pq_gov.rs` (chain 21 vectors) and
`vectors/pq-cosignatures.json` (`governance_v2`). `rand-bridge-gov pause | pq-unpause | pq-list |
pq-register` take `--genesis <hex>` or `--rand-rpc <url>` on such a chain and refuse to sign without
one; the mint co-signature of §3 stays chain-id-only on every chain, by design, until a chain
schedules the switch to its genesis-bound form `M3` (§9).

These are signed by a deliberate, offline-style CLI (with the guardian-set rotation), never by the
guardian daemon. Also decided for chain 14: an inbound mint cap of 100,000 zUSD per backing per day
and a forward bound on block timestamps.

## 9. The genesis-bound co-signature (version 2, monorepo #97)

### 9.1 Why

`M1` (§3) names the Rand chain id but not the chain. A chain re-cut with the same chain id and the
same guardians verifies the previous chain's co-signatures. `M3` adds the chain's genesis hash, as
the governance messages of §8 already do on a `binding_domain` chain, so a co-signature made for one
chain verifies on no other.

### 9.2 What is signed

```
M3 = "rand-bridge-pq-cosign-3"   23 bytes, ASCII, no terminator
   ‖ genesis_hash                 32 bytes — the Rand chain's genesis block hash (rand_getGenesisHash)
   ‖ rand_chain_id                u64, big-endian
   ‖ mu                           32 bytes — as in §3
```

`M3` is 95 bytes; the genesis hash sits at offset 23, the chain id at 55, `mu` at 63. Signing is
deterministic, as for `M1`. The rules of §4 apply unchanged with `M3` in place of `M` in rule 4; the
error names are the same.

Tags: `-1` is `M1` (§3); `-2` is already the custody-hybrid scheme's co-signature tag; `-3` is `M3`;
**`-4` is reserved for the hybrid's genesis-bound form, with the same layout as `M3`**
(`"rand-bridge-pq-cosign-4" ‖ genesis_hash ‖ rand_chain_id ‖ mu`). The daemons sign Dilithium2 only
and never produce `-2` or `-4`.

### 9.3 Activation, and what the node serves

The switch is a height-gated fork on the Rand node (fullnode v0.8.11). `rand_getBridgeState` gains:

| field | value |
|---|---|
| `genesis_hash` | 64 lowercase hex characters: the same value as `rand_getGenesisHash` |
| `pq_cosign_genesis_bound_from` | the switch height `H` as a JSON number, or `null` when no switch is scheduled on this chain |

A node that predates the fork serves neither field; a reader treats an absent
`pq_cosign_genesis_bound_from` as `null`. The head is `rand_getHead` →
`{"height": u64, "hash": …, "view": …}`.

On the node, a block at height `h` judges every `BridgeAttest` co-signature quorum (deposits and
rotations, §1) **over `M1` only if `h < H`, over `M3` only if `h >= H`**. With `null`, `M1` only, as
before. There is no height at which both verify: the guardians bridge the switch by signing both
(§9.4), not the node by accepting both.

### 9.4 Guardian and relayer

**Guardian.** It reads `genesis_hash`, `pq_cosign_genesis_bound_from` and the head from its Rand node
(`rand.rpc`) every 60 s, not on every signature, after checking the node's chain id and genesis
hash against `rand.chain_id` and `rand.genesis_hash` (a node on another chain is not read). Its
rule for a message addressed to Rand:

| node says | the guardian signs |
|---|---|
| `null` or absent | `M1` only — the record is byte-identical to a version-1 guardian's |
| `H`, and head `< H + GRACE` | **both** `M1` and `M3` |
| `H`, and head `>= H + GRACE` | `M3` only |

`GRACE = 50 000` blocks (about 16 h at ~0.87 blocks/s). Signing both around the switch leaves no
gap: a deposit signed before `H` can still be relayed after it, under either rule. If the node
cannot be read the guardian keeps its last reading: with a switch known it signs both forms; with
none, `M1`. It never stops co-signing because its Rand RPC is down.

`GET /v1/signature/{emitter_chain}/{sequence}` serves `M3` in a new optional field beside
`pq_signature`; a record without it parses as before:

```json
{ "message": { … }, "guardian": "<20-byte hex>", "signature": { … },
  "pq_signature": "<4840 hex chars, over M1>", "pq_signature_bound": "<4840 hex chars, over M3>" }
```

**Relayer.** When it assembles a quorum for Rand it reads the same three values. A submission
lands at the earliest in block `head + 1`, so **if `H` is set and `head + 1 >= H` it assembles from
`pq_signature_bound` verified over `M3`, otherwise from `pq_signature` over `M1`.** Around the switch
its view of the head may be a block off: a mint refused with `PqBadSignature` is retried once with
the other form, if a quorum of it is in hand.

**Governance tool.** `rand-bridge-gov cosign` makes `M1`, `M3` or both (`--cosign-form`), by the
guardian's rule when given a node (`--cosign-rand-rpc`).

### 9.5 Rollout

1. Roll guardians and the relayer with this version **before** a switch height is scheduled. They
   sign and relay `M1` exactly as before while the node serves `null` or no field.
2. Schedule `H` on the node (fullnode v0.8.11). From then on guardians sign both forms; deposits
   signed before the guardians saw the schedule carry `M1` only and must be relayed before `H`, or
   re-signed by hand with `rand-bridge-gov cosign --cosign-form genesis-bound`.
3. At `H + GRACE` guardians stop producing `M1`.

### 9.6 Vectors

`vectors/pq-cosignatures-genesis.json`, generated and checked byte for byte by
`daemons/tests/pq_genesis_vectors.rs` (`RAND_WRITE_PQ_GENESIS_VECTORS=1` writes it): the six test
seeds and public keys of §7, `rand_chain_id = 99`, a fixed fake genesis hash of 32 bytes of `0x22`,
and for five bodies of `vectors/pq-cosignatures.json` (the four deposits and `upgrade_set1_ok`) the
`mu`, `M3`, `M1` and all six `M3` signatures. Cases: all six and the lowest five verify; four of six
is `PqNoQuorum`; `M1` signatures judged under `M3`, `M3` signatures judged under `M1`, and `M3`
signatures under another genesis or another chain id are `PqBadSignature`.
`vectors/pq-cosignatures.json` is not changed.
