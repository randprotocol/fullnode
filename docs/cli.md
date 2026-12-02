# Command-line reference

Three binaries are built by `cargo build --release`: `rand-node` (node and operator commands),
`rand` (the shielded wallet client) and `rand-prover` (the delegated prover, documented in
[`docs/prover.md`](prover.md), not here). Every command accepts `-h/--help`.

The first two hold different kinds of key and must not be confused. A **node key** is a 32-byte seed and
a Dilithium2 key pair whose base58 address is public and signs blocks. A **wallet key** is a
256-bit shielded spend key whose `rand1…` address receives notes and which never signs anything
on chain (`docs/shielded.md` §1).

## `rand-node`

```
rand-node <COMMAND>
  keygen    Generate a new key file, Dilithium2 unless --scheme names another (refuses to overwrite)
  address   Print the address, public key, and libp2p peer id of a key file
  genesis   Write a genesis.json: every validator key is staked, each --alloc becomes a deposit note
  init      Initialise a data directory from a genesis file
  run       Run the node
  verify    Verify the chain in a data directory without running the node
  status    Show node status
  pq-legacy-keys  List the legacy keys still in validator, guardian, pause and custody roles
  bench     Measure the validator hot path (`bench apply`) and the signature schemes (`bench sig`)
  register  Print this node's Registration, for the wallet that bonds it in
  unbond    Move bonded stake into unbonding
  withdraw  Pay released stake and rewards into a note at the payout address
  price     Read, sign and submit the validator set's RAND/USD price vote (fees.usd_subsidy)
```

There is no `balance` and no `transfer` subcommand: this chain has no accounts to query and a
transfer needs a shielded spend key, which only the wallet holds. Use `rand` for both.

One global flag, `--allow-test-fri-profile` (or `RAND_ALLOW_TEST_FRI_PROFILE=1` in the
environment), lets `init`, `run` and `verify` accept a genesis whose `fri_profile` is `test`
(audit v6, ZK-5a). The name binds both the inner proofs' FRI parameters and the rVM aggregate's
(at production 80 queries / rate ⅛ / 20 bits and 92 / rate ¼ / 24, ≈ 86 proven bits each;
`docs/aggregation.md`). The test profile is 16 FRI queries and 4 grinding bits — about 17 bits of
soundness, a forged proof in a few thousand attempts — and whoever writes a genesis file can name
it, so a release node refuses such a genesis and says what the profile is worth. The test suites
set the variable; nothing else should. A production-profile genesis (every chain ever cut) needs
neither.

### `rand-node keygen`

| argument | default | meaning |
|---|---|---|
| `--out <OUT>` | `node.key.json` | where to write the key file |
| `--scheme <SCHEME>` | `dilithium2` | `dilithium2`, `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` (issue #214) or `hybrid-ml-dsa-65-slh-dsa-128s` (issue #216: guardian, pause and custody keys only) ([`docs/pq-schemes.md`](pq-schemes.md)) |

Writes `{ "seed": <32-byte hex>, "address": <base58>, "public_key": <hex> }` with mode 0600. Only the
seed is secret; the key pair is re-derived from it on every load.

With the default scheme the file and the output (`wrote <OUT>` / `address: …`) are exactly what
every earlier build wrote. Any other scheme adds `"scheme": "ml-dsa-65"` (its name) to the file and
a third output line, `scheme: ml-dsa-65`; the public key is the tagged encoding (one scheme byte,
then the raw key). Every command that reads a key file — `run`, `address` (which then prints a
`scheme:` line), `register`, `unbond`, `withdraw`, `admit`, `price`, `multisig … sign`,
`bridge-gov … sign`, and the wallet's token-authority and perps trading keys — signs with the
file's scheme. A file that names a scheme must carry the public key its seed derives under it, or
it is refused. Builds before this field ignore it and would derive the seed's Dilithium2 key — a
different key and address — so never hand an ML-DSA key file to an older binary. A chain accepts
ML-DSA keys only from its activation height, and the default moves only when that is scheduled.

**The file is the only copy of the seed — back it up before it controls anything.** The same command
writes a validator's key, a token authority's, a vesting beneficiary's and the pause key, and the key
signs its own `Unbond`, `Withdraw` and `ClaimVested`: lose the file and the stake, the authority or
the vesting entry behind it is lost with it. `keygen` therefore **refuses an `--out` that already
exists** (`… already exists or cannot be created; refusing to overwrite a key file`) and leaves the
file untouched; there is no `--force`. To replace a key on purpose, move the old file aside first.
Builds up to v0.6.7 truncated the existing file without a word (audit v6, VK-7) — on one of those,
check the path yourself before running it.

### `rand-node address`

| argument | default | meaning |
|---|---|---|
| `--key <KEY>` | required | key file |

Prints `address`, `public_key` (hex, 1312 bytes) and `peer_id` (the libp2p identity derived from the
same seed). The peer id is what other nodes put after `/p2p/` in a bootstrap address.

### `rand-node bridge-gov` (audit v6, BRG-14)

Signs and submits the bridge's post-quantum rotations (`docs/bridge.md` §21.1, §21.5). Every step
reads the chain id, its binding domain and `rand_getBridgeState.rotation_nonce` from `--rpc`.

| command | does |
|---|---|
| `rotate-pq message --new-key K…` | prints the hex `M_rotate_pq` for the current nonce (compare it on every signer) |
| `rotate-pq sign --new-key K… --key F --index I [--possession]` | prints `I:signature`: a current PQ guardian's quorum line (I = its index in the current set), or with `--possession` a new holder's line (I = its index in the new set); refuses a key file that is not the key at I |
| `rotate-pq submit --new-key K… --quorum @F [--possession @F] [--no-wait]` | assembles `RotatePqGuardians` (or `…V2` with possession lines) and sends it; refuses possession on a chain that does not take it and its absence on one that requires it |
| `rotate-pause message\|sign\|submit --new-key K` | the same for the pause key (possession index 0) |
| `cancel-rotation sign --kind pq\|pause --key PAUSE_KEY` | prints `0:signature` over `M_cancel`, checked against the chain's current pause key |
| `cancel-rotation submit --kind pq\|pause --signature @F` | sends `CancelRotation` |

`--new-key` is a hex Dilithium2 public key, `@file` holding one, or `@key-file` (its public key).
Signature lines are `index:hex`, whitespace- or newline-separated, `#` comments allowed.

### `rand-node genesis`

| argument | default | meaning |
|---|---|---|
| `--chain-id <CHAIN_ID>` | `1` | chain id; transactions and gossip topics are bound to it |
| `--validator <KEY,STAKE,PAYOUT>` | required, repeatable | one register entry: key file path **or** hex public key, the stake in RAND (at least 1000, the staking minimum), and the `rand1…` address its rewards and unbonded stake are paid to |
| `--epoch-blocks <N>` | `1000` | blocks per epoch: how often the validator set is re-derived from the register (spec §8). Part of the genesis hash |
| `--max-program-words <N>` | none (4096) | the largest program a `Deploy` may carry, in words, `1..=65535` (the zkVM's own limit). Omitted, the file has no `max_program_words` field and the chain runs the 4096-word cap with the genesis hash it always had. `--max-program-words 4096` (or `"max_program_words": 4096`) is a different chain from leaving the field out: the field is part of the genesis hash whenever it is present. Omit it to keep a chain's hash. Every node must run a build that knows the field (v0.4) before `init` on such a file — see `rand-node init` |
| `--alloc <ALLOCS>` | none, repeatable | a deposit note: `rand1<address>=<amount in RAND>` |
| `--max-proof-bytes <N>` | none (2 097 152) | the largest proof a transaction may carry, in bytes, `1048576..=33554432` (1–32 MiB). Every proof cap follows it: the call's, each bundle's, the bridge burn's, and the aggregate's |
| `--max-block-bytes <N>` | none (4 194 304) | the largest block, and so the largest transaction, in bytes, `4194304..=67108864`, and at least `2 × max_proof_bytes + 1 MiB` (the fee bundle's proof and the call's, plus room). When either this or `--max-proof-bytes` is given, the rule is checked with the default standing in for the other, so a proof cap above 1.5 MiB needs this flag too. The node's sync budget, sync reader limit and gossip transmit size follow it, and `rand_sendTransaction` refuses a transaction over it (the RPC body limit follows the proof and envelope caps) |
| `--max-call-envelope-bytes <N>` | none (18 432) | the largest call input envelope, in bytes, `18432..=1048576`. `rand call` derives its input-word cap from it: `(N − 1 252) / 4` |
| `--incremental-nullifier-root` | off | spec 2026-10-05 §4: sets `incremental_nullifier_root: true`, so the state root's nullifier slot holds an append-only range root in insertion order (`rand-nullifier-mmr-1`) and the composite is `rand-state-nf-mmr-1`. Part of the genesis hash, tagged `incremental_nullifier_root` after `tokens_incremental_root`, only when set; omitted, every existing chain hashes as before. Never turn it on for a chain that holds nullifiers: the flag is a genesis cut (`docs/architecture.md` §5) |
| `--max-program-public-words <N>` | none (0) | the largest public input a `Deploy` may fix (`rand program deploy --public`), in words, `0..=65535`. 0, the default, admits no public input |
| `--out <OUT>` | `genesis.json` | output path |
| `--faucet` | off | **testnet only**: enable `Mint` transactions (`rand_mint`, up to 100 RAND per call). Part of the genesis hash. Beside a `bridge` section (spliced in later) it needs `--testnet` |
| `--testnet` | off | audit v6, STAKE-2: write `"testnet": true`, the marker that lets a faucet sit beside a bridge section — a chain holding custody hands out no free RAND unless its genesis says it is a testnet. Part of the genesis hash when given; served as `testnet` by `rand_status` and `rand_getLimits` |
| `--no-confidential` | off | disable Deploy/Call transactions on this chain. Part of the genesis hash |
| `--fri-profile <production\|test>` | `production` | zkVM FRI profile every node must use; `test` is insecure and for the test suite (the command warns on stderr, and `init`/`run`/`verify` refuse the file without `--allow-test-fri-profile`). Part of the genesis hash |
| `--bundle-guest <v1\|v2\|v3>` | `v1` | the bundle guest pinned as `hc_bundle`: `v1` (the hidden-asset guest chains 14 and 15 run), `v2` (the branch-free guest, INT-2 / GV-1), or `v3` (split authorisation: `nk` and a salt instead of the spend key; `00782b22…` under constraint set 11, chain 21's set-9 digest `60af094a…`). `v3` needs `--auth-guest` |
| `--auth-guest` | off | pin this build's auth guest as `hc_auth` (`8373994c…` under constraint set 11; chain 21's `1e4e347f…`): every bundle then carries an auth proof over the spend key, bound to its transaction, whose output equals the bundle's `auth_commit` (`docs/shielded.md` §2). Required with `--bundle-guest v3` and refused with `v1`/`v2`, each with its reason, before any file is written. Absent, the file has no `hc_auth` field and the genesis hash is what it was; present, it is tagged and appended to the hash after `hardening_v6` (a `gas` section, when set, comes after it) |
| `--gas-price <UNITS>` | none — no `gas` section | units of RAND per gas the chain itself charges a call (constraint set 8, `docs/fees.md` §1.1). Writing this flag is what turns the section on at all; the other three below are refused without it (`rand-node genesis` errors, naming the flag). Part of the genesis hash |
| `--byte-price <UNITS>` | `800` (`BYTE_PRICE_DEFAULT`), only with `--gas-price` | units of RAND per KiB of call proof plus input envelope, from byte 0 |
| `--bundle-gas-limit <N>` | `gas_max(14, 0, 0)` = `22527` (constraint set 11; `20479` through set 10), only with `--gas-price` | the exact `GAS_LIMIT` every bundle proof (transfer, bond, burn, …) must declare on this chain; a bundle proof declaring any other value is refused (`TxError::BundleGasLimit`, permanent), and the genesis itself refuses any value but `22527` (`GasConfig::check`, `gas::bundle_gas_limit_pin`) |
| `--staking <STAKING.JSON>` | none | the `staking` section as a `StakingConfig` JSON file (`docs/staking.md` §2 lists every field: `faucet_budget_per_epoch`, `bond_activation_epochs`, `max_weight_bps`, `max_stake_entry_per_epoch`, `registration_v2`, `faucet_recipients`, `faucet_minters`, and audit v6's `admission_by_vote` and `max_stake_entry_bps_per_epoch`); validated by the build. Omitted entirely when absent — chains 15–18 had theirs spliced in by the cut script |
| `--fees <FEES.JSON>` | none — no `fees` section | fee feedback (`docs/fees.md` §1.3): the `fees` section as a `FeesConfig` JSON file, `{"burn_base": true, "subsidy_net_of_fees": true, "burn_floor": true, "proposer_share_bps": 4000, "prove_base": 600000}`, each key optional and any other key refused (`deny_unknown_fields`). Validated by the build before a file is written: `burn_floor` without `burn_base` is refused (`fees.burn_floor needs fees.burn_base`), and `subsidy_net_of_fees`, `proposer_share_bps` and `prove_base` without `--aggregation` (`… needs an aggregation section`); a `proposer_share_bps` over 10000 is out of range, and `prove_base: 0` is refused (leave the field out). Omitted entirely when absent; a section with no `true` flag contributes nothing to the genesis hash either. Served as `rand_getLimits.fee_rules`. Recommended `{"burn_base": true, "burn_floor": true}` for chain 21, which `deploy/cut-chain21-genesis.sh` writes (`docs/deploy.md`, "The next cut: the `fees` section (chain 21)") |
| `--consensus-domain <0\|1>` | none (0) | the consensus signing domain (audit v4): `1` binds every vote, new-view and proposal to this genesis. Chains 15–18 had it spliced in by the cut script |
| `--gas-dynamic <target_bytes>,<target_gas>,<adjust_bps>` | none — fixed prices | Phase 2 (`docs/fees.md` §1.2): turns on the per-block price controller, floored at the section's own starting `gas_price`/`byte_price`. Refused beside `--aggregation` (`GenesisError::DynamicGasWithAggregation`) |
| `--max-gas-price <UNITS>`, `--max-byte-price <UNITS>` | none — no ceiling (chain 18) | audit v6, POOL-2: the ceilings the controller never lifts a price over, each at least the starting price. Refused without `--gas-dynamic` |
| `--gas-byte-load paying` | none — every transaction's bytes (chain 18) | audit v6, POOL-2: only a call's proof and input envelope move `byte_price`, so a block of transfers moves none. Refused without `--gas-dynamic`; `paying` is the only value |

| `--binding-domain <0\|1>` | none — no field | audit v6, BIND-1: `1` binds the genesis hash into every transaction binding (`rand-tx-bind-2`, `rand-call-bind-2`) and every signed action message (a faucet mint, unbond, withdraw, the RPL token messages, the aggregator actions, the bridge governance messages), so a proof or a signature for this chain verifies on no other chain that shares its chain id. Tagged and appended to the genesis hash after the `gas` section, only when present; omitted, the file has no field — chains 14 to 19's rules, byte for byte — and the command warns: a wallet proves only the genesis-bound form on a chain id outside 14–19, so **every new chain from chain 20 on is cut with `--binding-domain 1`** (chain 19, the v0.6.7 re-genesis, is cut without it) (`docs/deploy.md`, "The next cut: `binding_domain`") |
| `--proof-window-blocks <N>` | none — no field (256) | issue #118: one window, `256..=4096` blocks, for how old a bundle's anchor and its `time` may be (it replaces both 256-block windows). Tagged and appended to the genesis hash after `bridge_rotation`, only when present; out of range is refused and nothing is written. Served as `rand_getLimits.proof_window_blocks`. Recommended `1024` from chain 20 (`docs/deploy.md`, "The next cut: `proof_window_blocks`") |
| `--program-state-cell-fee <UNITS>` | none — no `program_state` section | RPL-2 (`docs/superpowers/specs/2026-09-30-rpl2-program-state-design.md`): turns on program state — program cells, program vaults and the `Invoke` action — with this cell fee in RAND units (at most 1 000 RAND), added to an invoke's fee floor per cell it creates. Bound into the genesis hash last; absent, the file has no section and the hash is what it was. Needs `--tokens`, `--gas-price`, `--hardening-v6` and `--auth-guest` (so `--bundle-guest v3`), each refused by name before any file is written. Prints `program_state: cell fee N RAND` beside the gas line |
| `--program-state-refuse-panics` | off | PST-1: writes `program_state.refuse_panics: true` — an `Invoke` whose call proof publishes `guest-sdk`'s panic sentinel (`0xdeadbeef` in output 7) is refused (`the program panicked`). Bound into the genesis hash last, only when given; omitted, the hash is what it was (chain 21 has no such field). Needs `--program-state-cell-fee`. Every node's pool refuses such an invoke anyway, as policy, on every chain |
| `--perps <PERPS.JSON>` | none — no `perps` section | RPL-3 (`docs/perps.md`): turns on perpetual futures from a `PerpsConfig` JSON file (`collateral_asset`, `max_tier`, `max_window_blocks`, `max_block_inputs`, optionally `min_deposit`, `engine_hc`, `genesis_root` as 64 hex each, and `markets`). Bound into the genesis hash last, after the tokens' incremental-root word; absent, the file has no section and the hash is what it was. The section's bounds are checked by `Genesis::validate` (a proof tier, a window of 1 to 64 blocks, `max_window_heights` from `max_window_blocks` to 4096 with `sparse_windows` and 0 without it, `engine_program_log_height` at most 24, `max_block_inputs` 1 to 1024, `min_deposit` below 2^63, 1 to 2 markets — the pinned engine's capacity — with ids 0, 1, … in order and `maintenance_bps` at least 1, a collateral that is RAND or a token the file lists). Needs `--tokens`, `--gas-price`, `--hardening-v6` and `--auth-guest` (so `--bundle-guest v3`), each refused by name before any file is written. Prints a `perps:` line with the markets, collateral, tier, window, input cap, deposit floor and the two commitments |
| `--multisig <MULTISIG.JSON>` | none — no `multisig` section | multisig accounts (`docs/multisig.md`): the `multisig` section as a `MultisigConfig` JSON file, `{"create_fee", "accounts": [{"salt", "signers", "threshold", "balance"}]}`, checked against `--chain-id` (bounds, distinct ids, no overflow). Bound into the genesis hash only when present, so a file without it hashes as before. Prints `multisig: create fee N RAND, K account(s)` and one `  multisig <id> <balance> RAND, T of N signers` line per seeded account — the derived id the cut record names |
| `--aggregation-tree <TREE.JSON>` | none — no `aggregation_tree` section | tree aggregation (`docs/aggregation.md` §3.8): the `aggregation_tree` section as a `TreeConfig` JSON file — `shape` (an admitted shape), `leaf_size` (L, `1..=5`), `max_depth` (`1..=8`), `leaf` (the leaf's five rVM heights), `vk_leaf`, and `steps: [{heights, program_digest, key}]`, level `k` at `steps[k − 1]`, the last entry repeating; every digest four canonical u64 limbs as JSON numbers (circuits `production_tree_genesis_values` prints exactly this; `rand_status`'s hex form is not accepted). Needs `--aggregation`. Checked before anything is written: the genesis bounds (`TreeConfig::check`), then this build's rebuild of every pin (`agg_executor::check_tree_pins`, the node's own startup check); a mismatch writes nothing. Appended last to the genesis hash, only when present |
| `--tokens-incremental-root` | none — the tokens file's own word (no field) | audit v6, TOK-1 (issue #86): sets `"incremental_root": true` on the `--tokens` section — the registry's root an incremental merkle commitment over `rand-token-leaf-2` leaves (`rand-token-registry-4`, the state root re-domained `rand-state-tokens-1`) and the node storing one row per token, rewriting only what a block changed (`docs/tokens.md` §17). Tagged `tokens_incremental_root` and appended to the genesis hash after `bridge_fees`, only when set; omitted, every chain through 20 hashes as before. Needs `--tokens`, refused by name without it. Served as `rand_getTokens.incremental_root`. Recommended on for the next cut (`docs/deploy.md`, "The next cut: `tokens.incremental_root`") |

`rand-node genesis`/`init` print `gas: price P/gas, B/KiB, bundle limit N, dynamic: target … / …
gas, adjust … bps, floor …/…, ceiling …/…, byte load all|paying` (or `gas: none` without
`--gas-price`).

Prints one `alloc` line per `--alloc`, then the genesis hash, the validator and note counts, the
blocks per epoch, the program cap (`programs up to N words`: 4096 unless `--max-program-words` set
it), the four call limits (`proofs up to … bytes, blocks up to … bytes, call envelopes up to …
bytes, program public input up to … words`), the faucet and confidential switches, the FRI profile,
`hc_bundle` and `hc_auth` (`none` without `--auth-guest`). Every node of a chain must use a
byte-identical genesis file.

The five limit flags (`--max-program-words` and the four above) behave alike: omitted, the file has
no such field, the chain runs the default, and the genesis hash is what it would have been before
the field existed; given, the field is part of the genesis hash, even at its default value. A
running chain cannot change them. `rand_getLimits` reports all five. Chain 13's values, which
`deploy/cut-chain13-genesis.sh` writes:

```
--max-program-words 65535 --max-proof-bytes 8388608 --max-block-bytes 20971520 \
--max-call-envelope-bytes 65536 --max-program-public-words 32768
```

There is no `--alloc-each`: a shielded chain has no per-validator allocation, because value only
exists as a note someone holds the spend key for. Each `--alloc` builds one deposit note with
fresh commitment randomness, so writing the same allocation twice produces two different notes and
two different genesis hashes. This command always writes the note's opening (`pk`, `time`, `r`)
beside `cm` and `amount` (core I-2, required on any chain with a `tokens` section), so a genesis
note's owner and amount are public by design once the file is published — only when and into what
it is later spent stays private. Cut a genesis once and keep the file.

There is no `--bridge` flag either, but a bridged chain is cut from this file by hand: add a
`bridge` section (`{"emitter": "<64 hex>", "guardians": ["<40 hex>"], "emitters": {"2": "<64 hex>"}}`)
and `Genesis::build` validates it, commits it to the genesis hash, and the node persists and reloads
it (`docs/bridge.md` §4). A guardian set and a per-chain emitter table belong with whoever holds the
guardian keys rather than with this command.

Genesis JSON shape:

```json
{
  "chain_id": 6,
  "timestamp_ms": 1788000000000,
  "validators": [ { "public_key": "<hex>", "stake": 1000000000000, "payout": "rand1…" } ],
  "alloc": [
    { "cm": "<64 hex>",
      "envelope": { "kem_ct": "<hex>", "to_receiver": "<hex>", "to_sender": "<hex>", "body": "<hex>" },
      "amount": 1000000000000,
      "opening": { "pk": "<64 hex>", "time": 0, "r": "<64 hex>" } }
  ],
  "faucet": true,
  "confidential": true,
  "fri_profile": "production",
  "hc_bundle": "<64 hex: the bundle guest's digest this build implements>",
  "hc_auth": "<64 hex: the auth guest's digest; written only with --auth-guest>",
  "epoch_blocks": 1000
}
```

`bridge` is the one optional field this command never writes (add it by hand, as above); every
other field it writes, `epoch_blocks` included. `max_program_words` (a number) is written only with
`--max-program-words`, each of `max_proof_bytes`, `max_block_bytes`, `max_call_envelope_bytes` and
`max_program_public_words` only with its flag, and `aggregation` only with `--aggregation`; a file
without them hashes as it did before those fields existed. `--max-program-words 4096` (or `"max_program_words": 4096`) is a
different chain from leaving the field out: the field is part of the genesis hash whenever it is
present. Omit it to keep a chain's hash.

Both `amount` and a validator's `stake` are in smallest units, and both are public: they are what
let everyone add up the initial supply (`docs/supply.md`). Who owns a note is not — only the address
the envelope was sealed to can open it. A validator's `payout` is the shielded address its rewards
and unbonded stake are withdrawn to, and it is register state, so it is part of the genesis hash like
`epoch_blocks`, `faucet`, `confidential`, `fri_profile` and `hc_bundle`. `hc_bundle` pins the one
zkVM relation every bundle proof on this chain is checked against; a node whose build assembles a
different guest refuses to start and names both digests.

### `rand-node register` / `unbond` / `withdraw`

The three staking commands a validator operator runs (spec §8). `register` is offline apart from
reading the chain id; the other two submit a real transaction, which commits in a block's time —
there is no proof to build.

| command | arguments | meaning |
|---|---|---|
| `register` | `--key`, `--payout <rand1…>`, `--rpc` | print a `Registration` (hex) signed by this node's key, for a wallet to attach to the bond that registers it |
| `unbond <amount RAND>` | `--key`, `--rpc`, `--no-wait` | move bonded stake into unbonding; withdrawable two epochs later. Free |
| `withdraw <amount RAND>` | same | pay released stake and rewards into a note at the register's payout address, less the bundle base |

The bond itself is a wallet command: it burns the stake out of shielded notes, and a validator key
owns none. `unbond` and `withdraw` need no wallet at all — they ride without a bundle, exactly as a
faucet mint does, and the register's nonce is their replay protection. `unbond` pays nothing;
`withdraw` pays the 0.001 RAND bundle base out of the amount it withdraws, to the proposer of
the block that applies it, so the note it creates is worth `amount − 0.001` and an amount that
cannot cover the base is refused.

`withdraw` draws the note's blinding itself and seals the envelope to the payout address under a
throwaway sender key, so only the payout wallet can open it. The chain computes the note's
commitment from the `time` the action carries — the head height when the command ran, which it
prints, and which the signature binds — not from the height of the block that applies the
transaction: the envelope is sealed before that block exists. Admission accepts any `time` within
the 256-block window, so a withdraw that waits a few blocks for inclusion still pays a note the
payout wallet finds by scanning.

`docs/staking.md` is the whole picture these three sit in: the register, the epochs, what each action
publishes, and a worked join-and-leave.

### `rand-node admit sign` / `submit`

Admission by vote (audit v6, STAKE-2; `docs/staking.md` §2): on a chain whose genesis sets
`staking.admission_by_vote`, a new validator key registers only once validators holding strictly
more than two thirds of the voting weight have signed it in.

| command | arguments | meaning |
|---|---|---|
| `admit sign` | `--candidate <key hex, registration hex, or a file holding either>`, `--key <validator key>`, `--genesis-hash <hex>` | print this validator's vote as one line, `<voter key hex>:<signature hex>` — over the genesis hash and the candidate's address, so it is good on exactly one chain. Offline: reads no node |
| `admit submit` | `--candidate …`, `--signature <line>` (repeatable), `--rpc`, `--no-wait` | check every vote against the node's genesis hash (a vote for another genesis or candidate, or a voter twice, is named here), order them and submit the fee-less `AdmitValidator`; the chain then needs the voters' weight to be a quorum |

The candidate is the key the registration will carry: `rand-node address --key` prints it, and the
registration `rand-node register` printed holds it, so either can be handed to `--candidate`. After
the admission commits, the bond is as before (`rand bond … --registration`), and it consumes the
admission. `rand_getAdmitted` lists what is admitted and waiting.

### `rand-node price status` / `sign` / `submit`

The RAND price vote (genesis `fees.usd_subsidy`; `docs/fees.md` §1.3, `docs/staking.md` "The RAND
price vote"): the RAND/USD price the dollar-indexed sealing subsidy converts at is set by the
validator set's vote, not an oracle — `admit`'s shape, with a nonce.

| command | arguments | meaning |
|---|---|---|
| `price status` | `--rpc` | the voted price (`rand_getRandPrice`) in dollars and micro-dollars, the height that set it, its nonce, whether it is fresh for the next block, and the nonce the next update must carry |
| `price sign` | `--price <dollars, e.g. 0.15>`, `--nonce <N>`, `--key <validator key>`, `--genesis-hash <hex>` | print this validator's vote as one line, `<voter key hex>:<signature hex>`, over `(genesis hash, price in µ$, nonce)` — good on exactly one chain, for exactly that price and update. Save it as a vote file. Offline: reads no node. At most six decimals; 0 is refused |
| `price submit` | `--price …`, `--nonce <N>`, `--signature <line or vote file>` (repeatable), `--rpc`, `--no-wait` | read the votes (each argument a line, or a file of lines), check `--nonce` is the node's next and every vote against the node's genesis hash, this price and nonce (another genesis, price or nonce, or a voter twice, is named here), order them and submit the fee-less `SetRandPrice`; the chain then needs the voters' weight to be a quorum and the price within a factor of two of the current one |

A round: the operator announces `(price, nonce)` (`price status` prints the next nonce), each
validator runs `price sign` and hands back its vote file, and whoever collects them runs `price
submit --signature v1.txt --signature v2.txt …`. A vote for update `n` never counts for `n + 1`,
even at the same price, so a stale round is simply re-signed.

### `rand-node beacon init` / `commitment` / `recommit` / `status`

The randomness beacon (genesis `beacon`; `docs/evm-block-context.md` §11): this validator's seed
file, `<datadir>/beacon.seed.json`, and its commitment on the chain.

| command | arguments | meaning |
|---|---|---|
| `beacon init` | `--datadir <D>`, `--key <validator key>`, `--chain-id <N>`, `--links <N>` (default 1048576) | create the seed file (mode 0600; refuses to overwrite) with one fresh hash chain for this validator on this chain and print its commitment on stdout — the 64 hex characters the genesis `beacon` section lists. Reads no node |
| `beacon commitment` | `--datadir <D>` | print the newest commitment in the file, after checking every seed in it gives its recorded commitment. Reads no node |
| `beacon recommit` | `--datadir <D>`, `--key <validator key>`, `--links <N>`, `--rpc`, `--no-wait` | append a fresh chain to the file (older seeds are kept; the file is created if missing), sign a `BeaconCommit` for it at the validator's next commit nonce (`rand_getBeacon`) and submit it. Fee-less. In force `commit_delay_blocks` after its block |
| `beacon status` | `--datadir <D>`, `--rpc` | the commitment in force and any pending one, whether a seed in the file opens each, and the reveals left; **exits non-zero** when no seed opens the commitment in force (the validator is missing its slots) |

The seed file is secret and bound to one chain id and one validator address: **never copy it
between hosts**. A validator that recommits before its chain runs out misses no slot; one that
lost its seed runs `recommit`, misses its own slots for the delay, and keeps voting. `rand-node
genesis` takes `--beacon-commitment <ADDRESS>=<HEX>` once per validator and
`--beacon-commit-delay-blocks <BLOCKS>` (default 256); both need
`--program-state-reference-block-window`.

### `rand-node vesting status` / `claim` / `revoke` / `bond` / `unbond`

Genesis vesting (`docs/vesting.md`) — a timelocked allocation's holder and revoker side, on a chain
whose genesis carries a `vesting` section. The key is a `rand-node keygen` file; `address --key`
prints the public key that goes into the genesis entry.

| command | arguments | meaning |
|---|---|---|
| `vesting status <id>` | `--rpc` | the entry as `rand_getVesting` serves it |
| `vesting claim` | `--entry <id>`, `--to <rand1…>`, `--amount <RAND>` or `--all`, `--key`, `--rpc`, `--no-wait` | pay what has unlocked into a note at `--to`, less the 0.001 RAND base; the beneficiary key signs, `--to` included |
| `vesting revoke prepare` | `--entry`, `--margin-secs` (600), `--out` (`revoke.json`), `--rpc` | no key: write the revoke every revoker signs — a note of the part still unvested `--margin-secs` past the head, paid to the entry's genesis `treasury` (there is no `--to`); on an entry already revoked, the exact rest left for the treasury |
| `vesting revoke sign` | `--proposal <file>`, `--key`, `--index`? | one revoker key, offline: print `<index>:<signature hex>`; what is signed goes to stderr |
| `vesting revoke submit` | `--proposal <file>`, `--signature <index:hex>` (repeat), `--rpc`, `--no-wait` | send the revoke with at least the entry's `threshold` of signatures, within 256 blocks of `prepare` |
| `vesting bond <RAND>` | `--entry`, `--validator <address>`, `--registration <hex>`?, `--key`, … | irrevocable entries: bond locked RAND as that validator's stake (a new validator needs what `rand-node register` printed) |
| `vesting unbond <RAND>` | `--entry`, `--key`, … | take bonded RAND back into the lock; claimable again after the unbonding epochs |

`rand-node genesis … --vesting VESTING.JSON` writes the section (format in `docs/vesting.md`). A
revocable entry lists `revokers` (1–5 keys), a `threshold` and the `treasury` a revoke pays; the
command refuses a file that leaves any of the three out, and one whose treasury cannot be sealed to.

### `rand-node multisig id` / `status` / `pay` / `rotate`

Multisig accounts (`docs/multisig.md`) — the signers' side, on a chain whose genesis carries a
`multisig` section. Creating and funding an account are the wallet's (`rand multisig create` /
`deposit`, below). The key is a `rand-node keygen` file.

| command | flags | does |
|---|---|---|
| `multisig id` | `--chain-id`, `--salt <64 hex>`, `--threshold`, `--signer <pubkey hex>` (repeat, in order) | derive an account id offline, refusing a set the chain would |
| `multisig status <id>` | `--rpc` | the account as `rand_getMultisig` serves it |
| `multisig pay prepare` | `--account <id>`, `--to <rand1…>` (repeat), `--amount <A>` (one per `--to`, in its asset's display units: RAND at nine decimals, a token at its registry row's `decimals`, which the file records with the symbol so the offline `sign` shows the same figure), `--asset <N>` (omitted: every payout is RAND; otherwise exactly one per `--to`, else refused), `--out` (`pay.json`), `--rpc` | no key: write the payment every signer signs — each payout's note sealed to its recipient, the account's nonce, the head height as `time`; the account also pays the 0.001 RAND base from its RAND row |
| `multisig pay sign` | `--proposal <file>`, `--key`, `--index`? | one signer key, offline: print `<index>:<signature hex>`; what is signed goes to stderr |
| `multisig pay submit` | `--proposal <file>`, `--signature <index:hex>` (repeat), `--rpc`, `--no-wait` | send the payment with at least the account's `threshold` of signatures, within the chain's time window of `prepare` (256 blocks unless the genesis sets `proof_window_blocks`; `prepare` prints it) |
| `multisig rotate prepare` | `--account <id>`, `--signer <pubkey hex>` (repeat, the new order), `--threshold`, `--out` (`rotate.json`), `--rpc` | no key: write the new signer set every current signer signs |
| `multisig rotate sign` | `--proposal <file>`, `--key`, `--index`? | one current signer key: print `<index>:<signature hex>` |
| `multisig rotate submit` | `--proposal <file>`, `--signature <index:hex>` (repeat), `--rpc`, `--no-wait` | send the rotation (fee-less) with at least the account's current threshold of signatures |

`rand-node genesis … --multisig MULTISIG.JSON` writes the section (format in `docs/multisig.md`).

### `rand-node aggregator register` / `unbond` / `withdraw` (chain 9)

The validator trio's twins, one register over — the three actions an aggregator operator runs on
a chain whose genesis carries an `aggregation` section (block aggregation, spec §2.2):

| command | arguments | meaning |
|---|---|---|
| `aggregator register` | `--key`, `--bond <RAND>`, `--payout <rand1…>`, `--rpc` | print an `AggregatorRegistration` (hex) signed by this node's key; the bond itself burns through the wallet's `submit` as the register bundle's burn |
| `aggregator unbond` | `--key`, `--rpc`, `--no-wait` | stop this aggregator submitting; the bond releases after the chain's aggregation window |
| `aggregator withdraw` | same | pay the released bond into a note at the register's payout address, less the bundle base |

`unbond` and `withdraw` are bundle-less and free of proving, exactly the validator twins;
`withdraw`'s note is the bond less the base, sealed to the payout address the register holds.

### `rand-node aggregate` (chain 9)

The aggregate daemon (spec §8): a separate process from the validator, needing only an RPC
endpoint and the registered aggregator key.

| argument | default | meaning |
|---|---|---|
| `--key <KEY>` | required | the aggregator key the register knows; signs every aggregate |
| `--rpc <URL>` | `http://127.0.0.1:8545` | the node's RPC |
| `--watch` | off | keep polling instead of submitting once and exiting |
| `--interval-secs <N>` | 15 | poll interval in `--watch` mode |
| `--no-wait` | off | return once the node accepts the aggregate |
| `--watch-max-failures <N>` | 20 | in `--watch` mode, exit non-zero after `N` consecutive failed passes (at least 1; 20 consecutive failed passes is at least five minutes at the default interval) |
| `--layout <flat\|tree>` | `flat` | `tree` (tree aggregation, `docs/aggregation.md` §3.8): read the chain's `aggregation_tree` section from `rand_status.aggregation.tree` once at start, refuse to run unless this build reproduces every pin (`check_tree_pins`), then each pass takes `L·2^d` covers for the largest `d ≤ max_depth` the unsealed list fills (nothing below `2L`), proves the whole tree on this host (`2^(d+1) − 1` rVM proofs, tier 21 at production) and signs under the tree domain. Refused at start on a chain without the section |

One pass polls `rand_getUnsealed`, fetches up to `max_covers` raw bundles with
`rand_getRawTransaction`, proves one rVM aggregate over them (CPU; on the build vendored today the test profile lands at rVM
tier 18 and production N = 1 at tier 18 too, N = 2 at 19 — minutes, and a peak that is
projected, not measured, at production: ≈ 32–75 GB for N = 1, `docs/node-hardware.md` §4 — so
run it on the proof batch machine), seals the payment note (subsidy at the current schedule index plus the covered
bundles' proving shares) to the register's payout address, signs and submits. `rand_status`'s
`aggregation` section carries the chain parameters the payment is computed from. Under the
genesis `fees.usd_subsidy` the schedule is read from the node, not derived here: while
`rand_getRandPrice` says the voted price is `fresh` (for the next block) the pass seals the dollar
target converted at it and capped (`fee_rules.usd_subsidy`), otherwise the RAND schedule clamped
to the same cap — the ledger's own `aggregation::schedule_subsidy`. The sealed amount is signed as
the aggregate's `payout_total`; when the chain refuses it (`PayoutMismatch`: the schedule moved —
a price vote, a stale price, a halving — between the seal and the block) or the pool evicts the
aggregate, the pass **re-seals the same proof** at the current schedule and resubmits, up to four
times, without proving again. An eviction is an `unknown` status for 200 polls (a minute) with the
aggregator's committed nonce unspent; a shorter `unknown` is an aggregate in a certified block not
yet committed, and the nonce moving past the signed one counts as its commit.

In `--watch` mode a failed pass does not stop the daemon: it is logged at `warn` with its error
chain and the next pass runs after the interval — an RPC failure, a register nonce that moved
while proving (the pass is abandoned), a failed prove, a mempool refusal, a commit timeout, or a
key not yet in the aggregator register (a pending `register`; logged as "not registered yet").
A sealed or empty pass resets the count; `--watch-max-failures` failures in a row end it with an
error naming the cap. Two errors stop it at once, since no retry cures them: the node now serves
another chain id than the daemon started on, and the node reports no `binding_domain` for the
chain (`docs/aggregation.md` §3.7). Without `--watch` a failed pass is the command's error, as before.

The aggregate an `aggregate` pass submits carries a trailing `layout` field (`Flat` or `Tree`) on
the wire, so its encoding and txid differ from a pre-tree build's; a `Flat` aggregate's signature
is unchanged (`docs/rpc.md`, the tree aggregation changelog entry).

`rand-node run` gains **`--keep-raw-proofs`**: an archive node keeps sealed bundles' raw
proofs; by default the pruning pass rewrites their records (`pv::NUM` = 35 public values + the 7 declared
shape bytes) once the sealing window passes.

### `rand-node init`

| argument | default | meaning |
|---|---|---|
| `--datadir <DATADIR>` | required | data directory to create |
| `--genesis <GENESIS>` | required | genesis file; copied to `<datadir>/genesis.json` |

Creates `<datadir>/db` (RocksDB) with block 0, the deposit notes as the tree's first leaves, and
the validator register. Re-running with the same genesis is a no-op; a different genesis is
refused.

It also writes `<datadir>/constraint-set`: one line, the constraint set this build proves and
verifies under (issue #166). `run`, `verify` and `init` read it before they open the database
and refuse a datadir written under another set, naming both numbers and writing nothing — a
build of another constraint set verifies none of the chain's proofs and would otherwise truncate
its history as corrupt. `run` writes the file itself on a datadir that has none when the genesis
is a chain the build lists under its own set (every chain-21 datadir) or the datadir has no
database yet. A datadir with a database, no file and an unlisted genesis starts, but is never
truncated — at startup or by `verify --repair` — until the file exists: a clean startup walk
writes it, or the operator does (`echo <n> > <datadir>/constraint-set`) when they know which
release wrote the datadir. The node never rewrites a file that is there. Copy it with
`genesis.json` and `db/` when a datadir is moved or restored.

**A v0.4 genesis needs a v0.4 binary on every node before `init`.** A build older than the
`max_program_words` field does not refuse a file that sets it: the genesis parser ignores fields
it does not know, so it silently drops the cap, builds the no-cap chain's genesis hash and ledger,
and then cannot join — its block 0 is not the fleet's. Check the hash `init` prints against the
one the cut announced; a mismatch on one node is almost always an old binary.

### `rand-node run`

| argument | default | meaning |
|---|---|---|
| `--datadir <DATADIR>` | required | initialised data directory |
| `--key <KEY>` | required | key file (validator identity, p2p identity, fee recipient) |
| `--listen <LISTEN>` | `/ip4/0.0.0.0/tcp/30303` | libp2p listen multiaddr, repeatable |
| `--bootstrap <BOOTSTRAP>` | none, repeatable | peer to dial at start and every 30 s while disconnected: `/ip4/<ip>/tcp/<port>/p2p/<peer-id>` |
| `--reserved-peer <PEER_ID>` | none, repeatable | a peer admitted past the inbound connection cap and served from the validators' share of the sync budget (audit v6, NET-1). Bootstrap peers and every validator whose signed peer binding this node has seen are reserved without it; list the fleet's validators here for a freshly cut chain, whose store holds no bindings yet (`docs/deploy.md`, "Reserved peers") |
| `--strict-gossip` | off | gossipsub's strict validation (audit v6, CH-7): accept only messages with a valid author signature, sequence number and source. Every node signs what it publishes, so this drops only forged unsigned messages, and strict and permissive nodes interoperate — it rolls node by node (`docs/deploy.md`) |
| `--anonymous-tx-only` | off before v0.9.0, on from v0.9.0 | gossip transactions only on the anonymous lane `rand/<chain>/tx/2` (issue #146): no subscription to, and no relay on, the legacy signed topic `rand/<chain>/tx`. Off, a node subscribes and relays on both lanes, so older nodes' transactions still reach it; what it publishes itself goes on the anonymous lane only unless `--legacy-tx-publish`. The default follows the node's own version: a v0.8.x node keeps both lanes, a node of v0.9.0 or later leaves the legacy topic unless `--legacy-tx-relay` or `--legacy-tx-publish` (`docs/deploy.md`, "The anonymous transaction lane") |
| `--legacy-tx-relay` | off | keep subscribing to and relaying on the legacy signed topic on a release that leaves it by default (v0.9.0 on), for a chain that still runs nodes from before v0.8.3. No effect before v0.9.0, nor under `--anonymous-tx-only`. The node's own transactions still go on the anonymous lane only |
| `--legacy-tx-publish` | off | also publish this node's own transactions, signed, on the legacy topic `rand/<chain>/tx` (audit v12, PRIV-601). Each such copy names this node as its publisher, so it is off by default; only for a chain that still runs nodes from before v0.8.3 that must hear this node's transactions over gossip. Ignored under `--anonymous-tx-only` |
| `--dandelion <on\|off>` | `on` | Dandelion++ stem relay for transactions (issue #145): a transaction this node's RPC accepts, or a peer stems to it, goes to one stem successor over `/rand/<chain>/stem/1` instead of being published, and a relay a few hops on publishes it (the fluff), so the first node to hold or publish it is not the one it was submitted to. Until then no node shows it over RPC or serves it to a peer. Only peers that advertise the stem protocol are sent a stem; with none (a fleet of older nodes) a transaction is published at once, as before. `off`: no stem sent or accepted, and the protocol is not advertised (`docs/deploy.md`, "Dandelion++") |
| `--dandelion-fluff-prob <Q>` | `0.1` | q: the probability that a stem relay publishes instead of passing the transaction on; a stem runs about 1/q hops. In `[0, 1]` |
| `--dandelion-embargo-ms <MS>` | `3000` | the stem embargo's fixed part b: a node holding a stem transaction publishes it itself if it has not seen it on gossip after b + min(Exp(mean b/4), b), at the submitting node as at every relay (audit v12, PRIV-604). The fail-safe against a successor that drops it: the first time the timer runs out the node stems the transaction to a successor that has not had it, under a fresh timer, and it publishes only when that one runs out too or it has no such successor — so at most 4b after it was held. 100 to 600 000 |
| `--rpc <RPC>` | `127.0.0.1:8545` | the operator's JSON-RPC listener: every method, and it trusts loopback. Keep it on loopback; never forward a public endpoint to it |
| `--public-rpc <ADDR>` | off | a second, public listener (audit v6): a fixed method set (no viewing-key methods, `rand_mint` or `rand_getPeers`), no batches, no WebSocket, one meter for all callers. What a reverse proxy or an SSH forward points at (`docs/rpc.md`, "Two listeners") Also read from the environment variable `RAND_NODE_PUBLIC_RPC`, which is how the committed systemd drop-in `deploy/systemd/rand-node.service.d/60-public-rpc.conf` turns it on without touching `ExecStart`; `deploy/check-public-rpc.sh` checks a host or a tunnel end |
| `--rpc-viewing-token-file <PATH>` | off | require `Authorization: Bearer <first line of the file>` (32+ characters) on the viewing-key methods of `--rpc` |
| `--validator` | off | this node holds a validator key and takes part in consensus. A key in no current epoch's set observes until an epoch admits it, so a validator that bonds in after genesis needs no restart; `rand_status` reports `is_validator` (the key is here) and `active_validator` (it is in the current set) separately |
| `--no-mdns` | off | disable LAN discovery (recommended on servers) |
| `--block-interval-ms <MS>` | `1000` | minimum spacing between proposals |
| `--view-timeout-ms <MS>` | `3000` | base view timeout; doubles per consecutive timeout up to 8x |
| `--verify-chain <MODE>` | `quick` | startup integrity check: `off`; `quick` (skipped when this same clean build already verified the store through its head — the startup checkpoint, `docs/architecture.md`; otherwise structure plus a ledger replay, which re-checks proposer signatures and bundle proofs); `replay` (`quick`, never skipped); `full` (`replay` plus every QC's votes) |
| `--min-free-disk-mb <MB>` | `1024` | refuse to start with less free on the data directory's filesystem; `rand_getHealth` says `disk_low` under four times it (audit v4 OPS-3). `0` disables the guard |
| `--prover <ADDR>` | off | host the delegated prover (`prover_*` JSON-RPC) on this address: a listener of its own, never the RPC — an address equal to `--rpc`, or a wildcard on `--rpc`'s port, is refused. Refuses to start without `<prover-home>/prover.key.json` (made by `rand-prover keygen`); every prover check runs, and the address is bound, before the node key is read or the database opened |
| `--prover-home <DIR>` | `<datadir>/prover` | the prover's `prover.key.json` and `pairings.json` |
| `--prover-accept-spend-key` | retired | **refused at startup** (audit v6, VK-4): a prover no longer accepts a spend-key witness from any wallet. `rand-node run` given this flag, with or without `--prover`, exits before the node key is read with `--prover-accept-spend-key was retired in this release … remove the flag` — take it out of the unit file (`docs/prover.md` §2) |
| `--prover-max-parallel <N>` | `1` | proofs the hosted prover runs at once; the start is refused unless 6.2 GB × N + 1 GiB of memory is available |
| `--prover-max-queue <N>` | `8` | jobs queued beyond those running |
| `--prover-cuda` | off | prove on the CUDA backend (a build with `--features cuda`); no CPU fallback. Without it or `--prover-cpu`, a CUDA build takes a visible GPU and logs that it did (`docs/node-hardware.md` §6) |
| `--prover-cpu` | off | prove on the CPU even when a GPU is visible to a CUDA build |
| `--prover-threads <N>` | the cores minus one, at most 8 | CPU threads the hosted prover's proofs use (`RAYON_NUM_THREADS` when set and no flag) |
| `--verify-workers <N>` | the cores minus two, at least four | the proof-verification workers of admission and the consensus loop's lookups; the queue and in-flight limits follow it (spec 2026-10-05 §6, `docs/compute-optimization.md` §3.3) |
| `--max-state-proof-tier <T>` | the highest tier whose key build fits in three quarters of the memory left: the host's RAM, or its cgroup's `memory.high`/`memory.max` if lower, less the node's resident size, re-measured every minute and held at 16 or lower for the first minute after a start (CON-701; 16 from ~1.43 GB left, 18 from ~5.73 GB, 20 from ~22.9 GB — so 14 or 12 on a 2 GB host under `MemoryHigh=85%`, CON-751; on macOS the host's RAM alone) | CON-601: a perps state proof above this tier whose shape the node holds no verifier key for is refused at the pool's pre-screen, before any verification or key build (`StateProofAboveNodeTier`); node policy only, a block carrying one still applies. One of 10, 12, 14, 16, 18, 20 (`docs/perps.md`) |
| `--max-multisig-accounts <COUNT>` | none | MSA-4: once the chain's multisig register holds this many accounts (the genesis-seeded ones included), a `CreateMultisig` is refused at the pool's pre-screen (`MultisigAtNodeCap`: not cached, no peer penalised) and is not verified, pooled, relayed or proposed by this node. Node policy only, for a chain whose genesis sets no `multisig.max_accounts` (chain 21); a block carrying a create still applies (`docs/multisig.md`) |
| `--admission-budget-mb <MIB>` | 1/16 of the host's RAM, within 64–256 MiB, never under one largest transaction | the admission byte budget (issue #157): RPC request bodies plus transactions waiting for verification. Past it `rand_sendTransaction` answers `-32005` (busy, retry) and gossiped transactions are shed with `Ignore`; a body is charged three times its length, the heap it is measured to hold (OPS-602); a value under one largest transaction (three times the body cap, plus the block cap: 129 MiB on chain 21) is refused at startup (`docs/rpc.md`) |
| `--disable-scan-leaves` | off (the method is served) | refuse `rand_getScanLeaves` on both listeners with `-32601` naming the flag (audit v12, RPC-201). A wallet before v0.8.3 scans with it and then reads only its own leaves, which tells the node which leaves it owns; `rand` v0.8.3+ never calls it. From v0.9.0 the method is refused without the flag (`docs/rpc.md`, `rand_getScanLeaves`) |
| `--enable-scan-leaves` | off | serve `rand_getScanLeaves` on a release that refuses it by default (v0.9.0 on), for an operator who still serves wallets before v0.8.3 and accepts that the node learns their leaves (RPC-201). No effect before v0.9.0; refused together with `--disable-scan-leaves` |
| `--apply-proposals-inline` | off | restore the inline apply: incoming proposals are applied on the consensus loop, as before v0.8.0's off-loop apply; by default the apply runs on a blocking thread (at most 4 at once, up to 8 waiting behind a parent, at most 2 per proposer), with the prechecks, `on_proposal`'s checks and the insert still on the loop (`docs/compute-optimization.md` §3.3). The by-hash fetch answer binding (an answer that is not the block asked for is dropped) is a separate fix and stays on with this flag |
| `--prover-skip-memory-check` | off | skip the free-memory gate |
| `--prover-fee <RAND>` | none | the fee every job sent to the hosted prover must pay, in RAND (display units, up to 9 decimals): one RAND output to `--prover-fee-address` inside the bundle proved; needs `--prover-fee-address`, and only a v3 (split-authorisation) witness can carry it (`docs/prover.md` §3.5) |
| `--prover-fee-address <ADDRESS>` | none | the `rand1…` address the hosted prover's fee is paid to; needs `--prover-fee` |
| `--prover-allow-origin <ORIGIN>` | extensions and loopback pages | a browser origin whose pages may read the prover's replies, repeatable; given once or more, the values are the whole list (default `chrome-extension://*`, `moz-extension://*`, `safari-web-extension://*`, `http://localhost:*`, `http://127.0.0.1:*`, `http://[::1]:*`); `*` allows every website and prints a warning; any other origin gets a 403 preflight and `-32007` (`docs/prover.md` §6.1) |
| `--gas-price <UNITS>` | `100` | units (10⁻⁹ RAND) per gas the pool demands of a call, over `gas_max` of its proof header (spec 2026-09-28 §4.1, `docs/fees.md` §1.1). Admission policy, not a chain rule — a block carrying a cheaper call is still valid. `0` with `--byte-price 0` runs no policy: the ledger's tier schedule alone |
| `--byte-price <UNITS>` | `800` | units per KiB (or part) of a call's proof and input envelope, from byte 0, under the same policy |

Environment: `RUST_LOG` (default `info,libp2p=warn,libp2p_mdns=off`). Ctrl-C or SIGTERM (systemd's default stop signal) shuts down cleanly.

Startup sequence: open storage, check that this build's bundle guest matches the genesis
`hc_bundle`, run the integrity check (truncating a damaged tail if any), resume consensus from the
persisted head and safety state, start networking and RPC, then sync from any peer that is ahead.

Block spacing matters more on a shielded chain than it did on an account chain: a bundle proof
takes about 100 seconds, and its anchor is only valid for 256 blocks. At the default 1000 ms that
is a little over four minutes of headroom; a chain paced much faster than that will reject honest
transfers whose anchor expired mid-proof.

### `rand-node bench sig`

The signature schemes side by side (issues #214, #216): per-signature sign and verify time
(median of `--iters`, default 500, one thread, verify without the hybrid verdict memo), one vote's
encoded size, a QC of `--validators` votes (default 100) — its encoded size and its verify time on
consensus's parallel path (median of `--qc-rounds`, default 20) — and six bridge guardians'
co-signatures over one attestation: encoded size and the time to verify all six. The custody
hybrid has no QC (`-`; no validator may hold it), signs at most 8 messages (about 80 ms each), and
gets a last line: its SLH-DSA half's verify time alone and a verdict-memo hit's. Build with
`--release`. The measured tables are in [`docs/pq-schemes.md`](pq-schemes.md#measured-cost).

### `rand-node bench apply`

The validator hot path at synthetic load: one validator on the `StubExecutor`, `--bundles` bundles
a block (default 2 000, the block cap; four nullifier and four commitment slots each) for
`--blocks` blocks (default 10 000) through the real HotStuff propose, apply and commit path. It
prints one row of timings and memory every `--report-every` blocks (default 500), and exits
non-zero when the last block's replica apply time is over `--fail-over-ms` (default 300).
`--incremental-nullifier-root` cuts the harness genesis with the flag. The measured tables are in
`docs/node-hardware.md` §7.

```
rand-node bench apply --blocks 10000 --report-every 500 --incremental-nullifier-root
```

### `rand-node verify`

| argument | default | meaning |
|---|---|---|
| `--datadir <DATADIR>` | required | data directory (node must not be running) |
| `--mode <MODE>` | `full` | `quick`, `replay` or `full`, as for `--verify-chain` (no checkpoint here: `rand-node verify` always walks) |
| `--repair` | off | truncate the damaged tail and rewrite the note, nullifier, anchor and validator families from the replayed ledger; safety state is kept |
| `--msauth-vk <PATH>` | `$RAND_MSAUTH_VK`, else `msauth-vk-<profile>.bin` beside the binary | the pinned msauth verifier key blob, read only on a chain naming `hc_auth_multisig` |

Exit code 0 if the chain is consistent, 2 if a problem was found and `--repair` was not given.
Replay re-verifies every bundle proof, so a build whose zkVM constraints differ from the one that
made the chain will stop at the first bundle (`docs/confidential.md`). On a chain naming
`hc_auth_multisig` it first loads the pinned msauth verifier key as `run` does (fixed path, `--msauth-vk`
/ `RAND_MSAUTH_VK` override, refused loudly when absent or of the wrong digest, never built;
`docs/deploy.md`, "The msauth verifier key").

### `rand-node db drop-perp-inputs`

| argument | default | meaning |
|---|---|---|
| `--datadir <DATADIR>` | required | data directory (node must not be running) |

For rolling back to a build from before RPL-3 (v0.7.1 or earlier). This build creates the
`perp_inputs` column family on every database at first open, perps chain or not; the older build
lists seventeen families and RocksDB refuses to open a database with an eighteenth. The command
drops the empty family and prints `dropped column family perp_inputs from …`, or `no perp_inputs
column family in …` on a rerun. It is refused, touching nothing, on a database that holds perps
state or any input row: no older build can follow a perps chain, and the rows cannot be rebuilt
from anything else on disk (`docs/perps.md`).

### `rand-node db restore-multisig-blob`

| argument | default | meaning |
|---|---|---|
| `--datadir <DATADIR>` | required | data directory (node must not be running) |

For rolling back to v0.8.0 (MSA-4). This build stores the multisig register as one row per
account in a `multisig_accounts` column family plus a totals row, and on its first open splits
v0.8.0's one-blob register into that layout; it creates the family on every database. v0.8.0
lists eighteen families and refuses a database with a nineteenth, and reads only the blob. The
command writes the rows back as the blob, deletes the totals row, drops the family, and prints
what it did; a rerun finds nothing to do. Refused, touching nothing, when the register is capped
by genesis `multisig.max_accounts` (no older build can follow that chain). **Before rolling this
build onto a node, snapshot its datadir** (stop the node, copy the directory): that is the
rollback that needs no tool.

### `rand-node safety status` / `clear-halt` / `release-lock`

A stopped validator's consensus safety state. Each command opens the data directory itself, so
none of them runs beside a live node (RocksDB's lock refuses the second opener).

```
rand-node safety status       --datadir <dir>
rand-node safety clear-halt   --datadir <dir> --i-have-compared-this-node-with-the-fleet
rand-node safety release-lock --datadir <dir> --i-give-up-this-validators-lock
```

- `status` prints the committed head, the view and last voted view, the high QC, whether the
  validator is **locked above its head**, how many votes and certified blocks it has persisted
  above the head, and any recorded **safety halt**.
- **The safety halt** (audit v6, CON-5). A node that sees a certified three-chain try to commit a
  block that does not descend from its own committed head stops, and writes down what it saw.
  It does not start again until the halt is cleared: `rand-node run` exits with the record. Read
  it, compare this node's head with two other validators' (`rand_status`), re-sync from an
  archive if it differs — then `clear-halt`. Without the acknowledgement flag the command prints
  the record and changes nothing.
- **The lock** (audit v6, CON-4). A validator locked on a block it cannot obtain stays silent
  until a proposal whose justify outranks the lock arrives or the block is fetched. No quorum of
  "not held" answers releases it any more: counting words was unsound (eight Byzantine validators
  plus three honest ones that lost their state could free a lock whose block did certify). The
  node logs once when a quorum attests the block unheld. `release-lock` lowers the persisted lock
  to the committed head's certificate; it prints what is given up and needs the flag to write.
  One validator at a time, and only when the block is lost for good.

### `rand-node pq-legacy-keys`

| argument | default | meaning |
|---|---|---|
| `--rpc <URL>` | `http://127.0.0.1:8545` | node to ask |
| `--json` | off | print `rand_getPqLegacyKeys` verbatim |

Level 3 (issue #214, [`docs/pq-schemes.md`](pq-schemes.md#level-3-issue-214)): one
`<role> <holder> <scheme>` line per key still holding a validator, PQ guardian, pause-key or
custody-signer role with a scheme below ML-DSA-65, then the policy's heights and the chain's
custody accounts. Once a custody-hybrid height is scheduled (issue #216), guardian, pause and
custody keys that are level 3 but not the hybrid are listed too, marked `(needs hybrid)`, and the
summary names that height. Nothing refuses these keys; they are what must rotate.

### `rand-node status`

| argument | default | meaning |
|---|---|---|
| `--rpc <URL>` | `http://127.0.0.1:8545` | node to ask |

Prints `rand_status` verbatim: height, view, peers, mempool, notes, nullifiers, tree root,
`hc_bundle`, sync state, and the two validator flags — `is_validator` (this node holds a key) and
`active_validator` (that key is in the current epoch's set).

## `rand` (wallet)

Global options, accepted before or after the subcommand:

| option | env | default | meaning |
|---|---|---|---|
| `--rpc <RPC>` | `RAND_RPC` | `http://127.0.0.1:8545` | node JSON-RPC endpoint, `http` or `https` (the public one is `https://rpc.randprotocol.org`) |
| `--key <KEY>` | `RAND_KEY` | `wallet.key.json` | spend-key file; the note store lives beside it at `<key>.notes.json`. The store is bound to the chain it was scanned against (its `genesis` field, the node's `rand_getGenesisHash`): pointed at a node on another chain — a wallet file kept across a chain cut — it is emptied and rescanned from leaf 0 with a warning, never scanned from a cursor past the new chain's tree. A store written before the binding existed is rescanned once, the same way |
| `--prover` | | off | prove the bundle on the prover paired with this wallet (`rand prover pair`) instead of on this machine; the proof is checked here — its digest read off the proof, its size and a local verify — before it goes into a transaction. Applies to every command that proves a bundle: `send`, `bond`, `program deploy`, `call` (the paying bundle only; the call proof stays local), `bridge-mint`, `bridge-rotate`, `bridge-burn`, and `token create`/`mint`/`burn`/`set-authority`/`register-bridged`/`list-backing`. Refused together with `--cuda` — except `call`, whose call proof takes `--cuda`; the paying bundle still goes to the prover — and without a pairing. The trust model is in [`docs/prover.md`](prover.md): a prover is sent the viewing-key witness (`nk`), never the spend key. It works on a split-authorisation chain (`rand_status` names bundle guest v3 and `hc_auth`): any paired prover may take the witness — each gets a one-time warning that it can read this wallet's whole history and cannot spend — and the auth proof is always made on this machine; the summary line then reports both proving times. On a chain whose bundle guest is v1 or v2 `--prover` is refused before the prover is asked anything (`delegated proving needs a split-authorisation chain (bundle guest v3): … the spend key never leaves the wallet`); prove on this machine there. A prover that quotes a fee (`prover_info.fee`) is paid by one more RAND output in the same bundle, shown as `prover fee: <amount> RAND to <fingerprint>` (in `send`'s confirmation, on stderr elsewhere) and capped by `--max-prover-fee` |
| `--max-prover-fee <RAND>` | | `1` | the most a paired prover may charge per bundle, in RAND (display units, up to 9 decimals). A quote above it is refused before any bundle is built, on every command (`the prover quotes <q> RAND; the cap is <c> RAND (--max-prover-fee) — not building the bundle`); `0` refuses any fee. A fee on a chain whose bundle guest is v1 or v2 is refused whatever the cap: only a v3 witness can carry it |
| `--threads <N>` | | every core | CPU threads a proof made on this machine uses; `RAYON_NUM_THREADS` when set and no flag; `0` refused. A wallet proves one bundle with a person waiting, so the default is every core (`docs/node-hardware.md` §6: 8 threads 17.1 s, 16 threads 13.9 s on an M4 Max) |
| `--cpu` | | off | prove on the CPU even when a GPU is visible to a build with the CUDA backend; without `--cpu` or `--cuda` such a build takes the GPU and says so once on stderr |
| `--scan-chunk <N>` | | | ignored since v0.8.3 (issue #147), with a warning, so old scripts still run: every scan reads every envelope, paging `rand_getCommitments` in fixed 500-row pages from the store's cursor to the tip, and decides ownership locally — the requests are the same whatever leaves the wallet owns, so the node learns nothing about which are its own (v0.8.0–v0.8.2 read full envelopes only around the leaves its keys opened, which the node could see). The cost is ~2.26× the bytes of the old heads-only read at most (`docs/rpc.md`, `rand_getScanLeaves`) |
| `--wait-timeout <SECS>` | `RAND_WAIT_TIMEOUT` | each command's own (`send` and the other bundle commands 180 s, `faucet` 60 s, `call`/`invoke` receipts 120 s) | how long a command waits for its transaction to commit, or for a call's receipt, before it gives up. A wait that runs out after the node accepted the transaction exits **4** (below), never 1 |
| `--proxy <URL>` | `RAND_PROXY` | none (reqwest's `HTTP(S)_PROXY` environment) | send every request — to the node, and to a paired prover (`--prover`, `prover pair`) — through this proxy (v0.8.3, issue #148): `socks5h://host:port` (names resolved at the proxy: Tor's `socks5h://127.0.0.1:9050`), `socks5://` (names resolved on this machine, which leaks them to its resolver), or an `http://`/`https://` CONNECT proxy. A proxy that is down or refuses fails the command; nothing ever falls back to a direct connection. Overrides `HTTP(S)_PROXY`. Recipe below |

**Submitting, and exit codes (v0.8.3, issue #141).** The moment the node accepts a transaction
(`rand_sendTransaction` answers with its hash) `rand` prints `submitted <kind> <hash>` on
**stderr** — `<kind>` is the node's own name for the action (`rand_getTransaction`'s
`action.kind`; a plain `send` is `transfer`) — before it waits, so the hash survives a cut-short
wait or a killed process; stdout is unchanged (`faucet` keeps its own `submitted mint …` line on
stdout). The wait then polls `rand_getTransactionStatus`: a poll that times out, is reset or gets a
node error is retried, every 0.5 s doubling to 5 s, until the wait's deadline (`--wait-timeout`).

| exit | meaning |
|---|---|
| 0 | done |
| 1 | failed: a refusal, a rejection, a bad argument, an unreadable file |
| 2 | a usage error (the argument parser's) |
| 3 | `program invoke` only: a stale cell read; re-quote and retry |
| 4 | **submitted, confirmation unknown**: the node accepted the transaction but the wait never saw it commit. stderr names the hash and the last poll's failure, and ends with the hint to check `rand tx <hash>` before retrying. The transaction may well commit, so a script must not resubmit on 4 without checking |

| command | arguments | behaviour |
|---|---|---|
| `keygen` | | write a new spend-key file at `--key`, mode 0600; refuses to overwrite |
| `address` | `--uri [--amount A] [--asset X] [--memo M]`, `--qr`, `--qr-png <FILE>`, `--kem ml-kem-768\|ml-kem-1024\|hybrid` | print this wallet's `rand1…` shielded address on stdout — exactly the address and a newline, so `$(rand address)` works in a script — and its `fingerprint XXXX-XXXX-XXXX-XXXX` on stderr (spec 2026-09-26 §2.1 — 16 Crockford base32 characters, a human check of the address, never sent on the wire), then its `owner fingerprint <16 hex>` on stderr: what a private multisig's signer sees on the output that pays this address, so a payee can hand it over with the address. `--uri` also prints a `randpay:` link (§2.2: address plus optional `amount`/`asset`/`memo`), round-tripped through the same parser a payee's wallet uses before it is shown. `--qr` renders that link as a QR code in the terminal (Unicode half blocks); `--qr-png <FILE>` writes it as a PNG. A bare address's QR is the link with no parameters — a scanner always lands on `randpay:`, never a raw address. `--kem` (issue #217) picks which of the wallet's addresses is shown: `ml-kem-768` (`rand1…`, the default at every height), `ml-kem-1024` (`rand2…`) or `hybrid` (X25519 + ML-KEM-1024, `rand3…`); all three receive into this wallet, and a chain admits notes to `rand2`/`rand3` only from its KEM activation height. A `rand2`/`rand3` link's QR leaves room for a shorter memo (`docs/pq-schemes.md`) |
| `contacts add <NAME> <TO>` / `list` / `show <NAME> [--qr]` / `remove <NAME>` | `--yes` (`add`) | named addresses this wallet can send to by name (§3.1). `TO` is a `rand1…` address or a `randpay:` link (only its address is kept); `add` prints the fingerprint and asks `add? [y/N]` unless `--yes`; on a stdin that is not a terminal it refuses (`stdin is not a terminal: pass --yes to add without confirmation`) instead of reading an answer nobody gave. `show` prints the address, its fingerprint, and — with `--qr` — a QR of its `randpay:` link. Stored at `<key>.contacts.json`, mode 0600, written atomically (temp file, then rename); a name is 1–64 characters, never starting with `rand1` or `randpay:` (case-insensitive), and unique — an address may be saved under one name only |
| `prover pair <LINK>` / `show` / `forget` | `--name <NAME>`, `--yes` (`pair`) | pair this wallet with one delegated prover. `pair` takes the `randprover:` link `rand-prover pair` printed, refuses a URL that is not printable ASCII or not `https://` (plain `http://` only to `localhost`, `127.0.0.1` or `[::1]`, and never with a user name or password), then shows the prover's fingerprint and URL and **what it will receive** — `this prover will receive this wallet's viewing key: it can read the wallet's whole history; it cannot spend` — and asks `pair? [y/N]` (`--yes` skips the question; a stdin that is not a terminal is refused without it, as for `send`). Only then does it ask the prover's `prover_info`, refuse unless its key fingerprint is the one the link names, and write `<key>.prover.json`, mode 0600 (the token is a bearer credential), replacing any earlier pairing. `--name` is printed instead of the URL. The link's `own=1` is a label and changes nothing that is sent or shown: no prover is ever sent the spend key, and on a chain whose bundle guest is v1 or v2 every `--prover` use is refused (`docs/prover.md` §2, §5.1). `show` prints name, URL, fingerprint, `own` and the prover's key — never the token; `forget` deletes the file. `prover pair --trusted` takes no link: it pairs with the validators' prover pool, `https://prover.randprotocol.org`, from the link this build carries (`docs/prover.md` §9) — not your own prover: its operators can read this wallet's whole history and cannot spend |
| `viewing-key` | | print this wallet's viewing key `nk`, 64 hex — the parameter `rand_importViewingKey` takes. It reads every note the wallet has sent or received and spends none; derived from the spend key on each run, never stored |
| `balance` | | scan the tree, save the store, print spendable value and the unspent note count |
| `sync` | `--rescan` | scan without printing a balance; prints how far it got. A first sync reads every block header (1024 a call) before the leaves. `--rescan` starts the note store over first — every note, spent mark, pending hold, sent row, the local tree and every cursor forgotten, the chain binding kept — and rescans from leaf 0: the way back when a node reported this wallet's notes as spent wrongly (a scan never un-spends a note), best run against a node you trust. "insufficient balance" and "matches none of the node's anchors" name it |
| `notes` | `--memo` | every note this wallet has opened: index, `asset`, amount, height, `spent`, `pending`, and a memo column — the memo through the display rule below, then cut to 24 characters, or the whole (sanitised) text with `--memo` |
| `asset-balance [INDEX]` | | scan, then print what this wallet holds in one bridged asset, or a row per asset held; amounts are in the asset's own smallest unit |
| `history` | `--memo` | every note this wallet created for someone else, opened through its own outgoing viewing key, with the same memo column as `notes`. A row marked `(sender unverified)` is a note whose creator field is a chain-fixed word (a deposit this wallet relayed, a token it minted, a payout it called for): the chain does not say who sealed it, and anyone holding the viewing key could have (audit v14, VK-751) |
| `send <TO> [AMOUNT]` | `--asset <INDEX\|rand\|rpl1…\|hex>` (default `0`, RAND), `--memo <M>`, `--fee <RAND>` (default `0.001`), `--no-wait`, `--yes`, `--cuda` | `TO` is a `rand1…` address, a `randpay:` link, or a saved contact's name, tried in that order (§3.1). A link's own `amount`/`asset`/`memo` fill in what the command line leaves out; `AMOUNT` becomes optional only when the link carries one, and a value given both ways that disagrees is refused, never guessed. Prints the confirmation — `to <contact, if any> · fingerprint XXXX-XXXX-XXXX-XXXX · <amount> <asset>`, then, when there is a memo, the memo alone on its own `memo: "<text>"` line (a memo is anyone's text: it is shown through the display rule below and never shares the recipient line) — and asks before proving unless `--yes` — a script must pass `--yes`: without it, a stdin that is not a terminal is refused with `stdin is not a terminal: pass --yes to send without confirmation`, never read as a silent no. Then: scan, select at most two notes of the asset and at most two RAND notes for the fee, seal the memo into the payment output only — change and dummy outputs carry an empty memo field of the same size (spec §2.3 — a chain whose genesis carries `envelope_bytes` only; a non-empty memo on a chain without it is refused before anything proves), prove one four-slot hidden-asset bundle locally, submit; waits for the commit unless `--no-wait`. `AMOUNT` (and a link's `amount`) is in the asset's display units: decimal RAND at nine decimals for RAND, and a token at its registry row's own `decimals`, read off the same whole listing. A token id (`rpl1…` or 64 hex) is resolved to its index from the node's **whole** registry listing (`rand_getTokens`, every page from index 0) — never by a per-token lookup, which would tell the node which token is about to move; a numeric index never reaches the node at all. The id is decoded before the node is asked (a malformed one is refused), and the matched row must name it in every id field it carries and sit at index 1 or above — a listing that answers a token id with RAND's index 0, or whose `id` and `id_text` disagree, is refused. Only `0`/`rand` names RAND, whatever index the node answered. The confirmation shows the amount in display units with the asset's decimals and symbol *and* in base units — `10.00000000 zUSD (1000000000 units)` — so a node lying about a token's `decimals` is visible before anything is sent; the asset index and fee are printed before proving. On chain a token transfer is a plain bundle, indistinguishable from a RAND payment; its fee is RAND, and a wallet without spendable RAND is refused before proving |
| `bond <VALIDATOR> <AMOUNT>` | `--registration <hex>`, `--fee <RAND>` (default `0.001`), `--no-wait`, `--cuda` | stake onto a validator: the bundle burns the amount out of this wallet's notes. `--registration` (from `rand-node register`) exactly when the validator is not in the register yet, and then at least 1000 RAND; prints the new stake and the epoch it counts from (`docs/staking.md`) |
| `faucet [ADDRESS]` | `--amount <RAND>` (default `100`, max `100`) | testnet only: ask a validator node to mint into a note for `ADDRESS` (default: this wallet), wait for the commit |
| `program build` | `--guest <fib\|memcpy\|bubble_sort\|balance_check\|private_payment\|public_echo\|rpl2_counter>`, `--arg N` (repeatable), `--out <file>` (default `program.json`) | assemble a built-in guest to `{base_pc, words}` JSON; prints the program id |
| `program deploy <FILE>` | `.json`, `.bin` (raw LE words), or `.bin` as the image container `rand-guest build` emits, `--public <FILE>`, `--input <u32>`… / `--check-call`, `--cuda` | print the program id, `hc` and word count (and, with `--public`, the public input's word count and digest); check this chain's program cap with `rand_estimateFee`, and a public input's length against `max_program_public_words` from `rand_getLimits` (refuses either before any proving); with `--input` or `--check-call`, dry-run a call over those private inputs in the emulator and refuse unless it fits the call tier cap (14) — the deploy bound alone holds only for an input-free call (`docs/confidential.md`); pay the deploy floor, public words included, through a bundle, wait for the commit |
| `program show <ID>` | | deployed program metadata |
| `program invoke <PROGRAM-ID>` | `--transition <FILE.json>` (required), `--input N` (repeatable, private), `--inputs-file <FILE.json>` (a JSON array of u32, appended), `--fee <RAND>`, `--gas-limit <N\|max>`, `--tier T`, `--no-wait` | RPL-2 (program state; needs the chain's `program_state` section): declare a state transition of the program and have the chain apply it. Before anything is proved: the chain has the section, the program exists, the transition's context fits the segment rule, **each `reads` entry matches the live cell** (`rand_getProgramCell`; a mismatch prints which cell is stale and exits **3**), the vault can pay every `pays` entry (plus what this transition deposits), and this wallet holds the token and the RAND the deposit, the fee and the cell fee need. Then the count of cells the writes create is taken off the chain (for the fee), the program is dry-run over the real context words, the call proved (`prove_invoke`, bound to the transaction), the bundle built — the fee, plus `deposit.rand` burned through `burn_r` and `deposit.amount` of `deposit.asset` through `burn_a` — and the auth and bundle proofs made. Prints the summary, each payout, and (unless `--no-wait`) the receipt's eight `outputs`. A chain refusal exits non-zero with its text; a stale read at inclusion (a cell moved between the quote and the block) exits **3**, so a calling tool re-quotes and retries. Publishes no input transcript. The transition file (every field optional; absent is empty, zero or `none`): `{"reads": [{"key": "<64 hex>", "value": "<64 hex>"}], "writes": [...], "deposit": {"rand": "<units>", "asset": N, "amount": "<units>", "kind": "none"\|"deposit"\|"burn"}, "pays": [{"asset": N, "amount": "<units>", "to": "rand1…"}], "mints": [...]}` — keys and values are `Word8`s (with or without `0x`), amounts decimal strings in the asset's own units, `to` defaulting to this wallet's address; `kind` is `none` exactly when `amount` is zero or absent, and RAND deposits go through `rand`, never `asset` 0 |
| `program state <ID>` | `--cell <64 hex>` | every cell of the program in key order (`rand_getProgramCells`, paged through to the end), or one cell with `--cell` — 64 zeros when absent. Refused on a chain without the `program_state` section |
| `program vault <ID>` | | the program's vault (`rand_getProgramVault`): one row per asset it holds, ascending, amounts in units. Refused on a chain without the section |
| `multisig create` | `--signer <pubkey hex>` (repeat, in order), `--threshold N`, `--salt <64 hex>`?, `--fund <RAND>`?, `--fund-token <asset> <amount>`?, `--fee <RAND>`?, `--no-wait`, `--cuda` | multisig accounts (needs the chain's `multisig` section, `docs/multisig.md`): create an M-of-N account; prints the derived id before proving. The bundle's burn is the opening balance (`--fund` RAND into the RAND row, `--fund-token` a registered token into its row). The fee floor is the bundle base plus the chain's `create_fee` (`rand_getLimits.multisig`); the salt is random when omitted |
| `multisig deposit <ID> <AMOUNT>` | `--asset <index\|id>`?, `--fee`?, `--no-wait`, `--cuda` | credit an existing account from this wallet's burn; anyone may deposit, nothing is signed. Paying out and rotating are `rand-node multisig pay\|rotate` |
| `call <PROGRAM-ID>` | `--input N` (repeatable, private), `--expect-public <FILE>`, `--tier T`, `--gas-limit <N\|max>`, `--fee <RAND>`, `--auditor <rand1…>`, `--no-envelope`, `--print-call-key`, `--cuda` | fetch the code and the program's public input from the node and check that they hash to `PROGRAM-ID`; read the chain's limits (`rand_getLimits`); run the call in the emulator first and print `gas: <exact> (declaring <limit>, tier <t>)` — the exact gas is witness and never leaves the wallet, the declared limit is the proof's public `GAS_LIMIT`. On a chain with a gas section (`gas_metering: "circuit"`) the default limit is the exact gas rounded up to a multiple of `2^(t−2)` (five values a tier under the ceiling `gas_max(t, 0, 0)`, the top one being the ceiling itself), `max` declares the header's ceiling `gas_max` (nothing leaked past the tier), and `N` is refused under the exact gas or over the ceiling, naming the bound; without a section, or with `--cuda`, the default is `max`. Prove the call locally with the chain's FRI profile over that public input (a declared limit needs the CPU backend: `--cuda` declares the ceiling, and refuses `--gas-limit N`, naming `--gas-limit max`); refuse a proof over `max_proof_bytes` before the paying bundle is proved; seal its input transcript; pay, unless `--fee`, the floor for the declared limit (`BUNDLE_BASE + gas_price·GAS_LIMIT + byte_price·KiB` at `rand_getLimits`' prices) under a section, plus two price steps (`floor·(1 + adjust_bps/10 000)²`) of headroom where the chain's prices move — `rand_getLimits` serves the committed head's prices and the call lands two or three certified blocks later (`fee … RAND (incl. two price steps of headroom)`); without a section, the node's gas policy's floor of the proof's header (`gas bound …`) or the ledger's tier fee; pay through a bundle, wait, print the receipt (with `h_pub`) |
| `open-call <TXHASH>` | `--call-key <hex>`, `--as-auditor` | fetch the receipt and the sealed transcript, open it, check it against the receipt's `H_IN`, re-run the program on the recovered inputs and compare the outputs with the receipt's. **Exits non-zero** if the transcript is not the preimage of that `H_IN`, or if the re-run disagrees with the receipt |
| `receipt <TX>` | | receipt of a committed call, or "no receipt" |
| `bridge-mint <ATTESTATION>` | hex or `@path`, `--pq <JSON or @path>` (required), `--to <rand1…>` (default: this wallet), `--fee <RAND>` (default: the action's floor), `--no-wait`, `--cuda` | deposit a guardian-signed attestation as a note. Before any proving: decode the attestation as a transfer; check `--pq` (the guardians' Dilithium2 co-signature quorum, `[{"index":0,"signature":"<4840 hex>"},…]`) against the node's `pq_guardians` and chain id under the chain's own rules; check the recipient hashes to the attested one; check the node's asset id; read the listed index (`rand_getAssets`). Then derive the deposit note's blinding from the attestation's own digest (F1: `r = blake3("rand-deposit-r-1" || mu)`, the only `r` the chain admits — `docs/bridge.md` §5), seal the deposit envelope for the recipient and submit the `BridgeAttest` on a fee bundle — the fee bundle is one four-slot hidden-asset bundle of RAND — the fee from slots 2–3, slots 0–1 dummies sealed to nobody, `burn_a`/`burn_r`/`burn_asset` zero — proved locally against the whole transaction, the `--pq` quorum included, so nobody can swap the co-signatures after the proof. The deposit note itself is rebuilt by its recipient from the action's public fields, so a garbage envelope still leaves it findable. Prints the note's `owner`, `time` and `r` every time, and on the waiting path checks the asset index the chain actually deposited under |
| `bridge-rotate <ROTATION>` | hex or `@path`, `--pq <JSON or @path>` (required), `--fee <RAND>` (default: the action's floor), `--no-wait`, `--cuda` | submit a guardian-set rotation (payload 2) with the current PQ set's co-signature quorum, as a `BridgeAttest` that deposits nothing. Before any proving: refuse anything but a rotation, a rotation that does not step Rand's set by one, and a quorum the chain would refuse; then the fee bundle — the fee bundle is one four-slot hidden-asset bundle of RAND — the fee from slots 2–3, slots 0–1 dummies sealed to nobody, `burn_a`/`burn_r`/`burn_asset` zero — proved locally against the whole transaction, the `--pq` quorum included, so nobody can swap the co-signatures after the proof. Prints the `guardian_set_index` Rand is on afterwards |
| `bridge-pause` | `--sig <HEX or @path>` (required), `--no-wait` | pause bridge minting (bridge hardening B1): a bundle-less, fee-less `PauseMints` — no key file and no RAND needed. The file is `rand-bridge-gov pause`'s output, the pause key's 2 420-byte signature as hex, made for the bridge's current `pause_nonce`; checked against the node's `pause_key` and chain id before it is sent, and a file signed for another nonce is refused naming that nonce. Burns and rotations stay open while paused |
| `bridge-unpause` | `--pq <JSON or @path>` (required), `--no-wait` | lift a pause with a PQ guardian quorum (`rand-bridge-gov pq-unpause`'s `[{"index","signature"}]`), made for the bridge's current `pause_nonce`, checked under the chain's five rules before it is sent. Bundle-less and fee-less; the pause key alone can never unpause |
| `token register-bridged` | `--name`, `--symbol`, `--salt <hex32>`, `--chain`, `--token <hex32>`, `--decimals` (the first backing's source decimals), `--pq <JSON or @path>` (required), `--fee <RAND>`, `--no-wait`, `--cuda` | register a bridged token after genesis (bridge hardening B4) with its first backing, authorised by a PQ guardian quorum (`rand-bridge-gov pq-register`'s file) and paid by this wallet's fee bundle (`--fee` default: the bundle base plus the node's `registration_fee`, refused when that fee is above 10 RAND — pass `--fee` to pay a larger one deliberately; the fee is printed before proving). Checked — name rules, backing chain and decimals, the quorum at the node's `list_nonce` — before a key file is opened or anything proved; a file signed for another nonce is refused naming it. Then the fee bundle is one four-slot hidden-asset bundle of RAND — the fee from slots 2–3, slots 0–1 dummies sealed to nobody, `burn_a`/`burn_r`/`burn_asset` zero — proved locally against the whole transaction, the `--pq` quorum included, so nobody can swap the co-signatures after the proof. List on Rand first, `setToken` on the endpoint second |
| `token list-backing` | `--asset <index>`, `--chain`, `--token <hex32>`, `--decimals`, `--pq <JSON or @path>` (required), `--fee <RAND>`, `--no-wait`, `--cuda` | add a backing to a bridged token (B4), authorised by a PQ guardian quorum (`rand-bridge-gov pq-list`'s file), paid by a fee bundle from this wallet (`--fee` default: the bundle base). The backing and the quorum at the node's `list_nonce` are checked before a key file is opened or anything proved; then the fee bundle is one four-slot hidden-asset bundle of RAND — the fee from slots 2–3, slots 0–1 dummies sealed to nobody, `burn_a`/`burn_r`/`burn_asset` zero — proved locally against the whole transaction, the `--pq` quorum included, so nobody can swap the co-signatures after the proof |
| `bridge-burn <ASSET> <AMOUNT> <TO_CHAIN> <TOKEN> <TO>` | `--relayer-fee N`, `--fee <RAND>` (default `0.01`), `--no-wait`, `--cuda`, `--yes` | burn a bridged asset to another chain: check the chain has a bridge, holds `ASSET` in its registry, that the coin `TOKEN` on `TO_CHAIN` backs it and has at least `AMOUNT` locked, and that `AMOUNT` and the relayer fee are whole release units; then prove **one** bundle that spends the asset in slots 0–1 and burns exactly `AMOUNT` of it (`burn_a`, `burn_asset`) and pays the RAND fee from slots 2–3. `--relayer-fee` is a *portion* of `AMOUNT` paid to the relayer on the destination chain, not an extra charge. On a chain with a bridge fee (`rand_getBridgeState.fees`, v0.6.8, `docs/bridge.md` §25) it first prints the fee the chain keeps (in the asset) and the amount that will be released, and asks to confirm (`--yes` skips the question; a non-terminal stdin without it is refused); the locked and relayer-fee checks are then on the released amount |
| `token burn <ASSET> <AMOUNT>` | `--fee <RAND>` (default `0.001`), `--no-wait`, `--cuda` | destroy `AMOUNT` — in the token's display units, at its registry row's own `decimals`, as `send --asset` reads it — of an RPL token this wallet holds (`ASSET`: index, or `rpl1…`/hex resolved from the whole registry listing, as for `send`); its public supply drops by exactly that. One bundle, shaped like a bridge burn's. A bridged token is refused before proving: it leaves through `bridge-burn` |
| `token create` | `--name`, `--symbol`, `--decimals <0..=9>`, `--salt <hex32>` (random if not given), then either `--fixed-supply <AMOUNT> --to <rand1…>`, `--authority-key-out <FILE> [--initial <AMOUNT> --to <rand1…>]` or `--program <PROGRAM-ID>` (RPL-2: the token's mint authority is that program, and only its invokes mint or burn it; starts at zero supply, so no `--initial`; needs the chain's `program_state` section) (exactly one of the three; `--initial`/`--to` must be given together), `--fee <RAND>` (default: the bundle base plus the registry's `registration_fee`, refused when the node reports a registration fee above 10 RAND — pass `--fee` to pay it deliberately; the fee is printed before proving), `--no-wait`, `--cuda` | register a token (RPL spec §4) at the registry's next index. Fixed supply (`--fixed-supply`, mints once, forever — authority `none`) or `Key`-authorised (`--authority-key-out`: a fresh Dilithium2 key file, `rand-node keygen`'s own shape, written 0600 and refusing to overwrite — mintable again with `token mint`), with or without an initial mint. `--fixed-supply` and `--initial` are in **display units at `--decimals`**, as `token mint --amount` reads them (v0.8.3, issue #142: `--decimals 6 --initial 1000000` is a million tokens; before v0.8.3 it was one); `--fixed-supply-units <N>` / `--initial-units <N>` take base units instead, and each excludes its display twin. On success it echoes the mint both ways, `minted 1000000.000000 NTK (1000000000000 units) to <rand1…>`. Reads `next_index` and `registration_fee` off `rand_getTokens` before proving; the initial mint's note (recipient, `r`, `time`, envelope) is built first, since the asset id binds the whole initial mint. The `Key` branch's fresh authority key is written to `<FILE>.pending` right before the one call that can lose a race (`IndexMismatch`) is attempted — never before — then promoted to `FILE` once the chain accepts the registration, or discarded if the chain itself refuses it; a transport failure of unknown outcome leaves it at `.pending` rather than guessing. On `IndexMismatch` (another registration won the race) prints "another token took index N first — re-run to register at N+1"; on success prints the index and the id, hex and `rpl1…` |
| `token mint` | `--asset <INDEX\|rpl1…\|hex>`, `--to <rand1…>`, `--amount <N>` (the token's display units, at its registry row's own `decimals` — as `send --asset` and `token burn` read it), `--authority-key <FILE>`, `--fee <RAND>` (default `0.001`), `--no-wait`, `--cuda` | mint more of a `Key`-authorised token. Reads the token's row off `rand_getTokens` for its `mint_nonce`; refused up front, before any note or proof, if `--asset` is not `Key`-authorised or `--authority-key` is not that key. Signs `token_mint_message` (the note's commitment and the envelope's digest included) with the authority key |
| `token set-authority` | `--asset <INDEX\|rpl1…\|hex>`, `--authority-key <FILE>`, then either `--new-key <FILE>` or `--renounce` (exactly one), `--fee <RAND>` (default `0.001`), `--no-wait`, `--cuda` | hand a `Key`-authorised token to another key, or renounce minting for good (`--renounce`: no key can ever mint it again). Same up-front refusals as `token mint`; signs `set_authority_message` |
| `token info <INDEX\|rpl1…\|hex>` | | one token's full `rand_getTokens` row: name, symbol, decimals, authority (kind, and for `key` the public key and address), `mint_nonce`, total supply, `registered_at`, id (hex and `id_text`) and, if bridged, each backing (chain, token, decimals, locked, `mint_cap_per_day`, `minted_today`, `mint_day`). Resolved from the **whole** listing — never `rand_getToken` — the same privacy reason as `send`'s asset resolution, and held to the same checks (the row's id fields agree, its index is 1 or above; `token mint` and `token set-authority` read their row the same way) |
| `token list` | `--from <index>` (default `0`), `--limit <N>` (default `1000`) | one page of `rand_getTokens`: `enabled`, `registration_fee`, `next_index`, and `tokens` (every row `token info` prints) |
| `bridge` | | `rand_getBridgeState` verbatim: `enabled`, `guardians`, `pq_guardians`, `pause_key`, `emitters`, per-token `assets` rows (each backing's `locked`/`mint_cap_per_day`/`minted_today`), `mint_paused`, `pause_nonce`, `list_nonce`, `registration_fee`, `burn_sequence` — no `next_index` (that is the token registry's own field, `token list`/`rand_getTokens`) |
| `bridge-message <SEQUENCE>` | | one outbound burn message, verbatim, for a guardian to sign |
| `fee bundle` / `fee deploy <words>` / `fee call <tier> [--gas N] [--bytes B] [--keccak-log-height K] [--sha256-log-height S]` | `--public-words M` (`deploy`), `--gas N` / `--bytes B` (`call`), `--keccak-log-height K` / `--sha256-log-height S` (`call`) | minimum fee from the node's schedule. On a chain with a gas section `--gas` (the declared limit `rand call` prints) prices the call at the tip's prices, with no headroom — the floor itself; without it the wallet prices the ceiling of the header the flags describe, `gas_max(tier, K, S)` (`gas_max(tier, 0, 0)` with no height flags — what `rand call --gas-limit max` declares), the most such a call can cost. `--public-words` prices a public input like code words; `--bytes` is the call's proof plus input-envelope bytes, and only bytes past the free 2 MiB + 18 432 add to the fee (1 000 units per KiB) without a node gas policy; `--keccak-log-height`/`--sha256-log-height` (the proof header's declared hash-table heights, 0 = none) feed `gas_max` under a policy, over `rand_getLimits`'s `gas_price`/`byte_price` |
| `tx <HASH>` | | committed transaction with its block height and index, or "not found" |
| `tx-key <HASH>` | | one row per output of that transaction this wallet sent, received or kept as change: `output` (`bundle:0` … `bundle:3`, the one bundle's four slots, or `mint:0`), role, amount (in RAND, or `N (asset I)` for a token), the memo it carried (`-` for none — the holder of this row's own key can already open the memo, so showing it discloses nothing a `rand_checkTransaction` call with that key would not), and the per-transaction key it was sealed under. Recovered from the chain through the envelope's sender or receiver half, so it works for any past transaction; a `sent` row is one whose note names this wallet as its creator; an output this wallet's key opens as sender but whose creator is a chain-fixed word (a deposit it relayed, a token it minted, a payout it called for) is `sent_unverified`, since anyone holding the viewing key could have sealed it (audit v14, VK-751), and one created by another key has no row; hand a `sent` row's key to a payee or auditor and `rand_checkTransaction <HASH> <KEY>` discloses that one output, memo included. A dummy slot (zero value, sealed to a throwaway key) opens to nobody and has no row. Errors if the wallet opens no output of the transaction |
| `block <ID>` | | block by height (integer) or by hash (hex) |
| `head` | | `{height, hash, view}` |
| `status` | | node status object (see docs/rpc.md `rand_status`) |
| `peers` | | connected peers |
| `validators` | | the validator register: one row per entry — address, stake, unbonding queue, rewards, payout address, nonce, and whether it is in the current epoch's set |

Amounts are decimal RAND strings with up to 9 decimal places (`1`, `1.5`, `.25`, `0.000000001`).

There is no `balance <ADDRESS>`, and no way to ask about anyone else's address: a balance is a
fact about this machine's key file, not about the chain. That holds for a bridged asset too:
`asset-balance` reads this wallet's own notes, and the `bridge-*` commands read only the bridge's
*public* state (spec §10).

The note store beside the key file also holds the wallet's own copy of the commitment tree and a
Merkle witness per owned note, built by the scan from the same `rand_getCommitments` pages it
already reads. Every bundle this wallet proves takes its witnesses from that copy — a send never
calls `rand_getWitness`, so the node cannot learn which leaves it spends; the only tree question
left is `rand_getAnchor`, which names no leaf. A store written before that copy existed (any
pre-v0.5.1 build) is detected on load and rescanned from leaf 0 once to build it.

A `call`'s input transcript is sealed to three keys and no more (spec §6.1): this wallet's outgoing
viewing key, which opens every call it made; the per-call key `--print-call-key` shows, which opens
exactly one; and the `--auditor` address, if one was named. `--no-envelope` publishes nothing, and
then no key opens the call's inputs, ever — the transcript is the only record. `--cuda` cannot seal
one: every backend but the CPU draws the `H_IN` salt inside the prover and never returns it.

Amounts in a bridged asset are plain integers in that asset's own smallest unit, not decimal
RAND: only index 0 has this chain's nine decimals, and what a bridged token's unit means belongs
to its source chain.

The one number `bridge-mint` cannot be certain of is the `asset` index of a token this chain has
never seen: the ledger assigns it from the registry's `next_index` when the transaction is
*applied*, and the wallet spends about 90 seconds proving the fee bundle in between. The
transaction names the index it sealed for, and the chain refuses it if that is not the index the
registry would give the deposit — so losing that race to another first sighting looks like
`the attestation deposits under asset 2, and the transaction names 1` from `rand_sendTransaction`
(or, if the race resolves after the transaction was pooled, a submission that never commits),
never a note the recipient cannot open. Re-run the command and it seals and proves against the
registry as it now stands. The command also prints the note's `owner`, `time` and `r` (all already
public in that transaction) for every mint, so the note can be rebuilt by hand, and — unless
`--no-wait` — re-reads the committed transaction as a check on the node that answered. A token the
registry already names cannot move: an index is assigned once, forever.

`--cuda` proves on an attached NVIDIA GPU and requires a build with `--features cuda`. There is no
fallback: a missing driver is an error rather than a silent CPU run. A CUDA build given neither
`--cuda` nor `--cpu` proves on a visible GPU and says so once on stderr; a build without the
backend prints once, when a GPU is visible, that it is going unused (`docs/node-hardware.md` §6).
`perp prove --cuda` (both the submitting path and `--out`) proves the state proof's STARK at the
same shape as the CPU path — the canonical tier-18 shape on chain 22 — so it verifies under the
same pinned key; what the GPU path covers and how to build and run it is
[`docs/perps-gpu-proving.md`](perps-gpu-proving.md). With `RAND_PROVE_PROFILE=1`, `perp prove`
prints after the proof where its wall time went, by Plonky3 stage (LDE/DFT, Merkle, quotient,
`randomize polys`, FRI, opening), and the Amdahl bound a device that made the LDEs and Merkle
commits free would give.

**Public inputs.** `program deploy --public <FILE>` stores a public input with the program, on a
chain whose genesis sets `max_program_public_words` (0, none, by default). The file is one of two
forms:

- whitespace-separated u32 words, each decimal or `0x` hex;
- an ELF (`\x7fELF` magic; a `.so` name must be one), word-encoded as the sBPF guest reads its
  program: the byte length, then the bytes four per word, little-endian, the last word
  zero-padded. The committed SPL Token ELF (108 600 bytes) is 27 151 words.

The program id then binds the public input too (`program_id_with_public`), so the id `deploy`
prints differs from the one `program build` printed for the same code. A call carries no public
words of its own. `rand call` fetches the program's (`rand_getProgramPublic`), checks that code and
public input hash to the id, and proves over them. The chain checks the proof's `H_PUB` against
the digest it recorded at deploy, so a proof over any other public input is refused.
`--expect-public <FILE>` refuses before proving when the program's public input is not that
file's words.

**Call limits.** `rand call` reads the chain's limits from `rand_getLimits`:

- the most private input words a call with an input transcript may carry is
  `(max_call_envelope_bytes − 1 252) / 4`, where 1 252 bytes is the transcript's fixed overhead
  with an auditor named. That is 4 295 on a default chain, and 16 071 at 65 536 bytes. A node
  without `rand_getLimits` gets the old 4 096;
- a proof over `max_proof_bytes` (default 2 MiB) is refused before the paying bundle is proved.

The default fee is `BUNDLE_BASE + call_fee(tier, bytes)` (0.001 RAND plus the call fee, in
units), where `bytes` is the proof plus the sealed transcript — or, on a node announcing a gas
policy (`rand_getLimits.gas_metering`), the greater of that and the gas floor of the proof's
header (`docs/fees.md` §1.1), printed as `gas bound …` before the bundle is proved.

### Through Tor (`--proxy`)

The node's operator sees the IP every request comes from, and a submission's timing links the
transaction to it (`docs/shielded.md`, what the node learns). To keep the IP out of that, run Tor
and point `rand` at its SOCKS port:

```sh
brew install tor && brew services start tor        # or: apt install tor; systemctl start tor
export RAND_PROXY=socks5h://127.0.0.1:9050         # every rand command from this shell
rand --rpc https://rpc.randprotocol.org balance
rand send rand1… 1.5 --yes                         # node and paired prover both via Tor
```

Use `socks5h://`, not `socks5://`: with `h` the node's name is resolved by Tor, so this machine's
DNS resolver never sees which node you use. The RPC URL must be one the Tor exit can reach — a
public `https://` endpoint or an onion address; `http://127.0.0.1:8545` through Tor reaches the
exit's own loopback, not yours. A paired prover is reached the same way, so a prover on
`http://127.0.0.1` cannot be used with `--proxy` either. Tor hides the IP, not the timing: a
wallet that scans or sends at the same moments every day is still a pattern. If Tor is not
running the command fails (`connecting to …`) rather than going direct.

### A first shielded transfer

```bash
rand keygen                                   # wallet.key.json
rand address                                  # rand1… on stdout, its fingerprint XXXX-XXXX-XXXX-XXXX and owner fingerprint on stderr
rand faucet                                   # testnet: 100 RAND into a note only you can open
rand balance                                  # balance: 100 RAND
rand send rand1q9f… 1.5                     # ~100 s of local proving, then the commit
rand notes                                    # the spent note, and the change note
```

### Sharing an address, and a memo (spec 2026-09-26)

```bash
rand address --uri --amount 1.5 --memo "invoice #42" --qr   # a randpay: link, as a terminal QR
rand contacts add alice rand1q9f…                            # shows the fingerprint, asks add? [y/N]
rand send alice 1.5 --memo "coffee"                          # a memo, on a chain whose genesis sets envelope_bytes
rand history --memo                                           # alice's row shows the whole memo
rand tx-key <hash>                                             # hand the sent row's key to alice or an auditor
```

A payee reads the same memo two ways: their own `scan`/`notes`, and anyone with that output's
per-transaction key through `rand_checkTransaction <hash> <key>` — the memo is inside the same
sealed body as the note, so whoever can open one can open the other. On a chain whose genesis
carries no `envelope_bytes` (chains 14–17, and every earlier chain), `--memo` is refused before anything proves:
there is no room in the legacy 1 348-byte envelope for a memo field, and an old wallet's
`Note::from_bytes` would not open a memo-carrying one. Which chains those are is not the node's word alone: `rand_getLimits.envelope_bytes` is unauthenticated,
so on a chain id pinned in `LEGACY_ENVELOPE_CHAIN_IDS` (14–17) the wallet seals the legacy form whatever the
node claims (issue #64 — a lying node would otherwise tag every transaction this wallet sends).

**How a memo is shown.** Anyone can pay a dust note carrying any memo to any public address, and
a `randpay:` link can carry any memo, so every memo (and every contact name) the CLI prints —
`send`'s confirmation, `notes`, `history`, `tx-key` — goes through one rule first, and is
truncated only after it: every control character (C0 including tab and newline, DEL, C1), every
Unicode format character (bidi embeddings, overrides and isolates, LRM/RLM/ALM, zero-width
spaces and joiners, U+2060–U+2064, U+FEFF, the soft hyphen) and U+2028/U+2029 is shown as
U+FFFD, and every run of space separators (U+3000 and U+2003 included) as one space. The web,
desktop, iOS and Android wallets and randprotocol.org's `/account` apply the same rule.

### A confidential call you can open again later

```bash
rand program build --guest balance_check --arg 1000 --out bc.json
rand program deploy bc.json                   # prints the program id
rand call <id> --input 100 --input 200 --input 300 --input 400
rand open-call <txhash>                       # inputs: [100, 200, 300, 400] — verdict: faithful (exit 0)
```

### A program with a public input

```bash
rand program build --guest public_echo --out echo.json   # reads four public words
echo "1 2 3 4" > public.txt
rand program deploy echo.json --public public.txt    # program id binds the four words
rand call <id>                                       # proves over [1, 2, 3, 4]: out0 = 12, receipt has h_pub
rand call <id> --expect-public other.txt             # refused before proving if the words differ
rand program deploy sbpf.bin --public spl_token.so   # an ELF as 27 151 public words (needs max_program_public_words ≥ 27 151)
```

### A stateful program: the RPL-2 counter

On a chain whose genesis has the `program_state` section (`rand-node genesis
--program-state-cell-fee …`). The counter accepts exactly the transitions that read one cell and
write it to its first word plus one; everything else in the transition — what the bundle deposits,
what the vault pays, what the program mints — rides along unchecked, which is what makes it a
demonstration and not a program to put value behind (`docs/guests.md`).

```bash
rand program build --guest rpl2_counter --out counter.json
rand program deploy counter.json                         # prints the program id
rand token create --name "Counter Share" --symbol CTR --decimals 0 --program <id>   # index 2, say
rand program state <id> --cell 0100000000000000000000000000000000000000000000000000000000000000   # 64 zeros: absent
cat > step.json <<'JSON'
{ "reads":  [{ "key": "01000…", "value": "00000…" }],
  "writes": [{ "key": "01000…", "value": "01000…" }],
  "deposit": { "rand": "500000000", "kind": "none" },
  "pays":   [{ "asset": 0, "amount": "200000000", "to": "rand1…" }],
  "mints":  [{ "asset": 2, "amount": "1" }] }
JSON
rand program invoke <id> --transition step.json          # exit 3 if cell 01… moved since; re-read and retry
rand program vault <id>                                  # [{"asset": 0, "amount": "300000000"}]
```

### `rand perp` (RPL-3 perpetual futures)

On a chain whose genesis has the `perps` section (`rand-node genesis --perps …`); every command
is refused elsewhere. A trading key — like a validator's oracle key — is a Dilithium2 key file
in `rand-node keygen`'s `{seed, address, public_key}` shape; the account it owns is the eight
words of its address (`perps::account_id`), printed as 64 hex. Orders, cancels, withdrawal
requests and oracle prices are bundle-less: signed over `perp_sign_message` under the chain's
binding domain (read from the node, as a mint's is), fee-less, sent as is. A deposit is the one action that rides a bundle. Every command takes the global `--rpc`; the
signed ones fetch the account first and default `--nonce` to one past its `nonce_high` (1 for a
new account). Each waits for the commit unless `--no-wait`.

| command | arguments | behaviour |
|---|---|---|
| `perp keygen` | `--out <FILE>` | write a fresh Dilithium2 trading key (mode 0600, refuses to overwrite); prints the account id |
| `perp deposit` | `--trading-key <FILE>`, `--amount <A>`, `--fee <RAND>` (default: the action's floor), `--no-wait`, `--cuda` | credit the account the key owns: one bundle from this wallet (`--key`) burns `A` of the collateral (`rand_getPerps.collateral_asset`) and pays the RAND fee — through `burn_r` for RAND, as `bond`; through `burn_a`/`burn_asset` for a token, as `token burn`. `A` is decimal RAND (as `bond`) for RAND collateral, the token's display units (as `token burn`) for a token. Only the key file's `public_key` is read |
| `perp order` | `--trading-key <FILE>`, `--market <ID>`, `--side buy\|sell`, `--size <UNITS>`, `--price <UNITS>` (limit orders only), `--kind limit\|market` (default `limit`), `--tif gtc\|ioc\|post` (default `gtc`), `--reduce-only`, `--nonce <N>`, `--no-wait` | sign and send an order; size in whole lots and price in whole ticks of the market (the ledger refuses otherwise); a market order takes no `--price`. Prints the transaction hash, account and nonce |
| `perp cancel` | `--trading-key <FILE>`, `--target <NONCE>`, `--nonce <N>`, `--no-wait` | cancel the order whose nonce is `--target`; the cancel takes its own nonce |
| `perp withdraw` | `--trading-key <FILE>`, `--amount <UNITS>` (collateral units, atomic), `--nonce <N>`, `--no-wait` | request a withdrawal to this wallet's address (`--key`). The request carries the note the chain will pay — `PERP_FROM`, the collateral asset, a fresh blinding `r` and `time` = the head height (held to the bundle time window) — and an envelope sealed to this wallet, which the ledger emits beside the note when a state proof pays it (the engine pays a request in full or not at all). Prints the request id (the transaction hash as 64 hex), the amount, `time`, `r` and the note's commitment; `rand sync` finds the note once paid |
| `perp oracle` | `--node-key <FILE>`, `--price <MARKET>=<UNITS>[,…]`, `--every <SECS>`, `--no-wait` | a validator's prices, signed with its `rand-node keygen` key, sorted by market, nonce = the wall clock in ms. Without `--every`: one submission, waited for, and a refusal exits non-zero. With `--every`: for ever, one line per submission (`oracle <hash> nonce <n>`), a refusal logged on stderr and the loop carried on |
| `perp prove` | `--image <FILE>`, `--job <FILE>`, `--tier <N>`, `--fri production\|test` (default: the node's `fri_profile`), `--no-submit`, `--no-wait`, `--canonical` / `--smallest` (prove at the chain's canonical state-proof shape — tier `max_tier`, the witness padded, `docs/perps.md` "The node", CON-60 — or at the smallest tier the window fits, unpadded; the default is the canonical shape on a chain whose `rand_getPerps.engine_program_log_height` is non-zero, chain 22 on, and the smallest shape on a chain without the pin, chain 21), `--cuda` (prove on an attached NVIDIA GPU; a build with `--features cuda`, refused otherwise with `built without CUDA support; rebuild with --features cuda` before the job is read; [`docs/perps-gpu-proving.md`](perps-gpu-proving.md)) | prove a `perp-prover` job (`{from_height, to_height, state_before, state_after, blocks: [{height, words}], payouts: [{request: <64 hex>, amount}], fees}`) with the engine image and submit the `PerpStateProof`. Before any proving: the job's blocks must be the consecutive heights `from+1..=to` (at most `max_window_blocks`, at most 8 payouts, each request at most once) — or, on a chain whose `rand_getPerps.sparse_windows` is true (PERP-101), ascending heights ending at `to`, exactly the `pending_heights` inside `from+1..=to`, the span at most `max_window_heights` and at most `max_window_blocks` blocks (`docs/perps.md`, "Sparse windows"); `R_from = perp_digest(22, state_before)` must be `rand_getPerps.proved_root` and `from_height` its `proved_height`; every `D_h = perp_digest(21, words)` must be the digest `rand_getPerpInputs h` serves; and a dry run of the engine must report the window's block count (the job's number of blocks). Then it sizes the window (the smallest tier the dry run fits) and, before proving, refuses a `--tier` below that or a tier over `max_tier`; it proves at `--tier`, else that tier, refuses a proof over `max_proof_bytes`, submits and waits for the commit. Prints the dry run's cycles and the proving time on stderr, then `tier`, `proof … bytes` and `committed <hash>` (`submitted` with `--no-wait`, `not submitted (would be …)` with `--no-submit`). **Exits non-zero on any refusal** — `perp-prover` reads status 0 as proved and included |
| `perp genesis-root` | `--state <FILE.json>` | print the engine state root (`perp_digest(22, words)`, 64 hex) of a JSON array of u32 words — `perp-prover genesis-state`'s output, for the genesis `perps.genesis_root` |
| `perp prove --out <FILE>` | as `perp prove` (`--cuda` included), without `--no-submit` / `--no-wait` | prove **ahead**: the same checks and the same proof, but nothing is submitted — the complete encoded `PerpStateProof` transaction is written to `<FILE>` (one line of hex, the bytes `rand_sendTransaction` takes; refused, before proving, when the file exists). The job may start **past** `rand_getPerps.proved_height`: a window is a function of the chain's recorded blocks alone, so a backlog of windows can be proved on several machines at once. `R_from` is then a root the chain has not reached and is not compared (it is when the job does start at the proved height; a job from below it is refused); every other check stands — the recorded heights of the span, each `D_h` against `rand_getPerpInputs`, the image's hc, the shape, the tier, the proof's size. A state proof binds no time, anchor or tip (its segment is the two heights, the two roots, the payouts digest, the fees and the block digests; the transaction has no bundle and no signature), so one made ahead does not expire: it stays admissible for as long as the chain's proved root is the root it starts from. Prints `tier`, `proof … bytes`, `wrote <FILE> (<hash>)` |
| `perp verify-proof <FILE>` | `--job <FILE>` (required), `--keys-dir <DIR>` (default: beside the binary), `--fri production\|test` (default: the node's `fri_profile`) | verify a state proof `perp prove --out` wrote, on this machine, the way a node verifies it, and submit nothing: the transaction's heights, payouts, fees and new root must be the job's; the segment is rebuilt from the job (`R_from` from `state_before`, each `D_h` from the blocks); then the ledger's steps through the node's executor — the header against the engine program-height pin for the window's end (`engine_program_log_height`, or under the engine-v2 fork `engine_v2.program_log_height` for a window ending at or past `engine_v2.fork_height`; the hc likewise), the declared shape against `rand_getPerps.state_proof_keys`, every pinned `perp-vk-*.bin` in the directory against its pinned SHA-256 and installed (no key is ever built under pins, as on a node), the STARK under the installed key, and the engine's two outputs (its version, the window's block count). Prints `verified <hash> (<bytes> bytes, tier <t>)`; exits non-zero on any refusal. For a proof made on another machine or backend (`--cuda`) before it is sent |
| `perp submit-proof <FILE>` | `--no-wait` | submit a state proof `perp prove --out` wrote and wait for it to commit. Refused, with nothing sent, when the file is not a `PerpStateProof` transaction of this chain or when `rand_getPerps.proved_height` is not the proof's `from_height` (`an earlier window has not committed yet` / `this window is already proved`): the ledger takes windows in order only. Prints `committed <hash>` (`submitted` with `--no-wait`); exits non-zero on any refusal |
| `perp image-hc` | `--image <FILE>` | print an engine image's program commitment `hc` (64 hex, each u32 word as 8 little-endian hex characters, `word8_to_hex`) — the value for the genesis `perps.engine_hc`; on stderr, `engine_program_log_height N`, the value for the genesis `perps.engine_program_log_height` pin (CON-60). `perp prove` refuses an image whose hc is not the one the chain verifies the window against before proving: the genesis `engine_hc`, or under the engine-v2 fork (`rand_getPerps.engine_v2`; chain 22 from block 1 000 000, v0.8.10) the V2 image's hc for a window ending at or past `fork_height` — so a window ending below the fork is proved with the V1 image and one ending at or past it with the V2 image, with or without `--out` / `--cuda` |
| `perp state` | | `rand_getPerps` verbatim |
| `perp account [ID]` | `--trading-key <FILE>` (instead of `ID`) | `rand_getPerpAccount`: key, `nonce_high`, `used`, pending withdrawals |
| `perp inputs <HEIGHT>` | | `rand_getPerpInputs`: the block's perp input words and digest |

### `rand multisig-private`

Private multisig accounts: a T-of-N policy of Dilithium2 signer keys whose address and spends look
like any wallet's. The account has a viewing key and no spend key; a spend is a **proposal** that
T signers check and sign offline, and the signatures are hidden in a proof. Needs a chain whose
`rand_status` names `hc_auth_multisig`. **Proved once, not yet spent on chain 21**: one Production tier-18 auth proof
has completed (6 November 2026; it needs a host of at least 128 GB), but none has been submitted
on chain 21 by a wallet flow, so funds sent to such an address may not be spendable yet
(`docs/multisig.md`, "Status: proved once, not yet spent on chain 21"). The **policy file** holds the account's secret `msk` (its
viewing power over every note) and a **proposal** holds the witness: both are written mode 0600,
never over an existing file, refused when group or other can read them, and never printed. Signers
need the policy file (give it to them out of band) and a `rand-node keygen` key of their own. The
global `--rpc` applies; `--key` matters only to `--prover` (which prover is paired); the account's notes live beside the policy.

| command | flags | does |
|---|---|---|
| `multisig-private new-policy` | `--signer <pubkey hex>` (repeat, in order: the order is part of the address), `--threshold <T>`, `--out` (`policy.json`), `--public-account <ID>` (repeat) | make a policy with a fresh `msk`; prints the address and its fingerprint. Refused where the prover could never spend it (T above 3, more than 16 signers, a repeated key). Each `--public-account` is read from the node (`rand_getMultisig`) and a warning is printed for every signer that also signs it: anyone who knows both policies can link the two |
| `multisig-private address` | `--policy` | the address, the fingerprint (every signer compares it out of band), the owner fingerprint (what a signer of *another* private account paying this one sees on that output) and the policy hash |
| `multisig-private balance` | `--policy`, `--store` (`<policy>.notes.json`) | scan the chain for the account's notes; prints the balance |
| `multisig-private prepare` | `--policy`, `--to <rand1…>` with `--amount <RAND>`, or `--sweep-to <rand1…>`; `--memo`, `--fee <RAND>`, `--out` (`proposal.json`), `--store` | write the proposal every signer checks: a payment, or every RAND note of the account (at most two) moved to a new address, less the fee, which is how a policy is rotated. Prints the summary and the height before which it must be proved |
| `multisig-private check` | `--proposal`, `--policy`, `--expect-to <rand1…[:AMOUNT]>` (repeat) | every check a signer makes, offline, and the summary; compares the expiry with the head when a node answers. With `--expect-to`, as for `sign` |
| `multisig-private sign` | `--proposal`, `--policy`, `--key`, `--expect-to <rand1…[:AMOUNT]>` (repeat), `--max-fee <RAND>` (default 0.1), `--allow-high-fee` | one signer, offline: the checks, the summary on stderr, and `<index>:<hex>` on stdout. **The fee rule** (audit v12, MSC-2; the five apps' rule): a proposal whose fee is over `--max-fee`, or over the RAND it pays out (change and tokens are not counted, so a token-only or change-only proposal is bounded by the limit alone), is refused (`the fee of X RAND is more than this signer allows (Y RAND)` / `… more than the Z RAND this proposal pays out`); the chain has no fee ceiling. `--allow-high-fee` is the explicit override, with a warning; every other check still runs. **Name the payee**: ask them for their address and pass it as `--expect-to`; every output that moves value and is not the account's change must then pay one of the named addresses' owner keys, or nothing is signed (`output N pays <owner fingerprint>, not an expected recipient`); every named address must also be paid (`expected recipient <fp> is not paid`), and `ADDR:AMOUNT` (RAND, read as `--amount` reads it) pins the total paid to it (`expected recipient <fp> is paid <sum>, not <AMOUNT>`). The paying line says `matches <address fingerprint> (<amount>)`. Without `--expect-to` the summary says `WARNING: no expected recipient given: the payee was NOT checked` and the share is still produced: the coordinator holds the policy and could have paid its own key. The summary's first line names the chain id and the genesis hash the binding commits to. Each output line says the owner key is verified and the delivery key is not verifiable from the proposal: even a matching output could be sealed so the payee never finds it (nothing is stolen; confirm receipt with the payee). Warns when the key looks like a validator's (its address is in `rand_getValidators`, or the file is a datadir `node.key.json`). With no node reachable it prints a note that the key could not be checked and carries on; an offline signer waits out the read timeout (15 s) first |
| `multisig-private prove` | `--proposal`, `--policy`, `--signature <index:hex>` (repeat, at least T), `--out` (`proposal.tx`), `--cuda` | verify the shares and prove: the **auth proof is proved on this machine (tier 18). The one Production proof on record (6 November 2026, M = 3) took 69 minutes and peaked at 92.9 GiB (≈ 99.7 GB) resident for a 3.7 MB proof: use a machine with at least 128 GB**, the bundle here or on the paired prover (`--prover`). Refused at or past 16 blocks before the expiry. Prints both proofs' sizes |
| `multisig-private submit` | `--tx`, `--no-wait` | send the proved transaction and wait for the commit; prints its hash |

A 2-of-3 walk-through:

```sh
rand multisig-private new-policy --signer $PK0 --signer $PK1 --signer $PK2 --threshold 2 --out policy.json
rand multisig-private address --policy policy.json            # signers compare the fingerprint
#   pay the printed address from any wallet, then:
rand multisig-private balance --policy policy.json
rand multisig-private prepare --policy policy.json --to rand1… --amount 1.5 --out proposal.json
#   each signer asks the payee for their address (rand1…), out of band, then:
rand multisig-private sign --proposal proposal.json --policy policy.json --key signer0.key.json --expect-to rand1…   # 0:…
rand multisig-private sign --proposal proposal.json --policy policy.json --key signer2.key.json --expect-to rand1…   # 2:…
rand multisig-private prove --proposal proposal.json --policy policy.json --signature 0:… --signature 2:…
rand multisig-private submit --tx proposal.tx
```

A proposal expires `proof_window_blocks` after it is prepared (256 unless the genesis sets it): the
shares must be gathered and the transaction proved before then, or `prepare` again. Preparing
reserves nothing; a note named by two live proposals is spent by whichever commits first.

### Key file formats

Node key (both binaries' `keygen` used to share this; only `rand-node` writes it now):

```json
{
  "seed": "hex of 32 bytes",
  "address": "base58 of blake3(public key)",
  "public_key": "hex of 1312-byte Dilithium2 public key"
}
```

Wallet key, version 2 — the spend key and nothing else, because every other key (viewing key,
outgoing viewing key, ML-KEM decapsulation key, address) is a pure derivation of it:

```json
{ "version": 2, "spend_key": "hex of 8 little-endian u32 words (64 characters)" }
```

`rand keygen` writes it mode 0600, and every `rand` command refuses a wallet key file that group or
other can read, naming the fix (`chmod 600 <key>`) — a key copied or restored by hand must be put
back at 0600 before the wallet will use it (unix).

The libp2p peer id is derived as an ed25519 key from `blake3("rand-p2p-identity" || seed)`, so it
is stable across restarts. Losing a wallet key loses every note it could open; there is no
recovery phrase in this release.
