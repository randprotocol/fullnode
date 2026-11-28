#!/usr/bin/env bash
# Cut the chain-22 genesis: chain 21's shape and value, cut from a snapshot of chain 21, on a build
# that knows audit v10/v11's genesis-gated rules (v0.8.2, 299378d0, or later: the audit/v10-node
# and audit/v10-perps merges d7358e90 / 81b9a2c0), with those rules switched on — the fields that
# close randprotocol/monorepo#12 (PERP-101), #13 (PERP-6) and #15 (PST-1) at the cut
# (CHANGELOG.md v0.8.2; docs/deploy.md, "The next cut: chain 22 (audit v11 gated fields)"):
#   - `program_state.refuse_panics: true` (PST-1, docs/program-state.md:136): an Invoke whose call
#     proof publishes guest-sdk's panic sentinel (0xdeadbeef in output 7) is invalid;
#   - `perps.bound_payouts: true` (PERP-6, docs/perps.md:62): a state proof may not pay out more
#     collateral than `initial_collateral + collateral_in − collateral_out`; `initial_collateral`
#     ABSENT (0, docs/perps.md:63) — the engine starts from `perp-prover genesis-state`, a fresh
#     state holding nothing (see OPEN 4: chain 21's exchange holds nothing, so it is CARRIED
#     (EMPTY) — the same empty engine at the same genesis root, asserted equal);
#   - `perps.sparse_windows: true` + `perps.max_window_heights` (PERP-101, docs/perps.md:64,66):
#     input-less blocks record no digest, a window spans at most max_window_heights heights —
#     max_window_heights is an OPERATOR INPUT (OPEN 1; the owner chose 256 on 2026-11-19);
#   - `perps.engine_program_log_height` (CON-60, docs/perps.md:65): the pinned engine's program
#     height, DERIVED like engine_hc (`rand perp image-hc` prints it on stderr) and pinned here as
#     EXPECT_ENGINE_PROGRAM_LOG_HEIGHT 14 (the pinned image, 482215a8… under constraint set 11; also 14
#     for f286a611…, the same bytes under set 9, read 2026-10-29 with v0.8.2);
#   - `perps.max_pending_digests: 65536` (PERP-5, audit v12, docs/perps.md:67): the cap on recorded
#     digests no state proof has covered — an OWNER DECISION, taken 2026-11-05 (OPEN 8); needs
#     sparse_windows and a v0.8.5+ build (436c1af0), which the cut refuses below it;
#   - `multisig.max_accounts` (MSA-4, docs/multisig.md:60) — an OPERATOR INPUT (OPEN 2; the owner
#     chose 65 536 on 2026-11-19);
#   - the treasury (OPEN 3, decided 2026-11-19): 5 of 6, six NEW signers (none of chain 21's 2 of
#     3), a fresh salt, its balance CARRIED from chain 21's multisig register
#     (rand_getSupply.multisig_rand_held at the snapshot, 100 000 RAND on 2026-11-19);
#   - `tokens.incremental_root: true` (audit v6 TOK-1, docs/deploy.md "The next cut:
#     `tokens.incremental_root`": "Recommended: on, for the next cut"; chain 21 did not carry it and
#     no record says why — the user's standing rule takes the recommended value; striking it is one
#     constant, TOKENS_INCREMENTAL_ROOT, here and in docs/deploy.md together).
#   - `program_state.reference_block_window` (issue #168, PR #184; docs/evm-block-context.md §7):
#     how many closed blocks an `InvokeAt` may name as its reference block — EVM block context
#     (TIMESTAMP, NUMBER, CHAINID, BASEFEE) for programs. The OWNER DECIDED 2026-11-18 that chain
#     22 carries it; the VALUE is an owner value to CONFIRM (OPEN 9): REFERENCE_BLOCK_WINDOW,
#     default 256 (the proof window's lower bound and default), 256..=4096. Needs bounded block
#     time — chain 22 has `bridge` and `perps`.
#   - `beacon { commit_delay_blocks, commitments }` (the randomness beacon, PR #189;
#     docs/evm-block-context.md §11): one hash-chain commitment per genesis validator, every block
#     opening with its proposer's reveal — PREVRANDAO. The OWNER DECIDED 2026-11-18 that chain 22
#     carries it; refused by the node without the window above. BEACON_TSV ("<name> <64 hex>",
#     one line per validator, joined by name with VALIDATORS_TSV / the registrations) and
#     BEACON_COMMIT_DELAY_BLOCKS (default 256, an owner value to CONFIRM, OPEN 10; 1..=2^20).
#     EACH VALIDATOR OPERATOR runs `rand-node beacon init` on its own host and sends ONLY the
#     commitment; nobody else ever holds a seed; each keeps an offline encrypted backup of
#     `beacon.seed.json` (total seed loss halts the chain — accepted by the owner 2026-11-18 as an
#     operational risk covered by those backups). deploy/check-beacon-seed.sh, run ON EACH
#     VALIDATOR HOST before its node starts, proves the host's seed file opens its genesis
#     commitment.
#
#   [PRUNED_SCAN_OK=1] deploy/cut-chain22-genesis.sh snapshot <dir>
#                                                    # chain 21 still up, bridge daemons stopped
#   [PRUNED_SCAN_OK=1] WALLET=<chain 21's rand, v0.8.2> WALLET22=<v0.8.7's rand, set 11> \
#     deploy/cut-chain22-genesis.sh balances <dir>
#                                                    # read-only toward the chain: the RAND carry list,
#                                                    # each wallet at its SET-11 address (WALLET22) with
#                                                    # its key file and chain-21 address on the line.
#                                                    # PRUNED_SCAN_OK=1 (owner, 2026-11-19): accept a
#                                                    # pruned CHAIN21_RPC — none other exists (e, obs1:
#                                                    # prune_floor 187556; rand-archive-2 abandoned);
#                                                    # the cut then needs it too and the record's
#                                                    # `scan-floor: <floor>` (what it loses: py_snapshot)
#   CUT_RECORD=<record> CHAIN21_SNAPSHOT=<dir> NODE=<the cut build's rand-node> NODE21=<chain 21's rand-node, v0.8.6> \
#     WALLET=<chain 21's rand, v0.8.2> WALLET22=<the cut build's rand, v0.8.7: set 11> \
#     FEE_RECIPIENT_FINGERPRINT=<the owner's set-11 fingerprint> [SET11_GIVEN=<labels>] \
#     EXPECT_NODE_VERSION=<that release> PERP_PROVER=<durian's perp-prover> \
#     PERPS_MAX_WINDOW_HEIGHTS=<64..4096> MULTISIG_MAX_ACCOUNTS=<n ≥ 1> \
#     [BEACON_TSV=<name ↔ commitment>] [REFERENCE_BLOCK_WINDOW=<256..4096, 256>] \
#     [BEACON_COMMIT_DELAY_BLOCKS=<1..1048576, 256>] \
#     [PERP_IMAGE=<perp-engine.image.bin>] [TREASURY=<treasury.txt>] \
#     [PROGRAM_VAULTS_DROPPED_OK=1] [PRUNED_SCAN_OK=1] [MULTISIG_NOT_CARRIED_OK=1] [PERPS_STATE_NOT_CARRIED_OK=1] \
#     deploy/cut-chain22-genesis.sh                  # the cut (the last two only for what the
#                                                    # treasury carry / an empty exchange cannot carry)
#   NODE=<the cut build's rand-node> deploy/cut-chain22-genesis.sh check-limits <rpc url> <genesis file>
#                                                    # after launch: what the first node serves
#                                                    # (base_fees_burned "0" — BASE_FEES_BURNED_ANY=1
#                                                    # after the first bundle — and perps proved_height
#                                                    # 0, no accounts, collateral counters "0": run it
#                                                    # before the first deposit and state proof);
#                                                    # and that THIS TREE's CHAIN_CONSTRAINT_SETS has
#                                                    # chain 22's row (issue #166, below) — it exits
#                                                    # non-zero until the row the cut printed is added
#   SELFTEST=1 deploy/cut-chain22-genesis.sh         # no network, no binaries: the assembly on fixtures
#   DRY_RUN=1 NODE=… WALLET=… WALLET22=… PERP_PROVER=… RAND_MSAUTH_VK=<msauth-vk-production.bin> \
#     deploy/cut-chain22-genesis.sh                  # (the carry wallets, the faucet allowlist and,
#                                                    # without FEE_RECIPIENT_FILE, the fee recipient are
#                                                    # THROWAWAY keys WALLET22 makes; the payouts are
#                                                    # derived from PAYOUT_KEYS_DIRS as at the cut)
#                                                    # no network: the REAL cut path (rand-node genesis,
#                                                    # alloc-note, perp-prover genesis-state, init, a
#                                                    # loopback probe node) on inputs synthesised from
#                                                    # the committed chain-21 genesis — its treasury
#                                                    # holding its genesis balance, which chain 22's
#                                                    # treasury carries; without a TREASURY file it uses
#                                                    # six FIXTURE signers (deterministic, not chain
#                                                    # 21's), 5 of 6, at the snapshot's 100 000 RAND;
#                                                    # without PERPS_MAX_WINDOW_HEIGHTS /
#                                                    # MULTISIG_MAX_ACCOUNTS it uses each field's lower
#                                                    # bound (64; 1), LOUDLY, as PLACEHOLDERS
#
# OPEN — owner decision before the cut (the real cut refuses until each is given; nothing below is
# a recommendation — the docs give none):
#   1. perps.max_window_heights (PERP-101). No documented value. The range is max_window_blocks
#      (64) ..= MAX_WINDOW_HEIGHTS (4096) (docs/perps.md:66, PerpsConfig::check); the documented
#      default, 0, is refused beside sparse_windows. It is the most heights one state proof spans
#      AND the heartbeat interval (an input-less close is recorded every max_window_heights
#      heights, so funding, marks and liquidations run at least that often), and back-pressure
#      holds new orders at 4 × it past the proved height (docs/perps.md "Sparse windows"). The
#      v11 perps report leaves it to the owner ("choose max_window_heights for chain 22").
#      What each value costs (heartbeat interval, state proofs a day on an idle chain, the
#      back-pressure distance) is tabulated in docs/perps.md, "Sparse windows": at the lower
#      bound, 64, an idle chain needs as many proofs as chain 21's dense rule does.
#      Input: PERPS_MAX_WINDOW_HEIGHTS, no default. The owner chose 256 on 2026-11-19; it stays an
#      input (the real cut still refuses without it).
#   2. multisig.max_accounts (MSA-4). No documented value; the documented default is ABSENT
#      (unbounded — chain 21's rule, which would not close MSA-4). It counts the seeded treasury,
#      so it is ≥ 1; `CreateMultisig` past it is refused for good (docs/multisig.md:60).
#      Input: MULTISIG_MAX_ACCOUNTS, no default. The owner chose 65 536 on 2026-11-19; it stays an
#      input (the real cut still refuses without it).
#   3. The treasury — DECIDED 2026-11-19. Chain 21's is a 2-of-3 account (d5fd1883…1958, seeded
#      with 100 000 RAND at chain 21's cut); the owner's rule is that a multisig is always 5 of 6.
#      The register is genesis state and the vault is not a note, so `balances` never sees it;
#      this script re-creates it. ONE treasury from TREASURY (default
#      ~/.rand-chain22/treasury.txt): exactly 6 signers, `threshold 5`, all six distinct and NONE
#      of them one of chain 21's treasury signers (its genesis three, nor the live ones the
#      snapshot read) — a fresh key set — a fresh salt (so a new id), and a `balance` that must
#      EQUAL chain 21's rand_getSupply.multisig_rand_held at the snapshot: the RAND is CARRIED
#      from chain 21's multisig register, not new issuance (100 000 RAND = 100000000000000 units
#      on 2026-11-19). What is still not carried is the account itself: its id, signers and nonce
#      are replaced. MULTISIG_NOT_CARRIED_OK=1 is needed only for what the treasury carry cannot
#      carry — a token in chain 21's treasury vault (only RAND is seeded at genesis), or RAND in
#      register accounts other than the treasury (those accounts are not re-created; their RAND is
#      inside multisig_rand_held, so it lands in chain 22's treasury) — and then the cut record's
#      `drops:` must name it; set with nothing to drop, it is refused.
#   4. Chain 21's perps exchange — DECIDED 2026-11-19: CARRIED (EMPTY). It holds 0 collateral and
#      0 RAND, and chain 22's engine starts from `perp-prover genesis-state` over the same market
#      list on the same engine image: the same 26 genesis words as chain 21's, hashed under constraint
#      set 11's Grain Poseidon2 — the RECORDED set-11 root a45d8fda…98b4 (PERP_GENESIS_ROOT_DECIDED,
#      not chain 21's set-9 da0e3a53…), asserted equal.
#      When the snapshot shows the exchange empty (rand_getPerps accounts, listed accounts,
#      pending_withdrawals, collateral counters; rand_getSupply perps_collateral_held and
#      perps_rand_held — the ledger counters count only since each node's v0.8.2 roll, so
#      `accounts` is the reliable one) the cut needs no override. A non-empty exchange is still
#      refused unless PERPS_STATE_NOT_CARRIED_OK=1 (the cut record's `drops:` must then name
#      perps); set on an empty exchange, it is refused. `initial_collateral` stays absent (0): it
#      is only for a seeded engine, and no seeding is designed.
#   5. zUSD inside the exchange (and in any multisig vault). A token's total supply does not move
#      on a perp deposit (docs/perps.md "The supply audit"), so chain 21's zUSD supply still equals
#      Σ locked, and the carry rule still demands Σ ZUSD_CARRY == Σ locked == custody: zUSD held by
#      the exchange is in no wallet, and the operator must say, line by line in ZUSD_CARRY, whose
#      note re-issues it (the depositors at their engine balances, or another holder). `balances`
#      prints the operator wallets' zUSD beside Σ ZUSD_CARRY; the cut refuses any other total.
#   6. NOT carried, documented default off, no recommendation: `incremental_nullifier_root` (the
#      hot path's nullifier MMR; docs/compute-optimization.md §3.1 says such changes "ride the next
#      genesis-gated cut" but no page recommends it for one), `staking.slashing` (recommended only
#      once stake is held by more than one operator, docs/deploy.md D8 — still one), and the
#      aggregation-only fields (`aggregation`, `fees.subsidy_net_of_fees`, `proposer_share_bps`,
#      `prove_base`, `usd_subsidy`: deferred until aggregation is admitted). Each is refused here as
#      chain 21 refused it.
#   7. EXPECT_NODE_VERSION has no default: v0.8.5 is the first release with every field above
#      (max_pending_digests, 436c1af0; the rest since v0.8.2), and the cut refuses a rand-node
#      (and an EXPECT_NODE_VERSION) below it — NODE_VERSION_OK=1 does not lift that floor. Set it
#      to the release the cut runs.
#   8. perps.max_pending_digests (PERP-5, audit v12) — DECIDED 2026-11-05 (monorepo#33): 65536,
#      about 18 h of input-bearing blocks with no prover; ~2.6 MB of log. Set as a fixed value
#      (PERPS_MAX_PENDING_DIGESTS, not an input). With sparse_windows on, chain 22's log grows only
#      with input blocks and heartbeats; the cap bounds the input part when no prover runs (inputs
#      are refused `DigestLogFull` until a proof drains it). Range max_window_blocks..=1048576.
#   9. program_state.reference_block_window (issue #168) — CARRIED (owner, 2026-11-18); the value
#      is the owner's to CONFIRM: REFERENCE_BLOCK_WINDOW, default 256 (the proof window's default
#      and the lower bound), 256..=4096. It is how stale a reference block may be, and therefore
#      how many re-rolls a caller of a naive PREVRANDAO contract gets (docs/evm-block-context.md
#      §11.4): larger is friendlier to slow provers, worse for naive randomness.
#  10. beacon.commit_delay_blocks (PR #189) — CARRIED (owner, 2026-11-18); the value is the owner's
#      to CONFIRM: BEACON_COMMIT_DELAY_BLOCKS, default 256 (the node's default), 1..=1048576. How
#      long a `BeaconCommit` waits before it can be opened: what keeps two colluding leaders from
#      registering a seed chosen against the current value. The commitments themselves are the
#      validator operators' (BEACON_TSV), never chosen here.
#
#   9. Validator memory for the state-proof key build (CON-601, monorepo#23; CON-60, #6) —
#      DECIDED 2026-11-19: perps stays at max_tier 18 with 24 inputs, as on chain 21, and
#      validators LOAD a pinned, precomputed tier-18 state-proof key (its hash in chain 22's
#      genesis, shipped and loaded as the msauth key is) instead of building it (~3.6 GB
#      resident, more than a 2 GB or 4 GB validator holds; the per-node --max-state-proof-tier
#      cannot apply to a block). The key, its genesis field and the node's loader are a separate
#      PR, not written yet (TODO below, where the cut asserts perps). Tier 16 was rejected: a
#      close that liquidates more than about 3 accounts is over tier 16's 65 535 cycles (7
#      liquidations 76 493, 14 liquidations 153 845 with no inputs; durian.market
#      artifacts/perp-engine.tier), and no genesis field bounds liquidations, so a mass
#      liquidation would leave the exchange unprovable (no forced exit). The cut record's
#      reason:, carries: or clients: line names the pinned key (it must match CON-601 | pinned
#      state-proof key | validator memory | key build); the cut refuses a record that is silent.
#
# Known gap (not a decision): no RPC serves `program_state.refuse_panics` (rand_getLimits'
# program_state object is cell_fee/max_reads/max_writes/max_payouts). `check-limits` therefore
# reads it back through the genesis hash alone — the node must serve the hash `init` derives from
# the file, and the field probe proved that hash moves without the field. Serving it is a node
# follow-up.
#
# DERIVED from deploy/cut-chain21-genesis.sh (chain 21 — v0.8.0, live since 2026-10-12 10:31 UTC,
# genesis ca76c276…ca9a, running v0.8.2 since 2026-10-28): the same snapshot / balances / carry-over
# rule / splice, with chain 21 as the source. Read it first. What this script does that chain 21's
# did not:
#
#   * THE NEW FIELDS above, each written by the build (a flag) or the cut (a section file),
#     asserted on the finished file, proved part of the genesis hash by this rand-node (the cut
#     re-derives the hash without each and refuses if it does not move: 8 variants —
#     program_state.refuse_panics, perps.bound_payouts, perps.sparse_windows (with
#     max_window_heights and max_pending_digests, each refused without it), perps.max_window_heights
#     at another value, perps.engine_program_log_height, perps.max_pending_digests,
#     multisig.max_accounts, tokens.incremental_root), and read back from the first node after
#     launch (`check-limits`: rand_getPerps' bound_payouts, initial_collateral, sparse_windows,
#     max_window_heights, engine_program_log_height, max_pending_digests and the collateral counters; rand_getLimits.multisig.max_accounts; rand_getTokens.incremental_root;
#     refuse_panics through the hash, above).
#       - refuse_panics: `rand-node genesis --program-state-refuse-panics` (v0.8.2, d3a1eb46).
#       - max_accounts: a field of the `--multisig` file this script writes.
#       - the perps fields: in the perps section file this script splices (as chain 21's).
#       - incremental_root: `rand-node genesis --tokens-incremental-root` (v0.6.9 on).
#       - Every one of them but max_pending_digests ships in v0.8.2, and a build before it refuses
#         each section that carries one (`deny_unknown_fields` on PerpsConfig, MultisigConfig,
#         ProgramStateConfig), so ONE gate decides them: `rand-node genesis --help` lists
#         --program-state-refuse-panics and `rand perp image-hc` prints `engine_program_log_height`.
#         The real cut REFUSES a build without them; DRY_RUN skips all of them, LOUDLY
#         (AUDIT_V10_SKIPPED), as chain 21's did its sections. max_pending_digests ships in v0.8.5
#         (436c1af0) with no flag to probe: past that gate, `rand-node --version` must be 0.8.5 or
#         later (DRY_RUN too — init would refuse the section otherwise).
#   * CHAIN 21'S STATE THAT CHAIN 21'S SCRIPT NEVER HAD TO CARRY, read by `snapshot` (OPEN 3–5):
#     the multisig register's RAND is CARRIED into chain 22's treasury (its balance asserted equal
#     to multisig_rand_held; MULTISIG_NOT_CARRIED_OK only for a vault token or another account);
#     the perps exchange is CARRIED (EMPTY) when it holds nothing (PERPS_STATE_NOT_CARRIED_OK only
#     when it does not); RPL-2 program vaults' RAND (rand_getSupply.program_rand_held — chain 21's
#     record dropped "the programs' state", but its script never counted it) is DROPPED on
#     PROGRAM_VAULTS_DROPPED_OK (durian's AMM is redeployed on chain 22; its pool's 200 RAND goes).
#     (The script pins nothing of the AMM: it is redeployed after the cut, from the same image, whose
#     program id db2148e6…2bda is the blake3 of the code and does not move; its set-11 hc is be19a49a…,
#     durian.market artifacts/durian-amm.image.bin.hc.)
#     Each override, when set, must be named on the cut record's `drops:` line.
#   * EVERYTHING ELSE IS CHAIN 21'S, ASSERTED EQUAL: what chain 21's script switched on — `fees`
#     {burn_base, burn_floor}; `perps` (BTC-PERP on zUSD, tier 18, 24 inputs, 64 blocks, min deposit
#     1 zUSD; the engine is chain 21's image under constraint set 11, engine_hc 482215a8… (chain 21's
#     f286a611… is the same bytes under set 9) — and its genesis_root, re-derived by perp-prover, must
#     equal the recorded set-11 root a45d8fda…98b4); `multisig` create_fee 1 RAND and one treasury (now 5 of 6, new
#     signers, the balance carried — OPEN 3);
#     hc_auth_multisig (the file's last field; constraint set 11's 41db73c5…, not chain 21's 9705f8e2…) with 6 MiB proofs and 19 MiB blocks (still
#     pending the measured production msauth proof, MSA-1/2); and chain 20's shape before it
#     (testnet, binding_domain 1, proof_window_blocks 1024, the gas section with ceilings and the
#     paying byte load, bridge.rotation, bridge.fees 10/10 bps to the fingerprinted recipient,
#     staking's 2500-bps budget and admission by vote, program_state cell_fee 10000000) — each still
#     asserted at its value, and the finished file compared field by field with
#     deploy/genesis-chain21.json (the new fields excused, each asserted on its own).
#   * THE BRIDGE IS CHAIN 21'S, NOT RE-DEPLOYED: EMITTER_2..5 default to chain 21's genesis
#     `bridge.emitters` (the 2026-09-30 endpoints chain 20 also trusted), checked against
#     deploy/genesis-chain21.json, refused otherwise unless EMITTERS_CHANGED=1; the 2026-09-19
#     endpoints are refused outright. Floors as chain 21's: `auto` = each endpoint's next sequence
#     at the snapshot, never below chain 21's own (2:3 3:5 4:3 5:7); burn sequence chain 21's live.
#   * THE FLOORS ARE DERIVED AND ASSERTED, NEVER A TYPED NUMBER ON ITS OWN (monorepo #97; FLOOR_PY).
#     `snapshot` walks chain 21's blocks and records, per source chain, the highest lock it minted
#     (`bridge_minted`). The cut refuses, with no override: a floor at or below that lock; a floor
#     below chain 21's own; a source chain chain 21 holds locked value from, or minted from, with no
#     floor; and a floor below the endpoint's next sequence (ALLOW_UNMINTED_LOCKS=1) unless the scan
#     is complete (from height 1, on a node that renders a bridge_attest's sequence). Without a
#     scan every floor must be its endpoint's next sequence. An explicit MIN_INBOUND_<c> is held
#     to the same rules: it can restate the derived value, never lower it.
#   * OPS-7 as chain 21's: `refuse_reused_chain_id`, `require_cut_record`, and the record must name
#     the treasury and each issue the cut closes (PST-1, PERP-6, PERP-101 on `reason:` or
#     `carries:`). No deploy/cutover-fleet-chain22.sh exists yet: derive it from chain 21's.
#   * NODE must report rand-node $EXPECT_NODE_VERSION (no default, OPEN 7), v0.8.5 or later. `balances` runs with
#     chain 21's own build, v0.8.2 (WALLET).
#   * EVERY SHIELDED ADDRESS IS RE-DERIVED UNDER CONSTRAINT SET 11 (the cut-blocking bug of
#     2026-11-20; bridge#15 found the same on its side). Set 11 changes the Poseidon2 constants, so
#     `pk = H_PK(nk)` — and with it the rand1… address — moves for the SAME spend key (a throwaway
#     key: PNKR-0783-FNHS-K5AY under v0.8.0, KWTC-Y3MQ-XX7S-JVXP under set 11). A genesis note,
#     payout or allowlist entry at a set-9 address can never be spent or used by a set-11 wallet:
#     silent loss of funds. So TWO wallet binaries, never one:
#       - WALLET   — chain 21's rand (set 9), only to READ chain 21 (`balances`' scan) and to prove a
#                    key file is the chain-21 wallet a line claims (its set-9 address);
#       - WALLET22 — the cut build's rand (v0.8.7, from the signed release; NO default), to DERIVE
#                    every address chain 22's genesis holds, and for every set-11 step (`perp
#                    image-hc`, `perp genesis-root`, fingerprints).
#     Both are identified by a PROBE: a fixed, public, never-funded spend key (PROBE_SPEND_KEY, 0x01
#     × 32) whose address fingerprint is PROBE_FP_SET9 under set 9 and PROBE_FP_SET11 under set 11
#     (read 2026-11-20 with v0.8.0 and the #194 tree's rand). `check_wallet_sets` refuses a WALLET22
#     that is not set 11 (a set-9 one by name), a WALLET that is set 11, and two binaries that
#     derive one address. The design, per input:
#       - ALLOC_ADDRESSES (`balances` writes it): `<label> <set-11 rand1…> <RAND> key=<key file>
#         c21=<chain-21 rand1…>`. The cut RE-DERIVES each line from its key file (WALLET22 must
#         give the address column, WALLET the c21= column) and matches c21= + amount one-for-one
#         against the scan (balances.json). A line with no key= — a hand-typed or chain-21 address —
#         is refused: every RAND alloc comes from a HELD key file.
#       - ZUSD_CARRY: the same `key=` lines, or, for a holder whose key is not here (Anish; the
#         owner's own wallet), `<label> <set-11 rand1…> <zUSD> given=<set-11 fingerprint>`: the
#         holder ran `rand address` with the v0.8.7 wallet and sent both; WALLET22 must print that
#         fingerprint for the address, the label must be in SET11_GIVEN, and the cut record's
#         `set11-given:` line must name it.
#       - FAUCET_RECIPIENTS (default ~/.rand-chain22/faucet-recipients.txt, REQUIRED — chain 21's
#         genesis allowlist is set 9 and no longer the default): `<label> <set-11 rand1…> key=<key
#         file>` or `… given=<fingerprint> [c21=<the chain-21 entry it replaces>]`, the same rules.
#         The list is "unchanged" when its chain-21 counterparts (WALLET's derivation, or c21=) are
#         chain 21's allowlist in order; anything else needs FAUCET_RECIPIENTS_CHANGED=1.
#       - The validators' PAYOUTS (chain 21's register and genesis carry set-9 rand1… payouts):
#         each validator's payout key file, `<dir>/<name>.key.json` under PAYOUT_KEYS_DIRS, is the
#         one whose WALLET (set-9) address IS its chain-21 payout; its WALLET22 address is the
#         chain-22 payout. A validator with no such key file is refused.
#       - The bridge FEE RECIPIENT is the owner's own wallet, known here only as an address: a
#         chain-22 FEE_RECIPIENT_FILE (default ~/.rand-chain22/fee-recipient-address.txt) and
#         FEE_RECIPIENT_FINGERPRINT, NO default, checked with WALLET22. Chain 21's recipient (its
#         address, or fingerprint 89DS-4Q4X-HXSX-MBYW) is refused by name.
#       - The validator, faucet-minter, beacon and staking addresses are NOT shielded addresses:
#         `Address::from_public_key` is blake3("rand-address" ‖ ML-DSA public key)
#         (randprotocol-core crypto.rs), no Poseidon2, so set 11 does not move them; the treasury
#         signers and guardians are public keys. The fingerprint itself is blake3 too (it does not
#         depend on the set; the ADDRESS it is taken of does).
#     And a BACKSTOP on the finished file (py_splice): no rand1… string and no note `opening.pk` in
#     chain 22's genesis may be one chain 21 knew (its genesis's addresses and alloc pks, every
#     key file's set-9 address, every c21= column). The cut record gets `address-derivation: set 11
#     via WALLET22 sha256 <hex> (probe <fp>), chain 21 via WALLET sha256 <hex>`.
#   * THE CONSTRAINT-SET ROW (issue #166, ZKVM-201). A genesis records no constraint set; the node
#     binds one to a chain by genesis hash in `constraint_set::CHAIN_CONSTRAINT_SETS`
#     (crates/randprotocol-node/src/constraint_set.rs), and every cut adds its row. The hash does not
#     exist before the cut, so the row cannot be in the build that cuts (that build runs chain 22 by
#     the `constraint-set` marker its `init` writes into each datadir). So:
#       - the cut PRINTS the row — `(22, "<genesis hash>", <N>),`, N this tree's
#         BUILD_CONSTRAINT_SET, from deploy/check-constraint-set.sh --print-row — and APPENDS it to
#         the cut record as `constraint-set-row:` under an OPEN comment. Where NODE's `init` wrote
#         a marker (a build with the guard), the marker must say N too, or the cut refuses: the
#         binary was not built from this checkout and the row would name the wrong set;
#       - `check-limits` — the one mode run on the FINISHED genesis after the cut, and the last
#         step before chain 22 takes traffic — runs deploy/check-constraint-set.sh --chain 22
#         --genesis-hash <the hash NODE re-derives> and exits non-zero until this tree holds
#         exactly that row at this tree's set. It is there and not in the cut because a check at
#         the cut could only ever refuse (no tree can hold a hash that does not exist yet), and
#         not in `push` because deploy/cutover-fleet-chain22.sh does not exist yet: when it is
#         derived, its `verify` should make the same call. What it cannot check: that a given
#         release BINARY carries the row (no command prints the table); it checks the tree the
#         next release is built from, and the node's own tests fail a tree whose committed
#         deploy/genesis-chain22.json has no row.
#   * BLOCK CONTEXT AND THE BEACON (issue #168 / PR #184, PR #189; OPEN 9, 10). Both are SPLICED
#     by this script, like perps: `rand-node genesis --program-state-reference-block-window` (and
#     `--beacon-commitment`, which needs it) is refused on the base file, which has no `bridge` or
#     `perps` yet — the window needs bounded block time (Genesis::validate). The build must still
#     know them: the real cut refuses a NODE whose `genesis --help` lacks either flag (DRY_RUN skips
#     both, LOUDLY: BLOCK_CONTEXT_SKIPPED). The beacon's addresses are each validator's address AS
#     ITS PUBLIC KEY DERIVES IT (`rand-node admit sign --candidate <public key>` under a throwaway
#     key prints it; nothing is submitted), and the cut refuses a VALIDATORS_TSV / registration
#     address that differs. Refused: a BEACON_TSV line that is not "<name> <64 lowercase hex>", a
#     name twice, a name that is no chain-22 validator, a validator with no line, one commitment for
#     two validators. Asserted on the finished file (program_state's field order, the beacon section
#     last, every commitment in validator order), field-probed (the hash moves without the window
#     and the beacon, with the window at another value, without the beacon alone, with the delay
#     changed, and with EACH ONE commitment changed), read back by `check-limits`
#     (rand_getLimits.program_state.{reference_block_window, beacon_commit_delay_blocks},
#     rand_getBlockContext, rand_getBeacon: every validator, its commitment, nonce 0, nothing
#     pending), and written to the cut record (`reference-block-window:`,
#     `beacon-commit-delay-blocks:`, one `beacon-commitment: <name> <address> <hex>` per validator,
#     and the operator procedure). The per-host seed check is deploy/check-beacon-seed.sh, which the
#     chain-22 cutover's `start` must run on every validator host before its node starts (the only
#     place that sees a host's seed file; `check-limits` reads one RPC from the operator's machine).
#
# The inputs outside the repository (chain 21's, re-pointed at ~/.rand-chain22 where the cut writes):
#   PERP_IMAGE / EXPECT_ENGINE_HC / PERP_PROVER   chain 21's image (sha256 77dfc228…), whose set-11 hc is
#                     482215a8… (durian.market feat/cs11-chain22, PR #2); durian's perp-prover,
#                     built from the commit that pinned the image or later: state layout version 2.
#   TREASURY          default ~/.rand-chain22/treasury.txt, chain 21's format: `signer <name> <2624
#                     hex>` × 6 in order (none of them chain 21's), `threshold 5`, `balance <RAND>`
#                     equal to chain 21's multisig_rand_held (OPEN 3). Public keys only.
#   FEE_RECIPIENT_FILE  default ~/.rand-chain22/fee-recipient-address.txt — the owner's wallet AT
#                     ITS SET-11 ADDRESS (one rand1… line), with FEE_RECIPIENT_FINGERPRINT (no
#                     default): the owner runs `rand address --key <their key>` with the v0.8.7
#                     wallet and sends both. Chain 20's and 21's file (~/.rand-chain20/…, fingerprint
#                     89DS-4Q4X-HXSX-MBYW) is the set-9 address and is refused.
#   FAUCET_RECIPIENTS default ~/.rand-chain22/faucet-recipients.txt (required; format above).
#   PAYOUT_KEYS_DIRS  default ~/.rand-chain14/payout ~/.rand-chain15/payout ~/.rand-chain21/payout:
#                     <name>.key.json per validator (read only to derive addresses).
#   SET11_GIVEN       the labels of the ZUSD_CARRY / FAUCET_RECIPIENTS lines whose set-11 address
#                     is given (given=<fingerprint>), not derived; the record's set11-given: names each.
#   BEACON_TSV        default ~/.rand-chain22/beacon-commitments.tsv: "<validator name> <64 hex>",
#                     one line per chain-22 validator (the 25 names of GENESIS_NAMES and BONDED), each
#                     commitment what that validator's own `rand-node beacon init --chain-id 22`
#                     printed on its own host. Public: commitments only, never a seed.
#
# Operations (not checked here; the cut record's `clients:` and the launch checklist): as chain
# 21's (NTP, msauth-vk-production.bin beside every rand-node, a perp-view service and a prover
# host) plus: durian.market's perp-prover must build SPARSE jobs on chain 22 (durian 28cebfb walks
# pending_heights within max_window_heights) and `rand perp prove` proves at the canonical shape by
# default once the engine pin is set (tier = max_tier 18: the prover host must fit a tier-18 proof);
# a validator with less than 8 GB should not run a max_tier-18 perps chain (docs/perps.md, CON-60).
#
# Traps carried from the chain-17 to 21 cuts (AGENTS.md):
#   - `balances` scans CURATED directories of wallet key files, `$WALLETS_DIRS` =
#     ~/.rand-chain17/alloc-wallets (symlinks: shielded-1..5 and the relayer →
#     ~/.rand-chain14/wallets/relayer.key.json; that link went missing once and the scan then listed
#     its alloc as "uncovered"), ~/.rand-chain18/wallets, ~/.rand-chain19/wallets,
#     ~/.rand-chain20/wallets and ~/.rand-chain21/wallets. Never a checkout's `wallets/`. CHECK
#     BEFORE THE SCAN that every wallet holding RAND on chain 21 has its key file (or a symlink) in
#     one of them; the scan also lists chain 21's genesis allocs that no scanned wallet covers, and
#     the cut refuses while that list is non-empty.
#   - `balances` refuses to overwrite <dir>/balances.json and $ALLOC_ADDRESSES: move a first scan
#     aside to re-scan.
#   - The public RPC (Cloudflare) answers Python's urllib with 403: point CHAIN21_RPC at an SSH
#     tunnel to an archive's RPC (`prune_floor` 0), e.g.
#     `ssh -N -L 8545:127.0.0.1:8545 root@203.0.113.29` → CHAIN21_RPC=http://127.0.0.1:8545.
#     The tunnel died twice in the hour of the chain-18 cut (once silently); this script refuses
#     to start `snapshot` or `balances` on a dead one — re-open it and re-run.
#   - Take the snapshot with the SAME EMITTER_* the cut uses (the defaults): custody and sequences
#     are read at those addresses, and the cut refuses a snapshot read anywhere else.
#   - `rand-node genesis` writes no bridge section: the hash that matters is the one `rand-node
#     init` prints on the FINISHED file (this script's last lines), never the base file's.
#
# The carry-over rule (chain 21's, unchanged): zUSD per-backing `locked` = chain 21's at the
# snapshot with one fresh genesis note per $ZUSD_CARRY line (Σ notes == Σ locked == source custody);
# RAND = one genesis note per operator wallet the `balances` scan found holding RAND, at its
# chain-21 balance (Σ alloc == Σ scanned); a validator's unwithdrawn rewards are refused unless
# REWARDS_DROPPED_OK=1 (never carried); pending notes refused unless PENDING_OK=1; uncovered
# chain-21 genesis allocs refused unless UNCOVERED_ALLOCS_OK=1; tokens other than zUSD refused
# unless ALLOW_DROPPED_TOKENS=1. SHIELDED NOTES OF WALLETS THE OPERATOR DOES NOT HOLD ARE NOT
# CARRIED — the cut record's `drops:` line must say so. The treasury's RAND is carried from chain
# 21's multisig register beside the note carry, never inside it: the vault is not a note, no
# wallet scan sees it, so it is counted once (OPEN 3).
#
# Run from the repo root. Re-running produces a DIFFERENT genesis hash (fresh note randomness, a
# fresh treasury salt and a fresh timestamp). Cut once, distribute the file byte-identically,
# launch within minutes.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck disable=SC1091  # sourced from the repo root (the cd above); run shellcheck -x to follow
. deploy/lib/key-guard.sh
# shellcheck disable=SC1091
. deploy/lib/cut-policy.sh

NODE=${NODE:-target/release/rand-node}
# Chain 21's rand-node (v0.8.6, constraint set 9), used for ONE step: re-deriving chain 21's genesis hash
# from CHAIN21_GENESIS. A set-11 NODE refuses to init any chain-14…21 file ("proofs were made under
# constraint set 9 … refusing to init"), so the probe needs the release that runs chain 21. Defaults to
# NODE (the self-test's fake node accepts both).
NODE21=${NODE21:-$NODE}
WALLET=${WALLET:-target/release/rand}     # chain 21's rand (set 9): READS chain 21 only — this tree's own build is set 11 and is refused
WALLET22=${WALLET22:-}                    # the cut build's rand (v0.8.7, set 11, from the signed release): DERIVES every chain-22 address; no default
# The wallet probe (header, "EVERY SHIELDED ADDRESS"): a fixed, public spend key — NEVER FUND IT —
# and its address fingerprint under each constraint set (read 2026-11-20: rand v0.8.0 for set 9,
# the #194 tree's rand for set 11). Not overridable: another set edits these together.
PROBE_SPEND_KEY=0101010101010101010101010101010101010101010101010101010101010101
PROBE_FP_SET9=XCGM-G4XD-CQQA-753X
PROBE_FP_SET11=S3VP-7C0T-GGSA-BJJY
CHAIN_ID=${CHAIN_ID:-22}
OUT=${OUT:-deploy/genesis-chain22.json}
CUT_RECORD=${CUT_RECORD:-$HOME/.rand-chain22/cut-record.txt}   # deploy/cut-record.template, filled in and published before the cut
EXPECT_NODE_VERSION=${EXPECT_NODE_VERSION:-}                  # no default (OPEN 7): v0.8.2 is the first release with the audit-v10 fields; v0.8.3 is untagged
CHAIN21_GENESIS=${CHAIN21_GENESIS:-deploy/genesis-chain21.json}
CHAIN21_HASH=${CHAIN21_HASH:-ca76c2766ed6090ac6ba5dad86b724dd5d2b80c0edfaed287cd8b129e663ca9a}
CHAIN21_GENESIS_SHA256=${CHAIN21_GENESIS_SHA256:-88d42b38b76338e6d47d9486e8afd25eb651ec9f69f474aa80bc0aceee028ca1}
# chain 21's treasury, deploy/cut-records/chain21.record `treasury-id:` (re-derived from the committed
# genesis by NODE at the cut, and read live by `snapshot`)
CHAIN21_TREASURY_ID=${CHAIN21_TREASURY_ID:-d5fd188308af5322b234b199ae6193fa686ae1453e6af39720638b1f441b1958}
CHAIN21_RPC=${CHAIN21_RPC:-http://127.0.0.1:8545}          # snapshot/balances: an SSH tunnel to an archive's RPC (Cloudflare 403s urllib)
CHAIN21_SNAPSHOT=${CHAIN21_SNAPSHOT:-}                       # the cut: the snapshot directory

# ── public inputs, all outside the repository ─────────────────────────────────────────────────
VALIDATORS_TSV=${VALIDATORS_TSV:-$HOME/.rand-chain14/public/validators.tsv}   # name addr pk peer payout (18)
REGISTRATIONS=${REGISTRATIONS:-$HOME/.rand-chain15/registrations}              # <name>.txt, one per bonded validator (8)
# Chain 21's bonded validators in its register order (its genesis). Chain 22 DROPS archive2 (the
# owner, 2026-11-19: offline since about 9 Nov): it is not a chain-22 validator, its registration
# file and key are never read, and its chain-21 stake (and any unwithdrawn rewards) is NOT
# recreated on chain 22 — the cut record's drops: line must name it. Chain 22 starts with 25
# validators (18 genesis + 7 bonded), quorum 17. Not overridable: another set edits this script
# and docs/deploy.md together.
CHAIN21_BONDED="obs1 archive2 g1 g2 g3 g4 g5 g6"
DROPPED_VALIDATORS=archive2
BONDED=${BONDED:-obs1 g1 g2 g3 g4 g5 g6}
GENESIS_NAMES=${GENESIS_NAMES:-a b c d e f lon1 sfo3 tor1 blr1 syd1 atl1 ams3 nyc1 nyc2 sfo2 mkc1 mem1}
_want_bonded=$(for n in $CHAIN21_BONDED; do case " $DROPPED_VALIDATORS " in *" $n "*) ;; *) printf '%s ' "$n";; esac; done)
_want_bonded=${_want_bonded% }
# word-split on purpose: compares the two name lists, spacing aside
# shellcheck disable=SC2086
_have_bonded=$(printf '%s ' $BONDED); _have_bonded=${_have_bonded% }
[ "$_have_bonded" = "$_want_bonded" ] || {
  echo "cut-chain22: BONDED='$BONDED' is not chain 21's bonded validators without $DROPPED_VALIDATORS ('$_want_bonded', in chain 21's order) — archive2 is dropped (owner, 2026-11-19), every other one kept" >&2; exit 1; }
VALIDATOR_COUNT=$(( $(wc -w <<<"$GENESIS_NAMES") + $(wc -w <<<"$BONDED") ))
VALIDATOR_QUORUM=$(( 2 * VALIDATOR_COUNT / 3 + 1 ))
FAUCET_MINTERS=${FAUCET_MINTERS:-$GENESIS_NAMES}   # chain 21's list; another one needs FAUCET_MINTERS_CHANGED=1
FAUCET_RECIPIENTS=${FAUCET_RECIPIENTS:-$HOME/.rand-chain22/faucet-recipients.txt}   # required: "<label> <set-11 rand1…> key=<file>|given=<fp> [c21=<rand1…>]" (chain 21's allowlist is set 9)
STAKE_RAND=${STAKE_RAND:-1000}
ALLOC_ADDRESSES=${ALLOC_ADDRESSES:-$HOME/.rand-chain22/alloc-rand.txt}   # "<label> <set-11 rand1…> <RAND> key=<file> c21=<rand1…>" per line (`balances` writes it)
ZUSD_CARRY=${ZUSD_CARRY:-$HOME/.rand-chain22/zusd-carry.txt}             # "<label> <set-11 rand1…> <zUSD> key=<file>|given=<fp>" per line
PAYOUT_KEYS_DIRS=${PAYOUT_KEYS_DIRS:-$HOME/.rand-chain14/payout $HOME/.rand-chain15/payout $HOME/.rand-chain21/payout}   # <name>.key.json: each validator's payout key (address derivation only)
SET11_GIVEN=${SET11_GIVEN:-}                       # labels whose set-11 address is given=<fingerprint>, not derived; named on the record's set11-given: line
WALLETS_DIRS=${WALLETS_DIRS:-$HOME/.rand-chain17/alloc-wallets $HOME/.rand-chain18/wallets $HOME/.rand-chain19/wallets $HOME/.rand-chain20/wallets $HOME/.rand-chain21/wallets}   # `balances`: dirs of *.key.json (a missing dir is skipped, printed); never a checkout's wallets/
REQUIRED_WALLETS=${REQUIRED_WALLETS:-relayer}      # `balances`: <name>.key.json that must be under WALLETS_DIRS before the scan (the relayer's link went missing once)
BALANCES_RESCAN=${BALANCES_RESCAN:-1}              # `balances`: `rand sync --rescan` (from leaf 0) — never trust a laptop note store
RELAYER_DONE_DIR=${RELAYER_DONE_DIR:-}             # optional: a copy of the relayer's done/ (done/<chain>/<seq>; the relayer runs on rand-relayer-1), a floor cross-check
EXPECT_HC_BUNDLE=${EXPECT_HC_BUNDLE:-00782b22b1efdf6bbc4d9001b27baa28c03e75732090c6ccd494ddd1365c141e}   # bundle guest v3 under constraint set 11 (chain 21's, set 9: 60af094a…)
EXPECT_HC_AUTH=${EXPECT_HC_AUTH:-8373994c200819c899236f822f0315efea213b3506a1df0785544a6c90a46078}     # the auth guest under constraint set 11 (chain 21's, set 9: 1e4e347f…)
# private multisig's auth guest (MSAUTH_HC) under constraint set 11 (chain 21's hc_auth_multisig, set 9,
# is 9705f8e2…): `rand-node genesis
# --auth-multisig-guest` writes the build's own; any other expected value is refused below.
HC_AUTH_MULTISIG_DECIDED=41db73c507ab1f24ebe76d9c425b42a08ed9a02b4b1284d410502729ce6b9cd1
EXPECT_HC_AUTH_MULTISIG=${EXPECT_HC_AUTH_MULTISIG:-$HC_AUTH_MULTISIG_DECIDED}

# ── the limits: chain 21's, asserted equal to its genesis unless LIMITS_CHANGED=1: 6 MiB proofs and
# 19 MiB blocks (3 · 6 MiB + 1 MiB, the three-proof Call rule), chosen at chain 21 for private
# multisig and still PENDING the measured production msauth proof size (MSA-1/2: no tier-18 auth
# proof has been completed); a measurement re-decides them, here and in docs/deploy.md together.
# GAS_DYNAMIC's byte target is half the block, 9961472, chain 21's.
MAX_PROGRAM_WORDS=${MAX_PROGRAM_WORDS:-65535}
MAX_PROOF_BYTES=${MAX_PROOF_BYTES:-6291456}
MAX_BLOCK_BYTES=${MAX_BLOCK_BYTES:-19922944}
MAX_CALL_ENVELOPE_BYTES=${MAX_CALL_ENVELOPE_BYTES:-65536}
MAX_PROGRAM_PUBLIC_WORDS=${MAX_PROGRAM_PUBLIC_WORDS:-32768}
EPOCH_BLOCKS=${EPOCH_BLOCKS:-1000}

# ── the source endpoints chain 21 trusts (its genesis `bridge.emitters`): chain 22 keeps them ───
C21_EMITTER_2=0000000000000000000000007af6b17047c1db6cb54347fdea45cf9179075bfa   # Ethereum  0x7aF6b17047C1db6cB54347FdEa45cF9179075bfA (2026-09-30)
C21_EMITTER_3=0000000000000000000000007af6b17047c1db6cb54347fdea45cf9179075bfa   # BNB Chain 0x7aF6b17047C1db6cB54347FdEa45cF9179075bfA (2026-09-30)
C21_EMITTER_4=0000000000000000000000006410797df959987a5baf65b5fab97edeb34d5163   # Tron      TK6JJv55CCkFjNHq7WwoU91GKaZEiC93me (2026-09-30)
C21_EMITTER_5=d3e58f1e9317bbc3c69b63fadff558ea82ba5d00765f1f1e483d705d209b413a   # Solana, never redeployed
# The 2026-09-19 endpoints chains 14–18 trusted: never again (their old locks would replay).
OLD_EMITTERS="000000000000000000000000d6ebd21c3df90c9175ebdc8d6b377a9361604892 0000000000000000000000000992df85dcce77ded2c0387f1fa9cf98ac859700"
EMITTER_2=${EMITTER_2:-$C21_EMITTER_2}
EMITTER_3=${EMITTER_3:-$C21_EMITTER_3}
EMITTER_4=${EMITTER_4:-$C21_EMITTER_4}
EMITTER_5=${EMITTER_5:-$C21_EMITTER_5}
for c in 2 3 4 5; do
  e=EMITTER_$c; o=C21_EMITTER_$c
  case " $OLD_EMITTERS " in *" ${!e} "*)
    echo "cut-chain22: EMITTER_$c=${!e} is a 2026-09-19 endpoint chains 14–18 trusted — never again (EMITTERS_CHANGED does not override this)" >&2; exit 1;; esac
  [ "${!e}" = "${!o}" ] || [ "${EMITTERS_CHANGED:-}" = 1 ] || {
    echo "cut-chain22: EMITTER_$c=${!e} is not chain 21's endpoint ${!o} — set EMITTERS_CHANGED=1 only for a knowingly new endpoint" >&2; exit 1; }
done
# Replay floors: MIN_INBOUND_<c> (env) or MIN_INBOUND_FILE ("<chain> <floor>" per line), else `auto`.
if [ -n "${MIN_INBOUND_FILE:-}" ]; then
  [ -f "$MIN_INBOUND_FILE" ] || { echo "cut-chain22: MIN_INBOUND_FILE=$MIN_INBOUND_FILE is not a file" >&2; exit 1; }
  while read -r fc fv rest; do
    case "$fc" in ''|'#'*) continue;; 2|3|4|5) ;; *) echo "cut-chain22: $MIN_INBOUND_FILE: '$fc $fv' — the chain must be 2, 3, 4 or 5" >&2; exit 1;; esac
    [ -z "$rest" ] && [[ "$fv" =~ ^[0-9]+$ ]] || { echo "cut-chain22: $MIN_INBOUND_FILE: '$fc $fv $rest' is not \"<chain> <floor>\"" >&2; exit 1; }
    v=MIN_INBOUND_$fc
    [ -z "${!v:-}" ] || { echo "cut-chain22: chain $fc's floor is given twice (MIN_INBOUND_$fc=${!v} and $MIN_INBOUND_FILE) — one source per chain" >&2; exit 1; }
    printf -v "$v" '%s' "$fv"
  done < "$MIN_INBOUND_FILE"
fi
for c in 2 3 4 5; do
  v=MIN_INBOUND_$c
  [ -n "${!v:-}" ] || printf -v "$v" auto
  case "${!v}" in
    auto) ;;
    none) echo "cut-chain22: MIN_INBOUND_$c=none — every chain-22 endpoint was minted from on chain 21; its old locks would replay" >&2; exit 1;;
    *) [[ "${!v}" =~ ^[0-9]+$ ]] || { echo "cut-chain22: MIN_INBOUND_$c=${!v}: a sequence or \`auto\`" >&2; exit 1; }
       if [ "$c" != 5 ] && [ "${!v}" -lt 1 ]; then
         echo "cut-chain22: MIN_INBOUND_$c=${!v} is below 1 — sequence 0 of the redeployed chain-$c endpoint is the operator's consume-step lock and must never mint" >&2; exit 1; fi
       [ "${!v}" -ge 1 ] || { echo "cut-chain22: MIN_INBOUND_$c=0 is no floor" >&2; exit 1; };;
  esac
done
# What the cut is expected to derive: chain 21's genesis floors and burn sequence, if nothing moved
# on chain 21 (a live bridge legitimately moves them — compared and warned about, never refused).
EXPECT_FLOORS=${EXPECT_FLOORS:-2:3 3:5 4:3 5:7}
EXPECT_BURN_SEQUENCE=${EXPECT_BURN_SEQUENCE:-14}
ETH_RPC=${ETH_RPC:-https://ethereum-rpc.publicnode.com}
BSC_RPC=${BSC_RPC:-https://bsc-rpc.publicnode.com}
TRON_API=${TRON_API:-https://api.trongrid.io}
SOL_RPC=${SOL_RPC:-https://api.mainnet-beta.solana.com}
SOL_PROGRAM=${SOL_PROGRAM:-FGA3kY3RjfDKjUszJESMYtYXAbsnkFhhoxM3Mb34vycu}

# ── gas: chain 21's section (its POOL-2 ceilings and paying byte load included), asserted equal ─
GAS_PRICE=${GAS_PRICE:-100}
BYTE_PRICE=${BYTE_PRICE:-800}
BUNDLE_GAS_LIMIT=${BUNDLE_GAS_LIMIT:-22527}                  # gas_max(14, 0, 0), every bundle proof's declared limit
GAS_DYNAMIC=${GAS_DYNAMIC:-$((MAX_BLOCK_BYTES / 2)),262144,1250}
MAX_GAS_PRICE=${MAX_GAS_PRICE:-10000}                        # 100× the start (docs/deploy.md, POOL-2)
MAX_BYTE_PRICE=${MAX_BYTE_PRICE:-80000}                      # 100× the start
GAS_BYTE_LOAD=${GAS_BYTE_LOAD:-paying}
ENVELOPE_BYTES=${ENVELOPE_BYTES:-1860}
# ── chain 21's audit-v6 / RPL-2 genesis fields, carried at chain 21's values and asserted equal ──
BINDING_DOMAIN=${BINDING_DOMAIN:-1}
PROOF_WINDOW_BLOCKS=${PROOF_WINDOW_BLOCKS:-1024}
STAKE_ENTRY_BPS=${STAKE_ENTRY_BPS:-2500}
ROTATION_DELAY_SECS=${ROTATION_DELAY_SECS:-86400}
ROTATION_NEEDS_POSSESSION=${ROTATION_NEEDS_POSSESSION:-true}
PROGRAM_STATE_CELL_FEE=${PROGRAM_STATE_CELL_FEE:-10000000}   # 0.01 RAND a created cell: docs/program-state.md, chain 21's
BRIDGE_MINT_BPS=${BRIDGE_MINT_BPS:-10}                       # chain 21's: 0.1 % each way (docs/bridge.md §25)
BRIDGE_BURN_BPS=${BRIDGE_BURN_BPS:-10}
FEE_RECIPIENT_FILE=${FEE_RECIPIENT_FILE:-$HOME/.rand-chain22/fee-recipient-address.txt}   # the owner's wallet at its SET-11 address (one rand1… line)
FEE_RECIPIENT_FINGERPRINT=${FEE_RECIPIENT_FINGERPRINT:-}     # the owner's set-11 fingerprint: NO default (chain 21's is refused)
FEE_RECIPIENT_FINGERPRINT_CHAIN21=89DS-4Q4X-HXSX-MBYW        # chain 20's and 21's recipient (set 9): refused by name
FEE_RECIPIENT=${FEE_RECIPIENT:-}                             # set by load_fee_recipient (the selftest sets a fixture)
# ── chain 21's `fees` section (docs/fees.md §1.3), carried and asserted equal. Not overridable. NOT
# subsidy_net_of_fees (needs aggregation, refused until it is re-measured).
# shellcheck disable=SC2089  # JSON text in a string, exported whole, never word-split
FEES_JSON='{"burn_base": true, "burn_floor": true}'
# ── chain 21's `perps` section (RPL-3; docs/perps.md "The genesis section"), carried and asserted
# equal — BTC-PERP on zUSD (asset 1, eight decimals: tick and min_deposit 10^8 are $1 and 1 zUSD),
# 20x / 250 bps, max_tier 18 with 24 inputs (durian.market's gated `block-24-14liq`), 64 blocks a
# window. engine_hc and genesis_root are not in it: the cut derives both (genesis_root must come out
# equal to PERP_GENESIS_ROOT_DECIDED, the same markets on the same engine under constraint set 11).
# shellcheck disable=SC2089  # JSON text in a string, exported whole, never word-split
PERPS_JSON='{"collateral_asset": 1, "max_tier": 18, "max_window_blocks": 64, "max_block_inputs": 24, "min_deposit": 100000000,
 "markets": [{"id": 0, "symbol": "BTC-PERP", "lot": 100000, "tick": 100000000, "max_leverage": 20, "maintenance_bps": 250, "taker_fee_bps": 5, "maker_fee_bps": 2}]}'
# Constraint set 11 (circuits 76a48dca) moves every hc and root, not the image: chain 21's engine
# image (sha256 77dfc228…d52f, the same bytes) has hc 482215a8… under set 11 (durian.market
# feat/cs11-chain22 artifacts/perp-engine.image.bin.hc; `rand perp image-hc` of #194/#195), and the
# same market list's genesis words (sha256 bb32f0c4…6066, identical to chain 21's) hash to the root
# below (`perp-prover genesis-state` → `rand perp genesis-root`, a5e08a98, recorded 2026-11-20).
ENGINE_HC_DECIDED=482215a8df02dff341265c38212c47e23fc8bfb3c3297afe9c385d6a63e65073   # set 11: chain 21's image
ENGINE_HC_CHAIN21=f286a61171e274278ec8d18d7853e5f36799ed8dc5a3e31e0077ad89ef1d1573   # set 9: chain 21's genesis names it (asserted on CHAIN21_GENESIS)
PERP_GENESIS_ROOT_DECIDED=a45d8fdab8cf7dab972e76dd6a7a18d9e82fc8210afab672a161ee60021698b4   # set 11: the root the cut must derive
PERP_GENESIS_ROOT_CHAIN21=da0e3a53d93e50ec03fa40c6d2bd3dad8b9c7b4f542175e86a1dea567cbb9846   # set 9: chain 21's genesis root
EXPECT_ENGINE_HC=${EXPECT_ENGINE_HC:-$ENGINE_HC_DECIDED}   # any other value is refused below (the decision names this image)
DURIAN=${DURIAN:-$HOME/Github/randprotocol/durian.market}   # read only: the engine image
PERP_IMAGE=${PERP_IMAGE:-$DURIAN/artifacts/perp-engine.image.bin}
PERP_PROVER=${PERP_PROVER:-}                                 # durian's perp-prover: no default, the real cut refuses without it
PERP_GENESIS_ROOT=${PERP_GENESIS_ROOT:-}                     # set by the cut (perp-prover genesis-state → rand perp genesis-root); the selftest sets a fixture
# ── the NEW perps fields (audit v10/v11; docs/perps.md:62–66). Not overridable but for the one
# operator input: another rule edits this script and docs/deploy.md together.
#   - bound_payouts true (PERP-6, monorepo#13): a proof may pay out no more than the exchange holds.
#   - initial_collateral ABSENT (0): chain 22's engine starts from `perp-prover genesis-state`, which
#     holds no collateral; the field is for a seeded engine, and no seeding is designed (OPEN 4).
#   - sparse_windows true (PERP-101, monorepo#12) with max_window_heights = PERPS_MAX_WINDOW_HEIGHTS,
#     the OPERATOR'S input (OPEN 1; the owner chose 256 on 2026-11-19): no default; 64
#     (max_window_blocks) ..= 4096 (MAX_WINDOW_HEIGHTS).
#   - engine_program_log_height (CON-60): the pinned image's program height, which `rand perp image-hc`
#     prints on stderr — derived at the cut and refused unless it is EXPECT_ENGINE_PROGRAM_LOG_HEIGHT.
#     14 is what v0.8.2's `rand perp image-hc` prints for f286a611… (read 2026-10-29), and what
#     #194/#195's prints for 482215a8… (the same image under set 11, read 2026-11-20).
#   - max_pending_digests 65536 (PERP-5, audit v12; docs/perps.md genesis table) — the OWNER'S
#     DECISION of 2026-11-05 (OPEN 8): about 18 h of input-bearing blocks with no prover; ~2.6 MB
#     of log. It caps the recorded digests no state proof has covered (deposits, orders, cancels
#     and withdrawal requests are refused `DigestLogFull` while the log is full); it needs
#     sparse_windows and max_window_blocks..=1048576, and a v0.8.5+ build (NODE_VERSION_FLOOR).
# shellcheck disable=SC2089  # JSON text in a string, exported whole, never word-split
PERPS_V10_JSON='{"bound_payouts": true, "sparse_windows": true}'
PERPS_MAX_WINDOW_HEIGHTS=${PERPS_MAX_WINDOW_HEIGHTS:-}       # OPEN 1: the operator's input, no default (owner: 256, 2026-11-19; DRY_RUN: 64, a PLACEHOLDER)
ENGINE_PROGRAM_LOG_HEIGHT_DECIDED=14
PERPS_MAX_PENDING_DIGESTS=65536                              # OPEN 8, decided 2026-11-05 (PERP-5): not overridable
NODE_VERSION_FLOOR=0.8.5                                     # the first release with perps.max_pending_digests (436c1af0)
EXPECT_ENGINE_PROGRAM_LOG_HEIGHT=${EXPECT_ENGINE_PROGRAM_LOG_HEIGHT:-$ENGINE_PROGRAM_LOG_HEIGHT_DECIDED}
ENGINE_PROGRAM_LOG_HEIGHT=                                   # set by the cut (`rand perp image-hc` stderr), never the environment; the selftest sets a fixture
#   - state_proof_keys (CON-601, monorepo#23) — DECIDED 2026-11-19 (item 9 above): the pinned,
#     precomputed state-proof verifier keys validators LOAD instead of building (a block carrying a
#     tier-18 state proof made every validator build a ~1.7–4 GB key). Four keys, the canonical
#     shapes of max_tier 18 over the engine's program height 14 — input 16, poseidon2 20, public
#     7, 8, 9, 10 (windows of 1..=11, 12..=27, 28..=59, 60..=64 blocks) — each written with the
#     SHA-256 of its shipped file in PERPS_KEY_DIR (default this tree's crates/randprotocol-zkvm/keys,
#     the release's perp-vk-production-*.bin), and each file held to this rand-node's own pin
#     (`rand-node keygen-perp-vk --print-pinned production`) before it is written. Not overridable
#     but for the directory; the probe node loads them from there (RAND_PERPS_KEY_DIR).
PERPS_KEY_DIR=${PERPS_KEY_DIR:-crates/randprotocol-zkvm/keys}
# [tier, program, input, public, poseidon2] per key, in the field's order.
PERPS_STATE_PROOF_SHAPES_DECIDED='[[18, 14, 16, 7, 20], [18, 14, 16, 8, 20], [18, 14, 16, 9, 20], [18, 14, 16, 10, 20]]'
PERPS_STATE_PROOF_KEYS_JSON=                                 # set by the cut from the files (`keygen-perp-vk --genesis-json`), never the environment
PERPS_KEY_PINS=                                              # set by the cut: this rand-node's `keygen-perp-vk --print-pinned production` ("<file> <sha256>" lines)
# ── chain 21's `multisig` section (docs/multisig.md): create_fee 1 RAND, ONE account — the treasury,
# now 5 of 6 (the owner's rule: a multisig is always 5 of 6, decided for chain 22 on 2026-11-19),
# six NEW signers (none of chain 21's), a fresh salt, its balance CARRIED from chain 21's multisig
# register (= the snapshot's multisig_rand_held; OPEN 3) — plus the NEW max_accounts (MSA-4) =
# MULTISIG_MAX_ACCOUNTS, the OPERATOR'S (OPEN 2; the owner chose 65 536 on 2026-11-19): no default;
# ≥ 1, the seeded treasury included. Not overridable: another shape edits this script and
# docs/deploy.md together.
MULTISIG_CREATE_FEE=1000000000
TREASURY_THRESHOLD=5
TREASURY_SIGNERS=6
TREASURY=${TREASURY:-$HOME/.rand-chain22/treasury.txt}
MULTISIG_MAX_ACCOUNTS=${MULTISIG_MAX_ACCOUNTS:-}             # OPEN 2: the operator's input, no default (owner: 65536, 2026-11-19; DRY_RUN/SELFTEST: 1, a PLACEHOLDER)
# ── chain 21's `program_state` (cell_fee 10000000) plus the NEW refuse_panics (PST-1, monorepo#15),
# written by `rand-node genesis --program-state-refuse-panics`. Not overridable.
PROGRAM_STATE_REFUSE_PANICS=true
# ── the NEW tokens switch: incremental_root (audit v6 TOK-1; docs/deploy.md "Recommended: on, for the
# next cut"), written by `rand-node genesis --tokens-incremental-root`. Not overridable.
TOKENS_INCREMENTAL_ROOT=true
# ── the NEW block context and beacon (issue #168 / PR #184, PR #189), CARRIED by the owner's decision
# of 2026-11-18 — the values are the owner's to CONFIRM (OPEN 9, OPEN 10); spliced (see the header).
#   - program_state.reference_block_window = REFERENCE_BLOCK_WINDOW, default 256, 256..=4096
#     (MIN/MAX_PROOF_WINDOW_BLOCKS, ProgramStateConfig::check). Explicitly empty is refused: the
#     beacon needs the window.
#   - beacon.commit_delay_blocks = BEACON_COMMIT_DELAY_BLOCKS, default 256 (DEFAULT_COMMIT_DELAY_BLOCKS),
#     1..=1048576 (MIN/MAX_COMMIT_DELAY_BLOCKS).
#   - beacon.commitments from BEACON_TSV, one per validator (the operators', never this script's).
REFERENCE_BLOCK_WINDOW=${REFERENCE_BLOCK_WINDOW-256}
BEACON_COMMIT_DELAY_BLOCKS=${BEACON_COMMIT_DELAY_BLOCKS-256}
BEACON_TSV=${BEACON_TSV:-$HOME/.rand-chain22/beacon-commitments.tsv}
# PERPS_SKIPPED (DRY_RUN without PERP_PROVER) and AUDIT_V10_SKIPPED (DRY_RUN on a build without the
# audit-v10 fields): the script's own words, never the operator's — whatever the environment says
# is captured and cleared here; the real cut refuses it, DRY_RUN ignores it, loudly. check-limits
# reads skipped-ness from the genesis file.
# shellcheck disable=SC2034  # read through ${!v} (the *_SKIPPED_FROM_ENV loop at the cut)
PERPS_SKIPPED_FROM_ENV=${PERPS_SKIPPED:-}
PERPS_SKIPPED=
# shellcheck disable=SC2034  # likewise
AUDIT_V10_SKIPPED_FROM_ENV=${AUDIT_V10_SKIPPED:-}
AUDIT_V10_SKIPPED=
# BLOCK_CONTEXT_SKIPPED (DRY_RUN on a build without --program-state-reference-block-window /
# --beacon-commitment): the window and the beacon together — the beacon needs the window.
# shellcheck disable=SC2034  # likewise
BLOCK_CONTEXT_SKIPPED_FROM_ENV=${BLOCK_CONTEXT_SKIPPED:-}
BLOCK_CONTEXT_SKIPPED=
[ "$EXPECT_HC_AUTH_MULTISIG" = "$HC_AUTH_MULTISIG_DECIDED" ] || {
  echo "cut-chain22: EXPECT_HC_AUTH_MULTISIG=$EXPECT_HC_AUTH_MULTISIG is not constraint set 11's multisig auth guest ($HC_AUTH_MULTISIG_DECIDED, MSAUTH_HC) — another guest edits this script and docs/deploy.md together" >&2; exit 1; }
[ "$EXPECT_ENGINE_HC" = "$ENGINE_HC_DECIDED" ] || {
  echo "cut-chain22: EXPECT_ENGINE_HC=$EXPECT_ENGINE_HC is not the decided engine ($ENGINE_HC_DECIDED, durian.market's pinned image) — another engine edits this script and docs/deploy.md together" >&2; exit 1; }
[ "$EXPECT_ENGINE_PROGRAM_LOG_HEIGHT" = "$ENGINE_PROGRAM_LOG_HEIGHT_DECIDED" ] || {
  echo "cut-chain22: EXPECT_ENGINE_PROGRAM_LOG_HEIGHT=$EXPECT_ENGINE_PROGRAM_LOG_HEIGHT is not the pinned engine's program height ($ENGINE_PROGRAM_LOG_HEIGHT_DECIDED) — another engine edits this script and docs/deploy.md together" >&2; exit 1; }
# The two operator inputs, when given, are checked here (absent, the real cut refuses later, at the gates).
if [ -n "$PERPS_MAX_WINDOW_HEIGHTS" ]; then
  [[ $PERPS_MAX_WINDOW_HEIGHTS =~ ^[0-9]+$ ]] && [ "$PERPS_MAX_WINDOW_HEIGHTS" -ge 64 ] && [ "$PERPS_MAX_WINDOW_HEIGHTS" -le 4096 ] || {
    echo "cut-chain22: PERPS_MAX_WINDOW_HEIGHTS=$PERPS_MAX_WINDOW_HEIGHTS is outside max_window_blocks..=MAX_WINDOW_HEIGHTS (64..=4096)" >&2; exit 1; }
fi
if [ -n "$MULTISIG_MAX_ACCOUNTS" ]; then
  [[ $MULTISIG_MAX_ACCOUNTS =~ ^[0-9]+$ ]] && [ "$MULTISIG_MAX_ACCOUNTS" -ge 1 ] && [ "${#MULTISIG_MAX_ACCOUNTS}" -le 18 ] || {
    echo "cut-chain22: MULTISIG_MAX_ACCOUNTS=$MULTISIG_MAX_ACCOUNTS is not a count ≥ 1 (the seeded treasury counts)" >&2; exit 1; }
fi
# OPEN 9 / OPEN 10: defaulted, the owner's to confirm, always in range (checked again on the file).
[[ $REFERENCE_BLOCK_WINDOW =~ ^[0-9]{1,5}$ ]] && [ "$REFERENCE_BLOCK_WINDOW" -ge 256 ] && [ "$REFERENCE_BLOCK_WINDOW" -le 4096 ] || {
  echo "cut-chain22: REFERENCE_BLOCK_WINDOW='$REFERENCE_BLOCK_WINDOW' is outside 256..=4096 (the proof window's bounds; program_state.reference_block_window, OPEN 9) — chain 22 carries the window (owner, 2026-11-18) and the beacon needs it" >&2; exit 1; }
[[ $BEACON_COMMIT_DELAY_BLOCKS =~ ^[0-9]{1,7}$ ]] && [ "$BEACON_COMMIT_DELAY_BLOCKS" -ge 1 ] && [ "$BEACON_COMMIT_DELAY_BLOCKS" -le 1048576 ] || {
  echo "cut-chain22: BEACON_COMMIT_DELAY_BLOCKS='$BEACON_COMMIT_DELAY_BLOCKS' is outside 1..=1048576 (MIN/MAX_COMMIT_DELAY_BLOCKS; beacon.commit_delay_blocks, OPEN 10)" >&2; exit 1; }

# shellcheck disable=SC2090
export CHAIN_ID CHAIN21_GENESIS CHAIN21_HASH CHAIN21_GENESIS_SHA256 CHAIN21_TREASURY_ID CHAIN21_RPC VALIDATORS_TSV REGISTRATIONS BONDED GENESIS_NAMES \
  CHAIN21_BONDED DROPPED_VALIDATORS VALIDATOR_COUNT VALIDATOR_QUORUM \
  FAUCET_MINTERS FAUCET_RECIPIENTS STAKE_RAND ALLOC_ADDRESSES ZUSD_CARRY WALLETS_DIRS RELAYER_DONE_DIR EXPECT_HC_BUNDLE \
  EXPECT_HC_AUTH MAX_PROGRAM_WORDS MAX_PROOF_BYTES MAX_BLOCK_BYTES MAX_CALL_ENVELOPE_BYTES \
  MAX_PROGRAM_PUBLIC_WORDS EPOCH_BLOCKS EMITTER_2 EMITTER_3 EMITTER_4 EMITTER_5 C21_EMITTER_2 C21_EMITTER_3 \
  C21_EMITTER_4 C21_EMITTER_5 OLD_EMITTERS EXPECT_FLOORS EXPECT_BURN_SEQUENCE MIN_INBOUND_2 MIN_INBOUND_3 MIN_INBOUND_4 MIN_INBOUND_5 \
  ETH_RPC BSC_RPC TRON_API SOL_RPC SOL_PROGRAM GAS_PRICE BYTE_PRICE BUNDLE_GAS_LIMIT GAS_DYNAMIC MAX_GAS_PRICE MAX_BYTE_PRICE \
  GAS_BYTE_LOAD ENVELOPE_BYTES BINDING_DOMAIN PROOF_WINDOW_BLOCKS STAKE_ENTRY_BPS ROTATION_DELAY_SECS ROTATION_NEEDS_POSSESSION \
  PROGRAM_STATE_CELL_FEE BALANCES_RESCAN BRIDGE_MINT_BPS BRIDGE_BURN_BPS FEE_RECIPIENT \
  FEE_RECIPIENT_FINGERPRINT FEES_JSON PERPS_JSON ENGINE_HC_DECIDED ENGINE_HC_CHAIN21 EXPECT_ENGINE_HC PERP_GENESIS_ROOT \
  PERP_GENESIS_ROOT_DECIDED PERP_GENESIS_ROOT_CHAIN21 \
  PERPS_SKIPPED PERPS_V10_JSON PERPS_MAX_WINDOW_HEIGHTS EXPECT_ENGINE_PROGRAM_LOG_HEIGHT ENGINE_PROGRAM_LOG_HEIGHT PERPS_MAX_PENDING_DIGESTS \
  PERPS_KEY_DIR PERPS_STATE_PROOF_SHAPES_DECIDED PERPS_STATE_PROOF_KEYS_JSON PERPS_KEY_PINS \
  MULTISIG_CREATE_FEE TREASURY_THRESHOLD TREASURY_SIGNERS TREASURY MULTISIG_MAX_ACCOUNTS \
  PROGRAM_STATE_REFUSE_PANICS TOKENS_INCREMENTAL_ROOT AUDIT_V10_SKIPPED EXPECT_HC_AUTH_MULTISIG \
  REFERENCE_BLOCK_WINDOW BEACON_COMMIT_DELAY_BLOCKS BEACON_TSV BLOCK_CONTEXT_SKIPPED \
  WALLET WALLET22 PROBE_SPEND_KEY PROBE_FP_SET9 PROBE_FP_SET11 PAYOUT_KEYS_DIRS SET11_GIVEN FEE_RECIPIENT_FINGERPRINT_CHAIN21

# Decimal RAND/zUSD text → base units, the exact rule of `parse_amount` (no float anywhere).
# shellcheck disable=SC2089,SC2090  # python source in a string, exported whole, never word-split
UNITS_PY='
def units(s, decimals=9):
    s = s.strip()
    whole, _, frac = s.partition(".")
    if len(frac) > decimals or not (whole or frac) or not (whole or "0").isdigit() or not (frac or "0").isdigit():
        raise SystemExit(f"cut-chain22: {s!r} is not an amount with at most {decimals} decimals")
    return int(whole or 0) * 10**decimals + int((frac or "").ljust(decimals, "0") or 0)
def fmt(u, decimals=9):
    w, f = divmod(u, 10**decimals)
    return f"{w}" if not f else f"{w}.{f:0{decimals}d}".rstrip("0")
# The chain-22 carry lines (header, "EVERY SHIELDED ADDRESS"): "<label> <set-11 rand1…> [<amount>]"
# then key=<key file> (derived) or given=<set-11 fingerprint> (sent by its holder), and c21=<the
# chain-21 rand1…> (balances writes it; optional elsewhere). A chain-21-format line (no key=/given=)
# is refused: every address it holds is set 9.
LABEL_RE = __import__("re").compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
def carry_rows(path, amounts=True):
    rows, n = [], 3 if amounts else 2
    amt, and_amt = (" <amount>", " and amount") if amounts else ("", "")
    shape = f"<label> <set-11 rand1…>{amt} key=<key file>|given=<fingerprint> [c21=<chain-21 rand1…>]"
    for line in open(path):
        f = line.split()
        if not f or f[0].startswith("#"):
            continue
        if len(f) < n or not f[1].startswith("rand1") or not LABEL_RE.match(f[0]):
            raise SystemExit(f"cut-chain22: {path}: {line.rstrip()[:90]!r} is not \"{shape}\"")
        r = {"label": f[0], "address": f[1], "amount": f[2] if amounts else None, "key": None, "given": None, "c21": None}
        for tok in f[n:]:
            k, eq, v = tok.partition("=")
            if not eq or k not in ("key", "given", "c21") or not v or r[k] is not None:
                raise SystemExit(f"cut-chain22: {path}: {f[0]}: {tok[:40]!r} — after the address{and_amt} only key=, given= and c21=, each once (\"{shape}\")")
            r[k] = v
        if (r["key"] is None) == (r["given"] is None):
            raise SystemExit(f"cut-chain22: {path}: {f[0]}: neither key=<key file> nor given=<fingerprint> (or both) — a chain-21 carry line? "
                             f"Every chain-22 address is set 11: derived from a held key file by WALLET22 (key=), or given by its holder with its v0.8.7 fingerprint (given=)")
        if r["c21"] is not None and not r["c21"].startswith("rand1"):
            raise SystemExit(f"cut-chain22: {path}: {f[0]}: c21= is not a rand1… address")
        rows.append(r)
    return rows
def alloc_lines(path):
    return [(r["label"], r["address"], r["amount"]) for r in carry_rows(path)]
'
# shellcheck disable=SC2090
export UNITS_PY

# The tunnel trap (chain 18, twice in one hour): before a step that reads chain 21, it answers, and
# it is chain 21 — not a dead port, not some other node.
need_chain21_rpc() {
  local got
  got=$(curl -s -m 10 -X POST "$CHAIN21_RPC" -H 'content-type: application/json' \
          -d '{"jsonrpc":"2.0","id":1,"method":"rand_getGenesisHash","params":[]}' 2>/dev/null \
        | python3 -c 'import json,sys; print(json.load(sys.stdin).get("result",""))' 2>/dev/null || true)
  [ -n "$got" ] || { echo "cut-chain22: $CHAIN21_RPC is not answering — the SSH tunnel to obs1 is down? Re-open it (ssh -N -L 8545:127.0.0.1:8545 root@<obs1>) and re-run; nothing was read" >&2; exit 1; }
  [ "$got" = "$CHAIN21_HASH" ] || { echo "cut-chain22: $CHAIN21_RPC serves genesis $got, not chain 21 ($CHAIN21_HASH)" >&2; exit 1; }
  echo "cut-chain22: $CHAIN21_RPC answers as chain 21 ($(date -u +%T))"
}

# ══ constraint set 11's addresses (header, "EVERY SHIELDED ADDRESS IS RE-DERIVED") ══════════════
# The probe key's address fingerprint as <rand> derives it ('' when it prints none). The probe is a
# PUBLIC, never-funded spend key, written 0600 into a temp dir (Wallet::load refuses a loose mode).
probe_fingerprint() {   # <rand binary>
  local d fp
  d=$(mktemp -d)
  ( umask 077; printf '{\n  "version": 2,\n  "spend_key": "%s"\n}\n' "$PROBE_SPEND_KEY" > "$d/probe.key.json" )
  fp=$("$1" --key "$d/probe.key.json" address 2>&1 >/dev/null | sed -n 's/^fingerprint \([0-9A-Z-]*\)$/\1/p' | head -1 || true)
  rm -rf "$d"
  printf '%s' "$fp"
}

# WALLET reads chain 21 (set 9) and WALLET22 derives chain 22's addresses (set 11): each is what it
# claims, by the probe — never the version string (the #194 tree's set-11 rand says 0.8.6).
check_wallet_sets() {
  local fp9 fp11
  [ -n "$WALLET22" ] || { echo "cut-chain22: WALLET22 is unset — the cut build's rand (v0.8.7, constraint set 11, from the signed release) derives every address chain 22's genesis holds; WALLET ($WALLET) only reads chain 21. No default" >&2; exit 1; }
  [ -x "$WALLET22" ] || { echo "cut-chain22: WALLET22=$WALLET22 is not executable — the cut build's rand (v0.8.7, set 11)" >&2; exit 1; }
  [ -x "$WALLET" ] || { echo "cut-chain22: WALLET=$WALLET is not executable — chain 21's rand (v0.8.2, set 9)" >&2; exit 1; }
  fp11=$(probe_fingerprint "$WALLET22"); fp9=$(probe_fingerprint "$WALLET")
  [ -n "$fp11" ] || { echo "cut-chain22: WALLET22=$WALLET22 printed no fingerprint for the probe key (\`rand --key <probe> address\`) — not a rand wallet" >&2; exit 1; }
  [ -n "$fp9" ] || { echo "cut-chain22: WALLET=$WALLET printed no fingerprint for the probe key (\`rand --key <probe> address\`) — not a rand wallet" >&2; exit 1; }
  # WALLET first: a set-11 WALLET is refused by name (whatever WALLET22 is), then WALLET22.
  case "$fp9" in
    "$PROBE_FP_SET9") ;;
    "$PROBE_FP_SET11") echo "cut-chain22: WALLET=$WALLET is a constraint-set-11 rand (probe $fp9): WALLET reads chain 21 and proves each key file's chain-21 address, so it must be chain 21's v0.8.2 (set 9, probe $PROBE_FP_SET9); the set-11 rand is WALLET22" >&2; exit 1;;
    *) echo "cut-chain22: WALLET=$WALLET derives the probe key at fingerprint $fp9 — not set 9 ($PROBE_FP_SET9), chain 21's; refusing an unknown constraint set" >&2; exit 1;;
  esac
  case "$fp11" in
    "$PROBE_FP_SET11") ;;
    "$PROBE_FP_SET9") echo "cut-chain22: WALLET22=$WALLET22 is a constraint-set-9 rand, chain 21's: it derives the probe key's set-9 address ($fp11), the SAME address as WALLET. Chain 22's addresses need v0.8.7's rand (set 11, probe $PROBE_FP_SET11) — a set-9 address in chain 22's genesis is unspendable" >&2; exit 1;;
    *) echo "cut-chain22: WALLET22=$WALLET22 derives the probe key at fingerprint $fp11 — neither set 11 ($PROBE_FP_SET11) nor set 9 ($PROBE_FP_SET9); refusing an unknown constraint set" >&2; exit 1;;
  esac
  [ "$fp11" != "$fp9" ] || { echo "cut-chain22: WALLET22 and WALLET derive the SAME address for the probe key ($fp11) — one constraint set twice" >&2; exit 1; }
  WALLET_SHA256=$(shasum -a 256 "$WALLET" | cut -c1-64); WALLET22_SHA256=$(shasum -a 256 "$WALLET22" | cut -c1-64)
  export WALLET_SHA256 WALLET22_SHA256
  echo "cut-chain22: WALLET22 is constraint set 11 (probe $fp11, sha256 ${WALLET22_SHA256:0:16}…); WALLET is set 9, chain 21's (probe $fp9, sha256 ${WALLET_SHA256:0:16}…) — chain 22's addresses are WALLET22's"
}

# An address's fingerprint as WALLET22 prints it ('' when none): `rand contacts add` under a
# throwaway --key in a temp dir (it writes only <key>.contacts.json). The fingerprint is blake3 of
# the address bytes (it does not depend on the set); WALLET22 is used so one binary vouches for all.
fingerprint_of() {   # <rand1…>
  local d got
  d=$(mktemp -d)
  got=$("$WALLET22" --key "$d/fingerprint-only.key.json" contacts add fingerprint-check "$1" --yes 2>&1 | sed -n 's/^fingerprint \([0-9A-Z-]*\)$/\1/p' | head -1 || true)
  rm -rf "$d"
  printf '%s' "$got"
}

# The fee recipient: the OWNER'S wallet at its SET-11 address, one rand1… line in FEE_RECIPIENT_FILE,
# whose fingerprint as WALLET22 computes it is FEE_RECIPIENT_FINGERPRINT (no default). Chain 21's
# recipient — its address, or fingerprint 89DS-4Q4X-HXSX-MBYW — is the set-9 address and refused.
load_fee_recipient() {
  local got c21 want
  want=$(tr '[:lower:]' '[:upper:]' <<<"$FEE_RECIPIENT_FINGERPRINT")
  local how="the owner runs \`rand address --key <their key file>\` with the v0.8.7 wallet (WALLET22, set 11) and sends the rand1… line it prints (→ FEE_RECIPIENT_FILE) and its \`fingerprint\` (→ FEE_RECIPIENT_FINGERPRINT)"
  [ -n "$want" ] || { echo "cut-chain22: FEE_RECIPIENT_FINGERPRINT is unset — the owner's SET-11 fingerprint, no default (chain 21's $FEE_RECIPIENT_FINGERPRINT_CHAIN21 is set 9): $how" >&2; exit 1; }
  [ "$want" != "$FEE_RECIPIENT_FINGERPRINT_CHAIN21" ] || { echo "cut-chain22: FEE_RECIPIENT_FINGERPRINT is $FEE_RECIPIENT_FINGERPRINT_CHAIN21, chain 21's fee recipient — the owner's wallet at its SET-9 address, which no set-11 wallet can spend: $how" >&2; exit 1; }
  [ -f "$FEE_RECIPIENT_FILE" ] || { echo "cut-chain22: no fee recipient file $FEE_RECIPIENT_FILE (the owner's wallet at its set-11 address, one rand1… line): $how" >&2; exit 1; }
  FEE_RECIPIENT=$(tr -d ' \t\r\n' < "$FEE_RECIPIENT_FILE")
  case "$FEE_RECIPIENT" in rand1*) ;; *) echo "cut-chain22: $FEE_RECIPIENT_FILE does not hold a rand1… address" >&2; exit 1;; esac
  [ "$(wc -l < "$FEE_RECIPIENT_FILE" | tr -d ' ')" -le 1 ] || { echo "cut-chain22: $FEE_RECIPIENT_FILE holds more than one line" >&2; exit 1; }
  c21=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["bridge"]["fees"]["recipient"])' "$CHAIN21_GENESIS" 2>/dev/null || true)
  [ "$FEE_RECIPIENT" != "$c21" ] || { echo "cut-chain22: $FEE_RECIPIENT_FILE holds chain 21's fee recipient (fingerprint $FEE_RECIPIENT_FINGERPRINT_CHAIN21) — the owner's wallet at its SET-9 address, which no set-11 wallet can spend: $how" >&2; exit 1; }
  [ -x "$WALLET22" ] || { echo "cut-chain22: WALLET22=${WALLET22:-<unset>} is not executable — it computes the fee recipient's fingerprint" >&2; exit 1; }
  got=$(fingerprint_of "$FEE_RECIPIENT")
  [ -n "$got" ] || { echo "cut-chain22: $WALLET22 printed no fingerprint for the fee recipient in $FEE_RECIPIENT_FILE (not a shielded address?)" >&2; exit 1; }
  [ "$got" != "$FEE_RECIPIENT_FINGERPRINT_CHAIN21" ] || { echo "cut-chain22: the fee recipient in $FEE_RECIPIENT_FILE has fingerprint $got, chain 21's recipient — its set-9 address: $how" >&2; exit 1; }
  [ "$got" = "$want" ] || { echo "cut-chain22: the fee recipient in $FEE_RECIPIENT_FILE has fingerprint $got, not FEE_RECIPIENT_FINGERPRINT $want — refusing (the wrong wallet would collect every bridge fee for the chain's life)" >&2; exit 1; }
  export FEE_RECIPIENT
  echo "cut-chain22: bridge fee recipient: ${#FEE_RECIPIENT}-char set-11 address from $FEE_RECIPIENT_FILE, fingerprint $got (= FEE_RECIPIENT_FINGERPRINT; WALLET22)"
}

# Every key file the chain-22 addresses come from, derived by BOTH binaries, → $TMP:
#   derived-wallets.tsv    <key file>\t<WALLET22's (set-11) address>\t<WALLET's (set-9) address>
#   payout-keys.tsv        <validator name>\t<key file>   (each PAYOUT_KEYS_DIRS/<name>.key.json found)
#   given-fingerprints.tsv <address>\t<WALLET22's fingerprint of it>   (each given= line)
# The key files are read by the wallets only (to derive an address); none is copied or printed.
derive_wallet_addresses() {
  local name d p a11 a9 addr fp
  : > "$TMP/derived-wallets.tsv"; : > "$TMP/payout-keys.tsv"; : > "$TMP/given-fingerprints.tsv"
  for name in $GENESIS_NAMES $BONDED; do
    for d in $PAYOUT_KEYS_DIRS; do
      [ ! -f "$d/$name.key.json" ] || printf '%s\t%s\n' "$name" "$d/$name.key.json" >> "$TMP/payout-keys.tsv"
    done
  done
  while IFS= read -r p; do
    [ -n "$p" ] || continue
    refuse_in_tree_key "$p"
    a11=$("$WALLET22" --key "$p" address 2>/dev/null | head -1 || true)
    a9=$("$WALLET" --key "$p" address 2>/dev/null | head -1 || true)
    case "$a11" in rand1*) ;; *) echo "cut-chain22: $WALLET22 derives no address from $p — not a wallet key file (or not 0600)" >&2; exit 1;; esac
    case "$a9" in rand1*) ;; *) echo "cut-chain22: $WALLET derives no address from $p — not a wallet key file (or not 0600)" >&2; exit 1;; esac
    [ "$a11" != "$a9" ] || { echo "cut-chain22: $p derives one address under WALLET22 and WALLET — the two binaries are one constraint set" >&2; exit 1; }
    printf '%s\t%s\t%s\n' "$p" "$a11" "$a9" >> "$TMP/derived-wallets.tsv"
  done < <({ python3 -c '
import os, sys
exec(os.environ["UNITS_PY"])
for path, amounts in ((os.environ["ALLOC_ADDRESSES"], True), (os.environ["ZUSD_CARRY"], True), (os.environ["FAUCET_RECIPIENTS"], False)):
    for r in carry_rows(path, amounts):
        if r["key"]:
            print(r["key"])'; cut -f2 "$TMP/payout-keys.tsv"; } | sort -u)
  while IFS= read -r addr; do
    [ -n "$addr" ] || continue
    fp=$(fingerprint_of "$addr")
    [ -n "$fp" ] || { echo "cut-chain22: $WALLET22 printed no fingerprint for the given address ${addr:0:16}… (not a shielded address?)" >&2; exit 1; }
    printf '%s\t%s\n' "$addr" "$fp" >> "$TMP/given-fingerprints.tsv"
  done < <(python3 -c '
import os
exec(os.environ["UNITS_PY"])
for path, amounts in ((os.environ["ZUSD_CARRY"], True), (os.environ["FAUCET_RECIPIENTS"], False)):
    for r in carry_rows(path, amounts):
        if r["given"]:
            print(r["address"])' | sort -u)
  echo "cut-chain22: $(wc -l < "$TMP/derived-wallets.tsv" | tr -d ' ') key file(s) derived by WALLET22 (set 11) and WALLET (set 9), $(wc -l < "$TMP/given-fingerprints.tsv" | tr -d ' ') given address(es) fingerprinted"
}

# The checks every chain-22 address must pass (CARRY_PY, shared by py_addresses and py_splice):
# each key= line's address IS WALLET22's derivation of its key file (and c21=, when given, WALLET's);
# a given= line is named in SET11_GIVEN and its fingerprint is the one WALLET22 prints; ALLOC_ADDRESSES
# is key= lines only, each with c21=; no address any input holds is one chain 21 knew.
# shellcheck disable=SC2016,SC2089  # Python source in a string, exported whole, never word-split
CARRY_PY='
import json as _json, os as _os
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
def pk_of(addr):
    """The 32-byte pk (hex) a rand1… address opens to, or None when it is not base58 / too short."""
    n = 0
    s = addr[len("rand1"):] if addr.startswith("rand1") else addr
    for c in s:
        i = B58.find(c)
        if i < 0:
            return None
        n = n * 58 + i
    raw = b"\x00" * (len(s) - len(s.lstrip("1"))) + (n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b"")
    return raw[:32].hex() if len(raw) >= 32 else None
def load_derived(tmp):
    d, g, p = {}, {}, {}
    for line in open(_os.path.join(tmp, "derived-wallets.tsv")):
        if line.strip():
            k, a11, a9 = line.rstrip("\n").split("\t")
            d[k] = (a11, a9)
    gp = _os.path.join(tmp, "given-fingerprints.tsv")
    if _os.path.isfile(gp):
        for line in open(gp):
            if line.strip():
                a, fp = line.rstrip("\n").split("\t")
                g[a] = fp.upper()
    pp = _os.path.join(tmp, "payout-keys.tsv")
    if _os.path.isfile(pp):
        for line in open(pp):
            if line.strip():
                n, k = line.rstrip("\n").split("\t")
                p.setdefault(n, []).append(k)
    return d, g, p
def walk_rand1(x, out):
    if isinstance(x, dict):
        for v in x.values():
            walk_rand1(v, out)
    elif isinstance(x, list):
        for v in x:
            walk_rand1(v, out)
    elif isinstance(x, str) and x.startswith("rand1"):
        out.add(x)
    return out
def chain21_known(g21, derived, extra=()):
    """Every shielded address (and pk) chain 21 knew: its genesis, each key file at set 9, each c21=."""
    addrs = walk_rand1(g21, set()) | {a9 for _, a9 in derived.values()} | set(x for x in extra if x)
    pks = {pk_of(a) for a in addrs} | {n["opening"]["pk"] for n in g21.get("alloc", []) if n.get("opening", {}).get("pk")}
    pks.discard(None)
    return addrs, pks
def check_carry_files(E, derived, given_fps, g21):
    """ALLOC_ADDRESSES, ZUSD_CARRY, FAUCET_RECIPIENTS against the derivations; exits on the first refusal."""
    def need(c, m):
        if not c:
            raise SystemExit(f"cut-chain22: {m}")
    given_ok = E.get("SET11_GIVEN", "").split()
    files = (("ALLOC_ADDRESSES", True), ("ZUSD_CARRY", True), ("FAUCET_RECIPIENTS", False))
    rows = {v: carry_rows(E[v], a) for v, a in files}
    extra = [r["c21"] for rs in rows.values() for r in rs]
    c21_addrs, c21_pks = chain21_known(g21, derived, extra)
    used_given = set()
    for var, _ in files:
        seen_l, seen_a = set(), set()
        for r in rows[var]:
            lab, a = r["label"], r["address"]
            # (ZUSD_CARRY may pay one holder in several notes, as chain 21 did)
            need(var == "ZUSD_CARRY" or (lab not in seen_l and a not in seen_a), f"{var}: {lab} — a label or an address twice")
            seen_l.add(lab); seen_a.add(a)
            key, c21, given = r["key"], r["c21"], r["given"]
            if key is not None:
                need(key in derived, f"{var}: {lab}: its key file {key} was not derived (derive_wallet_addresses runs before this check)")
                a11, a9 = derived[key]
                need(a != a9, f"{var}: {lab}: {a[:16]}… is the CHAIN-21 (set-9) address of its key file — a set-11 wallet can never spend it; "
                              f"the set-11 address WALLET22 derives is {a11[:16]}… (re-run `balances` with WALLET22, or fix the line)")
                need(a == a11, f"{var}: {lab}: {a[:16]}… is not the set-11 address WALLET22 derives from its key file ({a11[:16]}…) — refusing an address no held key derives")
                need(c21 is None or c21 == a9, f"{var}: {lab}: c21= {(c21 or "")[:16]}… is not the chain-21 address of its key file ({a9[:16]}…, WALLET)")
                need(var != "ALLOC_ADDRESSES" or c21 is not None, f"{var}: {lab}: no c21= — `balances` writes each line with the chain-21 address it scanned; regenerate it")
            else:
                need(var != "ALLOC_ADDRESSES", f"{var}: {lab}: given= — every RAND alloc comes from a held key file (key=, as `balances` writes it); a given address is for ZUSD_CARRY / FAUCET_RECIPIENTS only")
                need(lab in given_ok, f"{var}: {lab}: given= — a set-11 address its holder sent, not derived here: name {lab} in SET11_GIVEN (and on the set11-given: line of the cut record) to accept it")
                need(a in given_fps, f"{var}: {lab}: the given address was not fingerprinted (derive_wallet_addresses runs before this check)")
                need(given_fps[a] == given.upper(), f"{var}: {lab}: WALLET22 prints fingerprint {given_fps[a]} for the given address, the line says {given} — a typo or another wallet")
                used_given.add(lab)
            need(a not in c21_addrs and (pk_of(a) is None or pk_of(a) not in c21_pks),
                 f"{var}: {lab}: {a[:16]}… is an address chain 21 knew (its genesis, the set-9 address of a key file, or a c21= column) — a set-9 address in chain 22 is unspendable")
    need(set(given_ok) <= used_given, f"SET11_GIVEN names {sorted(set(given_ok) - used_given)}, which no given= line uses — unset what is not given")
    return rows
'
# shellcheck disable=SC2090
export CARRY_PY

read -r -d '' FLOOR_PY <<'FLOOR_PY_END' || true
# The bridge replay floors as a derived, asserted value (monorepo #97; FLOOR_PY, shared by
# `snapshot`, py_splice and the selftest). The floor of a source chain is the one consensus rule
# between a lock the previous chain minted and a second mint of it on this one: the consumed set
# starts empty at every cut and the attestation names no Rand chain. So a floor is never taken as
# a typed number: it is held against what the previous chain minted and what its state locks.
#
# scan_minted: every lock the previous chain minted, per source chain, read off its committed
# blocks. `rand(method, params)` is the JSON-RPC call. The walk is rand_getBlocks pages (a header
# lists the transactions that append a public note) and one rand_getBlockByHeight per block that
# carries one. `complete` is true only when the walk began at height 1: on a pruned node an older
# mint is not seen, so the result is a lower bound and never licenses a lower floor.
def scan_minted(rand, head, prune_floor):
    start = max(1, int(prune_floor or 0))
    highest, count, h = {}, {}, start
    while h <= head:
        page = rand("rand_getBlocks", [h, head])
        if not page:
            return {"complete": False, "unreadable": f"rand_getBlocks({h}, {head}) returned no header"}
        for hdr in page:
            if not hdr.get("public_notes"):
                continue
            block = rand("rand_getBlockByHeight", [hdr["height"]])
            for tx in (block or {}).get("transactions") or []:
                a = tx.get("action") or {}
                if a.get("kind") != "bridge_attest":
                    continue
                if "sequence" not in a or "emitter_chain" not in a:
                    return {"complete": False, "unreadable": "the node does not render emitter_chain and sequence on a bridge_attest (a build before monorepo #97): read the snapshot from a newer node"}
                if a["sequence"] is None or a["emitter_chain"] is None or a.get("amount") is None:
                    continue   # a guardian-set rotation: it deposits nothing
                c = str(a["emitter_chain"])
                highest[c] = max(highest.get(c, -1), int(a["sequence"]))
                count[c] = count.get(c, 0) + 1
        h = int(page[-1]["height"]) + 1
    return {"from_height": start, "to_height": head, "complete": start <= 1, "highest": highest, "count": count}

# floor_refusals: why these floors may not be cut, as a list of sentences (empty: they may).
#   floor       {chain: floor} of the genesis being cut
#   prev_floor  the previous chain's own genesis floors
#   next_seq    each source endpoint's next sequence at the snapshot (its live sequence())
#   minted      the snapshot's scan_minted result, or None
#   locked      {chain: units the previous chain holds locked from that source} (its token registry)
#   changed     source chains whose endpoint is a new deployment (a new sequence space: the previous
#               chain's sequences say nothing about it, and its floor is the operator's to give)
# The rules, for every source chain the previous chain locked value from, had a floor for, or
# minted from:
#   1. it has a floor of at least 1;
#   2. the floor is not below the previous chain's own;
#   3. the floor is above the highest sequence the previous chain minted from it;
#   4. a minted sequence is one the endpoint has emitted (else the snapshot read two different things);
#   5. a floor below the endpoint's next sequence (locks the previous chain is said never to have
#      minted) needs a complete scan, which rule 3 then holds it to. Without one the highest lock
#      the previous chain can have minted is next sequence - 1, and the floor is held above that.
def floor_refusals(floor, prev_floor, next_seq, minted, locked, changed=()):
    floor = {str(c): int(v) for c, v in floor.items()}
    prev_floor = {str(c): int(v) for c, v in (prev_floor or {}).items()}
    next_seq = {str(c): int(v) for c, v in (next_seq or {}).items()}
    locked = {str(c): int(v) for c, v in (locked or {}).items() if int(v) > 0}
    high = {str(c): int(v) for c, v in ((minted or {}).get("highest") or {}).items()}
    complete = bool((minted or {}).get("complete"))
    out = []
    for c in sorted(set(locked) | set(prev_floor) | set(high), key=int):
        f = floor.get(c)
        if f is None or f < 1:
            why = (f"the previous chain holds {locked[c]} units locked from it" if c in locked
                   else f"the previous chain minted lock {high[c]} from it" if c in high
                   else f"the previous chain had a floor of {prev_floor[c]} for it")
            out.append(f"source chain {c} has no replay floor, and {why}: every lock it minted would mint again")
            continue
        if c in changed:
            continue
        if c in prev_floor and f < prev_floor[c]:
            out.append(f"source chain {c}: floor {f} is below the previous chain's own floor {prev_floor[c]}: it would re-open minted locks")
        if c in high:
            if c in next_seq and high[c] >= next_seq[c]:
                out.append(f"source chain {c}: the previous chain minted lock {high[c]}, which the endpoint has not emitted (its next sequence is {next_seq[c]}): "
                           f"the snapshot read the endpoint at another address, or before that lock; take it again")
            if f <= high[c]:
                out.append(f"source chain {c}: floor {f} is not above lock {high[c]}, the highest lock the previous chain minted from it: "
                           f"that lock would mint a second time; the floor must be at least {high[c] + 1}")
        if c in next_seq and f < next_seq[c] and not complete:
            out.append(f"source chain {c}: floor {f} is below the endpoint's next sequence {next_seq[c]}, and the snapshot has no complete scan of what "
                       f"the previous chain minted: without one, locks {f}..{next_seq[c] - 1} count as minted and the floor must be {next_seq[c]} "
                       f"(take the snapshot from an unpruned node that renders bridge_attest sequences, or carry an unminted lock's custody at genesis)")
    return out
FLOOR_PY_END
export FLOOR_PY

# Before any note is sealed: every carry line against the derivations ($TMP, derive_wallet_addresses).
py_addresses() {
  python3 - <<'PY'
import json, os, sys
E = os.environ
exec(E["UNITS_PY"]); exec(E["CARRY_PY"])
derived, given_fps, _ = load_derived(E["TMP"])
rows = check_carry_files(E, derived, given_fps, json.load(open(E["CHAIN21_GENESIS"])))
given = sorted(r["label"] for rs in rows.values() for r in rs if r["given"])
print(f"cut-chain22: set-11 addresses: ALLOC_ADDRESSES {len(rows['ALLOC_ADDRESSES'])}, ZUSD_CARRY {len(rows['ZUSD_CARRY'])}, "
      f"FAUCET_RECIPIENTS {len(rows['FAUCET_RECIPIENTS'])} line(s) — each key= line re-derived by WALLET22 from its key file, "
      f"none an address chain 21 knew; given (SET11_GIVEN, fingerprint-checked): {', '.join(given) or 'none'}")
PY
}

# The cut record's address-derivation line (once): which binaries derived chain 22's addresses.
record_address_derivation() {   # <cut record>
  local line n
  n=$(wc -l < "$TMP/derived-wallets.tsv" | tr -d ' ')
  line="address-derivation: set 11 via WALLET22 sha256 $WALLET22_SHA256 (probe $PROBE_FP_SET11), chain 21 via WALLET sha256 $WALLET_SHA256 (probe $PROBE_FP_SET9); $n key file(s) re-derived; given: ${SET11_GIVEN:-none}"
  ! grep -qxF "$line" "$1" || return 0
  [ -z "$(tail -c1 "$1")" ] || echo >> "$1"
  printf '# written by the cut: every rand1… address in chain 22'"'"'s genesis was derived under constraint set 11\n%s\n' "$line" >> "$1"
}

# ══ snapshot: read-only reads of chain 21 and of the source endpoints ═════════════════════════
py_snapshot() {
  python3 - <<'PY'
import base64, hashlib, json, os, struct, sys, time, urllib.request, urllib.error
E = os.environ
sha = hashlib.sha256(open(E["CHAIN21_GENESIS"], "rb").read()).hexdigest()
if sha != E["CHAIN21_GENESIS_SHA256"]:
    sys.exit(f"cut-chain22: {E['CHAIN21_GENESIS']} is not chain 21's committed genesis file "
             f"(sha256 {sha[:8]}…, expected {E['CHAIN21_GENESIS_SHA256'][:8]}…)")
g21 = json.load(open(E["CHAIN21_GENESIS"]))
if g21.get("vesting"):
    sys.exit("cut-chain22: chain 21's genesis has a vesting section — this script carries none; extend it first")
BACKINGS = g21["tokens"]["tokens"][0]["backings"]

def post(url, body, headers=None):
    req = urllib.request.Request(url, json.dumps(body).encode(), {"content-type": "application/json", "user-agent": "rand-cut-chain22/1", **(headers or {})})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)

def rand(method, params=None):
    r = post(E["CHAIN21_RPC"], {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []})
    if "error" in r:
        sys.exit(f"cut-chain22: {method}: {r['error']}")
    return r["result"]

def eth_call(url, to, data):
    r = post(url, {"jsonrpc": "2.0", "id": 1, "method": "eth_call", "params": [{"to": to, "data": data}, "latest"]})
    if "error" in r:
        sys.exit(f"cut-chain22: eth_call {to} on {url}: {r['error']}")
    return int(r["result"], 16)

def tron(contract41, selector, param=""):
    r = post(E["TRON_API"] + "/wallet/triggerconstantcontract",
             {"owner_address": E["TRON_ENDPOINT41"], "contract_address": contract41,
              "function_selector": selector, "parameter": param})
    if not r.get("constant_result"):
        sys.exit(f"cut-chain22: Tron {selector} on {contract41}: {r}")
    return int(r["constant_result"][0], 16)

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
def b58(b):
    n = int.from_bytes(b, "big"); s = ""
    while n:
        n, r = divmod(n, 58); s = B58[r] + s
    return "1" * (len(b) - len(b.lstrip(b"\0"))) + s

def sol_accounts(disc_b58):
    r = post(E["SOL_RPC"], {"jsonrpc": "2.0", "id": 1, "method": "getProgramAccounts",
                            "params": [E["SOL_PROGRAM"], {"encoding": "base64", "filters": [{"memcmp": {"offset": 0, "bytes": disc_b58}}]}]})
    if "error" in r:
        sys.exit(f"cut-chain22: Solana getProgramAccounts: {r['error']}")
    return [base64.b64decode(a["account"]["data"][0]) for a in r["result"]]

snap = {"taken_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
snap["genesis_hash"] = rand("rand_getGenesisHash")
if snap["genesis_hash"] != E["CHAIN21_HASH"]:
    sys.exit(f"cut-chain22: {E['CHAIN21_RPC']} serves {snap['genesis_hash']}, not chain 21")
# A PRUNED chain-21 node (prune_floor > 0) — the only kind left: rand-archive-2 is abandoned and e
# and obs1 both report prune_floor 187556 (owner, 2026-11-19). A scan from it is accepted only on
# PRUNED_SCAN_OK=1, the floor printed loudly and named on the cut record (scan-floor:). What it
# loses (crates/randprotocol-client/src/wallet.rs `warn_pruned`, RS-1): shielded notes and spends
# are COMPLETE — the node never prunes commitments or nullifiers; only a bridge deposit, token mint,
# registration's initial mint or program payout committed below the floor whose envelope does NOT
# open is missed (an honestly sealed one is still found). A wallet missing from the scan is still
# refused by the uncovered-genesis-allocs check.
PRUNED_WHAT = ("shielded notes and spends are complete (commitments and nullifiers are never pruned); only a bridge deposit, "
               "token mint, registration mint or program payout below the floor whose envelope does not open is missed (RS-1)")
def pruned_gate(where, floor):
    if not floor:
        return
    if E.get("PRUNED_SCAN_OK") != "1":
        sys.exit(f"cut-chain22: {E['CHAIN21_RPC']} is pruned (prune_floor {floor}) — no unpruned chain-21 node exists since rand-archive-2 was "
                 f"abandoned (e and obs1 both prune below 187556). `{where}` refuses a pruned node unless PRUNED_SCAN_OK=1, which accepts it "
                 f"on the record: {PRUNED_WHAT}. Set PRUNED_SCAN_OK=1 and name `scan-floor: {floor}` on the cut record")
    print(f"cut-chain22: ⚠⚠⚠ PRUNED SCAN (PRUNED_SCAN_OK=1): {E['CHAIN21_RPC']} has pruned chain 21's blocks below height {floor} — "
          f"{PRUNED_WHAT}; the cut record must say `scan-floor: {floor}` ⚠⚠⚠", file=sys.stderr)
status = rand("rand_status")
snap["status_height"] = status["height"]
snap["prune_floor"] = int(status.get("prune_floor", 0) or 0)
pruned_gate("snapshot", snap["prune_floor"])
snap["validators"] = rand("rand_getValidators")
snap["bridge"] = rand("rand_getBridgeState")
snap["tokens"] = rand("rand_getTokens")
snap["supply"] = rand("rand_getSupply")
# Chain 21's state its own cut never had to carry (the header's OPEN 3–5), read for the cut's
# refusals and the record: the exchange, its accounts, the treasury as it stands.
snap["perps"] = rand("rand_getPerps")
snap["perp_accounts"] = rand("rand_getPerpAccounts", [{"limit": 1000}])
snap["treasury"] = rand("rand_getMultisig", [E["CHAIN21_TREASURY_ID"]])

# ── the source endpoints: next outbound sequence and custody per backing ─────────────────────
seq, custody = {}, {}
sel_seq, sel_bal, sel_fee = "0x529d15cc", "0x70a08231", "0x07311283"   # sequence(), balanceOf(address), accruedFees(address)
for chain, url in (("2", E["ETH_RPC"]), ("3", E["BSC_RPC"])):
    ep = "0x" + E[f"EMITTER_{chain}"][-40:]
    seq[chain] = eth_call(url, ep, sel_seq)
    for b in BACKINGS:
        if str(b["chain"]) != chain:
            continue
        tok = "0x" + b["token"][-40:]
        bal = eth_call(url, tok, sel_bal + "00" * 12 + ep[2:])
        fees = eth_call(url, ep, sel_fee + "00" * 12 + tok[2:])
        custody[f"{chain}:{b['token']}"] = {"balance": bal, "fees": fees, "custody": bal - fees}
tron_ep41 = "41" + E["EMITTER_4"][-40:]
os.environ["TRON_ENDPOINT41"] = tron_ep41; E = os.environ
seq["4"] = tron(tron_ep41, "sequence()")
for b in BACKINGS:
    if b["chain"] == 4:
        tok41 = "41" + b["token"][-40:]
        bal = tron(tok41, "balanceOf(address)", "00" * 12 + E["EMITTER_4"][-40:])
        fees = tron(tron_ep41, "accruedFees(address)", "00" * 12 + b["token"][-40:])
        custody[f"4:{b['token']}"] = {"balance": bal, "fees": fees, "custody": bal - fees}
# Solana: Config (discriminator 1) carries `sequence`; each TokenRegistry (3) its `custody`.
cfgs = sol_accounts("2")
if len(cfgs) != 1:
    sys.exit(f"cut-chain22: {len(cfgs)} Solana config accounts, expected 1")
off = 1 + 32 * 3 + 1 + 32 + 4
seq["5"] = struct.unpack_from("<Q", cfgs[0], off)[0]
for acc in sol_accounts("4"):
    mint = acc[1:33].hex()
    cu, fe = struct.unpack_from("<QQ", acc, 1 + 32 + 2 + 8 * 4)
    custody[f"5:{mint}"] = {"custody": cu, "fees": fe, "mint": b58(acc[1:33])}
snap["source"] = {"emitters": {c: E[f"EMITTER_{c}"] for c in "2345"}, "next_sequence": seq, "custody": custody}
# monorepo #97: every lock chain 21 minted, per source chain, read last and up to the head at this
# moment, so that a mint `tokens` above already counts is inside the walk. The cut holds each floor
# above the highest one (FLOOR_PY).
exec(E["FLOOR_PY"])
snap["bridge_minted"] = scan_minted(rand, int(rand("rand_getHead")["height"]), snap["prune_floor"])
json.dump(snap, open(os.path.join(E["SNAP"], "chain21-state.json"), "w"), indent=1)
print(f"cut-chain22: snapshot of chain 21 at height {snap['status_height']} → {E['SNAP']}/chain21-state.json")
bm = snap["bridge_minted"]
if bm.get("unreadable"):
    print(f"cut-chain22: ⚠ minted locks NOT read: {bm['unreadable']} — the cut will hold every floor to its endpoint's next sequence", file=sys.stderr)
else:
    print(f"cut-chain22: minted locks, heights {bm['from_height']}..{bm['to_height']} ({'complete' if bm['complete'] else 'PRUNED: a lower bound'}): "
          f"highest per source chain {bm['highest']}, count {bm['count']}")
print(f"cut-chain22: source next sequences {seq}; burn_sequence {snap['bridge']['burn_sequence']}; "
      f"zUSD supply {snap['tokens']['tokens'][0]['total_supply']}")
for k, v in custody.items():
    if v["custody"]:
        print(f"cut-chain22: custody {k[:2]}…{k[-8:]} = {v['custody']}")
P, S, T = snap["perps"] or {}, snap["supply"] or {}, snap["treasury"] or {}
print(f"cut-chain22: perps: {P.get('accounts')} account(s), {P.get('pending_withdrawals')} pending withdrawal(s), proved height "
      f"{P.get('proved_height')} of {P.get('head_height')}, collateral held {P.get('collateral_held')} (counted since the v0.8.2 roll); "
      f"supply: perps_collateral_held {S.get('perps_collateral_held')}, perps_rand_held {S.get('perps_rand_held')} (empty → carried, OPEN 4)")
print(f"cut-chain22: multisig: issued {S.get('multisig_issued')}, held {S.get('multisig_rand_held')} RAND units (chain 22's treasury "
      f"balance must equal the held figure — carried, OPEN 3); the treasury "
      f"{E['CHAIN21_TREASURY_ID'][:12]}… threshold {T.get('threshold')}, nonce {T.get('nonce')}, vault {T.get('vault')}; "
      f"program vaults hold {S.get('program_rand_held')} RAND units (dropped); total_supply {S.get('total_supply')}")
PY
}

# ══ balances: every wallet the operator holds, scanned on chain 21 → the RAND carry list ══════
# Read-only toward the chain; it does write each wallet's note store (<key>.notes.json) as any
# `rand sync` does. The key files are opened by `rand` only — this script never reads them.
py_balances() {
  python3 - <<'PY'
import glob, json, os, re, subprocess, sys, time, urllib.request
E = os.environ
exec(E["UNITS_PY"])
def rpc(method):
    req = urllib.request.Request(E["CHAIN21_RPC"], json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": []}).encode(),
                                 {"content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)["result"]
if rpc("rand_getGenesisHash") != E["CHAIN21_HASH"]:
    sys.exit(f"cut-chain22: {E['CHAIN21_RPC']} is not chain 21")
status0 = rpc("rand_status")
# A PRUNED chain-21 node (prune_floor > 0) — the only kind left: rand-archive-2 is abandoned and e
# and obs1 both report prune_floor 187556 (owner, 2026-11-19). A scan from it is accepted only on
# PRUNED_SCAN_OK=1, the floor printed loudly and named on the cut record (scan-floor:). What it
# loses (crates/randprotocol-client/src/wallet.rs `warn_pruned`, RS-1): shielded notes and spends
# are COMPLETE — the node never prunes commitments or nullifiers; only a bridge deposit, token mint,
# registration's initial mint or program payout committed below the floor whose envelope does NOT
# open is missed (an honestly sealed one is still found). A wallet missing from the scan is still
# refused by the uncovered-genesis-allocs check.
PRUNED_WHAT = ("shielded notes and spends are complete (commitments and nullifiers are never pruned); only a bridge deposit, "
               "token mint, registration mint or program payout below the floor whose envelope does not open is missed (RS-1)")
def pruned_gate(where, floor):
    if not floor:
        return
    if E.get("PRUNED_SCAN_OK") != "1":
        sys.exit(f"cut-chain22: {E['CHAIN21_RPC']} is pruned (prune_floor {floor}) — no unpruned chain-21 node exists since rand-archive-2 was "
                 f"abandoned (e and obs1 both prune below 187556). `{where}` refuses a pruned node unless PRUNED_SCAN_OK=1, which accepts it "
                 f"on the record: {PRUNED_WHAT}. Set PRUNED_SCAN_OK=1 and name `scan-floor: {floor}` on the cut record")
    print(f"cut-chain22: ⚠⚠⚠ PRUNED SCAN (PRUNED_SCAN_OK=1): {E['CHAIN21_RPC']} has pruned chain 21's blocks below height {floor} — "
          f"{PRUNED_WHAT}; the cut record must say `scan-floor: {floor}` ⚠⚠⚠", file=sys.stderr)
prune_floor = int(status0.get("prune_floor", 0) or 0)
pruned_gate("balances", prune_floor)
def rand(key, *args):
    p = subprocess.run([E["WALLET"], "--rpc", E["CHAIN21_RPC"], "--key", key, *args], capture_output=True, text=True)
    if p.stderr.strip():
        print(p.stderr.strip(), file=sys.stderr)   # RS-1's pruned-node warning, the rescan notice: never swallowed
    if p.returncode != 0:
        sys.exit(f"cut-chain22: rand {' '.join(args)} for {key}: {p.stderr.strip()}")
    return p.stdout
def address22(key):
    """The key file's chain-22 address: WALLET22 (set 11) derives it — never the chain-21 one the scan reads."""
    p = subprocess.run([E["WALLET22"], "--key", key, "address"], capture_output=True, text=True)
    a = (p.stdout.splitlines() or [""])[0].strip()
    if p.returncode != 0 or not a.startswith("rand1"):
        sys.exit(f"cut-chain22: WALLET22 address for {key}: {p.stderr.strip()[:200]}")
    return a
files = []
for d in E["WALLETS_DIRS"].split():
    if os.path.isdir(d):
        files += sorted(glob.glob(os.path.join(d, "*.key.json")))
    else:
        print(f"cut-chain22: {d} does not exist — skipped")
if not files:
    sys.exit("cut-chain22: no *.key.json under WALLETS_DIRS")
height0 = status0["height"]
by_addr, pending_by_wallet = {}, []
sync = ["sync", "--rescan"] if E.get("BALANCES_RESCAN", "1") == "1" else ["sync"]
for f in files:
    label = os.path.basename(f)[: -len(".key.json")]
    addr = rand(f, "address").splitlines()[0].strip()
    addr22 = address22(f)
    if addr22 == addr:
        sys.exit(f"cut-chain22: {f} derives one address under WALLET and WALLET22 — the two binaries are one constraint set")
    rand(f, *sync)
    out = rand(f, "balance")
    line = next((l for l in out.splitlines() if l.startswith("balance: ") and l.endswith(" RAND")), None)
    if line is None:
        sys.exit(f"cut-chain22: could not read a balance for {f}: {out!r}")
    ru = units(line[len("balance: "):-len(" RAND")])
    zo = rand(f, "asset-balance", "1").strip()
    zu = int(zo.split()[2]) if zo.startswith("asset 1: ") else 0
    pend = []
    for nline in rand(f, "notes").splitlines():
        cols = re.split(r"  +", nline.strip())
        if len(cols) < 6 or cols[0] == "index":
            continue
        if cols[5] != "-":
            pend.append((cols[1], cols[2], cols[5]))
    if pend:
        pending_by_wallet.append((label, pend))
    row = {"label": label, "address": addr, "address22": addr22, "rand_units": ru, "zusd_units": zu, "file": os.path.abspath(f)}
    prev = by_addr.get(addr)
    if prev and (prev["rand_units"], prev["zusd_units"]) != (ru, zu):
        sys.exit(f"cut-chain22: {prev['file']} and {f} are one address with different balances — reconcile the note stores")
    if not prev:
        by_addr[addr] = row
    print(f"cut-chain22:   {label:<24} {fmt(ru):>18} RAND  {zu:>12} zUSD units{'  (duplicate key file)' if prev else ''}")
height1 = rpc("rand_status")["height"]
if pending_by_wallet and not E.get("PENDING_OK"):
    detail = "; ".join(f"{label}: " + ", ".join(f"asset {a} amount {amt} ({since})" for a, amt, since in rows) for label, rows in pending_by_wallet)
    sys.exit(f"cut-chain22: pending note(s) would be dropped from the carry silently: {detail} — wait for them to "
             f"clear (or fail) and re-run, or set PENDING_OK=1 to drop them")
elif pending_by_wallet:
    detail = "; ".join(f"{label}: " + ", ".join(f"asset {a} amount {amt}" for a, amt, _ in rows) for label, rows in pending_by_wallet)
    print(f"cut-chain22: ⚠ dropping pending note(s) (PENDING_OK=1): {detail}")
rows = sorted(by_addr.values(), key=lambda r: r["label"])
carry = [r for r in rows if r["rand_units"] > 0]
labels = [r["label"] for r in carry]
if len(set(labels)) != len(labels):
    sys.exit("cut-chain22: two wallets with one label — rename a key file")
total = sum(r["rand_units"] for r in carry)

# ── chain 21's own genesis alloc notes this scan does not cover ────────────────────────────────
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
def b58decode(s):
    n = 0
    for c in s:
        i = B58.find(c)
        if i < 0:
            sys.exit(f"cut-chain22: {s!r} is not base58")
        n = n * 58 + i
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + body
scanned_pks = set()
for addr in by_addr:
    if addr.startswith("rand1"):
        raw = b58decode(addr[len("rand1"):])
        if len(raw) >= 32:
            scanned_pks.add(raw[:32].hex())
g21 = json.load(open(E["CHAIN21_GENESIS"]))
alloc_pks = {n["opening"]["pk"]: n["amount"] for n in g21["alloc"] if n.get("opening", {}).get("asset", 0) == 0}
uncovered = [{"pk": pk, "amount": amt} for pk, amt in alloc_pks.items() if pk not in scanned_pks]
if uncovered:
    print("cut-chain22: uncovered genesis allocs (no scanned wallet's pk matches — the cut refuses "
          "unless UNCOVERED_ALLOCS_OK=1): " + ", ".join(f"{u['pk'][:12]}… ({u['amount']})" for u in uncovered))

json.dump({"chain21_hash": E["CHAIN21_HASH"], "taken_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "height_from": height0, "height_to": height1, "wallets": rows, "carried_rand_units": total,
           "wallet22_sha256": E.get("WALLET22_SHA256", ""), "wallet_sha256": E.get("WALLET_SHA256", ""),
           "uncovered_genesis_allocs": uncovered, "rescanned": sync == ["sync", "--rescan"], "prune_floor": prune_floor},
          open(os.path.join(E["SNAP"], "balances.json"), "w"), indent=1)
os.makedirs(os.path.dirname(E["ALLOC_ADDRESSES"]) or ".", exist_ok=True)
with open(E["ALLOC_ADDRESSES"], "w") as out:
    out.write(f"# chain-22 RAND carry: chain-21 balances at heights {height0}..{height1}, `balances` step\n"
              f"# <label> <SET-11 address: WALLET22 sha256 {E.get('WALLET22_SHA256', '?')[:16]}…> <RAND> key=<key file> c21=<the chain-21 address scanned>\n"
              f"# the cut re-derives each address from its key file; never edit an address by hand\n")
    for r in carry:
        out.write(f"{r['label']} {r['address22']} {fmt(r['rand_units'])} key={r['file']} c21={r['address']}\n")
print(f"cut-chain22: {len(carry)} wallet(s) with RAND, Σ {fmt(total)} RAND → {E['ALLOC_ADDRESSES']} (+ {E['SNAP']}/balances.json)")
z = [r for r in rows if r["zusd_units"]]
if z:
    op_total = sum(r["zusd_units"] for r in z)
    print(f"cut-chain22: zUSD held by operator wallets: " + ", ".join(f"{r['label']} {r['zusd_units']}" for r in z) + f" (Σ {op_total})")
    print("cut-chain22: their ZUSD_CARRY lines, at the set-11 addresses (key= lines; a holder whose key is not here sends a given= line):")
    for r in z:
        print(f"    {r['label']} {r['address22']} {fmt(r['zusd_units'], 8)} key={r['file']}")
    if os.path.isfile(E["ZUSD_CARRY"]):
        try:
            carry_total = sum(units(a, 8) for _, _, a in alloc_lines(E["ZUSD_CARRY"]))
        except SystemExit as e:
            print(f"cut-chain22: ⚠ {E['ZUSD_CARRY']} is not a chain-22 carry file ({e}) — write it with set-11 addresses (key= / given=) before the cut")
            carry_total = None
        if carry_total is not None and carry_total != op_total:
            print(f"cut-chain22: ⚠ Σ operator-wallet zUSD ({op_total}) != Σ ZUSD_CARRY ({carry_total}) — "
                  f"a non-operator holder (e.g. Anish's wallet) legitimately differs; verify by hand")
PY
}

# ══ the cut, step 1: the validators, from the chain-21 register ═══════════════════════════════
py_validators() {
  python3 - <<'PY'
import json, os, sys
E = os.environ
need = lambda c, m: c or sys.exit(f"cut-chain22: {m}")
snap = json.load(open(E["SNAPSHOT_FILE"]))
g21 = json.load(open(E["CHAIN21_GENESIS"]))
register = {v["address"]: v for v in snap["validators"]}
tsv = {}
for line in open(E["VALIDATORS_TSV"]):
    if line.startswith("#") or not line.strip():
        continue
    name, addr, pk, _peer, payout = line.rstrip("\n").split("\t")
    tsv[name] = (addr, pk, payout)
rows = []
for name in E["GENESIS_NAMES"].split():
    need(name in tsv, f"{name} is not in {E['VALIDATORS_TSV']}")
    addr, pk, payout = tsv[name]
    rows.append({"name": name, "address": addr, "public_key": pk, "payout": payout})
for name in E["BONDED"].split():
    lines = open(os.path.join(E["REGISTRATIONS"], f"{name}.txt")).read().split("\n")
    head, reg = lines[0].split(), lines[1].split()
    need(head[0] == "validator" and head[2:] == ["on", "chain", "15"] and reg[0] == "registration:", f"{name}.txt is not a chain-15 registration")
    raw = bytes.fromhex(reg[1])
    n = int.from_bytes(raw[:8], "little")
    need(n == 1312, f"{name}.txt: a {n}-byte public key, expected Dilithium2's 1312")
    addr = head[1]
    need(addr in register, f"{name} ({addr}) is not in chain 21's register")
    rows.append({"name": name, "address": addr, "public_key": raw[8:8 + n].hex(), "payout": register[addr]["payout"]})
stake = int(E["STAKE_RAND"]) * 10**9
count = int(E["VALIDATOR_COUNT"])
dropped_names = E["DROPPED_VALIDATORS"].split()
names21 = E["GENESIS_NAMES"].split() + E["CHAIN21_BONDED"].split()
need(len(rows) == count == 25, f"{len(rows)} validators assembled (VALIDATOR_COUNT {count}) — chain 22 starts with 25: chain 21's 26 without archive2")
need(len(register) == len(names21) == len(g21["validators"]) == 26,
     f"chain 21's register holds {len(register)} validators, its genesis {len(g21['validators'])} — expected chain 21's 26 (chain 22 keeps all but {', '.join(dropped_names)})")
# chain 21's validator(s) chain 22 drops: the register entry that is none of the 25 — its stake is not recreated
gone = [a for a in register if a not in {r["address"] for r in rows}]
need(len(gone) == len(dropped_names), f"chain 21's register has {len(gone)} validator(s) outside chain 22's {count}, expected {len(dropped_names)} ({', '.join(dropped_names)})")
g21_dropped = [v for n, v in zip(names21, g21["validators"]) if n in dropped_names]
need(sorted(register[a]["payout"] for a in gone) == sorted(v["payout"] for v in g21_dropped),
     f"the register entry chain 22 drops does not pay out where chain 21's genesis {', '.join(dropped_names)} does — the wrong validator is missing")
for a in gone:
    d = register[a]
    print(f"cut-chain22: ⚠ DROPPED validator ({', '.join(dropped_names)}, owner 2026-11-19): {a[:16]}… — its chain-21 stake {d['stake']} units"
          f"{' and ' + str(d.get('rewards')) + ' unwithdrawn reward units' if int(d.get('rewards', '0') or 0) else ''} NOT recreated on chain 22 (the record's drops: names it)")
for r in rows:
    live = register.get(r["address"])
    need(live is not None, f"{r['name']} ({r['address']}) is not in chain 21's register")
    need(live["payout"] == r["payout"], f"{r['name']}: payout differs from chain 21's register")   # still the chain-21 (set-9) payout here
    need(int(live["stake"]) == stake and not live["pending"], f"{r['name']}: chain 21 stake {live['stake']} / pending {live['pending']}, not a plain {stake}")
    need(live["active"], f"{r['name']} is not active on chain 21")
    need(int(live.get("rewards", "0")) == 0 or E.get("REWARDS_DROPPED_OK"),
         f"{r['name']}: chain 21 shows {live['rewards']} unwithdrawn reward units — withdraw them before the cut "
         f"(rewards are not carried), or set REWARDS_DROPPED_OK=1 to drop them")
need(len({r["public_key"] for r in rows}) == count and len({r["address"] for r in rows}) == count, "a validator twice")
# Constraint set 11 (header, "EVERY SHIELDED ADDRESS"): a payout is a shielded address, and chain 21's
# (above, `payout`) is SET 9 — rewards paid there are unspendable by a set-11 wallet. Each validator's
# chain-22 payout is WALLET22's derivation of the payout key file whose WALLET (set-9) derivation IS
# its chain-21 payout (PAYOUT_KEYS_DIRS/<name>.key.json; derive_wallet_addresses).
exec(E["UNITS_PY"]); exec(E["CARRY_PY"])
derived, _, payout_keys = load_derived(E["TMP"])
for r in rows:
    r["payout21"] = r["payout"]
    hits = sorted({derived[k][0] for k in payout_keys.get(r["name"], []) if k in derived and derived[k][1] == r["payout21"]})
    need(payout_keys.get(r["name"]), f"{r['name']}: no payout key file {r['name']}.key.json under PAYOUT_KEYS_DIRS ({E['PAYOUT_KEYS_DIRS']}) — "
                                     f"its chain-21 payout is a set-9 address; chain 22 pays it at the set-11 address WALLET22 derives from that key")
    need(hits, f"{r['name']}: none of its payout key files ({', '.join(payout_keys[r['name']])}) derives its chain-21 payout {r['payout21'][:16]}… under WALLET "
               f"— not this validator's payout key; refusing to guess its set-11 payout")
    need(len(hits) == 1, f"{r['name']}: two payout key files derive its chain-21 payout but different set-11 addresses — impossible for one key; check PAYOUT_KEYS_DIRS")
    r["payout"] = hits[0]
    need(r["payout"] != r["payout21"], f"{r['name']}: the set-11 payout is the chain-21 one — WALLET22 is not set 11")
need(len({r["payout"] for r in rows}) == len({r["payout21"] for r in rows}), "two validators' payouts collapse onto one set-11 address")
total_rewards = sum(int(register[r["address"]].get("rewards", "0")) for r in rows)
if total_rewards:
    print(f"cut-chain22: ⚠ dropping {total_rewards} unwithdrawn reward unit(s) across the register (REWARDS_DROPPED_OK=1)")
need([(v["public_key"], v["payout"]) for n, v in zip(names21, g21["validators"]) if n not in dropped_names] == [(r["public_key"], r["payout21"]) for r in rows],
     f"the {count} are not chain 21's genesis validators without {', '.join(dropped_names)} (keys, payouts or order)")
json.dump(rows, open(os.path.join(E["TMP"], "validators.json"), "w"))
with open(os.path.join(E["TMP"], "validator-args"), "w") as f:
    for r in rows:
        f.write(f"--validator\n{r['public_key']},{E['STAKE_RAND']},{r['payout']}\n")
t = g21["tokens"]
json.dump({"registration_fee": t["registration_fee"], "mint_cap_per_day": t["mint_cap_per_day"], "tokens": []},
          open(os.path.join(E["TMP"], "tokens.json"), "w"))
print(f"cut-chain22: {count} validators × {E['STAKE_RAND']} RAND (quorum {E['VALIDATOR_QUORUM']}), equal to chain 21's register at height {snap['status_height']} without {', '.join(dropped_names)}; "
      f"each payout at its SET-11 address (WALLET22, from the payout key file whose set-9 address is the chain-21 payout)")
PY
}

# ══ the cut, step 1b: the treasury — TREASURY → $TMP/multisig.json (the `--multisig` file) ═════
# Exactly 6 signers in the file's order, `threshold 5` (5 of 6: the owner's rule, decided for chain 22
# on 2026-11-19), and a `balance` in RAND (the exact units() rule) that EQUALS chain 21's
# rand_getSupply.multisig_rand_held at the snapshot — the register's RAND is CARRIED, not new
# issuance (OPEN 3). The six keys must be distinct and NONE of them one of chain 21's treasury
# signers (its genesis three, or the live ones the snapshot read): chain 22's treasury is a fresh
# key set. A key that is a validator's (chain 21's register, which is chain 22's), a bridge
# guardian's or the pause key is refused too — a treasury signer is a person's own key. The salt is
# 32 fresh random bytes, every run (TREASURY_SALT only for the selftest's reproducibility), so the
# chain-22 id differs from chain 21's anyway (the id binds the chain id and the signers).
# `max_accounts` (MSA-4) is MULTISIG_MAX_ACCOUNTS, written unless AUDIT_V10_SKIPPED.
py_treasury() {
  python3 - <<'PY'
import json, os, re, secrets, sys
E = os.environ
exec(E["UNITS_PY"])
def need(cond, msg):
    if not cond:
        sys.exit(f"cut-chain22: {E['TREASURY']}: {msg}")
signers, thresholds, balances = [], [], []
for n, line in enumerate(open(E["TREASURY"]), 1):
    f = line.split()
    if not f or f[0].startswith("#"):
        continue
    if f[0] == "signer":
        need(len(f) == 3, f"line {n}: \"signer <name> <public key hex>\", got {len(f) - 1} field(s)")
        need(re.fullmatch(r"[0-9a-f]{2624}", f[2]), f"line {n}: signer {f[1]}'s key is not a Dilithium2 public key (2624 lowercase hex characters)")
        signers.append((f[1], f[2]))
    elif f[0] == "threshold":
        need(len(f) == 2 and f[1].isdigit(), f"line {n}: \"threshold <n>\"")
        thresholds.append(int(f[1]))
    elif f[0] == "balance":
        need(len(f) == 2, f"line {n}: \"balance <RAND>\"")
        balances.append(units(f[1]))
    else:
        need(False, f"line {n}: {f[0]!r} — a line is `signer`, `threshold` or `balance`")
want_n, want_t = int(E["TREASURY_SIGNERS"]), int(E["TREASURY_THRESHOLD"])
need((want_n, want_t) == (6, 5), f"TREASURY_SIGNERS/TREASURY_THRESHOLD are {want_n}/{want_t}, not the decided 6/5 (a multisig is always 5 of 6)")
need(len(signers) == want_n, f"{len(signers)} signer line(s) — the treasury is exactly {want_n} signers ({want_t} of {want_n})")
need(thresholds == [want_t], f"threshold {thresholds or 'missing'} — the treasury's threshold is {want_t} ({want_t} of {want_n}; one `threshold {want_t}` line)")
need(len(balances) == 1, f"{len(balances)} balance line(s), expected one")
balance = balances[0]
names = [s[0] for s in signers]
pks = [s[1] for s in signers]
need(len(set(names)) == len(names), "a signer name twice")
need(len(set(pks)) == len(pks), f"a signer key listed twice — one key in two positions makes {want_t} of {want_n} weaker than it says")
known = {}
for v in json.load(open(os.path.join(E["TMP"], "validators.json"))):
    known[v["public_key"]] = f"validator {v['name']}"
g21 = json.load(open(E["CHAIN21_GENESIS"]))
snap = json.load(open(E["SNAPSHOT_FILE"]))
for b in (g21["bridge"], snap["bridge"]):
    for i, k in enumerate(b["pq_guardians"]):
        known[k] = f"bridge PQ guardian {i}"
    known[b["pause_key"]] = "the bridge pause key"
for name, pk in signers:
    need(pk not in known, f"signer {name}'s key is {known.get(pk)}'s — a treasury signer holds a key of its own")
# chain 21's treasury: its genesis signers and the live ones the snapshot read (a rotation moves
# them) — chain 22's six are a FRESH key set, none of them either.
a21 = g21["multisig"]["accounts"][0]
live = snap.get("treasury") or {}
c21 = {pk: f"chain 21's treasury signer {i} (its genesis)" for i, pk in enumerate(a21["signers"])}
for i, pk in enumerate(live.get("signers") or []):
    c21.setdefault(pk, f"chain 21's treasury signer {i} (live, after a rotation)")
for name, pk in signers:
    need(pk not in c21, f"signer {name}'s key is {c21.get(pk)} — chain 22's treasury is six NEW keys, none of chain 21's")
# The balance: CARRIED from chain 21's multisig register, exactly (OPEN 3).
sup = snap.get("supply") or {}
need(str(sup.get("multisig_rand_held", "")).isdigit(), "the snapshot has no rand_getSupply.multisig_rand_held — re-take it with this script's `snapshot`")
held = int(sup["multisig_rand_held"])
need(balance == held, f"balance {fmt(balance)} RAND = {balance} units is not chain 21's multisig_rand_held {fmt(held)} RAND = {held} units at the "
                      f"snapshot (height {snap.get('status_height')}) — the treasury's RAND is carried from chain 21's register, exactly (OPEN 3)")
need(balance > 0, "balance 0 — chain 21's register holds no RAND to carry (OPEN 3)")
salt = E.get("TREASURY_SALT") or secrets.token_hex(32)
need(re.fullmatch(r"[0-9a-f]{64}", salt), "TREASURY_SALT is not 64 hex")
need(salt != a21["salt"], "the salt is chain 21's treasury salt — every cut draws a fresh one")
section = {"create_fee": E["MULTISIG_CREATE_FEE"],
           "accounts": [{"salt": salt, "signers": pks, "threshold": want_t, "balance": str(balance)}]}
if not E.get("AUDIT_V10_SKIPPED"):
    cap = E.get("MULTISIG_MAX_ACCOUNTS", "")
    need(cap.isdigit() and int(cap) >= len(section["accounts"]),
         f"MULTISIG_MAX_ACCOUNTS {cap!r} is not a count ≥ {len(section['accounts'])} (the seeded treasury counts) — OPEN 2, the operator's")
    section["max_accounts"] = int(cap)
json.dump(section, open(os.path.join(E["TMP"], "multisig.json"), "w"), indent=1)
with open(os.path.join(E["TMP"], "treasury-args"), "w") as f:
    f.write(f"--salt\n{salt}\n--threshold\n{want_t}\n")
    for pk in pks:
        f.write(f"--signer\n{pk}\n")
open(os.path.join(E["TMP"], "treasury-balance"), "w").write(str(balance))
print(f"cut-chain22: treasury: {want_t} of {want_n} ({', '.join(f'{n} {pk[:8]}…' for n, pk in signers)}; six new keys, none of chain 21's), "
      f"balance {fmt(balance)} RAND = {balance} units (CARRIED from chain 21's multisig register), salt {salt}"
      f"{', max_accounts ' + str(section['max_accounts']) if 'max_accounts' in section else ''}")
print(f"cut-chain22: chain 21's treasury for comparison: {a21['threshold']} of {len(a21['signers'])}, issued {fmt(int(a21['balance']))} RAND at its genesis; "
      f"live vault {live.get('vault')}; register multisig_rand_held {fmt(held)} RAND — its account (id, signers, nonce) is replaced, its RAND carried")
PY
}

# ══ the cut, step 1c: the perps section — markets → genesis words → root; the section file ══════
# PERPS_STEP=markets writes $TMP/perps-markets.json (the bare `{"markets": […]}` perp-prover
# genesis-state reads); PERPS_STEP=section writes $TMP/perps.json from PERPS_JSON, EXPECT_ENGINE_HC
# and PERP_GENESIS_ROOT, in PerpsConfig's field order, then — unless AUDIT_V10_SKIPPED — the new
# fields: bound_payouts, sparse_windows, max_window_heights (PERPS_MAX_WINDOW_HEIGHTS),
# engine_program_log_height (ENGINE_PROGRAM_LOG_HEIGHT, from `rand perp image-hc`) and
# max_pending_digests (PERPS_MAX_PENDING_DIGESTS, OPEN 8) and state_proof_keys (PERPS_STATE_PROOF_KEYS_JSON,
# CON-601); never initial_collateral (OPEN 4). py_splice puts it into the file.
py_perps() {
  python3 - <<'PY'
import json, os, re, sys
E = os.environ
d = json.loads(E["PERPS_JSON"])
if E["PERPS_STEP"] == "markets":
    json.dump({"markets": d["markets"]}, open(os.path.join(E["TMP"], "perps-markets.json"), "w"))
    sys.exit(0)
root = E.get("PERP_GENESIS_ROOT", "")
if not re.fullmatch(r"[0-9a-f]{64}", root):
    sys.exit(f"cut-chain22: PERP_GENESIS_ROOT {root!r} is not 64 hex — the genesis root step did not run")
section = {k: d[k] for k in ("collateral_asset", "max_tier", "max_window_blocks", "max_block_inputs", "min_deposit")}
section.update(engine_hc=E["EXPECT_ENGINE_HC"], genesis_root=root, markets=d["markets"])
if not E.get("AUDIT_V10_SKIPPED"):
    v10 = json.loads(E["PERPS_V10_JSON"])
    mwh, eplh = E.get("PERPS_MAX_WINDOW_HEIGHTS", ""), E.get("ENGINE_PROGRAM_LOG_HEIGHT", "")
    if not (mwh.isdigit() and d["max_window_blocks"] <= int(mwh) <= 4096):
        sys.exit(f"cut-chain22: PERPS_MAX_WINDOW_HEIGHTS {mwh!r} is not in max_window_blocks..=4096 — OPEN 1, the operator's")
    if not (eplh.isdigit() and 1 <= int(eplh) <= 24):
        sys.exit(f"cut-chain22: ENGINE_PROGRAM_LOG_HEIGHT {eplh!r} is not 1..=24 — the `rand perp image-hc` step did not run")
    mpd = E.get("PERPS_MAX_PENDING_DIGESTS", "")
    if not (mpd.isdigit() and d["max_window_blocks"] <= int(mpd) <= 1048576):
        sys.exit(f"cut-chain22: PERPS_MAX_PENDING_DIGESTS {mpd!r} is not in max_window_blocks..=1048576 (PERP-5)")
    section.update(bound_payouts=v10["bound_payouts"], sparse_windows=v10["sparse_windows"],
                   max_window_heights=int(mwh), engine_program_log_height=int(eplh), max_pending_digests=int(mpd))
    # CON-601: the pinned state-proof keys, as perps_keys_step read them off the shipped files.
    try:
        spk = json.loads(E.get("PERPS_STATE_PROOF_KEYS_JSON") or "null")
    except ValueError:
        spk = None
    if not (isinstance(spk, list) and spk):
        sys.exit("cut-chain22: PERPS_STATE_PROOF_KEYS_JSON is not a list of keys — the perps_keys_step (CON-601) did not run")
    section.update(state_proof_keys=spk)
json.dump(section, open(os.path.join(E["TMP"], "perps.json"), "w"), indent=1)
PY
}

# ══ the cut, step 1d: the beacon — BEACON_TSV joined by name with the validators → $TMP/beacon.json ═
# BEACON_TSV: "<name> <commitment>" per line (blank lines and # comments skipped), the commitment
# 64 LOWERCASE hex as `rand-node beacon init` prints it. Joined by validator name against
# $TMP/validators.json (py_validators: VALIDATORS_TSV's genesis names, then BONDED's
# registrations), as the script joins every other validator datum. Refused: a malformed line, a
# name twice, a name that is no chain-22 validator, a validator with no line, a commitment listed
# for two validators. The address written is the one the validator's PUBLIC KEY derives
# ($TMP/derived-addresses.tsv, from the node; the cut refuses a TSV / registration address that
# differs — FIXTURE_ADDRESSES_OK=1, the dry run's synthetic register, warns instead). Commitments
# in validator order; the delay BEACON_COMMIT_DELAY_BLOCKS (1..=2^20). Also writes
# $TMP/beacon-record.txt, the cut record's `beacon-commitment:` lines.
py_beacon() {
  python3 - <<'PY'
import json, os, re, sys
E = os.environ
def need(cond, msg):
    if not cond:
        sys.exit(f"cut-chain22: {msg}")
tsv = E["BEACON_TSV"]
rows = json.load(open(os.path.join(E["TMP"], "validators.json")))
names = [r["name"] for r in rows]
got = {}
for n, line in enumerate(open(tsv), 1):
    f = line.split()
    if not f or f[0].startswith("#"):
        continue
    need(len(f) == 2, f"{tsv}: line {n}: {line.rstrip()!r} is not \"<validator name> <commitment>\"")
    name, c = f
    need(re.fullmatch(r"[0-9a-f]{64}", c), f"{tsv}: line {n}: {name}'s commitment {c!r} is not 64 lowercase hex characters (what `rand-node beacon init` prints)")
    need(name not in got, f"{tsv}: line {n}: {name} is listed twice — one commitment per validator")
    need(name in names, f"{tsv}: line {n}: {name} is not a chain-22 validator (GENESIS_NAMES / BONDED) — no extras")
    got[name] = c
missing = [x for x in names if x not in got]
need(not missing, f"{tsv}: no commitment for {', '.join(missing)} — every chain-22 validator has exactly one (a validator without one could never propose)")
seen = {}
for x in names:
    need(got[x] not in seen, f"{tsv}: {x} and {seen.get(got[x])} have the same commitment — each validator runs its own `rand-node beacon init`")
    seen[got[x]] = x
need(all(int(c, 16) != 0 for c in got.values()), f"{tsv}: an all-zero commitment — not what `rand-node beacon init` prints")
delay = E.get("BEACON_COMMIT_DELAY_BLOCKS", "")
need(delay.isdigit() and 1 <= int(delay) <= 1 << 20, f"BEACON_COMMIT_DELAY_BLOCKS {delay!r} is not in 1..=1048576 (OPEN 10)")
derived = {}
dpath = os.path.join(E["TMP"], "derived-addresses.tsv")
need(os.path.isfile(dpath), "no $TMP/derived-addresses.tsv — the validators' addresses were not derived from their public keys")
for line in open(dpath):
    f = line.split()
    if f:
        derived[f[0]] = f[1]
need(set(derived) == set(names), f"the derived addresses name {sorted(derived)}, not the {len(names)} validators")
mismatch = [x for x in rows if x["address"] != derived[x["name"]]]
if mismatch:
    need(E.get("FIXTURE_ADDRESSES_OK") == "1",
         "the address listed for " + ", ".join(f"{x['name']} ({x['address']} ≠ {derived[x['name']]})" for x in mismatch)
         + " is not the address of its public key — VALIDATORS_TSV / the registration is wrong")
    print(f"cut-chain22: ⚠ FIXTURE_ADDRESSES_OK: {len(mismatch)} fixture address(es) differ from the key-derived ones; the beacon lists the derived ones")
need(len(set(derived.values())) == len(names), "two validators derive one address")
section = {"commit_delay_blocks": int(delay), "commitments": [{"validator": derived[x], "commitment": got[x]} for x in names]}
json.dump(section, open(os.path.join(E["TMP"], "beacon.json"), "w"), indent=1)
with open(os.path.join(E["TMP"], "beacon-record.txt"), "w") as f:
    for x in names:
        f.write(f"beacon-commitment: {x} {derived[x]} {got[x]}\n")
print(f"cut-chain22: beacon: {len(names)} commitments from {tsv} (one per validator, all distinct), commit_delay_blocks {delay} (OPEN 10)")
PY
}

# ══ the cut, step 2: splice bridge, tokens, staking; assert every carried sum and every new field ═
py_splice() {
  python3 - <<'PY'
import copy, json, os, re, sys, time
E = os.environ
exec(E["UNITS_PY"])
out = E["OUT"]
g = json.load(open(out))
g21 = json.load(open(E["CHAIN21_GENESIS"]))
snap = json.load(open(E["SNAPSHOT_FILE"]))
sb = snap["bridge"]
warnings = []

def need(cond, msg):
    if not cond:
        sys.exit(f"cut-chain22: {msg}")

need(snap["genesis_hash"] == E["CHAIN21_HASH"], "the snapshot is not of chain 21")
need(not g21.get("vesting"), "chain 21's genesis has a vesting section — this script carries none")
need(g21.get("chain_id") == 21 and "fees" in g21 and "perps" in g21 and "multisig" in g21 and "hc_auth_multisig" in g21
     and not {"bound_payouts", "initial_collateral", "sparse_windows", "max_window_heights", "engine_program_log_height", "max_pending_digests"} & set(g21["perps"])
     and "max_accounts" not in g21["multisig"] and "refuse_panics" not in g21["program_state"] and "incremental_root" not in g21["tokens"]
     and "reference_block_window" not in g21["program_state"] and "beacon" not in g21,
     "CHAIN21_GENESIS is not chain 21's (chain id 21 with fees, perps, multisig and hc_auth_multisig; none of the fields chain 22 adds)")
b21 = g21["bridge"]
need({c: E[f"C21_EMITTER_{c}"] for c in "2345"} == b21["emitters"], "C21_EMITTER_* are not deploy/genesis-chain21.json's emitters")
# Constraint set 11: every carry line again (py_addresses ran before the notes were sealed), and the
# chain-21 addresses the backstop at the end refuses in the finished file.
exec(E["CARRY_PY"])
derived, given_fps, _ = load_derived(E["TMP"])
carry = check_carry_files(E, derived, given_fps, g21)

# ── bridge: chain 21's live values, the floors re-derived, rotation and fees chain 21's ─────────
rotated = E.get("BRIDGE_ROTATED")
for k in ("guardians", "guardian_set_index", "pq_guardians", "pause_key"):
    need(sb[k] == b21[k] or rotated, f"chain 21's live {k} differs from its genesis — a rotation; set BRIDGE_ROTATED=1 to carry the live value")
need(sb["emitter"] == b21["emitter"], "the Rand-side emitter differs from chain 21's")
need(not sb["mint_paused"], "chain 21's mints are paused — decide what chain 22 starts with")
need(sb["emitters"] == b21["emitters"], "chain 21's live emitter table differs from its genesis")
need(int(sb["rules_v2"]["global_mint_cap_per_window"]) == int(b21["rules_v2"]["global_mint_cap_per_window"])
     and int(sb["rules_v2"]["cap_window_secs"]) == int(b21["rules_v2"]["cap_window_secs"]), "rules_v2 differs from chain 21's genesis")
need(int(sb["registration_fee"]) == int(g21["tokens"]["registration_fee"]), "registration_fee differs from chain 21's")
need(sb["burn_sequence"] >= b21["burn_sequence"], "chain 21's burn sequence went backwards")
pq_guardians, guardians, pause_key = sb["pq_guardians"], sb["guardians"], sb["pause_key"]
need(len(pq_guardians) == len(guardians) == 8, f"{len(pq_guardians)} pq_guardians against {len(guardians)} guardians, expected 8 and 8")
for i, k in enumerate(pq_guardians + [pause_key]):
    need(re.fullmatch(r"[0-9a-f]{2624}", k), f"PQ key {i} is not 2624 lowercase hex characters")
need(pause_key not in pq_guardians and len(set(pq_guardians)) == 8 and len(set(guardians)) == 8, "duplicate guardian or pause key")
emitters = {c: E[f"EMITTER_{c}"] for c in "2345"}
for c, e in emitters.items():
    need(re.fullmatch(r"[0-9a-f]{64}", e), f"EMITTER_{c} is not 64 lowercase hex characters")
    need(e not in E["OLD_EMITTERS"].split(), f"EMITTER_{c} is a 2026-09-19 endpoint — never again")
need(snap["source"]["emitters"] == emitters, "the snapshot read custody/sequences at other emitters than this cut lists")
need(emitters == b21["emitters"] or E.get("EMITTERS_CHANGED") == "1",
     "the emitter table is not chain 21's (deploy/genesis-chain21.json) — EMITTERS_CHANGED=1 only for a knowingly new endpoint")
changed = [c for c in "2345" if emitters[c] != b21["emitters"][c]]

floor21 = {str(k): int(v) for k, v in (b21.get("min_inbound_sequence") or {}).items()}
allow_unminted = E.get("ALLOW_UNMINTED_LOCKS")
floor, unminted = {}, {}
for c in "2345":
    v = E[f"MIN_INBOUND_{c}"]
    next_seq = int(snap["source"]["next_sequence"][c])
    explicit = v != "auto"
    if not explicit:
        need(c not in changed, f"MIN_INBOUND_{c}=auto on a changed endpoint — give the floor explicitly")
        v = str(next_seq)
    # Sequence 0 of each redeployed endpoint (Ethereum, BNB Chain, Tron) is the operator's
    # consume-step lock: it must never mint, on any chain.
    need(c == "5" or not v.isdigit() or int(v) >= 1, f"chain {c}'s floor {v} is below 1 — the consume-step lock (sequence 0) would mint")
    need(v.isdigit() and int(v) > 0, f"chain {c}'s floor is {v!r}: a positive sequence")
    if int(v) > next_seq:
        need(c in changed and E.get("FLOOR_AHEAD_OK"),
             f"MIN_INBOUND_{c}={v} is above chain {c}'s endpoint next sequence {next_seq}: locks {next_seq}..{int(v) - 1} "
             f"would NEVER mint on chain 22 (refused on an endpoint chain 21 already trusts)")
        warnings.append(f"chain {c}: floor {v} is ahead of the endpoint's next sequence {next_seq} (FLOOR_AHEAD_OK=1)")
    if c not in changed and c in floor21:
        need(int(v) >= floor21[c], f"MIN_INBOUND_{c}={v} is below chain 21's own floor {floor21[c]} — it would re-open minted locks")
    if int(v) < next_seq:
        need(allow_unminted,
             f"chain {c}'s endpoint has emitted up to {next_seq - 1} but the floor is {v}: locks {v}..{next_seq - 1} will mint "
             f"on chain 22 — drain them on chain 21 first, or set ALLOW_UNMINTED_LOCKS=1 if they are user locks chain 21 never minted")
        unminted[c] = (int(v), next_seq - 1)
        warnings.append(f"chain {c}: locks {v}..{next_seq - 1} were emitted and are NOT below the floor — they will mint on chain 22 (ALLOW_UNMINTED_LOCKS=1)")
    if E.get("RELAYER_DONE_DIR") and c not in changed:
        d = os.path.join(E["RELAYER_DONE_DIR"], c)
        done = [int(m.group()) for m in (re.match(r"\d+", x) for x in (os.listdir(d) if os.path.isdir(d) else [])) if m]
        last = max(done) if done else floor21.get(c, 1) - 1
        need(int(v) == last + 1, f"chain {c}: the relayer's done/ says last minted {last}, the floor is {v} (last minted + 1 = {last + 1})")
    floor[c] = int(v)
need(set(floor) == set("2345"), "a replay floor for every endpoint chain 21 trusts")
# monorepo #97: the floors asserted against chain 21's own state (FLOOR_PY): what it minted (the
# snapshot's scan), what its registry holds locked per source chain — every token, a dropped one
# too — and its own floors. No override lifts a refusal here.
exec(E["FLOOR_PY"])
minted21 = snap.get("bridge_minted")
locked21 = {}
for t21 in snap["tokens"]["tokens"]:
    for lb in (t21.get("authority") or {}).get("backings") or []:
        locked21[str(lb["chain"])] = locked21.get(str(lb["chain"]), 0) + int(lb.get("locked", 0) or 0)
floor_bad = floor_refusals(floor, floor21, snap["source"]["next_sequence"], minted21, locked21, changed)
need(not floor_bad, "replay floor (monorepo #97): " + "; ".join(floor_bad))
if not minted21 or minted21.get("unreadable"):
    warnings.append("the snapshot has no scan of the locks chain 21 minted (" + ((minted21 or {}).get("unreadable") or "taken before this script read one")
                    + ") — every floor is held to its endpoint's next sequence instead, the highest value that strands nothing")
elif not minted21.get("complete"):
    warnings.append(f"the scan of chain 21's minted locks starts at height {minted21.get('from_height')} (a pruned node): it is a lower bound, "
                    f"so every floor is also held to its endpoint's next sequence")
for c in "2345":
    print(f"cut-chain22: floor, source chain {c}: {floor[c]} (endpoint next sequence {int(snap['source']['next_sequence'][c])}, chain 21's floor "
          f"{floor21.get(c, 'none')}, highest lock chain 21 minted {((minted21 or {}).get('highest') or {}).get(c, 'none seen')}, locked {locked21.get(c, 0)})")
want_floor = {c: int(v) for c, v in (x.split(":") for x in E["EXPECT_FLOORS"].split())}
if floor != want_floor:
    warnings.append(f"min_inbound_sequence is {floor}, EXPECTED {want_floor} (EXPECT_FLOORS) — confirm every difference against the endpoints before launch")
if int(sb["burn_sequence"]) != int(E["EXPECT_BURN_SEQUENCE"]):
    warnings.append(f"burn_sequence is {sb['burn_sequence']}, EXPECTED {E['EXPECT_BURN_SEQUENCE']} — a burn landed on chain 21 since; confirm its release before launch")

need(E["ROTATION_NEEDS_POSSESSION"] in ("true", "false"), "ROTATION_NEEDS_POSSESSION is true or false")
rotation = {"delay_secs": int(E["ROTATION_DELAY_SECS"]), "needs_possession": E["ROTATION_NEEDS_POSSESSION"] == "true"}
g["bridge"] = {
    "emitter": b21["emitter"],
    "guardians": guardians,
    "emitters": emitters,
    "pq_guardians": pq_guardians,
    "pause_key": pause_key,
    "rules_v2": b21["rules_v2"],
    "guardian_set_index": int(sb["guardian_set_index"]),
    "burn_sequence": int(sb["burn_sequence"]),
    "min_inbound_sequence": floor,
    "rotation": rotation,
    "fees": {"mint_bps": int(E["BRIDGE_MINT_BPS"]), "burn_bps": int(E["BRIDGE_BURN_BPS"]), "recipient": E["FEE_RECIPIENT"]},
}

# ── tokens: zUSD at genesis, locked = chain 21's per backing == custody == supply ───────────────
tok = snap["tokens"]["tokens"]
z = [t for t in tok if t["symbol"] == "zUSD" and t["index"] == 1]
need(len(z) == 1, "chain 21 does not list zUSD at index 1")
others = [t for t in tok if t is not z[0]]
need(not others or E.get("ALLOW_DROPPED_TOKENS"),
     f"chain 21 lists {len(others)} more token(s) ({', '.join(t['symbol'] for t in others)}) the cut cannot carry — set ALLOW_DROPPED_TOKENS=1 to drop them")
if others:
    warnings.append(f"dropped chain-21 tokens: {', '.join(str(t['index']) + ':' + t['symbol'] for t in others)}")
z21 = g21["tokens"]["tokens"][0]
live_backings = z[0]["authority"]["backings"]
need([(b["chain"], b["token"], b["decimals"]) for b in live_backings] == [(b["chain"], b["token"], b["decimals"]) for b in z21["backings"]],
     "chain 21's live backings differ from its genesis list")
backings = []
for lb in live_backings:
    b = {"chain": lb["chain"], "token": lb["token"], "decimals": lb["decimals"]}
    if int(lb["locked"]) > 0:
        b["locked"] = int(lb["locked"])
    backings.append(b)
locked_total = sum(b.get("locked", 0) for b in backings)
need(int(z[0]["total_supply"]) == locked_total, f"chain 21's zUSD supply {z[0]['total_supply']} != Σ locked {locked_total}")
for b in backings:
    key = f"{b['chain']}:{b['token']}"
    have = snap["source"]["custody"].get(key)
    need(have is not None, f"the snapshot has no custody reading for {key}")
    d = b["decimals"]
    if d > 8:
        need(have["custody"] % 10**(d - 8) == 0, f"custody {key} has dust below zUSD's eighth decimal")
    scaled = have["custody"] // 10**(d - 8) if d >= 8 else have["custody"] * 10**(8 - d)
    if scaled != b.get("locked", 0):
        # An unminted user lock (ALLOW_UNMINTED_LOCKS=1, above) is custody chain 21 never locked:
        # custody may exceed locked on that chain only, never fall below it.
        need(str(b["chain"]) in unminted and scaled > b.get("locked", 0),
             f"source custody {key} = {have['custody']} (= {scaled} zUSD units), chain 21 locks {b.get('locked', 0)}")
        warnings.append(f"custody {key} = {scaled} zUSD units, above chain 21's locked {b.get('locked', 0)} — the unminted lock(s) on chain {b['chain']}")

t = g["tokens"]
need(t["registration_fee"] == g21["tokens"]["registration_fee"] and t["mint_cap_per_day"] == g21["tokens"]["mint_cap_per_day"], "tokens header")
t["tokens"] = [{"name": z21["name"], "symbol": z21["symbol"], "salt": z21["salt"], "backings": backings}]
for k in ("max_tokens", "burn_registration_fee", "bound_note_value"):
    t[k] = g21["tokens"][k]
# the new tokens switch (TOK-1, `--tokens-incremental-root`): asserted below; every other switch chain 21's
need({k: v for k, v in t.items() if k not in ("tokens", "incremental_root")} == {k: v for k, v in g21["tokens"].items() if k != "tokens"},
     "the token switches are not chain 21's")

token_notes = [json.loads(l) for l in open(os.path.join(E["TMP"], "token-notes.jsonl")) if l.strip()]
need(token_notes or locked_total == 0, "ZUSD_CARRY carries no note")
notes_total = 0
for i, n in enumerate(token_notes):
    need(n.get("opening", {}).get("asset") == 1, f"token note {i} is not an asset-1 (zUSD) note with an opening")
    notes_total += n["amount"]
need(notes_total == locked_total, f"zUSD genesis notes sum to {notes_total}, backings lock {locked_total} — they must be equal")
carry_total = sum(units(a, 8) for _, _, a in alloc_lines(E["ZUSD_CARRY"]))
need(carry_total == notes_total, f"ZUSD_CARRY lists {carry_total} units, the notes made hold {notes_total}")

# ── RAND: the carry list == the scanned balances; the alloc notes == the carry list ────────────
rand_notes = [n for n in g["alloc"] if n.get("opening", {}).get("asset", 0) == 0]
need(len(rand_notes) == len(g["alloc"]), "the genesis command wrote a non-RAND alloc note")
alloc = alloc_lines(E["ALLOC_ADDRESSES"])
alloc_total = sum(units(a) for _, _, a in alloc)
need(all(units(a) > 0 for _, _, a in alloc), "ALLOC_ADDRESSES lists a zero amount")
need(sum(n["amount"] for n in rand_notes) == alloc_total and len(rand_notes) == len(alloc),
     f"the RAND alloc notes ({len(rand_notes)}, Σ {sum(n['amount'] for n in rand_notes)}) are not ALLOC_ADDRESSES ({len(alloc)}, Σ {alloc_total})")
bal_file = E.get("BALANCES_FILE", "")
if os.path.isfile(bal_file):
    bal = json.load(open(bal_file))
    need(bal["chain21_hash"] == E["CHAIN21_HASH"], "balances.json is not of chain 21")
    # the scan is chain 21's (set-9 addresses); each alloc line names the one it carries (c21=, checked
    # against its key file by check_carry_files) and sits at its key file's set-11 address
    scanned = sorted((w["address"], w["rand_units"]) for w in bal["wallets"] if w["rand_units"] > 0)
    listed = sorted((r["c21"], units(r["amount"])) for r in carry["ALLOC_ADDRESSES"])
    need(sum(u for _, u in scanned) == alloc_total, f"Σ alloc RAND {alloc_total} != Σ scanned balances {sum(u for _, u in scanned)}")
    need(scanned == listed, "ALLOC_ADDRESSES is not the scanned wallets one-for-one (chain-21 address, amount) — regenerate it with `balances`")
    a22 = {w["address"]: w.get("address22") for w in bal["wallets"]}
    need(all(a22.get(r["c21"]) in (None, r["address"]) for r in carry["ALLOC_ADDRESSES"]),
         "an ALLOC_ADDRESSES line's set-11 address is not the one `balances` wrote for that wallet — regenerate it with `balances`")
    uncovered = bal.get("uncovered_genesis_allocs") or []
    need(not uncovered or E.get("UNCOVERED_ALLOCS_OK"),
         "chain 21 genesis alloc(s) match no scanned wallet, so their value would be dropped silently: "
         + ", ".join(f"pk {u['pk'][:12]}… ({u['amount']})" for u in uncovered)
         + " — find the key file(s) and add its directory to WALLETS_DIRS, or set UNCOVERED_ALLOCS_OK=1 to drop them")
    if uncovered:
        warnings.append("dropped uncovered chain-21 genesis alloc(s): " + ", ".join(f"pk {u['pk'][:12]}… ({u['amount']})" for u in uncovered))
    if not bal.get("rescanned"):
        warnings.append("balances.json was NOT taken with `rand sync --rescan` (BALANCES_RESCAN=0) — a stale note store could have read low")
    rand_carry = f"== Σ scanned ({len(scanned)} wallets, heights {bal['height_from']}..{bal['height_to']})"
else:
    bal = {}
    need(E.get("NO_BALANCES"), f"no {bal_file or 'balances.json'} — run `balances` (the carry-over rule), or set NO_BALANCES=1 to cut from a hand-made list")
    rand_carry = "NOT checked against a scan (NO_BALANCES=1)"
    warnings.append("RAND allocs were not checked against scanned balances")
g["alloc"] = g["alloc"] + token_notes
# The carry scan's floor (PRUNED_SCAN_OK; the bash gate checked the record's scan-floor: line): the
# snapshot's node and the balances' node, whichever pruned higher.
scan_floor = max(int(snap.get("prune_floor", 0) or 0), int(bal.get("prune_floor", 0) or 0))
if scan_floor:
    need(E.get("PRUNED_SCAN_OK") == "1", f"the snapshot / balances were read from a node pruned below height {scan_floor} — set PRUNED_SCAN_OK=1 "
                                          f"and name `scan-floor: {scan_floor}` on the cut record (no unpruned chain-21 node exists since rand-archive-2 was abandoned)")
    warnings.append(f"PRUNED SCAN (PRUNED_SCAN_OK=1): chain 21 was scanned from height {scan_floor} — shielded notes and spends complete; a bridge "
                    f"deposit, token mint, registration mint or program payout below it whose envelope does not open is missed (RS-1)")
    rand_carry += f"; PRUNED SCAN from height {scan_floor}"
else:
    need(E.get("PRUNED_SCAN_OK") != "1", "PRUNED_SCAN_OK=1 is set, but neither the snapshot nor balances.json was read from a pruned node — unset it")

# ── chain 21's state its own cut never carried (the header's OPEN 3–5). The multisig register's RAND
# is CARRIED into chain 22's treasury (its balance == multisig_rand_held, asserted in the multisig
# block below); the perps exchange is CARRIED (EMPTY) when it holds nothing. What neither carries
# is refused unless the operator drops it knowingly, each drop then named on the cut record's
# `drops:` line (checked in bash); an override set with nothing to drop is refused, so a record
# never says "dropped" of what was carried ──────────────────────────────────────────────────────────
sup = snap.get("supply") or {}
held = int(sup.get("multisig_rand_held", "0") or 0)
tv = (snap.get("treasury") or {}).get("vault") or []
tv_rand = sum(int(v["amount"]) for v in tv if int(v.get("asset", 0)) == 0)
tv_tokens = [v for v in tv if int(v.get("asset", 0)) != 0 and int(v["amount"])]
others = held - tv_rand    # RAND in register accounts other than chain 21's treasury
if others or tv_tokens:
    need(E.get("MULTISIG_NOT_CARRIED_OK") == "1",
         f"chain 21's multisig register holds what the treasury carry cannot carry: "
         + "; ".join(x for x in (f"{fmt(others)} RAND in accounts other than the treasury (its vault {fmt(tv_rand)} of {fmt(held)} held) — "
                                 f"those accounts are not re-created, their RAND would land in chain 22's treasury" if others else "",
                                 f"token(s) {tv_tokens} in the treasury vault — only RAND is seeded at genesis" if tv_tokens else "") if x)
         + " (OPEN 3): set MULTISIG_NOT_CARRIED_OK=1 to drop it and name it on the record's drops: line")
    warnings.append(f"NOT carried (MULTISIG_NOT_CARRIED_OK=1): chain 21's multisig register beyond the treasury's RAND"
                    f"{f' — {fmt(others)} RAND of other accounts folded into chain 22 treasury, those accounts not re-created' if others else ''}"
                    f"{', tokens ' + str(tv_tokens) + ' dropped' if tv_tokens else ''}")
else:
    need(E.get("MULTISIG_NOT_CARRIED_OK") != "1",
         f"MULTISIG_NOT_CARRIED_OK=1 is set, but chain 21's multisig register holds nothing the treasury does not carry "
         f"({fmt(held)} RAND, all in the treasury's vault, no tokens) — unset it, and keep the register off the record's drops: line")
pp = snap.get("perps") or {}
pacc = (snap.get("perp_accounts") or {}).get("accounts") or []
p_busy = {"accounts": int(pp.get("accounts", 0) or 0), "listed accounts": len(pacc),
          "pending_withdrawals": int(pp.get("pending_withdrawals", 0) or 0),
          "collateral_held": int(pp.get("collateral_held", "0") or 0), "collateral_in": int(pp.get("collateral_in", "0") or 0),
          "perps_collateral_held": int(sup.get("perps_collateral_held", "0") or 0), "perps_rand_held": int(sup.get("perps_rand_held", "0") or 0)}
perps_carried_empty = not any(p_busy.values())
if not perps_carried_empty:
    need(E.get("PERPS_STATE_NOT_CARRIED_OK") == "1",
         f"chain 21's perps exchange is not empty ({', '.join(f'{k} {v}' for k, v in p_busy.items() if v)}; the ledger's collateral counters count "
         f"only since the v0.8.2 roll) — only an EMPTY exchange is carried (chain 22's engine starts from genesis-state, OPEN 4): set "
         f"PERPS_STATE_NOT_CARRIED_OK=1 to drop it, re-issue its zUSD through ZUSD_CARRY (OPEN 5), and name it on the record's drops: line")
    warnings.append(f"NOT carried (PERPS_STATE_NOT_CARRIED_OK=1): chain 21's perps exchange — " + ", ".join(f"{k} {v}" for k, v in p_busy.items() if v)
                    + (f"; account ids {', '.join(str(a.get('account', '?'))[:12] + '…' for a in pacc)} (their collateral and positions are engine state, not served by the ledger)" if pacc else ""))
else:
    need(E.get("PERPS_STATE_NOT_CARRIED_OK") != "1",
         "PERPS_STATE_NOT_CARRIED_OK=1 is set, but chain 21's perps exchange is empty (no accounts, withdrawals, collateral or RAND): "
         "it is carried (empty), nothing is dropped — unset it, and keep perps off the record's drops: line")
prog = int(sup.get("program_rand_held", "0") or 0)
if prog:
    need(E.get("PROGRAM_VAULTS_DROPPED_OK") == "1",
         f"chain 21's RPL-2 program vaults hold {fmt(prog)} RAND — program state is not carried (chain 21's record dropped it): set "
         f"PROGRAM_VAULTS_DROPPED_OK=1 to drop it and name it on the record's drops: line")
    warnings.append(f"NOT carried (PROGRAM_VAULTS_DROPPED_OK=1): {fmt(prog)} RAND in chain 21's program vaults")

# ── staking: chain 21's (the entry budget in basis points, admission by vote); no slashing ──────
s21 = g21["staking"]
need("slashing" not in s21, "chain 21's staking has `slashing` — this script carries none")
# The allowlist at SET-11 addresses (chain 21's genesis list is set 9 and is never carried as is):
# "unchanged" means its chain-21 counterparts — each key file's WALLET address, or a given line's
# c21= — are chain 21's allowlist, in order.
frows = carry["FAUCET_RECIPIENTS"]
recipients = [r["address"] for r in frows]
need(recipients, "FAUCET_RECIPIENTS lists no recipient")
counterparts = [derived[r["key"]][1] if r["key"] else r["c21"] for r in frows]
faucet_same = counterparts == s21["faucet_recipients"]
need(faucet_same or E.get("FAUCET_RECIPIENTS_CHANGED"),
     f"the faucet allowlist is not chain 21's at set-11 addresses ({len(s21['faucet_recipients'])} chain-21 entries, "
     f"{sum(1 for c in counterparts if c in s21['faucet_recipients'])} of FAUCET_RECIPIENTS' {len(recipients)} map onto them in order) — "
     f"set FAUCET_RECIPIENTS_CHANGED=1 if that is the decision")
if not faucet_same:
    warnings.append(f"faucet allowlist changed from chain 21's ({len(s21['faucet_recipients'])} → {len(recipients)})")
vals = {v["name"]: v for v in json.load(open(os.path.join(E["TMP"], "validators.json")))}
minters = []
for name in E["FAUCET_MINTERS"].split():
    need(name in vals, f"FAUCET_MINTERS names {name}, not a chain-22 validator")
    minters.append(vals[name]["address"])
need(minters and len(set(minters)) == len(minters), "faucet_minters empty or a key twice")
need(minters == s21["faucet_minters"] or E.get("FAUCET_MINTERS_CHANGED"),
     "faucet_minters differ from chain 21's (set FAUCET_MINTERS_CHANGED=1 if that is the decision)")
need(s21.get("max_stake_entry_bps_per_epoch") == 2500 and s21.get("admission_by_vote") is True
     and "max_stake_entry_per_epoch" not in s21, "chain 21's staking is not the 2500-bps budget with admission by vote")
staking = dict(s21)
staking.update(faucet_recipients=recipients, faucet_minters=minters,
               max_stake_entry_bps_per_epoch=int(E["STAKE_ENTRY_BPS"]), admission_by_vote=True)
g["staking"] = staking
g["consensus_domain"] = 1

# ── the new section: perps, spliced here beside zUSD — `rand-node genesis --perps` cannot write it
# (collateral_asset 1 names a token the base file does not list yet; see the header) ─────────────
need("perps" not in g, "the base file already has a perps section — this script splices it, after zUSD (`rand-node genesis --perps` "
     "refuses collateral_asset 1 on a base file that lists no token)")
perps_file = os.path.join(E["TMP"], "perps.json")
if not E.get("PERPS_SKIPPED"):
    need(os.path.isfile(perps_file), "no perps section to splice ($TMP/perps.json) — the genesis-root step did not run")
    g["perps"] = json.load(open(perps_file))
else:
    need(not os.path.isfile(perps_file), "PERPS_SKIPPED yet a perps section is present ($TMP/perps.json) — the genesis-root step ran")

# ── the new block context and beacon (#168 / #184, #189), spliced: `rand-node genesis` refuses the
# window on the base file (no bridge, no perps yet: unbounded block time), and the beacon needs it ─
beacon_file = os.path.join(E["TMP"], "beacon.json")
ctx_skipped = bool(E.get("BLOCK_CONTEXT_SKIPPED"))
need("reference_block_window" not in g.get("program_state", {}) and "beacon" not in g,
     "the base file already has program_state.reference_block_window or a beacon section — this script splices both")
if ctx_skipped:
    need(not os.path.isfile(beacon_file), "BLOCK_CONTEXT_SKIPPED yet a beacon section is present ($TMP/beacon.json) — the beacon step ran")
    warnings.append("BLOCK CONTEXT SKIPPED — no program_state.reference_block_window and no beacon (a build without #184 / #189); "
                    "the real cut refuses such a build; this file is NOT what chain 22 will be")
else:
    rbw = E.get("REFERENCE_BLOCK_WINDOW", "")
    need(rbw, "the beacon needs program_state.reference_block_window — REFERENCE_BLOCK_WINDOW is empty (OPEN 9)")
    need(os.path.isfile(beacon_file), "no beacon section to splice ($TMP/beacon.json) — the beacon step did not run")
    need(rbw.isdigit() and 256 <= int(rbw) <= 4096, f"REFERENCE_BLOCK_WINDOW {rbw!r} is not in 256..=4096 (OPEN 9)")
    need("program_state" in g, "no program_state section to carry reference_block_window — --program-state-cell-fee did not take")
    g["program_state"]["reference_block_window"] = int(rbw)
    g["beacon"] = json.load(open(beacon_file))

order = ["chain_id", "timestamp_ms", "validators", "alloc", "faucet", "confidential", "fri_profile",
         "hc_bundle", "bridge", "tokens", "aggregation", "consensus_domain", "staking", "epoch_blocks",
         "max_program_words", "max_proof_bytes", "max_block_bytes", "max_call_envelope_bytes",
         "max_program_public_words", "envelope_bytes", "vesting", "hardening_v6", "hc_auth", "gas",
         "testnet", "binding_domain", "proof_window_blocks", "program_state", "fees", "perps", "multisig",
         "hc_auth_multisig",   # 712c6336
         "beacon"]             # Genesis's last field (PR #189): a file that has it lists it last
unknown = [k for k in g if k not in order]
need(not unknown, f"the genesis command wrote fields this script does not know: {unknown}")
g = {k: g[k] for k in order if k in g}

# ── assertions over the bytes that ship ───────────────────────────────────────────────────────
need(g["chain_id"] == int(E["CHAIN_ID"]) == 22, f"chain_id is {g['chain_id']}")
need(g.get("hardening_v6") is True, "hardening_v6 is not true — --hardening-v6 did not take")
need(g["hc_bundle"] == E["HC_REPORTED"], "hc_bundle is not what this rand-node reports")
# Constraint set 11 moved every guest digest (Grain constants): chain 22 names set 11's, chain 21 set 9's.
need(g["hc_bundle"] == E["EXPECT_HC_BUNDLE"] == "00782b22b1efdf6bbc4d9001b27baa28c03e75732090c6ccd494ddd1365c141e" and g21["hc_bundle"] == "60af094acfe65d85fdb18fb3d06cf9085dcf28c96e59e87f1ee527226e6e3fce",
     f"hc_bundle {g['hc_bundle']} is not constraint set 11's bundle guest v3")
need(g.get("hc_auth") == E["EXPECT_HC_AUTH"] == "8373994c200819c899236f822f0315efea213b3506a1df0785544a6c90a46078" and g21.get("hc_auth") == "1e4e347f44cf86750b30a9a4bdf9ec9256efe353d4ff8017451eca7d195639c1",
     f"hc_auth {g.get('hc_auth')} is not constraint set 11's auth guest")
need(g["faucet"] is True and g["confidential"] is True and g["fri_profile"] == "production", "faucet/confidential/fri_profile wrong")
need("aggregation" not in g, "an aggregation section is present — none belongs in chain 22")
need("vesting" not in g, "a vesting section is present — none belongs in chain 22")
need(g.get("envelope_bytes") == int(E["ENVELOPE_BYTES"]) == 1860 == g21.get("envelope_bytes"), f"envelope_bytes is {g.get('envelope_bytes')!r}, not 1860")
for i, n in enumerate(g["alloc"]):
    size = sum(len(v) // 2 for v in n["envelope"].values())
    need(size == 1860, f"alloc note {i}'s envelope is {size} B, not 1860 — sealed in the legacy format (alloc-note without --envelope-bytes?)")
# ── chain 21's fees section (docs/fees.md §1.3), burn_base + burn_floor, never the subsidy ─────────
fees_section = g.get("fees")
need(not (fees_section or {}).get("subsidy_net_of_fees"),
     "fees.subsidy_net_of_fees is set — it needs an aggregation section, and this build refuses a genesis with one "
     "at startup until the admitted shape is re-measured against the hidden-asset bundle (b053a76); chain 22 "
     "carries chain 21's burn_base and burn_floor only")
want_fees = json.loads(E["FEES_JSON"])
same_json = lambda a, b: json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)   # 1 is not true
need(same_json(want_fees, {"burn_base": True, "burn_floor": True}), f"FEES_JSON is {want_fees!r}, not chain 21's {{burn_base: true, burn_floor: true}}")
need(same_json(fees_section, want_fees) and same_json(fees_section, g21["fees"]),
     f"fees is {fees_section!r}, not chain 21's {{'burn_base': True, 'burn_floor': True}} — --fees did not take")
# ── perps (docs/perps.md): chain 21's section, plus the new audit-v10 fields ─────────────────────────
PERPS_DECIDED = {"collateral_asset": 1, "max_tier": 18, "max_window_blocks": 64, "max_block_inputs": 24, "min_deposit": 100000000,
                 "markets": [{"id": 0, "symbol": "BTC-PERP", "lot": 100000, "tick": 100000000, "max_leverage": 20,
                              "maintenance_bps": 250, "taker_fee_bps": 5, "maker_fee_bps": 2}]}
ENGINE_HC_DECIDED = E["ENGINE_HC_DECIDED"]   # set 11 (482215a8…): chain 21's image under the Grain constants
ENGINE_HC_CHAIN21 = E["ENGINE_HC_CHAIN21"]   # set 9 (f286a611…): what chain 21's genesis names
PERP_GENESIS_ROOT_DECIDED = E["PERP_GENESIS_ROOT_DECIDED"]   # set 11 (a45d8fda…): the recorded root
need(ENGINE_HC_DECIDED == "482215a8df02dff341265c38212c47e23fc8bfb3c3297afe9c385d6a63e65073" != ENGINE_HC_CHAIN21
     == "f286a61171e274278ec8d18d7853e5f36799ed8dc5a3e31e0077ad89ef1d1573"
     and PERP_GENESIS_ROOT_DECIDED == "a45d8fdab8cf7dab972e76dd6a7a18d9e82fc8210afab672a161ee60021698b4" != E["PERP_GENESIS_ROOT_CHAIN21"]
     == "da0e3a53d93e50ec03fa40c6d2bd3dad8b9c7b4f542175e86a1dea567cbb9846",
     "the decided engine / genesis root constants were edited — set 11's 482215a8… / a45d8fda… and chain 21's f286a611… / da0e3a53…")
V10_FIELDS = ("bound_payouts", "sparse_windows", "max_window_heights", "engine_program_log_height", "max_pending_digests", "state_proof_keys")
need(same_json(json.loads(E["PERPS_JSON"]), PERPS_DECIDED), "PERPS_JSON is not chain 21's perps section (BTC-PERP on zUSD, 20x / 250 bps, tier 18, 24 inputs)")
need(same_json(json.loads(E["PERPS_V10_JSON"]), {"bound_payouts": True, "sparse_windows": True}),
     "PERPS_V10_JSON is not the decided {bound_payouts: true, sparse_windows: true} (PERP-6, PERP-101)")
need(E["PERPS_MAX_PENDING_DIGESTS"] == "65536", f"PERPS_MAX_PENDING_DIGESTS is {E['PERPS_MAX_PENDING_DIGESTS']!r}, not the decided 65536 (PERP-5, OPEN 8)")
need(E["EXPECT_ENGINE_PROGRAM_LOG_HEIGHT"] == "14", f"EXPECT_ENGINE_PROGRAM_LOG_HEIGHT is {E['EXPECT_ENGINE_PROGRAM_LOG_HEIGHT']}, not the pinned engine's 14")
p21 = g21["perps"]
need(same_json({k: v for k, v in p21.items() if k not in ("engine_hc", "genesis_root")}, PERPS_DECIDED) and p21["engine_hc"] == ENGINE_HC_CHAIN21
     and p21["genesis_root"] == E["PERP_GENESIS_ROOT_CHAIN21"],
     "chain 21's genesis perps section is not the decided one (CHAIN21_GENESIS?)")
perps = g.get("perps")
v10_skipped = bool(E.get("AUDIT_V10_SKIPPED"))
if E.get("PERPS_SKIPPED"):
    need(perps is None, "PERPS_SKIPPED yet a perps section is present")
    warnings.append("PERPS SKIPPED — no PERP_PROVER for the engine's genesis root; the real cut refuses that; this file is NOT "
                    "what chain 22 will be")
else:
    need(perps is not None, "no perps section in the finished file — the splice did not take")
    want_keys = set(PERPS_DECIDED) | {"engine_hc", "genesis_root"} | (set() if v10_skipped else set(V10_FIELDS))
    need(set(perps) == want_keys, f"perps carries the fields {sorted(perps)}, not {sorted(want_keys)}"
         + (" — initial_collateral is for a seeded engine; chain 22's starts from genesis-state (OPEN 4)" if "initial_collateral" in perps else ""))
    need(perps["collateral_asset"] == 1, f"perps.collateral_asset is {perps['collateral_asset']!r}, not 1 (zUSD) — chain 21's zUSD collateral")
    toks = g["tokens"]["tokens"]
    need(len(toks) >= 1 and toks[0]["symbol"] == "zUSD", "tokens.tokens[0] is not zUSD — collateral_asset 1 (FIRST_TOKEN_INDEX) would name another token")
    need(len(perps["markets"]) == 1, f"perps lists {len(perps['markets'])} markets — chain 22 has chain 21's one, BTC-PERP")
    for m in perps["markets"]:
        need(m["max_leverage"] >= 1 and m["maintenance_bps"] * m["max_leverage"] < 10000,
             f"market {m['symbol']}: maintenance {m['maintenance_bps']} bps is at or above the initial margin {10000 // max(m['max_leverage'], 1)} bps "
             f"that {m['max_leverage']}x implies (perp-core: ⌈notional / max_leverage⌉) — a max-leverage position would open liquidatable")
    need(perps["max_tier"] == 18, f"perps.max_tier is {perps['max_tier']!r}, not 18 (the production sizing; owner 2026-11-19: tier 18 "
                                  f"stays, CON-601 met by a pinned precomputed state-proof key — tier 16 cannot prove a mass liquidation)")
    # CON-601 (owner 2026-11-19): the pinned state-proof keys validators load instead of building —
    # perps.state_proof_keys, exactly the four canonical tier-18 shapes, each with the SHA-256 of its
    # shipped file in PERPS_KEY_DIR, which is also this rand-node's own pin (PERPS_KEY_PINS, from
    # `keygen-perp-vk --print-pinned production`). The field probe and check-limits cover it too.
    if not v10_skipped:
        import hashlib
        spk = perps.get("state_proof_keys")
        SPK_SHAPE = ["tier", "program_log_height", "input_log_height", "public_log_height", "poseidon2_log_height"]
        shapes = json.loads(E["PERPS_STATE_PROOF_SHAPES_DECIDED"])
        need(isinstance(spk, list) and all(isinstance(k, dict) and sorted(k) == sorted(SPK_SHAPE + ["sha256"]) for k in spk)   # key SET: rand-node writes the fields sorted
             and [[k[f] for f in SPK_SHAPE] for k in spk] == shapes,
             f"perps.state_proof_keys is {spk!r}, not the four canonical tier-18 shapes {shapes} (tier, program, input, public, "
             f"poseidon2 — CON-601, owner 2026-11-19)")
        pins = dict(l.split() for l in E.get("PERPS_KEY_PINS", "").splitlines() if l.strip())
        names = []
        for k in spk if isinstance(spk, list) else []:
            name = (f"perp-vk-production-t{k['tier']}-pg{k['program_log_height']}-in{k['input_log_height']}"
                    f"-pub{k['public_log_height']}-p2h{k['poseidon2_log_height']}.bin")
            names.append(name)
            path = os.path.join(E["PERPS_KEY_DIR"], name)
            got = hashlib.sha256(open(path, "rb").read()).hexdigest() if os.path.isfile(path) else None
            need(got is not None, f"perps.state_proof_keys: no key file {path} (PERPS_KEY_DIR: the release's perp-vk-production-*.bin)")
            need(k["sha256"] == got, f"perps.state_proof_keys: {name} is pinned as {k['sha256']}, but the shipped file {path} has sha256 {got}")
            need(pins.get(name) == got, f"perps.state_proof_keys: {name} has sha256 {got}, not this rand-node's pin {pins.get(name)} "
                                        f"(`keygen-perp-vk --print-pinned production`) — a key file of another build or constraint set")
        need(sorted(pins) == sorted(names), f"this rand-node pins the key files {sorted(pins)}, not the genesis' {sorted(names)}")
    need(perps["max_block_inputs"] == 24, f"perps.max_block_inputs is {perps['max_block_inputs']!r}, not 24 — the production sizing at tier 18 "
         f"(durian.market's gated case block-24-14liq); nothing measured more")
    need(perps["engine_hc"] == E["EXPECT_ENGINE_HC"] == ENGINE_HC_DECIDED != p21["engine_hc"],
         f"perps.engine_hc {perps['engine_hc']} is not the pinned engine {ENGINE_HC_DECIDED} (durian.market artifacts/perp-engine.image.bin "
         f"under constraint set 11; chain 21's {p21['engine_hc'][:8]}… is the set-9 hc of the same image)")
    need(re.fullmatch(r"[0-9a-f]{64}", E.get("PERP_GENESIS_ROOT", "")) and perps["genesis_root"] == E["PERP_GENESIS_ROOT"],
         f"perps.genesis_root {perps['genesis_root']} is not the root this cut derived ({E.get('PERP_GENESIS_ROOT') or 'none'}) from the markets")
    need(perps["genesis_root"] == PERP_GENESIS_ROOT_DECIDED or E.get("FIXTURE_ROOT_OK") == "1",
         f"perps.genesis_root {perps['genesis_root']} is not the recorded set-11 root {PERP_GENESIS_ROOT_DECIDED} — the same markets on the "
         f"same engine under constraint set 11 must give it (another perp-prover state layout, or a rand of another constraint set?)")
    need(perps["genesis_root"] != p21["genesis_root"],
         f"perps.genesis_root is chain 21's set-9 root {p21['genesis_root']} — a rand of constraint set 9 derived it")
    need(same_json({k: v for k, v in perps.items() if k not in ("engine_hc", "genesis_root") + V10_FIELDS}, PERPS_DECIDED),
         f"perps is not chain 21's section: {sorted(k for k in PERPS_DECIDED if not same_json(perps.get(k), PERPS_DECIDED[k]))} differ")
    # the new fields (PERP-6, PERP-101, CON-60), each at its value on the finished file
    if v10_skipped:
        warnings.append("AUDIT_V10 SKIPPED — no bound_payouts / sparse_windows / max_window_heights / engine_program_log_height / max_pending_digests in perps; "
                        "the real cut refuses such a build; this file is NOT what chain 22 will be")
    else:
        need(perps.get("bound_payouts") is True, f"perps.bound_payouts is {perps.get('bound_payouts')!r}, not true (PERP-6)")
        need("initial_collateral" not in perps, "perps.initial_collateral is set — chain 22's engine is fresh (genesis-state), so it is absent (OPEN 4)")
        need(perps.get("sparse_windows") is True, f"perps.sparse_windows is {perps.get('sparse_windows')!r}, not true (PERP-101)")
        mwh = perps.get("max_window_heights")
        need(type(mwh) is int and str(mwh) == E.get("PERPS_MAX_WINDOW_HEIGHTS") and perps["max_window_blocks"] <= mwh <= 4096,
             f"perps.max_window_heights is {mwh!r}, not PERPS_MAX_WINDOW_HEIGHTS {E.get('PERPS_MAX_WINDOW_HEIGHTS')!r} in "
             f"max_window_blocks..=4096 (OPEN 1)")
        eplh = perps.get("engine_program_log_height")
        need(type(eplh) is int and eplh == int(E["EXPECT_ENGINE_PROGRAM_LOG_HEIGHT"]) and str(eplh) == E.get("ENGINE_PROGRAM_LOG_HEIGHT"),
             f"perps.engine_program_log_height is {eplh!r}, not the pinned engine's {E['EXPECT_ENGINE_PROGRAM_LOG_HEIGHT']} as `rand perp image-hc` "
             f"printed it ({E.get('ENGINE_PROGRAM_LOG_HEIGHT') or 'nothing'}) (CON-60)")
        mpd = perps.get("max_pending_digests")
        need(type(mpd) is int and mpd == 65536 and str(mpd) == E["PERPS_MAX_PENDING_DIGESTS"] and perps["max_window_blocks"] <= mpd <= 1048576,
             f"perps.max_pending_digests is {mpd!r}, not the decided 65536 in max_window_blocks..=1048576 (PERP-5, OPEN 8)")
        need(list(perps)[-len(V10_FIELDS):] == list(V10_FIELDS), f"perps lists the new fields out of PerpsConfig's order: {list(perps)}")
    # what Genesis::validate requires of a perps chain (`init` refuses the file without them too);
    # binding_domain 1, which perp signatures bind to, is asserted with chain 21's fields below.
    need(g["confidential"] is True and g.get("tokens") is not None and g.get("gas") is not None and g.get("hardening_v6") is True
         and bool(g.get("hc_auth")), "perps needs confidential, tokens, gas, hardening_v6 and hc_auth")
# ── multisig (docs/multisig.md): chain 21's create fee and one treasury, plus max_accounts ──────────
ms = g.get("multisig")
need(ms is not None, "no multisig section — --multisig did not take")
need(E["MULTISIG_CREATE_FEE"] == "1000000000" == g21["multisig"]["create_fee"], f"MULTISIG_CREATE_FEE is {E['MULTISIG_CREATE_FEE']}, not chain 21's 1000000000 (1 RAND)")
need(ms.get("create_fee") == "1000000000",
     f"multisig.create_fee is {ms.get('create_fee')!r}, not \"1000000000\" (1 RAND, chain 21's; a create_fee of 0 is refused at this cut)")
accts = ms.get("accounts") or []
need(len(accts) == 1, f"multisig seeds {len(accts)} account(s) — chain 22 seeds one, the treasury")
a = accts[0]
a21 = g21["multisig"]["accounts"][0]
# 5 of 6 (the owner's rule, 2026-11-19), six NEW keys: none of chain 21's treasury signers
need(a.get("threshold") == int(E["TREASURY_THRESHOLD"]) == 5, f"the treasury's threshold is {a.get('threshold')!r}, not 5 (5 of 6)")
need(len(a.get("signers", [])) == int(E["TREASURY_SIGNERS"]) == 6, f"the treasury lists {len(a.get('signers', []))} signer(s), not 6 (5 of 6)")
need(len(set(a["signers"])) == 6, "a treasury signer is listed twice")
need(not set(a["signers"]) & {v["public_key"] for v in g["validators"]}, "a treasury signer is a validator's key")
c21_signers = set(a21["signers"]) | set((snap.get("treasury") or {}).get("signers") or [])
need(not set(a["signers"]) & c21_signers, "a treasury signer is one of chain 21's treasury signers — chain 22's six are new keys")
need(a["salt"] != a21["salt"], "the treasury salt is chain 21's — every cut draws a fresh one")
want_ms = json.load(open(os.path.join(E["TMP"], "multisig.json")))
tb = open(os.path.join(E["TMP"], "treasury-balance")).read().strip()
need(str(a.get("balance")) == tb and int(tb) > 0,
     f"the treasury balance {a.get('balance')!r} units is not TREASURY's {tb} — the units trap (1 RAND = 10^9 units)?")
need(same_json(ms, want_ms), "the multisig section is not the file this cut wrote ($TMP/multisig.json: salt, signers in order, balance, max_accounts)")
treasury_units = int(a["balance"])
# CARRIED, not issued: exactly chain 21's multisig register RAND at the snapshot (OPEN 3)
need(treasury_units == int((snap.get("supply") or {}).get("multisig_rand_held", "-1")),
     f"the treasury balance {treasury_units} units is not chain 21's multisig_rand_held "
     f"{(snap.get('supply') or {}).get('multisig_rand_held')!r} at the snapshot — its RAND is carried from chain 21's register, exactly")
if v10_skipped:
    need("max_accounts" not in ms, "AUDIT_V10_SKIPPED yet multisig.max_accounts is present")
else:
    cap = ms.get("max_accounts")
    need(type(cap) is int and str(cap) == E.get("MULTISIG_MAX_ACCOUNTS") and cap >= len(accts),
         f"multisig.max_accounts is {cap!r}, not MULTISIG_MAX_ACCOUNTS {E.get('MULTISIG_MAX_ACCOUNTS')!r} (≥ {len(accts)}, the seeded treasury counts; OPEN 2)")
    need(list(ms) == ["create_fee", "accounts", "max_accounts"], f"the multisig section lists {list(ms)}, not MultisigConfig's order")
# ── hc_auth_multisig (private multisig) under constraint set 11, on the finished file ──────────────────────────
need(E["EXPECT_HC_AUTH_MULTISIG"] == "41db73c507ab1f24ebe76d9c425b42a08ed9a02b4b1284d410502729ce6b9cd1" and g21["hc_auth_multisig"] == "9705f8e2f1bc8561848b29cb8efd57c37e3e39788fa58a5f03304d8019668247",
     f"EXPECT_HC_AUTH_MULTISIG is {E['EXPECT_HC_AUTH_MULTISIG']}, not constraint set 11's multisig auth guest (MSAUTH_HC)")
need("hc_auth_multisig" in g, "no hc_auth_multisig — --auth-multisig-guest did not take")
need(bool(g.get("hc_auth")), "hc_auth_multisig needs hc_auth (the multisig auth guest authorises bundle guest v3's spends)")
need(g["hc_auth_multisig"].lower() != str(g.get("hc_auth")).lower(), "hc_auth_multisig must differ from hc_auth")
need(g["hc_auth_multisig"] == E["EXPECT_HC_AUTH_MULTISIG"], f"hc_auth_multisig {g['hc_auth_multisig']} is not this build's multisig auth guest "
     f"({E['EXPECT_HC_AUTH_MULTISIG']})")
need(E.get("HC_AUTH_MULTISIG_REPORTED", g["hc_auth_multisig"]) == g["hc_auth_multisig"],
     f"hc_auth_multisig {g['hc_auth_multisig']} is not what this rand-node wrote ({E.get('HC_AUTH_MULTISIG_REPORTED')})")
need(g["max_proof_bytes"] >= 4194304, f"max_proof_bytes {g['max_proof_bytes']} cannot hold a multisig auth proof (≥ 4194304, "
     f"the node's MSAUTH_MIN_PROOF_BYTES at production)")
# chain 21's top-level fields, each still asserted at its value
need(g.get("testnet") is True, f"testnet is {g.get('testnet')!r}, not true — --testnet did not take (a faucet beside a bridge on chain 22 needs it)")
need(g.get("binding_domain") == int(E["BINDING_DOMAIN"]) == 1, f"binding_domain is {g.get('binding_domain')!r}, not 1 — --binding-domain 1 did not take")
need(g.get("proof_window_blocks") == int(E["PROOF_WINDOW_BLOCKS"]) == 1024, f"proof_window_blocks is {g.get('proof_window_blocks')!r}, not 1024")
# program_state: chain 21's cell fee, plus the new refuse_panics (PST-1) unless AUDIT_V10_SKIPPED
need(E["PROGRAM_STATE_REFUSE_PANICS"] == "true", f"PROGRAM_STATE_REFUSE_PANICS is {E['PROGRAM_STATE_REFUSE_PANICS']!r}, not the decided true (PST-1)")
want_ps = {"cell_fee": int(E["PROGRAM_STATE_CELL_FEE"])} if v10_skipped else {"cell_fee": int(E["PROGRAM_STATE_CELL_FEE"]), "refuse_panics": True}
if not ctx_skipped:
    want_ps["reference_block_window"] = int(E["REFERENCE_BLOCK_WINDOW"])   # spliced above (#168)
need(same_json(g.get("program_state"), want_ps),
     f"program_state is {g.get('program_state')!r}, not {want_ps!r} — --program-state-cell-fee"
     f"{'' if v10_skipped else ' / --program-state-refuse-panics'} did not take")
if v10_skipped:
    warnings.append("AUDIT_V10 SKIPPED — no program_state.refuse_panics (PST-1) and no multisig.max_accounts (MSA-4); this file is NOT what chain 22 will be")
need(int(E["PROGRAM_STATE_CELL_FEE"]) == 10000000 == g21["program_state"]["cell_fee"], "the program_state cell fee is not docs/program-state.md's 10000000 (0.01 RAND), chain 21's")
# the new tokens switch (TOK-1): incremental_root true, written by --tokens-incremental-root
need(E["TOKENS_INCREMENTAL_ROOT"] == "true", f"TOKENS_INCREMENTAL_ROOT is {E['TOKENS_INCREMENTAL_ROOT']!r}, not the recommended true")
need(g["tokens"].get("incremental_root") is True,
     f"tokens.incremental_root is {g['tokens'].get('incremental_root')!r}, not true — --tokens-incremental-root did not take")
# the block context (#168) and the beacon (#189), on the finished file
ps_now = g.get("program_state") or {}
bc = g.get("beacon")
if ctx_skipped:
    need("reference_block_window" not in ps_now and bc is None, "BLOCK_CONTEXT_SKIPPED yet the window or the beacon is present")
else:
    w = ps_now.get("reference_block_window")
    need(type(w) is int and str(w) == E["REFERENCE_BLOCK_WINDOW"] and 256 <= w <= 4096,
         f"program_state.reference_block_window is {w!r}, not REFERENCE_BLOCK_WINDOW {E['REFERENCE_BLOCK_WINDOW']!r} in 256..=4096 (OPEN 9)")
    need(list(ps_now)[-1] == "reference_block_window" and list(ps_now)[0] == "cell_fee",
         f"program_state lists {list(ps_now)}, not ProgramStateConfig's order (cell_fee, refuse_panics, reference_block_window)")
    need(g.get("bridge") is not None or g.get("perps") is not None,
         "program_state.reference_block_window needs bounded block time: a bridge or a perps section (Genesis::validate)")
    need(bc is not None, "no beacon section in the finished file — the splice did not take")
    need(list(g)[-1] == "beacon", f"the beacon section is not the file's last field: {list(g)[-3:]}")
    need(list(bc) == ["commit_delay_blocks", "commitments"], f"the beacon section lists {list(bc)}, not BeaconConfig's (commit_delay_blocks, commitments)")
    bd = bc["commit_delay_blocks"]
    need(type(bd) is int and str(bd) == E["BEACON_COMMIT_DELAY_BLOCKS"] and 1 <= bd <= 1 << 20,
         f"beacon.commit_delay_blocks is {bd!r}, not BEACON_COMMIT_DELAY_BLOCKS {E['BEACON_COMMIT_DELAY_BLOCKS']!r} in 1..=1048576 (OPEN 10)")
    cm = bc["commitments"]
    need(isinstance(cm, list) and len(cm) == len(g["validators"]) == int(E["VALIDATOR_COUNT"]), f"the beacon lists {len(cm) if isinstance(cm, list) else cm!r} commitments for {len(g['validators'])} validators — exactly one each")
    need(all(list(c) == ["validator", "commitment"] and re.fullmatch(r"[0-9a-f]{64}", str(c["commitment"])) for c in cm),
         "a beacon commitment is not {validator, commitment: 64 lowercase hex}")
    need(len({c["validator"] for c in cm}) == len(cm) and len({c["commitment"] for c in cm}) == len(cm), "a beacon validator or commitment twice")
    want_bc = json.load(open(beacon_file))
    need(same_json(bc, want_bc), "the beacon section is not the file this cut wrote ($TMP/beacon.json: BEACON_TSV joined with the validators, in validator order)")
    need([c["validator"] for c in cm] == [v["address"] for v in json.load(open(os.path.join(E["TMP"], "validators.json")))]
         or E.get("FIXTURE_ADDRESSES_OK") == "1", "the beacon's validators are not the chain-22 validators in order")
# the gas section: chain 21's, its ceilings and paying byte load included
need(g.get("gas") is not None, "the gas section is missing — --gas-price did not take")
gas = g["gas"]
need(int(gas["gas_price"]) == int(E["GAS_PRICE"]) and int(gas["byte_price"]) == int(E["BYTE_PRICE"]),
     f"gas prices are {gas['gas_price']}/{gas['byte_price']}, expected {E['GAS_PRICE']}/{E['BYTE_PRICE']}")
need(int(gas["bundle_gas_limit"]) == int(E["BUNDLE_GAS_LIMIT"]) == 22527, f"bundle_gas_limit is {gas['bundle_gas_limit']}, not gas_max(14, 0, 0) = 22527 (constraint set 11)")
need(gas.get("metering") == "circuit", f"gas.metering is {gas.get('metering')!r}")
need(gas.get("dynamic") is not None, "gas.dynamic is missing — --gas-dynamic did not take (Phase 2 is off)")
dyn = gas["dynamic"]
want_bytes, want_gas, want_bps = (int(x) for x in E["GAS_DYNAMIC"].split(","))
need(int(dyn["target_block_bytes"]) == want_bytes and int(dyn["target_block_gas"]) == want_gas and int(dyn["adjust_bps"]) == want_bps,
     f"gas.dynamic targets are {dyn}, expected {E['GAS_DYNAMIC']}")
need(int(dyn["target_block_bytes"]) * 2 == int(E["MAX_BLOCK_BYTES"]) == g["max_block_bytes"],
     f"target_block_bytes {dyn['target_block_bytes']} is not half max_block_bytes {g['max_block_bytes']}")
need(int(dyn["min_gas_price"]) == int(E["GAS_PRICE"]) and int(dyn["min_byte_price"]) == int(E["BYTE_PRICE"]),
     "gas.dynamic's floors are not the section's own starting prices")
need(str(dyn.get("max_gas_price")) == E["MAX_GAS_PRICE"] == "10000", f"gas.dynamic.max_gas_price is {dyn.get('max_gas_price')!r}, not \"10000\" — --max-gas-price did not take")
need(str(dyn.get("max_byte_price")) == E["MAX_BYTE_PRICE"] == "80000", f"gas.dynamic.max_byte_price is {dyn.get('max_byte_price')!r}, not \"80000\" — --max-byte-price did not take")
need(dyn.get("byte_load") == E["GAS_BYTE_LOAD"] == "paying", f"gas.dynamic.byte_load is {dyn.get('byte_load')!r}, not \"paying\" — --gas-byte-load paying did not take")
# chain 21's section but for the byte target, which follows chain 22's max_block_bytes (half of it,
# asserted above): 9961472 at the 19 MiB both chains decide; and the bundle limit, which constraint
# set 11 moved from chain 21's 20479 to 22527 (asserted above).
want_gas_section = copy.deepcopy(g21["gas"])
want_gas_section["dynamic"]["target_block_bytes"] = g["max_block_bytes"] // 2
need(int(g21["gas"]["bundle_gas_limit"]) == 20479, f"chain 21's bundle_gas_limit is {g21['gas']['bundle_gas_limit']}, not set 9's 20479")
want_gas_section["bundle_gas_limit"] = 22527
need(gas == want_gas_section or E.get("GAS_CHANGED"), f"the gas section {gas} is not chain 21's {want_gas_section} (GAS_CHANGED=1 if intended)")
# the staking section
st = g["staking"]
need(st.get("admission_by_vote") is True, "staking.admission_by_vote is not true")
need(st.get("max_stake_entry_bps_per_epoch") == int(E["STAKE_ENTRY_BPS"]) == 2500, f"staking.max_stake_entry_bps_per_epoch is {st.get('max_stake_entry_bps_per_epoch')!r}, not 2500")
need("max_stake_entry_per_epoch" not in st, "staking still carries the fixed max_stake_entry_per_epoch (refused beside the bps budget)")
need("slashing" not in st, "staking.slashing is present — recommended only once stake is held by more than one operator (docs/deploy.md, D8)")
# the bridge rotation rules (chain 21's)
need(g["bridge"].get("rotation") == {"delay_secs": 86400, "needs_possession": True} == b21.get("rotation"), f"bridge.rotation is {g['bridge'].get('rotation')!r}, not chain 21's {{delay_secs: 86400, needs_possession: true}}")
# the zUSD bridge fees (docs/bridge.md §25), chain 21's, recipient included
fees = g["bridge"].get("fees") or {}
need(E.get("FEE_RECIPIENT", "").startswith("rand1"), "FEE_RECIPIENT is unset — load_fee_recipient did not run")
need(fees == {"mint_bps": 10, "burn_bps": 10, "recipient": E["FEE_RECIPIENT"]},
     f"bridge.fees is {({k: (v if k != 'recipient' else v[:12] + '…') for k, v in fees.items()})!r}, not {{mint_bps: 10, burn_bps: 10, recipient: <FEE_RECIPIENT>}}")
payouts = {v["payout"] for v in g["validators"]}
need(fees["recipient"] not in payouts or E.get("FEE_RECIPIENT_IS_PAYOUT_OK"),
     "bridge.fees.recipient is a validator's payout address — docs/deploy.md: a dedicated key, never a validator's (FEE_RECIPIENT_IS_PAYOUT_OK=1 to accept)")
# chain 21's bps; its recipient is the owner's wallet at its SET-9 address — never carried (set 11)
need({k: v for k, v in fees.items() if k != "recipient"} == {k: v for k, v in (b21.get("fees") or {}).items() if k != "recipient"},
     "bridge.fees' mint_bps / burn_bps are not chain 21's (deploy/genesis-chain21.json)")
need(fees["recipient"] != (b21.get("fees") or {}).get("recipient"),
     "bridge.fees.recipient is chain 21's (fingerprint 89DS-4Q4X-HXSX-MBYW) — the owner's wallet at its SET-9 address, unspendable on chain 22: "
     "the owner's set-11 address goes in FEE_RECIPIENT_FILE (`rand address` with the v0.8.7 wallet)")
if fees["recipient"] in {a for _, a, _ in alloc}:
    warnings.append("the bridge fee recipient is also a carried RAND wallet (an alloc) — its viewing key sees every fee note")
need(g["epoch_blocks"] == int(E["EPOCH_BLOCKS"]) == g21["epoch_blocks"], "epoch_blocks is not chain 21's")
need(len(g["validators"]) == int(E["VALIDATOR_COUNT"]) == 25 and all(v["stake"] == int(E["STAKE_RAND"]) * 10**9 for v in g["validators"]), "validators wrong")
need([v["public_key"] for v in g["validators"]] == [vals[n]["public_key"] for n in vals], "validator order/keys wrong")
g21_by_pk = {v["public_key"]: v for v in g21["validators"]}
vals_by_pk = {v["public_key"]: v for v in vals.values()}
# chain 21's entry with the payout moved to its set-11 address (py_validators derived it from the key
# file whose set-9 address is chain 21's payout) — and nothing else moved
need(all(v["public_key"] in g21_by_pk and vals_by_pk[v["public_key"]]["payout21"] == g21_by_pk[v["public_key"]]["payout"]
         and v == {**g21_by_pk[v["public_key"]], "payout": vals_by_pk[v["public_key"]]["payout"]} for v in g["validators"]),
     "not chain 21's shape: ['validators'] — a validator entry (stake, …) differs from its chain-21 genesis entry, or its payout is not the set-11 "
     "address py_validators derived")
need(not {v["payout"] for v in g["validators"]} & {v["payout"] for v in g21["validators"]},
     "a validator payout is chain 21's (set-9) address — its rewards would be unspendable on chain 22")
for i, n in enumerate(g["alloc"]):
    need(n.get("opening") is not None, f"alloc note {i} has no opening (core I-2)")
need(sum(n["amount"] for n in g["alloc"] if n["opening"].get("asset", 0) == 1) == locked_total, "Σ zUSD notes != Σ locked")
need(sum(n["amount"] for n in g["alloc"] if n["opening"].get("asset", 0) == 0) == alloc_total, "Σ RAND notes != Σ alloc list")
# The treasury's RAND is carried from chain 21's multisig register BESIDE the note carry, never
# inside it: the vault is not a note, so no scanned wallet holds it and the carry rule above (which
# compares the notes alone) cannot count it twice. The supply bound counts notes, stakes and the
# register (Genesis::build's SupplyOverflow) — what chain 22's node reports as `multisig_issued`.
staked_total = sum(v["stake"] for v in g["validators"])
issued_total = alloc_total + staked_total + treasury_units
need(issued_total < 2**64, f"Σ RAND notes {alloc_total} + Σ stakes {staked_total} + treasury {treasury_units} = {issued_total} overflows a u64")
# No double count: every RAND unit chain 22 seeds existed on chain 21 at the snapshot — the carried
# notes in the pool, the stakes and the treasury vault in the register — so chain 22's genesis can
# never seed more than chain 21's total_supply (the gap is what is dropped: rewards, program
# vaults, notes of wallets the operator does not hold, base fees burned since).
c21_total = (snap.get("supply") or {}).get("total_supply")
if c21_total is None:
    warnings.append("the snapshot has no rand_getSupply.total_supply — the no-double-count bound (chain 22 seeds ≤ chain 21's supply) was not checked")
else:
    need(issued_total <= int(c21_total),
         f"chain 22 would seed {fmt(issued_total)} RAND (notes {fmt(alloc_total)} + stakes {fmt(staked_total)} + treasury {fmt(treasury_units)}), "
         f"more than chain 21's total_supply {fmt(int(c21_total))} at the snapshot — something is counted twice (a wallet twice in the carry list? "
         f"RAND minted on chain 21 between the snapshot and the scan?): re-take the snapshot, then balances")
# chain 21's limits (6 MiB proofs — PENDING the measured production msauth proof — and 19 MiB blocks)
for k, want in (("max_program_words", "MAX_PROGRAM_WORDS"), ("max_proof_bytes", "MAX_PROOF_BYTES"),
                ("max_block_bytes", "MAX_BLOCK_BYTES"), ("max_call_envelope_bytes", "MAX_CALL_ENVELOPE_BYTES"),
                ("max_program_public_words", "MAX_PROGRAM_PUBLIC_WORDS")):
    need(g[k] == int(E[want]), f"{k} is {g[k]}")
    need(g[k] == g21[k] or E.get("LIMITS_CHANGED"), f"{k} {g[k]} differs from chain 21's {g21[k]} (LIMITS_CHANGED=1 if intended)")
need(g["max_block_bytes"] >= 3 * g["max_proof_bytes"] + 1048576,
     f"max_block_bytes {g['max_block_bytes']} < 3*max_proof_bytes + 1 MiB: a v3 Call carries three proofs")
# Outside the chain id, the clock, the carried notes, the bridge's burn sequence / floors, the zUSD
# backings' `locked`, the faucet lists, the treasury (salt, balance) and the new fields (asserted at
# their values above), every byte is chain 21's: gas, staking, bridge, tokens, perps, multisig and
# program_state are compared on their own lines below, the new fields taken out.
# `validators`: chain 21's genesis list without archive2 (owner, 2026-11-19), asserted above
# against the register and in py_validators against chain 21's genesis, key by key, in order.
# The guest digests are excused too: constraint set 11 moved them (asserted at set 11's values above).
excused = {"chain_id", "timestamp_ms", "alloc", "bridge", "tokens", "staking", "gas", "perps", "multisig", "program_state", "beacon", "validators",
           "hc_bundle", "hc_auth", "hc_auth_multisig"}
if E.get("LIMITS_CHANGED"):
    excused |= {"max_program_words", "max_proof_bytes", "max_block_bytes", "max_call_envelope_bytes", "max_program_public_words"}
moved = sorted(k for k in set(g) | set(g21) if k not in excused and g.get(k) != g21.get(k))
need(not moved, f"not chain 21's shape: {moved} differ from chain 21's genesis")
want_staking = {**s21, "faucet_recipients": recipients}   # the allowlist at its set-11 addresses (asserted above)
if not (E.get("FAUCET_RECIPIENTS_CHANGED") or E.get("FAUCET_MINTERS_CHANGED")):
    need(st == want_staking, f"staking is not chain 21's: "
         f"{sorted(k for k in set(st) | set(want_staking) if st.get(k) != want_staking.get(k))} differ")
# (bridge.fees: its recipient moves to the set-11 address by design, its bps asserted above)
bridge_moved = sorted(k for k in set(g["bridge"]) | set(b21)
                      if k not in ("burn_sequence", "min_inbound_sequence", "fees") and g["bridge"].get(k) != b21.get(k))
need(not bridge_moved or rotated or (bridge_moved == ["emitters"] and E.get("EMITTERS_CHANGED")),
     f"bridge fields {bridge_moved} differ from chain 21's genesis (BRIDGE_ROTATED=1 carries a live rotation)")
strip_locked = lambda toks: [{**t, "backings": [{k: v for k, v in b.items() if k != "locked"} for b in t["backings"]]} for t in toks]
need({**{k: v for k, v in g["tokens"].items() if k != "incremental_root"}, "tokens": strip_locked(g["tokens"]["tokens"])}
     == {**g21["tokens"], "tokens": strip_locked(g21["tokens"]["tokens"])},
     "the tokens section differs from chain 21's in more than the backings' locked amounts and incremental_root")
# the sections that gain a field: chain 21's once the new field is taken out
if perps is not None:
    # engine_hc and genesis_root: asserted to the set-11 values above (FIXTURE_ROOT_OK only for the selftest's fixture root)
    skip = V10_FIELDS + ("engine_hc", "genesis_root")
    need(same_json({k: v for k, v in perps.items() if k not in skip}, {k: v for k, v in p21.items() if k not in skip}),
         f"perps differs from chain 21's in more than the new fields: {sorted(k for k in set(perps) | set(p21) if k not in skip and not same_json(perps.get(k), p21.get(k)))}")
need(same_json({k: v for k, v in g["program_state"].items() if k not in ("refuse_panics", "reference_block_window")}, g21["program_state"]),
     "program_state differs from chain 21's in more than refuse_panics and reference_block_window")
need(ms["create_fee"] == g21["multisig"]["create_fee"] and set(ms) - {"max_accounts"} == set(g21["multisig"])
     and set(a) == set(a21),
     "multisig differs from chain 21's in more than max_accounts and the treasury's salt, signers, threshold (5 of 6) and carried balance")
now_ms = int(time.time() * 1000)
need(g["timestamp_ms"] <= now_ms + 15_000, "timestamp_ms is in the future beyond the 15 s vote drift bound")
# ── the BACKSTOP (constraint set 11): no shielded address in chain 22's genesis — a rand1… string
# anywhere, or a note's opening pk — is one chain 21 knew (its genesis, every key file's set-9
# address, every c21= column). A set-9 address here would hold value no set-11 wallet can spend. ──
c21_addrs, c21_pks = chain21_known(g21, derived, [r["c21"] for rs in carry.values() for r in rs] + [v["payout21"] for v in vals.values()])
stale = sorted(a for a in walk_rand1(g, set()) if a in c21_addrs or (pk_of(a) is not None and pk_of(a) in c21_pks))
need(not stale, f"{len(stale)} chain-21 (set-9) address(es) in chain 22's genesis ({', '.join(a[:16] + '…' for a in stale[:4])}) — "
                f"unspendable by a set-11 wallet; every address must be WALLET22's derivation")
stale_pk = [i for i, n in enumerate(g["alloc"]) if (n.get("opening") or {}).get("pk") in c21_pks]
need(not stale_pk, f"alloc note(s) {stale_pk[:6]} are sealed to a chain-21 (set-9) pk — unspendable by a set-11 wallet")

json.dump(g, open(out, "w"), indent=2)
open(out, "a").write("\n")
print(f"cut-chain22: spliced bridge (set {g['bridge']['guardian_set_index']}, burn seq {g['bridge']['burn_sequence']}, floor {floor}, "
      f"emitters = chain 21's{' (CHANGED: ' + ','.join(changed) + ')' if changed else ''}, rotation {rotation}); "
      f"zUSD locked {locked_total} == notes {notes_total} == chain 21 supply == custody ({len(token_notes)} note(s)); "
      f"RAND allocs Σ {alloc_total} {rand_carry}; staking ({len(recipients)} recipients, {len(minters)} minters, entry 2500 bps, admission by vote, no slashing); "
      f"bridge fees {fees['mint_bps']}/{fees['burn_bps']} bps to {fees['recipient'][:10]}…; "
      f"testnet, binding_domain 1, proof_window_blocks 1024; gas {gas['gas_price']}/{gas['byte_price']} ceilings {dyn['max_gas_price']}/{dyn['max_byte_price']}, byte load {dyn['byte_load']}; "
      f"program_state {g['program_state']}; tokens.incremental_root {g['tokens'].get('incremental_root')}; fees {g.get('fees')}; hc_auth_multisig {g.get('hc_auth_multisig')}, "
      f"max_proof_bytes {g['max_proof_bytes']}, max_block_bytes {g['max_block_bytes']}; every other field equal to chain 21's genesis")
if perps:
    m = perps["markets"][0]
    print(f"cut-chain22: perps: {m['symbol']} on zUSD (asset 1), lot {m['lot']}, tick {m['tick']}, {m['max_leverage']}x, maintenance {m['maintenance_bps']} bps, "
          f"fees {m['taker_fee_bps']}/{m['maker_fee_bps']} bps; max_tier {perps['max_tier']}, {perps['max_block_inputs']} inputs a block, "
          f"{perps['max_window_blocks']} blocks a proof, min deposit {perps['min_deposit']}; engine {perps['engine_hc'][:12]}…, genesis root {perps['genesis_root']} "
          f"({'= the recorded set-11 root' if perps['genesis_root'] == PERP_GENESIS_ROOT_DECIDED else 'FIXTURE_ROOT_OK: NOT the recorded set-11 root'}; "
          f"{'chain 21' + chr(39) + 's exchange CARRIED (EMPTY)' if perps_carried_empty else 'chain 21' + chr(39) + 's exchange NOT carried (PERPS_STATE_NOT_CARRIED_OK=1)'}); NEW: bound_payouts {perps.get('bound_payouts', 'SKIPPED')}, sparse_windows {perps.get('sparse_windows', 'SKIPPED')}, "
          f"max_window_heights {perps.get('max_window_heights', 'SKIPPED')}, engine_program_log_height {perps.get('engine_program_log_height', 'SKIPPED')}, "
          f"max_pending_digests {perps.get('max_pending_digests', 'SKIPPED')}, "
          f"initial_collateral absent (0)")
if ms:
    print(f"cut-chain22: multisig: create fee {fmt(int(ms['create_fee']))} RAND, max_accounts {ms.get('max_accounts', 'SKIPPED')}; the treasury "
          f"{a['threshold']} of {len(a['signers'])} (six new signers, none of chain 21's), {fmt(treasury_units)} RAND carried from chain 21's multisig register "
          f"(= its multisig_rand_held; beside the note carry Σ RAND notes {fmt(alloc_total)} == Σ scanned, never inside it); "
          f"seeded at genesis: notes + stakes + treasury = {fmt(issued_total)} RAND"
          f"{'' if c21_total is None else f' ≤ chain 21 total_supply {fmt(int(c21_total))}'}")
if bc:
    print(f"cut-chain22: block context: program_state.reference_block_window {ps_now['reference_block_window']} (#168, OPEN 9); "
          f"beacon: commit_delay_blocks {bc['commit_delay_blocks']} (OPEN 10), {len(bc['commitments'])} commitments, one per validator, the section last (#189)")
print("cut-chain22: zUSD locked per backing: " +(", ".join(f"{b['chain']}:{b['token'][-8:]}={b['locked']}" for b in backings if b.get("locked")) or "none"))
for w in warnings:
    print(f"cut-chain22: ⚠ {w}")
PY
}

# ══ the cut: the perps genesis root — the market list → perp-prover's genesis words → this build's root ═
# The words are chain 21's (the same markets, the same engine image, perp-prover's state layout 2);
# constraint set 11's Grain Poseidon2 hashes them to the RECORDED root PERP_GENESIS_ROOT_DECIDED
# (a45d8fda…, 2026-11-20), and only to it: chain 21's set-9 root (a rand of set 9) and any other
# value are refused before the section is written.
perp_genesis_root_step() {
  PERPS_STEP=markets py_perps
  "$PERP_PROVER" genesis-state --markets "$TMP/perps-markets.json" --out "$TMP/perp-state0.json" \
    || { echo "cut-chain22: \`$PERP_PROVER genesis-state\` failed" >&2; exit 1; }
  PERP_GENESIS_ROOT=$("$WALLET22" perp genesis-root --state "$TMP/perp-state0.json" | tail -1)
  [[ $PERP_GENESIS_ROOT =~ ^[0-9a-f]{64}$ ]] || { echo "cut-chain22: \`rand perp genesis-root\` printed '$PERP_GENESIS_ROOT', not a root" >&2; exit 1; }
  [ "$PERP_GENESIS_ROOT" != "$PERP_GENESIS_ROOT_CHAIN21" ] \
    || { echo "cut-chain22: \`$WALLET22 perp genesis-root\` printed chain 21's set-9 root $PERP_GENESIS_ROOT_CHAIN21 — a rand of constraint set 9; chain 22 needs v0.8.7 (set 11)" >&2; exit 1; }
  [ "$PERP_GENESIS_ROOT" = "$PERP_GENESIS_ROOT_DECIDED" ] \
    || { echo "cut-chain22: \`$WALLET22 perp genesis-root\` printed $PERP_GENESIS_ROOT, not the recorded set-11 root $PERP_GENESIS_ROOT_DECIDED (the same markets on the same engine) — another perp-prover state layout or constraint set" >&2; exit 1; }
  export PERP_GENESIS_ROOT
}

# ══ the cut, step 1e: the pinned state-proof keys (CON-601) — the shipped files → PERPS_STATE_PROOF_KEYS_JSON ═
# This rand-node's own pins (`keygen-perp-vk --print-pinned production`: four "<file> <sha256>"
# lines, none pending) name the files; each must be in PERPS_KEY_DIR with exactly that SHA-256 (by
# shasum and by the node's own `--check`). Then `--genesis-json` writes the field from the files,
# and RAND_PERPS_KEY_DIR points the loopback probe node at them. py_splice asserts the field again.
perps_keys_step() {
  local pins name want got n=0
  "$NODE" keygen-perp-vk --help >/dev/null 2>&1 \
    || { echo "cut-chain22: $NODE has no keygen-perp-vk — a build before CON-601's pinned state-proof keys; chain 22 pins them (owner, 2026-11-19)" >&2; exit 1; }
  pins=$("$NODE" keygen-perp-vk --print-pinned production 2>/dev/null) \
    || { echo "cut-chain22: \`$NODE keygen-perp-vk --print-pinned production\` failed" >&2; exit 1; }
  [ -d "$PERPS_KEY_DIR" ] || { echo "cut-chain22: PERPS_KEY_DIR $PERPS_KEY_DIR is not a directory (the release's perp-vk-production-*.bin)" >&2; exit 1; }
  while read -r name want; do
    [ -n "$name" ] || continue
    n=$((n + 1))
    [[ $want =~ ^[0-9a-f]{64}$ ]] && [[ ! $want =~ ^0+$ ]] \
      || { echo "cut-chain22: $NODE pins $name as '$want' — no key file yet (a build before the keys were generated)" >&2; exit 1; }
    [ -f "$PERPS_KEY_DIR/$name" ] || { echo "cut-chain22: no key file $PERPS_KEY_DIR/$name (PERPS_KEY_DIR: the release's perp-vk-production-*.bin)" >&2; exit 1; }
    got=$(shasum -a 256 "$PERPS_KEY_DIR/$name" | cut -c1-64)
    [ "$got" = "$want" ] || { echo "cut-chain22: $PERPS_KEY_DIR/$name has sha256 $got, not this rand-node's pin $want" >&2; exit 1; }
    [ "$("$NODE" keygen-perp-vk --check "$PERPS_KEY_DIR/$name" 2>/dev/null)" = "$want" ] \
      || { echo "cut-chain22: \`$NODE keygen-perp-vk --check $PERPS_KEY_DIR/$name\` is not $want" >&2; exit 1; }
  done <<<"$pins"
  [ "$n" -eq 4 ] || { echo "cut-chain22: $NODE pins $n state-proof key files, not the four of chain 22 (tier 18, public heights 7–10)" >&2; exit 1; }
  PERPS_KEY_PINS=$pins
  PERPS_STATE_PROOF_KEYS_JSON=$("$NODE" keygen-perp-vk --genesis-json "$PERPS_KEY_DIR") \
    || { echo "cut-chain22: \`$NODE keygen-perp-vk --genesis-json $PERPS_KEY_DIR\` failed" >&2; exit 1; }
  RAND_PERPS_KEY_DIR=$(cd "$PERPS_KEY_DIR" && pwd)
  export PERPS_KEY_PINS PERPS_STATE_PROOF_KEYS_JSON RAND_PERPS_KEY_DIR
  echo "cut-chain22: perps state-proof keys: $n files in $PERPS_KEY_DIR, each this rand-node's pin → perps.state_proof_keys (CON-601)"
}

# ══ the field probe: the new fields are part of this rand-node's genesis hash ═══════════════════
# Copies of the finished file each without one new thing, every one still a valid genesis (each
# field is optional, with chain 21's meaning when absent): without `program_state.refuse_panics`,
# without `multisig.max_accounts`, without `perps.bound_payouts`, without `perps.sparse_windows`,
# `perps.max_window_heights` and `perps.max_pending_digests` together (the last two are refused
# without the first), with `perps.max_window_heights` at another value in range (it cannot be
# dropped alone), without `perps.engine_program_log_height` (and the pinned keys, refused without
# it), without `perps.state_proof_keys`, with one of its digests changed (CON-601), without
# `perps.max_pending_digests`,
# and without `tokens.incremental_root`; and (#168 / #189) without `program_state.reference_block_window`
# and the beacon together (the beacon is refused without the window), with the window at another
# value in range, without the beacon alone, with `beacon.commit_delay_blocks` at another value, and
# with each one commitment changed (25 variants, one per validator). Each must hash
# differently. A build that parses a field but leaves it out of the hash would launch a chain
# without that rule. Chain 21's fields are compared equal to deploy/genesis-chain21.json, whose hash
# this same rand-node re-derives (ca76c276…) — chain 21's own cut probed its sections. A field the
# dry run skipped (PERPS_SKIPPED, AUDIT_V10_SKIPPED) has no variant, and says so.
py_variants() {
  python3 - <<'PY'
import copy, json, os
E = os.environ
g = json.load(open(E["OUT"]))
d = os.path.join(E["TMP"], "variants"); os.makedirs(d)
n = 0
def variant(name, *paths, set_to=None):
    global n
    v = copy.deepcopy(g)
    for path in paths:
        cur = v
        for k in path[:-1]:
            cur = cur[k]
        if set_to is None:
            del cur[path[-1]]
        else:
            cur[path[-1]] = set_to
    json.dump(v, open(os.path.join(d, name + ".json"), "w"))
    n += 1
if "refuse_panics" in g["program_state"]:
    variant("program_state.refuse_panics", ["program_state", "refuse_panics"])
if "max_accounts" in g["multisig"]:
    variant("multisig.max_accounts", ["multisig", "max_accounts"])
p = g.get("perps") or {}
if "bound_payouts" in p:
    variant("perps.bound_payouts", ["perps", "bound_payouts"])
if "sparse_windows" in p:
    variant("perps.sparse_windows+max_window_heights" + ("+max_pending_digests" if "max_pending_digests" in p else ""),
            ["perps", "sparse_windows"], ["perps", "max_window_heights"], *([["perps", "max_pending_digests"]] if "max_pending_digests" in p else []))
    mwh = p["max_window_heights"]
    variant("perps.max_window_heights=" + str(mwh + 1 if mwh < 4096 else mwh - 1), ["perps", "max_window_heights"],
            set_to=mwh + 1 if mwh < 4096 else mwh - 1)
if "engine_program_log_height" in p:
    # CON-601: the pinned keys are refused without the engine pin, so they go with it.
    variant("perps.engine_program_log_height" + ("+state_proof_keys" if "state_proof_keys" in p else ""),
            ["perps", "engine_program_log_height"], *([["perps", "state_proof_keys"]] if "state_proof_keys" in p else []))
if "state_proof_keys" in p:
    # CON-601: without the pinned keys, and with one pinned digest changed (its last nibble).
    variant("perps.state_proof_keys", ["perps", "state_proof_keys"])
    d0 = p["state_proof_keys"][0]["sha256"]
    variant("perps.state_proof_keys.0.sha256", ["perps", "state_proof_keys", 0, "sha256"],
            set_to=d0[:-1] + "0123456789abcdef"[(int(d0[-1], 16) + 1) % 16])
if "max_pending_digests" in p:
    variant("perps.max_pending_digests", ["perps", "max_pending_digests"])
if "incremental_root" in g["tokens"]:
    variant("tokens.incremental_root", ["tokens", "incremental_root"])
# #168 / #189: without the window (and so without the beacon, which the node refuses without it),
# the window at another value, without the beacon alone, the delay at another value, and EACH ONE
# commitment changed (to a value no other validator holds): every one must move the hash.
ps = g.get("program_state") or {}
if "reference_block_window" in ps:
    variant("program_state.reference_block_window" + ("+beacon" if "beacon" in g else ""),
            ["program_state", "reference_block_window"], *([["beacon"]] if "beacon" in g else []))
    w = ps["reference_block_window"]
    variant("program_state.reference_block_window=" + str(w + 1 if w < 4096 else w - 1), ["program_state", "reference_block_window"],
            set_to=w + 1 if w < 4096 else w - 1)
if "beacon" in g:
    b = g["beacon"]
    variant("beacon", ["beacon"])
    bd = b["commit_delay_blocks"]
    variant("beacon.commit_delay_blocks=" + str(bd + 1 if bd < 1 << 20 else bd - 1), ["beacon", "commit_delay_blocks"],
            set_to=bd + 1 if bd < 1 << 20 else bd - 1)
    held = {c["commitment"] for c in b["commitments"]}
    for i, c in enumerate(b["commitments"]):
        other = c["commitment"]
        while other in held:   # flip the last nibble until no validator holds it
            other = other[:-1] + "0123456789abcdef"[(int(other[-1], 16) + 1) % 16]
        variant(f"beacon.commitments.{i:02d}", ["beacon", "commitments", i, "commitment"], set_to=other)
open(os.path.join(d, "count"), "w").write(str(n))
PY
}

probe_fields() {   # <finished genesis> <its hash>
  local f name h ok=0 want
  [ -z "${PERPS_SKIPPED:-}" ] || echo "cut-chain22: ⚠ field probe of the perps fields SKIPPED — PERPS SKIPPED, the file has no perps section (DRY_RUN)" >&2
  [ -z "${AUDIT_V10_SKIPPED:-}" ] || echo "cut-chain22: ⚠ field probe of refuse_panics, max_accounts and the perps fields SKIPPED — AUDIT_V10 SKIPPED (DRY_RUN)" >&2
  [ -z "${BLOCK_CONTEXT_SKIPPED:-}" ] || echo "cut-chain22: ⚠ field probe of reference_block_window and the beacon SKIPPED — BLOCK CONTEXT SKIPPED (DRY_RUN)" >&2
  py_variants
  want=$(cat "$TMP/variants/count")
  for f in "$TMP"/variants/*.json; do
    [ -e "$f" ] || continue
    name=$(basename "$f" .json)
    rm -rf "$TMP/vprobe"
    # Every variant is a valid genesis file, so init must accept each and derive another hash — a
    # refusal proves nothing about the hash and is refused here.
    h=$("$NODE" init --datadir "$TMP/vprobe" --genesis "$f" 2>"$TMP/vprobe.err" | sed -n 's/.*genesis \([0-9a-f]\{64\}\).*/\1/p' || true)
    [ -n "$h" ] || { echo "cut-chain22: variant $name: init refused the file or printed no hash ($(tail -1 "$TMP/vprobe.err" | cut -c1-90)) — the probe needs a hash" >&2; exit 1; }
    [ "$h" != "$2" ] || { echo "cut-chain22: variant $name: this rand-node derives the SAME genesis hash — it does not hash that field (a build that predates it?)" >&2; exit 1; }
    echo "cut-chain22:   field probe: $name → genesis ${h:0:12}… (≠ ${2:0:12}…)"
    ok=$((ok + 1))
  done
  [ "$ok" -eq "$want" ] || { echo "cut-chain22: the field probe ran $ok variant(s), expected $want" >&2; exit 1; }
  # The full set: the audit-v10 eight and CON-601's two, plus (#168 / #189) the window with the
  # beacon, the window at another value, the beacon, its delay at another value, and one per
  # commitment (VALIDATOR_COUNT, 25).
  local full=$((8 + 2 + 4 + VALIDATOR_COUNT))
  [ -n "${PERPS_SKIPPED:-}${AUDIT_V10_SKIPPED:-}${BLOCK_CONTEXT_SKIPPED:-}" ] || [ "$ok" -eq "$full" ] \
    || { echo "cut-chain22: the field probe ran $ok variant(s), expected $full (program_state.refuse_panics, multisig.max_accounts, perps.bound_payouts, perps.sparse_windows+max_window_heights+max_pending_digests, perps.max_window_heights at another value, perps.engine_program_log_height+state_proof_keys, perps.state_proof_keys, a pinned key digest changed, perps.max_pending_digests, tokens.incremental_root; program_state.reference_block_window+beacon, the window at another value, beacon, beacon.commit_delay_blocks at another value, and each of the $VALIDATOR_COUNT commitments changed)" >&2; exit 1; }
  echo "cut-chain22: the new fields ($ok variants probed) are part of this rand-node's genesis hash"
}

# ══ check-limits: what a chain-22 node serves (after launch; DRY_RUN runs it on a loopback node) ═
py_check_limits() {
  python3 - <<'PY'
import json, os, re, sys, urllib.request
E = os.environ
url, gen = E["CHECK_RPC"], json.load(open(E["CHECK_GENESIS"]))
def rpc_maybe(method, params=None):   # (result, None) or (None, the error object)
    req = urllib.request.Request(url, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode(),
                                 {"content-type": "application/json", "user-agent": "rand-cut-chain22/1"})
    with urllib.request.urlopen(req, timeout=20) as r:
        out = json.load(r)
    return (None, out["error"]) if "error" in out else (out["result"], None)
def rpc(method, params=None):
    res, err = rpc_maybe(method, params)
    if err is not None:
        sys.exit(f"check-limits: {method}: {err}")
    return res
bad = []
def want(what, got, exp):
    # JSON-typed comparison: Python's == would take 1 for true and 1.0 for 1
    same = json.dumps(got, sort_keys=True) == json.dumps(exp, sort_keys=True)
    print(f"check-limits:   {what:<34} {json.dumps(got)}{'' if same else '   ✗ expected ' + json.dumps(exp)}")
    if not same:
        bad.append(what)
want("rand_getGenesisHash", rpc("rand_getGenesisHash"), E["EXPECT_GENESIS_HASH"])
L = rpc("rand_getLimits")
S = rpc("rand_getSupply")
# the fees section, carried from chain 21: the fee rules, and nothing burned yet
# (BASE_FEES_BURNED_ANY=1 once bundles landed). The cut build serves every FeeRules field: the split
# and the dollar subsidy are unset on chain 22 (each needs an `aggregation` section), so each is null.
want("fee_rules", L.get("fee_rules"), {"burn_base": True, "subsidy_net_of_fees": False, "burn_floor": True,
                                       "proposer_share_bps": None, "prove_base": None, "usd_subsidy": None})
bfb = S.get("base_fees_burned")
if E.get("BASE_FEES_BURNED_ANY") == "1":
    want("base_fees_burned (a decimal string)", isinstance(bfb, str) and bfb.isdigit(), True)
    print(f"check-limits:   base_fees_burned is {bfb!r} (BASE_FEES_BURNED_ANY=1: any decimal accepted)")
else:
    want("base_fees_burned (at launch)", bfb, "0")
want("supply invariant_holds", S.get("invariant_holds"), True)
# perps — chain 21's bounds and market on the pinned engine, nothing proved yet (proved_height 0,
# proved_root == the genesis root: run it before the first state proof lands), plus the audit-v10
# fields (PERP-6 bound_payouts, PERP-101 sparse windows, CON-60 the program-height pin, PERP-5 the
# digest cap) and the
# collateral counters bound_payouts reads, all zero at launch (no initial_collateral: OPEN 4) — run
# it before the first deposit lands.
# Skipped only when the genesis file itself lacks them (a DRY_RUN that skipped) — never on the
# environment's word.
gp = gen.get("perps")
P = rpc("rand_getPerps")
if gp is None:
    want("perps limits (SKIPPED: absent)", L.get("perps"), None)
    want("rand_getPerps (SKIPPED: absent)", P, {"enabled": False})
    print("check-limits:   ⚠ PERPS SKIPPED — a real chain-22 node must serve perps (BTC-PERP on zUSD, tier 18, 24 inputs, bound_payouts, sparse windows)")
else:
    want("perps limits", L.get("perps"), {"collateral_asset": 1, "max_tier": 18, "max_window_blocks": 64, "max_payouts": 8,
                                          "max_block_inputs": 24, "min_deposit": "100000000"})
    want("perps enabled", P.get("enabled"), True)
    want("perps collateral_asset", P.get("collateral_asset"), 1)
    want("perps markets", P.get("markets"), [{"id": 0, "symbol": "BTC-PERP", "lot": 100000, "tick": 100000000, "max_leverage": 20,
                                              "maintenance_bps": 250, "taker_fee_bps": 5, "maker_fee_bps": 2}])
    want("perps engine_hc", P.get("engine_hc"), "482215a8df02dff341265c38212c47e23fc8bfb3c3297afe9c385d6a63e65073")
    want("perps genesis_root", P.get("genesis_root"), gp["genesis_root"])
    want("perps proved_root (at launch)", P.get("proved_root"), gp["genesis_root"])
    want("perps proved_height (at launch)", P.get("proved_height"), 0)
    want("perps accounts (at launch)", P.get("accounts"), 0)
    want("perps pending_withdrawals (at launch)", P.get("pending_withdrawals"), 0)
    if "bound_payouts" not in gp:
        print("check-limits:   ⚠ AUDIT_V10 SKIPPED — a real chain-22 node must serve bound_payouts true, sparse_windows true, "
              "max_window_heights (OPEN 1), engine_program_log_height 14 and max_pending_digests 65536")
    want("perps bound_payouts (PERP-6)", P.get("bound_payouts"), gp.get("bound_payouts", False))
    want("perps initial_collateral", P.get("initial_collateral"), str(gp.get("initial_collateral", 0)))
    for k in ("collateral_in", "collateral_out", "collateral_held"):
        want(f"perps {k} (at launch)", P.get(k), "0")
    want("perps sparse_windows (PERP-101)", P.get("sparse_windows"), gp.get("sparse_windows", False))
    want("perps max_window_heights (PERP-101)", P.get("max_window_heights"), gp.get("max_window_heights", 0))
    want("perps engine_program_log_height (CON-60)", P.get("engine_program_log_height"), gp.get("engine_program_log_height", 0))
    want("perps max_pending_digests (PERP-5)", P.get("max_pending_digests"), gp.get("max_pending_digests", 0))
    # CON-601: the pinned state-proof keys, as the genesis lists them, and this node holding every one
    # (loaded from its file at startup — a node that could not load one refused to start).
    want("perps state_proof_keys (CON-601)", P.get("state_proof_keys"), gp.get("state_proof_keys", []))
    nk = len(gp.get("state_proof_keys", []))
    want("status perps_keys (CON-601)", (rpc("rand_status") or {}).get("perps_keys"),
         {"source": "loaded" if nk else "absent", "keys": nk})
# multisig — the create fee, the treasury seeded at genesis (its RAND carried from chain 21's register;
# the node counts it as `multisig_issued`), 5 of 6, and the account cap (MSA-4; absent from
# the served limits when the genesis has none, i.e. a DRY_RUN that skipped audit v10)
gm = gen["multisig"]
acct = gm["accounts"][0]
ml = {"create_fee": "1000000000", "max_signers": 10, "max_payouts": 4}
if "max_accounts" in gm:
    ml["max_accounts"] = gm["max_accounts"]
want("multisig limits (max_accounts MSA-4)", L.get("multisig"), ml)
want("multisig_issued (the treasury)", S.get("multisig_issued"), str(acct["balance"]))
M = rpc("rand_getMultisig", [E["TREASURY_ID"]]) or {}
want("treasury signers (file order)", M.get("signers"), acct["signers"])
want("treasury threshold (5 of 6)", M.get("threshold"), acct["threshold"])
# chain 21's fields, carried
want("proof_window_blocks", L.get("proof_window_blocks"), 1024)
want("binding_domain", L.get("binding_domain"), 1)
want("testnet", L.get("testnet"), True)
want("admission_by_vote", L.get("admission_by_vote"), True)
want("slashing", L.get("slashing"), None)
want("max_gas_price", L.get("max_gas_price"), "10000")
want("max_byte_price", L.get("max_byte_price"), "80000")
want("byte_load", L.get("byte_load"), "paying")
want("gas_metering", L.get("gas_metering"), "circuit")
want("bundle_gas_limit", L.get("bundle_gas_limit"), 22527)
want("adjust_bps", L.get("adjust_bps"), 1250)
want("envelope_bytes", L.get("envelope_bytes"), 1860)
want("hardening_v6", L.get("hardening_v6"), True)
want("max_proof_bytes", L.get("max_proof_bytes"), gen["max_proof_bytes"])
want("max_block_bytes", L.get("max_block_bytes"), gen["max_block_bytes"])
want("hc_auth", L.get("hc_auth"), gen["hc_auth"])
want("hc_auth_multisig", L.get("hc_auth_multisig"), gen["hc_auth_multisig"])
want("status hc_auth_multisig", (rpc("rand_status") or {}).get("hc_auth_multisig"), gen["hc_auth_multisig"])
ps = L.get("program_state") or {}
want("program_state.cell_fee", ps.get("cell_fee"), str(gen["program_state"]["cell_fee"]))
# PST-1's refuse_panics is served by no RPC (rand_getLimits.program_state is cell_fee and the three
# bounds): the genesis hash above, re-derived from a file that holds it and field-probed at the cut,
# is the only read-back.
if gen["program_state"].get("refuse_panics") is True:
    print("check-limits:   program_state.refuse_panics (PST-1)    not served — held by the genesis hash above (field-probed at the cut)")
else:
    print("check-limits:   ⚠ program_state.refuse_panics ABSENT from the genesis file (AUDIT_V10 SKIPPED) — a real chain-22 genesis has it")
# #168 / #189: the window and the beacon, read back where the node serves them. Skipped-ness is the
# genesis file's (a DRY_RUN that skipped BLOCK CONTEXT), never the environment's.
gw = gen["program_state"].get("reference_block_window", 0)
gb = gen.get("beacon")
if not gw:
    print("check-limits:   ⚠ program_state.reference_block_window and the beacon ABSENT from the genesis file (BLOCK CONTEXT SKIPPED) — a real chain-22 genesis has both")
want("program_state.reference_block_window (#168)", ps.get("reference_block_window"), gw or None)
want("program_state.beacon_commit_delay_blocks (#189)", ps.get("beacon_commit_delay_blocks"), gb["commit_delay_blocks"] if gb else None)
C, cerr = rpc_maybe("rand_getBlockContext")
if not gw:
    want("rand_getBlockContext (SKIPPED: absent)", C, {"enabled": False})
elif cerr is not None:
    if cerr.get("code") == -32001:
        print("check-limits:   rand_getBlockContext                 no block has closed yet (-32001) — the window is read from rand_getLimits alone; re-run after block 1")
    else:
        want("rand_getBlockContext", cerr, "a result")
else:
    want("block context enabled", C.get("enabled"), True)
    want("block context window (#168)", C.get("window"), gw)
    want("block context chain_id", C.get("chain_id"), int(gen["chain_id"]))
    want("block context context_version", C.get("context_version"), 2)
    want("block context has_randomness (the beacon)", C.get("has_randomness"), gb is not None)
Bk = rpc("rand_getBeacon")
if gb is None:
    want("rand_getBeacon (SKIPPED: absent)", Bk, {"enabled": False})
else:
    want("beacon enabled (#189)", Bk.get("enabled"), True)
    want("beacon commit_delay_blocks", Bk.get("commit_delay_blocks"), gb["commit_delay_blocks"])
    want("beacon value (64 hex)", bool(re.fullmatch(r"[0-9a-f]{64}", str(Bk.get("value")))), True)
    bh = Bk.get("height") if isinstance(Bk.get("height"), int) else -1
    rows = {r.get("validator"): r for r in (Bk.get("validators") or [])}
    gc = {c["validator"]: c["commitment"] for c in gb["commitments"]}
    want("beacon validators (the genesis list)", sorted(rows), sorted(gc))
    # At height 0 every commitment is the genesis one, exactly. A validator that has proposed since
    # holds its last reveal instead (the node checked L(reveal) = the old commitment; BLAKE3 is not
    # in this script's Python): accepted only above height 0, for at most `height` validators.
    moved = []
    for v, c in gc.items():
        r = rows.get(v) or {}
        cur = r.get("commitment")
        proposed = bh > 0 and isinstance(cur, str) and cur != c and re.fullmatch(r"[0-9a-f]{64}", cur) is not None
        if proposed:
            moved.append(v)
        want(f"beacon {v[:12]}…" + (" (proposed since)" if proposed else ""),
             {"commitment": c if proposed else cur, "nonce": r.get("nonce"), "pending": r.get("pending"), "due = commitment": cur is not None and r.get("due") == cur},
             {"commitment": c, "nonce": 0, "pending": None, "due = commitment": True})
    want(f"beacon commitments moved since genesis (≤ height {bh})", len(moved) <= max(bh, 0), True)
    want("beacon commitments distinct", len({r.get("commitment") for r in rows.values()}) == len(rows), True)
    print(f"check-limits:   beacon at height {bh}: {len(gc) - len(moved)} of {len(gc)} commitments read back exactly as the genesis lists them"
          + (f", {len(moved)} moved to their last reveal (proposed since)" if moved else ""))
T = rpc("rand_getTokens", [0, 1])
want("tokens incremental_root (TOK-1)", T.get("incremental_root"), gen["tokens"].get("incremental_root", False))
want("tokens bound_note_value", T.get("bound_note_value"), gen["tokens"].get("bound_note_value", False))
B = rpc("rand_getBridgeState")
want("bridge emitters", B.get("emitters"), gen["bridge"]["emitters"])
want("bridge min_inbound_sequence", {str(k): v for k, v in (B.get("min_inbound_sequence") or {}).items()}, gen["bridge"]["min_inbound_sequence"])
want("bridge burn_sequence", B.get("burn_sequence"), gen["bridge"]["burn_sequence"])
want("bridge rotation_rules", B.get("rotation_rules"), {"delay_secs": 86400, "needs_possession": True})
want("bridge fees", B.get("fees"), {"mint_bps": 10, "burn_bps": 10, "recipient": gen["bridge"]["fees"]["recipient"]})
if bad:
    sys.exit(f"check-limits: {url} does NOT serve chain 22 as cut: {', '.join(bad)}")
print(f"check-limits: {url} serves chain 22 as cut ({len(L)} limits read)")
PY
}

# The treasury's id, derived offline by NODE (`rand-node multisig id`) from a genesis file's
# `multisig.accounts[0]` and chain id; empty when the file has no multisig section.
treasury_id_of() {   # <genesis file>
  local a=()
  while IFS= read -r l; do a+=("$l"); done < <(python3 -c '
import json, sys
g = json.load(open(sys.argv[1])); m = g.get("multisig")
if m:
    a = m["accounts"][0]
    print("--chain-id"); print(g["chain_id"]); print("--salt"); print(a["salt"]); print("--threshold"); print(a["threshold"])
    for k in a["signers"]:
        print("--signer"); print(k)' "$1")
  [ "${#a[@]}" -gt 0 ] || return 0
  "$NODE" multisig id "${a[@]}"
}

# The constraint set a rand-node binary says it is: the `constraint-set` marker its `init` wrote
# into <datadir> (issue #166). Empty for a build before the guard, which writes none.
binary_constraint_set() {   # <datadir an init just wrote>
  [ -f "$1/constraint-set" ] || return 0
  tr -d '[:space:]' < "$1/constraint-set"
}

# Append the row the cut printed to the cut record, as an open item (once: the same row twice is
# one line).
record_constraint_set_row() {   # <cut record> <row>
  ! grep -qxF "constraint-set-row: $2" "$1" || return 0
  [ -z "$(tail -c1 "$1")" ] || echo >> "$1"
  cat >> "$1" <<EOF
# OPEN — printed by the cut (issue #166): add this row to CHAIN_CONSTRAINT_SETS in
# crates/randprotocol-node/src/constraint_set.rs (raise the array's length) and commit it;
# \`deploy/cut-chain$CHAIN_ID-genesis.sh check-limits\` refuses until the tree has it.
constraint-set-row: $2
EOF
}

# Each validator's address as its public key derives it (the address the node checks the beacon
# section against): `rand-node admit sign --candidate <public key hex>` prints "… votes to admit
# <address> …" on stderr. It signs a vote under a THROWAWAY key over an all-zero genesis hash and
# submits nothing (the vote is good on no chain). $TMP/validators.json → $TMP/derived-addresses.tsv.
derive_validator_addresses() {
  local name pk a zero
  zero=$(printf '0%.0s' $(seq 64))
  "$NODE" keygen --out "$TMP/address-probe.key.json" >/dev/null
  : > "$TMP/derived-addresses.tsv"
  while read -r name pk; do
    a=$("$NODE" admit sign --candidate "$pk" --key "$TMP/address-probe.key.json" --genesis-hash "$zero" 2>&1 >/dev/null \
          | sed -n 's/.* votes to admit \([1-9A-HJ-NP-Za-km-z]\{32,64\}\) on the chain.*/\1/p' | head -1 || true)
    [ -n "$a" ] || { echo "cut-chain22: $NODE admit sign printed no address for $name's public key — cannot derive the beacon's addresses" >&2; exit 1; }
    printf '%s\t%s\n' "$name" "$a" >> "$TMP/derived-addresses.tsv"
  done < <(python3 -c 'import json,sys; [print(v["name"], v["public_key"]) for v in json.load(open(sys.argv[1]))]' "$TMP/validators.json")
  rm -f "$TMP/address-probe.key.json"
}

# Append the block context, the beacon and the operator procedure to the cut record: the owner
# values to confirm (OPEN 9, 10) and one `beacon-commitment: <name> <address> <hex>` per validator
# (<beacon-record.txt>, py_beacon's). Once: a record that already holds these exact lines is left.
record_beacon() {   # <cut record> <window> <delay> <beacon-record.txt>
  if grep -qxF "reference-block-window: $2" "$1" && grep -qxF "beacon-commit-delay-blocks: $3" "$1" \
     && ! grep -vxFf "$1" "$4" | grep -q .; then return 0; fi
  [ -z "$(tail -c1 "$1")" ] || echo >> "$1"
  {
    cat <<EOF
# OWNER VALUES TO CONFIRM (written by the cut; OPEN 9, OPEN 10): EVM block context (#168) and the
# randomness beacon (#189) — carried by the owner's decision of 2026-11-18, the values defaulted.
reference-block-window: $2
beacon-commit-delay-blocks: $3
# The beacon commitments, one per validator, as each validator's operator sent it. PROCEDURE: each
# validator operator runs \`rand-node beacon init --datadir <its datadir> --key <its node key>
# --chain-id $CHAIN_ID\` ON ITS OWN HOST and sends ONLY the printed commitment; nobody else ever
# holds a seed (never copy beacon.seed.json between hosts); each keeps an OFFLINE, ENCRYPTED
# backup of beacon.seed.json, for restoring onto the same validator only (the owner accepted
# total seed loss — which halts the chain — as an operational risk covered by these backups,
# 2026-11-18). Before its node starts, each host runs deploy/check-beacon-seed.sh --genesis
# <this genesis> --datadir <datadir> --key <node key>, and after the start the same with --rpc.
EOF
    cat "$4"
  } >> "$1"
}

check_limits() {   # <rpc url> <genesis file>
  local h d tid bset rc=0
  [ -f "$2" ] || { echo "check-limits: $2 is not a file" >&2; exit 1; }
  [ -x "$NODE" ] || { echo "check-limits: NODE=$NODE is not executable (it re-derives the genesis hash)" >&2; exit 1; }
  d=$(mktemp -d); h=$("$NODE" init --datadir "$d/p" --genesis "$2" | sed -n 's/.*genesis \([0-9a-f]\{64\}\).*/\1/p' || true)
  bset=$(binary_constraint_set "$d/p"); rm -rf "$d"
  [ -n "$h" ] || { echo "check-limits: $NODE derived no genesis hash from $2" >&2; exit 1; }
  tid=$(treasury_id_of "$2")
  echo "check-limits: treasury id ${tid:-none (no multisig section)}"
  CHECK_RPC=$1 CHECK_GENESIS=$2 EXPECT_GENESIS_HASH=$h TREASURY_ID=$tid py_check_limits || rc=1
  # Issue #166: this tree's CHAIN_CONSTRAINT_SETS holds the chain's row, at the set this tree —
  # and, where its init writes the marker, this binary — is built for. Both checks always run.
  echo "check-limits: the constraint-set row (issue #166), chain $CHAIN_ID, genesis $h:"
  [ -n "$bset" ] || echo "check-limits:   ⚠ $NODE's init wrote no constraint-set marker (a build before the guard): the binary's own set is NOT checked against the row"
  deploy/check-constraint-set.sh --chain "$CHAIN_ID" --genesis-hash "$h" ${bset:+--binary-set "$bset"} || rc=1
  # The beacon seeds are on the validator hosts, not here: this reads one RPC. Each host's own
  # check is deploy/check-beacon-seed.sh (the cutover's start gate).
  ! python3 -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1])).get("beacon") else 1)' "$2" \
    || echo "check-limits: the beacon seeds are NOT checked here — each validator host runs deploy/check-beacon-seed.sh --genesis $2 --datadir <datadir> --key <node key> [--rpc 127.0.0.1:8545]"
  [ "$rc" = 0 ] || echo "check-limits: REFUSED — see above" >&2
  return "$rc"
}

if [ "${1:-}" = check-limits ]; then
  check_limits "${2:?check-limits <rpc url> <genesis file>}" "${3:?check-limits <rpc url> <genesis file>}"
  exit 0
fi

# ══ fixtures: synthetic inputs derived from the committed chain-21 genesis ═════════════════════
# FIXTURE_MODE=selftest (SELFTEST=1): the python steps alone; fake wallet addresses; the base file
# `rand-node genesis` would write faked too (with every flag's field, `fees` included).
# FIXTURE_MODE=dryrun (DRY_RUN=1): inputs the REAL binaries accept — the committed chain-21 genesis
# unchanged (its sha256 check passes), wallet lines at real addresses (chain 21's validator
# payouts), no base file. BOTH describe chain 21 as the cut expects to find it: its genesis bridge
# state unmoved (burn sequence 14; the four endpoints at their genesis floors 3/5/3/7 as next
# sequences), zUSD locked ETH-USDT 22 / BSC-USDT 23.001999 / Tron-USDT 30 / Sol-USDT 25 == custody,
# the register its 26 validators at 1 000 RAND (archive2 among them: chain 22 keeps 25); its treasury at its genesis signers and 100 000 RAND
# (as the live one holds it: multisig_rand_held 100000000000000 on 2026-11-19, which chain 22's
# treasury carries, OPEN 3), the exchange empty (carried empty, OPEN 4) and no RAND in program
# vaults; total_supply = its genesis notes + stakes + treasury. treasury.txt (both modes) lists SIX
# FIXTURE signers, 5 of 6 — deterministic Dilithium2-length keys (SHAKE-256 of fixed labels, 2624
# hex), none of them chain 21's — at the snapshot's 100 000 RAND.
py_fixtures() {
  python3 - <<'PY'
import copy, hashlib, json, os, time
E = os.environ; st = E["ST"]; dry = E.get("FIXTURE_MODE") == "dryrun"
exec(E["UNITS_PY"])
g21 = json.load(open(E["CHAIN21_GENESIS"]))
os.makedirs(f"{st}/snap"); os.makedirs(f"{st}/reg"); os.makedirs(f"{st}/tmp")
gnames, bnames = E["GENESIS_NAMES"].split(), E["BONDED"].split()
# chain 21's 26 (its register, in genesis order) and chain 22's 25 (without archive2, whose
# registration file the fixture does not even write: nothing may need it)
names21 = gnames + E["CHAIN21_BONDED"].split()
names = gnames + bnames
payout11 = lambda n: f"rand1SELFTEST11payout{n}"   # the selftest's fake set-11 payouts (py_validators derives them)
rekey = lambda n: {**n, "opening": {**n["opening"], "pk": hashlib.sha256(("set-11 " + n["opening"]["pk"]).encode()).hexdigest()}}   # a fixture note at a set-11 pk
assert len(names21) == len(g21["validators"]) == 26 and len(names) == 25 and set(names21) - set(names) == set(E["DROPPED_VALIDATORS"].split())
minters = g21["staking"]["faucet_minters"]
assert len(minters) == len(gnames)
addr = {n: (minters[i] if i < len(gnames) else f"FIXTUREaddr{i:02d}") for i, n in enumerate(names21)}
with open(f"{st}/validators.tsv", "w") as f:
    for n, v in zip(names21, g21["validators"]):
        if n in gnames:
            f.write(f"{n}\t{addr[n]}\t{v['public_key']}\tpeer\t{v['payout']}\n")
for n, v in zip(names21, g21["validators"]):
    if n in bnames:
        pk = bytes.fromhex(v["public_key"])
        open(f"{st}/reg/{n}.txt", "w").write(f"validator {addr[n]} on chain 15\nregistration: {(len(pk).to_bytes(8, 'little') + pk + b'sig').hex()}\n")
if not dry:
    json.dump(g21, open(f"{st}/genesis-chain21.json", "w"))
b = g21["bridge"]; z = g21["tokens"]["tokens"][0]
total = sum(x.get("locked", 0) for x in z["backings"])
live = [{**{k: x[k] for k in ("chain", "token", "decimals")}, "locked": x.get("locked", 0)} for x in z["backings"]]
assert total == 10000199900, "chain 21's zUSD supply is 100.001999: ETH-USDT 22, BSC-USDT 23.001999, Tron-USDT 30, Sol-USDT 25"
a21 = g21["multisig"]["accounts"][0]
snap = {"taken_at": "dryrun" if dry else "selftest", "genesis_hash": E["CHAIN21_HASH"], "status_height": 50000,
        "validators": [{"address": addr[n], "stake": str(v["stake"]), "pending": [], "rewards": "0", "payout": v["payout"],
                        "nonce": 0, "active": True} for n, v in zip(names21, g21["validators"])],
        "bridge": {**{k: b[k] for k in ("emitter", "emitters", "guardian_set_index", "guardians", "pq_guardians", "pause_key")},
                   "burn_sequence": b["burn_sequence"], "mint_paused": False, "registration_fee": str(g21["tokens"]["registration_fee"]),
                   "rules_v2": {"global_mint_cap_per_window": str(b["rules_v2"]["global_mint_cap_per_window"]), "cap_window_secs": b["rules_v2"]["cap_window_secs"]},
                   "min_inbound_sequence": b["min_inbound_sequence"]},
        "tokens": {"tokens": [{"index": 1, "symbol": "zUSD", "total_supply": str(total),
                               "authority": {"kind": "bridged", "backings": [{**x, "locked": str(x["locked"])} for x in live]}}]},
        "supply": {"multisig_issued": a21["balance"], "multisig_rand_held": a21["balance"], "program_rand_held": "0",
                   "perps_collateral_in": "0", "perps_collateral_out": "0", "perps_collateral_held": "0", "perps_rand_held": "0",
                   "total_supply": str(sum(n["amount"] for n in g21["alloc"] if n["opening"].get("asset", 0) == 0)
                                       + sum(v["stake"] for v in g21["validators"]) + int(a21["balance"]))},
        "perps": {"enabled": True, "accounts": 0, "pending_withdrawals": 0, "proved_height": 0,
                  "collateral_in": "0", "collateral_out": "0", "collateral_held": "0"},
        "perp_accounts": {"accounts": [], "next": None},
        "treasury": {"signers": a21["signers"], "threshold": a21["threshold"], "nonce": 0,
                     "vault": [{"asset": 0, "amount": a21["balance"]}]},
        "source": {"emitters": {c: E[f"EMITTER_{c}"] for c in "2345"},
                   "next_sequence": {c: int(b["min_inbound_sequence"][c]) for c in "2345"},
                   "custody": {f"{x['chain']}:{x['token']}": {"custody": x["locked"] * 10**x["decimals"] // 10**8 if x["decimals"] <= 8 else x["locked"] * 10**(x["decimals"] - 8), "fees": 0} for x in live}}}
json.dump(snap, open(f"{st}/snap/chain21-state.json", "w"))
rand_notes = [n for n in g21["alloc"] if n["opening"].get("asset", 0) == 0]
zusd_notes = [n for n in g21["alloc"] if n["opening"].get("asset", 0) == 1]
# The carry wallets (constraint set 11: each line names its key file; the cut re-derives it). The dry
# run's are THROWAWAY keys WALLET22 made (bash, before this step: $ST/dry-derived.tsv, "<label> <key
# file> <set-11 address> <set-9 address>"); the selftest's are fake files at fake addresses, their
# "derivations" written where derive_wallet_addresses writes them ($ST/tmp/*.tsv).
faucet21 = g21["staking"]["faucet_recipients"]
labels = [f"w{i}" for i in range(len(rand_notes))] + ["holder"] + [f"f{i:02d}" for i in range(len(faucet21))]
if dry:
    keyed = {l: (k, a11, a9) for l, k, a11, a9 in (line.rstrip("\n").split("\t") for line in open(f"{st}/dry-derived.tsv") if line.strip())}
    assert set(labels) <= set(keyed), "the dry run's throwaway keys do not cover the fixture wallets"
else:
    os.makedirs(f"{st}/keys"); os.makedirs(f"{st}/payout")
    keyed = {}
    for i, l in enumerate(labels):
        k = f"{st}/keys/{l}.key.json"
        open(k, "w").write("{}\n"); os.chmod(k, 0o600)
        a9 = f"rand1SELFTEST{i}" if l.startswith("w") else "rand1SELFTESTz" if l == "holder" else faucet21[int(l[1:])]
        keyed[l] = (k, f"rand1SELFTEST11{l}", a9)
    p21 = {n: v["payout"] for n, v in zip(names21, g21["validators"])}
    with open(f"{st}/tmp/derived-wallets.tsv", "w") as dw, open(f"{st}/tmp/payout-keys.tsv", "w") as pk:
        for l, (k, a11, a9) in keyed.items():
            dw.write(f"{k}\t{a11}\t{a9}\n")
        for n in names:
            k = f"{st}/payout/{n}.key.json"
            open(k, "w").write("{}\n"); os.chmod(k, 0o600)
            dw.write(f"{k}\t{payout11(n)}\t{p21[n]}\n")
            pk.write(f"{n}\t{k}\n")
    open(f"{st}/tmp/given-fingerprints.tsv", "w").write("")
wallets = [{"label": f"w{i}", "address": keyed[f"w{i}"][2], "address22": keyed[f"w{i}"][1], "rand_units": n["amount"], "zusd_units": 0, "file": keyed[f"w{i}"][0]}
           for i, n in enumerate(rand_notes)]
wallets.append({"label": "empty", "address": "rand1FIXTUREempty", "address22": "rand1FIXTURE11empty", "rand_units": 0, "zusd_units": 0, "file": "-"})
json.dump({"chain21_hash": E["CHAIN21_HASH"], "height_from": 50000, "height_to": 50000, "wallets": wallets,
           "uncovered_genesis_allocs": [], "rescanned": True}, open(f"{st}/snap/balances.json", "w"))
with open(f"{st}/alloc-rand.txt", "w") as f:
    f.write(f"# {'dry run' if dry else 'selftest'}\n")
    for w in wallets[:-1]:
        f.write(f"{w['label']} {w['address22']} {fmt(w['rand_units'])} key={w['file']} c21={w['address']}\n")
hk, h11, _ = keyed["holder"]
open(f"{st}/zusd-carry.txt", "w").write("".join(f"holder {h11} {fmt(n['amount'], 8)} key={hk}\n" for n in zusd_notes))
fl = [f"f{i:02d} {keyed[f'f{i:02d}'][1]} key={keyed[f'f{i:02d}'][0]}\n" for i in range(len(faucet21))]
open(f"{st}/faucet-recipients.txt", "w").write(f"# {'dry run: THROWAWAY keys' if dry else 'selftest'}\n" + "".join(fl))
open(f"{st}/faucet-recipients-changed.txt", "w").write("".join(fl[:-1]))
# A filled cut record (the fixture's — the real one is the operator's, published before the cut).
open(f"{st}/cut-record.txt", "w").write(
    "chain-id: 22\nreason: audit v11 gated fields — PST-1 refuse_panics, PERP-6 bound_payouts, PERP-101 sparse windows, CON-60, CON-601: validators load the pinned tier-18 state-proof key (genesis pin), never build it (fixture), MSA-4 max_accounts; "
    "#168 block context (reference_block_window) and #189 the randomness beacon\n"
    "carries: fixture register, bridge state, balances; the treasury 5 of 6 with six new signers, its balance carried from chain 21's multisig register; "
    "perps carried (empty), its genesis root chain 21's\n"
    "drops: fixture: archive2's chain-21 validator stake (1000 RAND), not recreated\nclients: fixture: none\n"
    "second-operator: fixture\nrollback: fixture: keep chain 21 dirs and *.pre-c22 binaries a day\n")
# The treasury: six FIXTURE signers, 5 of 6 — deterministic keys of a Dilithium2 public key's length
# (SHAKE-256 of fixed labels: 1312 bytes, 2624 hex), none of them chain 21's — at the snapshot's
# multisig_rand_held (100 000 RAND), the carry (OPEN 3).
import hashlib
fixture_signers = [hashlib.shake_256(f"rand chain-22 treasury FIXTURE signer s{i}".encode()).hexdigest(1312) for i in range(1, 7)]
assert len(set(fixture_signers)) == 6 and not set(fixture_signers) & set(a21["signers"]) and all(len(k) == 2624 for k in fixture_signers)
assert int(a21["balance"]) == 100000 * 10**9
open(f"{st}/treasury.txt", "w").write(f"# {'dry run' if dry else 'selftest'} treasury: six FIXTURE signers (not chain 21's), 5 of 6, chain 21's register RAND carried (OPEN 3)\n"
                                      + "".join(f"signer s{i} {pk}\n" for i, pk in enumerate(fixture_signers, 1))
                                      + "threshold 5\nbalance 100000\n")
# The beacon commitments (#189), one per validator name: PLACEHOLDERS — the real ones come from each
# validator's own `rand-node beacon init` (fixed in the selftest, fresh random in the dry run).
import hashlib, secrets
open(f"{st}/beacon.tsv", "w").write(f"# {'dry run' if dry else 'selftest'}: PLACEHOLDER commitments, opened by no seed\n" + "".join(
    f"{n}\t{secrets.token_hex(32) if dry else hashlib.sha256(('beacon-' + n).encode()).hexdigest()}\n" for n in names))
if dry:
    raise SystemExit(0)
# The validators' key-derived addresses (the cut asks the node; the fixture's are the listed ones).
with open(f"{st}/tmp/derived-addresses.tsv", "w") as f:
    for n in names:
        f.write(f"{n}\t{addr[n]}\n")
# The perps section the cut writes after the genesis-root step (a fixture root).
d = json.loads(E["PERPS_JSON"])
v10 = json.loads(E["PERPS_V10_JSON"])
json.dump({**{k: d[k] for k in ("collateral_asset", "max_tier", "max_window_blocks", "max_block_inputs", "min_deposit")},
           "engine_hc": E["EXPECT_ENGINE_HC"], "genesis_root": E["PERP_GENESIS_ROOT"], "markets": d["markets"],
           "bound_payouts": v10["bound_payouts"], "sparse_windows": v10["sparse_windows"],
           "max_window_heights": int(E["PERPS_MAX_WINDOW_HEIGHTS"]), "engine_program_log_height": int(E["ENGINE_PROGRAM_LOG_HEIGHT"]),
           "max_pending_digests": int(E["PERPS_MAX_PENDING_DIGESTS"]),
           "state_proof_keys": json.loads(E["PERPS_STATE_PROOF_KEYS_JSON"])},
          open(f"{st}/tmp/perps.json", "w"))
with open(f"{st}/tmp/token-notes.jsonl", "w") as f:
    for n in zusd_notes:
        f.write(json.dumps(rekey(n)) + "\n")
# what `rand-node genesis --hardening-v6 --bundle-guest v3 --auth-guest --gas-… --testnet
# --binding-domain 1 --proof-window-blocks 1024 --program-state-cell-fee … --program-state-refuse-panics
# --fees … --auth-multisig-guest --tokens-incremental-root` writes, before the splice
# (`--multisig`'s section is added by the selftest once py_treasury has written it)
base = {k: g21[k] for k in ("chain_id", "timestamp_ms", "validators", "faucet", "confidential", "fri_profile", "hc_bundle",
                           "epoch_blocks", "max_program_words", "max_proof_bytes", "max_block_bytes", "max_call_envelope_bytes",
                           "max_program_public_words", "envelope_bytes", "hardening_v6", "hc_auth")}
tb, tg, bps = (int(x) for x in E["GAS_DYNAMIC"].split(","))
# What `rand-node genesis --alloc <set-11 address>=…` seals: notes to set-11 pks (fixture: chain 21's
# notes re-keyed), the validators' payouts at their set-11 addresses (fixture: payout11).
base.update(chain_id=22, timestamp_ms=int(time.time() * 1000), alloc=[rekey(n) for n in rand_notes],
            validators=[{**v, "payout": payout11(n)} for n, v in zip(names21, g21["validators"]) if n in names], hc_bundle=E["EXPECT_HC_BUNDLE"], hc_auth=E["EXPECT_HC_AUTH"],
            max_proof_bytes=int(E["MAX_PROOF_BYTES"]), max_block_bytes=int(E["MAX_BLOCK_BYTES"]),
            hc_auth_multisig=E["EXPECT_HC_AUTH_MULTISIG"],
            tokens={"registration_fee": g21["tokens"]["registration_fee"], "mint_cap_per_day": g21["tokens"]["mint_cap_per_day"],
                    "incremental_root": True, "tokens": []},
            gas={"gas_price": E["GAS_PRICE"], "byte_price": E["BYTE_PRICE"], "bundle_gas_limit": int(E["BUNDLE_GAS_LIMIT"]), "metering": "circuit",
                 "dynamic": {"target_block_bytes": tb, "target_block_gas": tg, "adjust_bps": bps,
                             "min_gas_price": E["GAS_PRICE"], "min_byte_price": E["BYTE_PRICE"],
                             "max_gas_price": E["MAX_GAS_PRICE"], "max_byte_price": E["MAX_BYTE_PRICE"], "byte_load": E["GAS_BYTE_LOAD"]}},
            testnet=True, binding_domain=int(E["BINDING_DOMAIN"]), proof_window_blocks=int(E["PROOF_WINDOW_BLOCKS"]),
            program_state={"cell_fee": int(E["PROGRAM_STATE_CELL_FEE"]), "refuse_panics": True}, fees=json.loads(E["FEES_JSON"]))
json.dump(base, open(f"{st}/base.json", "w"))
PY
}

# A fake chain-22 node for the selftest's check-limits: serves <file>'s {method: result} on loopback.
fake_rpc() {   # <answers.json> <port file>
  python3 - "$1" "$2" <<'PY' &
import json, sys, http.server, socketserver
answers, portfile = sys.argv[1], sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["content-length"])))
        ans = json.load(open(answers)).get(req["method"])
        # {"__error__": {...}} answers as a JSON-RPC error (rand_getBlockContext before block 1)
        out = {"error": ans["__error__"]} if isinstance(ans, dict) and "__error__" in ans else {"result": ans}
        body = json.dumps({"jsonrpc": "2.0", "id": 1, **out}).encode()
        self.send_response(200); self.send_header("content-type", "application/json"); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
with socketserver.TCPServer(("127.0.0.1", 0), H) as s:
    open(portfile, "w").write(str(s.server_address[1]))
    s.serve_forever()
PY
  FAKE_RPC_PID=$!
  for _ in $(seq 1 50); do [ -s "$2" ] && return 0; sleep 0.1; done
  echo "selftest: the fake RPC did not start" >&2; return 1
}

# ══ SELFTEST: the python steps on fixtures derived from deploy/genesis-chain21.json ════════════
if [ "${SELFTEST:-}" = 1 ]; then
  ST=$(mktemp -d); FAKE_RPC_PID=; trap 'rm -rf "$ST"; [ -z "$FAKE_RPC_PID" ] || kill "$FAKE_RPC_PID" 2>/dev/null || true' EXIT
  C21_FEE_RECIPIENT=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["bridge"]["fees"]["recipient"])' "$CHAIN21_GENESIS")   # chain 21's (set 9)
  FEE_RECIPIENT=rand1SELFTEST11feerecipient   # a fixture set-11 recipient (load_fee_recipient's own cases are below)
  PERP_GENESIS_ROOT=$(printf 'ab%.0s' $(seq 32))   # a fixture root (the cut derives the real one with perp-prover)
  # Fixture values for the operator inputs and the derived pin (the cut reads the pin off the image);
  # the fixture root is not chain 21's, so FIXTURE_ROOT_OK; chain 21's treasury holds its genesis
  # balance (as the live one does) and chain 22's treasury carries it, so no override is set: the
  # happy path is the real cut's (OPEN 3, OPEN 4 — the exchange is empty, carried).
  PERPS_MAX_WINDOW_HEIGHTS=256 MULTISIG_MAX_ACCOUNTS=1 ENGINE_PROGRAM_LOG_HEIGHT=14
  TREASURY_SALT=$(printf '5a%.0s' $(seq 32))
  # CON-601: the pinned state-proof keys from this tree's committed files — what `keygen-perp-vk
  # --genesis-json` and `--print-pinned production` print for them (the cut asks the rand-node).
  read -r -d '' SPK_PY <<'PY' || true
import hashlib, json, os, sys
d, shapes = os.environ["PERPS_KEY_DIR"], json.loads(os.environ["PERPS_STATE_PROOF_SHAPES_DECIDED"])
keys, pins = [], []
for t, pg, i, pub, p2 in shapes:
    name = f"perp-vk-production-t{t}-pg{pg}-in{i}-pub{pub}-p2h{p2}.bin"
    h = hashlib.sha256(open(os.path.join(d, name), "rb").read()).hexdigest()
    keys.append({"tier": t, "program_log_height": pg, "input_log_height": i, "public_log_height": pub, "poseidon2_log_height": p2, "sha256": h})
    pins.append(f"{name} {h}")
print(json.dumps(keys) if sys.argv[1] == "json" else "\n".join(pins))
PY
  PERPS_STATE_PROOF_KEYS_JSON=$(python3 -c "$SPK_PY" json); PERPS_KEY_PINS=$(python3 -c "$SPK_PY" pins)
  export ST FIXTURE_MODE=selftest FEE_RECIPIENT PERP_GENESIS_ROOT PERPS_MAX_WINDOW_HEIGHTS MULTISIG_MAX_ACCOUNTS ENGINE_PROGRAM_LOG_HEIGHT \
    TREASURY_SALT FIXTURE_ROOT_OK=1 PERPS_STATE_PROOF_KEYS_JSON PERPS_KEY_PINS
  py_fixtures
  NEW_EMITTER=$(printf '0%.0s' $(seq 63))1
  export SNAPSHOT_FILE=$ST/snap/chain21-state.json BALANCES_FILE=$ST/snap/balances.json CHAIN21_GENESIS=$ST/genesis-chain21.json \
    VALIDATORS_TSV=$ST/validators.tsv REGISTRATIONS=$ST/reg ALLOC_ADDRESSES=$ST/alloc-rand.txt ZUSD_CARRY=$ST/zusd-carry.txt \
    FAUCET_RECIPIENTS=$ST/faucet-recipients.txt SET11_GIVEN='' \
    TMP=$ST/tmp HC_REPORTED=$EXPECT_HC_BUNDLE
  pass=0; fail=0
  ok()  { echo "selftest: ok   — $1"; pass=$((pass+1)); }
  bad() { echo "selftest: FAIL — $1"; fail=$((fail+1)); }
  fresh() { cp "$ST/base.json" "$ST/out.json"; export OUT=$ST/out.json; }

  # The treasury: py_treasury writes the --multisig file; the base gets it as `rand-node genesis
  # --multisig` would write it (the section as given).
  export TREASURY=$ST/treasury.txt
  if py_validators >/dev/null && py_treasury >"$ST/log" 2>&1 && grep -q 'CARRIED from chain 21' "$ST/log" && grep -q 'max_accounts 1' "$ST/log" \
     && grep -q 'treasury: 5 of 6' "$ST/log" && ! grep -qE '[0-9a-f]{100}' "$ST/log"; then
    ok "the fixture treasury (six new signers, 5 of 6, the register's RAND carried; keys printed as 8-hex prefixes only) parses: $(grep -o 'treasury: .*' "$ST/log" | head -1 | cut -c1-110)"
  else bad "the fixture treasury: $(tail -2 "$ST/log")"; fi
  python3 -c 'import json,sys; b=json.load(open(sys.argv[1])); b["multisig"]=json.load(open(sys.argv[2])); json.dump(b, open(sys.argv[1],"w"))' "$ST/base.json" "$ST/tmp/multisig.json"
  # The beacon (#189): py_beacon joins the fixture BEACON_TSV with the validators → $TMP/beacon.json.
  export BEACON_TSV=$ST/beacon.tsv
  if py_validators >/dev/null && py_beacon >"$ST/log" 2>&1 && grep -q '25 commitments' "$ST/log" \
     && python3 - "$ST/tmp/beacon.json" "$ST/tmp/validators.json" "$ST/beacon.tsv" "$ST/tmp/beacon-record.txt" <<'PY'
import json, sys
b, v = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
t = dict(l.split() for l in open(sys.argv[3]) if l.strip() and not l.startswith("#"))
assert list(b) == ["commit_delay_blocks", "commitments"] and b["commit_delay_blocks"] == 256
assert [c["validator"] for c in b["commitments"]] == [x["address"] for x in v]
assert [c["commitment"] for c in b["commitments"]] == [t[x["name"]] for x in v]
assert open(sys.argv[4]).read().splitlines() == [f"beacon-commitment: {x['name']} {x['address']} {t[x['name']]}" for x in v]
PY
  then ok "the fixture BEACON_TSV joins by name with the 25 validators: one commitment each, in validator order, delay 256, the record lines written"
  else bad "the fixture beacon: $(tail -2 "$ST/log")"; fi

  fresh
  if py_validators && py_splice; then
    if python3 - <<'PY'
import json, os
E = os.environ
g = json.load(open(E["OUT"]))
g21 = json.load(open(E["CHAIN21_GENESIS"]))
assert g["chain_id"] == 22 and g["hc_auth"] == "8373994c200819c899236f822f0315efea213b3506a1df0785544a6c90a46078" != g21["hc_auth"] and g["hc_bundle"] == "00782b22b1efdf6bbc4d9001b27baa28c03e75732090c6ccd494ddd1365c141e" != g21["hc_bundle"]
assert list(g) == list(g21) + ["beacon"], "every key chain 21 has, in chain 21's order — and the beacon, last"
assert g["beacon"] == json.load(open(E["TMP"] + "/beacon.json")) and len(g["beacon"]["commitments"]) == 25 and g["beacon"]["commit_delay_blocks"] == 256
assert g["fees"] == g21["fees"] == {"burn_base": True, "burn_floor": True}
assert g["hc_auth_multisig"] == "41db73c507ab1f24ebe76d9c425b42a08ed9a02b4b1284d410502729ce6b9cd1" != g21["hc_auth_multisig"] == "9705f8e2f1bc8561848b29cb8efd57c37e3e39788fa58a5f03304d8019668247" and g["hc_auth_multisig"] != g["hc_auth"]
p = g["perps"]
assert list(p) == ["collateral_asset", "max_tier", "max_window_blocks", "max_block_inputs", "min_deposit", "engine_hc", "genesis_root", "markets",
                   "bound_payouts", "sparse_windows", "max_window_heights", "engine_program_log_height", "max_pending_digests", "state_proof_keys"], list(p)
assert [(k["tier"], k["program_log_height"], k["input_log_height"], k["public_log_height"], k["poseidon2_log_height"]) for k in p["state_proof_keys"]] \
    == [(18, 14, 16, 7, 20), (18, 14, 16, 8, 20), (18, 14, 16, 9, 20), (18, 14, 16, 10, 20)]
assert [k["sha256"] for k in p["state_proof_keys"]] == [l.split()[1] for l in E["PERPS_KEY_PINS"].splitlines()]
assert {k: v for k, v in p.items() if k not in ("engine_hc", "genesis_root", "bound_payouts", "sparse_windows", "max_window_heights", "engine_program_log_height", "max_pending_digests", "state_proof_keys")} \
    == {k: v for k, v in g21["perps"].items() if k not in ("engine_hc", "genesis_root")}
assert p["engine_hc"] == "482215a8df02dff341265c38212c47e23fc8bfb3c3297afe9c385d6a63e65073" != g21["perps"]["engine_hc"] == "f286a61171e274278ec8d18d7853e5f36799ed8dc5a3e31e0077ad89ef1d1573"
assert p["genesis_root"] == "ab" * 32
assert p["bound_payouts"] is True and p["sparse_windows"] is True and p["max_window_heights"] == 256 and p["engine_program_log_height"] == 14
assert p["max_pending_digests"] == 65536
assert "initial_collateral" not in p
m = g["multisig"]
assert list(m) == ["create_fee", "accounts", "max_accounts"] and m["create_fee"] == g21["multisig"]["create_fee"] == "1000000000" and m["max_accounts"] == 1
a, a21 = m["accounts"][0], g21["multisig"]["accounts"][0]
t = [l.split()[2] for l in open(E["TREASURY"]) if l.startswith("signer ")]
assert a["threshold"] == 5 and a["signers"] == t and len(set(t)) == 6 and not set(t) & set(a21["signers"])
assert a["balance"] == str(100000 * 10**9) == json.load(open(E["SNAPSHOT_FILE"]))["supply"]["multisig_rand_held"] and a["salt"] == "5a" * 32 != a21["salt"]
assert g["program_state"] == {"cell_fee": 10000000, "refuse_panics": True, "reference_block_window": 256}
assert list(g["program_state"]) == ["cell_fee", "refuse_panics", "reference_block_window"]
assert g["tokens"] == {**g21["tokens"], "incremental_root": True}
assert g["testnet"] is True and g["binding_domain"] == 1 and g["proof_window_blocks"] == 1024
assert (g["max_proof_bytes"], g["max_block_bytes"]) == (g21["max_proof_bytes"], g21["max_block_bytes"]) == (6291456, 19922944)
assert g["gas"] == {**g21["gas"], "bundle_gas_limit": 22527} and g21["gas"]["bundle_gas_limit"] == 20479 and g["gas"]["dynamic"]["target_block_bytes"] == 9961472 and g["gas"]["dynamic"]["byte_load"] == "paying"
assert g["bridge"]["rotation"] == g21["bridge"]["rotation"] == {"delay_secs": 86400, "needs_possession": True}
assert g["bridge"]["fees"] == {**g21["bridge"]["fees"], "recipient": "rand1SELFTEST11feerecipient"} and g["bridge"]["fees"]["mint_bps"] == g["bridge"]["fees"]["burn_bps"] == 10
assert list(g["bridge"]) == list(g21["bridge"])
assert g["bridge"]["emitters"] == g21["bridge"]["emitters"] and g["bridge"]["min_inbound_sequence"] == {"2": 3, "3": 5, "4": 3, "5": 7}
assert g["bridge"]["burn_sequence"] == 14 and g["bridge"]["guardian_set_index"] == g21["bridge"]["guardian_set_index"]
f11 = [l.split()[1] for l in open(E["FAUCET_RECIPIENTS"]) if l.strip() and not l.startswith("#")]
assert g["staking"] == {**g21["staking"], "faucet_recipients": f11} and len(f11) == 16 and not set(f11) & set(g21["staking"]["faucet_recipients"])
assert g["staking"]["max_stake_entry_bps_per_epoch"] == 2500 and g["staking"]["admission_by_vote"] is True
assert "slashing" not in g["staking"] and "vesting" not in g and "aggregation" not in g
assert [(b["chain"], b["locked"]) for b in g["tokens"]["tokens"][0]["backings"] if "locked" in b] == [(2, 2200000000), (3, 2300199900), (4, 3000000000), (5, 2500000000)]
n21 = E["GENESIS_NAMES"].split() + E["CHAIN21_BONDED"].split()
# chain 21's validators without archive2, each payout at its set-11 address (constraint set 11)
assert g["validators"] == [{**v, "payout": f"rand1SELFTEST11payout{n}"} for n, v in zip(n21, g21["validators"]) if n != "archive2"] and len(g["validators"]) == 25 and g["consensus_domain"] == 1
assert not {v["payout"] for v in g["validators"]} & {v["payout"] for v in g21["validators"]}
assert not {n["opening"]["pk"] for n in g["alloc"]} & {n["opening"]["pk"] for n in g21["alloc"]}
assert g21["validators"][n21.index("archive2")] not in g["validators"]
assert sum(n["amount"] for n in g["alloc"] if n["opening"].get("asset", 0) == 0) == sum(n["amount"] for n in g21["alloc"] if n["opening"].get("asset", 0) == 0)
assert sum(n["amount"] for n in g["alloc"] if n["opening"].get("asset", 0) == 1) == 10000199900
assert all(sum(len(v) // 2 for v in n["envelope"].values()) == 1860 for n in g["alloc"])
PY
    then ok "the chain-21 fixture assembles into a chain-22 genesis: chain 21's keys in chain 21's order and every section chain 21's, plus program_state.refuse_panics true (PST-1), perps bound_payouts true (PERP-6), sparse_windows true + max_window_heights 256 (PERP-101), engine_program_log_height 14 (CON-60), max_pending_digests 65536 (PERP-5), the four pinned tier-18 state-proof keys at the committed files' digests (CON-601), no initial_collateral, multisig.max_accounts 1 (MSA-4), tokens.incremental_root true, program_state.reference_block_window 256 (#168), the beacon last with 25 commitments and delay 256 (#189); 25 validators, archive2 dropped; the treasury 5 of 6 with six new signers (none of chain 21's), fresh salt, 100000 RAND carried from chain 21's multisig register (= multisig_rand_held), perps carried (empty) with no override; floors 3/5/3/7, burn sequence 14, 100.001999 zUSD locked on four backings"; else bad "assembled genesis content"; fi
  else bad "the happy path refused"; fi
  cp "$ST/out.json" "$ST/good.json"

  export -f py_validators py_splice py_treasury py_variants py_beacon
  # The field probe's variants (the probe itself needs a rand-node: DRY_RUN runs it): 39 on the
  # finished file — the audit-v10 eight, CON-601's two, the window (+ beacon) and the window at 257, the beacon and
  # its delay at 257, each of the 25 commitments changed — each a different file, each still with
  # chain 21's other fields.
  rm -rf "$ST/vtmp"; mkdir -p "$ST/vtmp"
  if OUT=$ST/good.json TMP=$ST/vtmp bash -c py_variants && [ "$(cat "$ST/vtmp/variants/count")" = 39 ] \
     && python3 - "$ST/vtmp/variants" "$ST/good.json" <<'PY'
import glob, json, os, sys
d, g = sys.argv[1], json.load(open(sys.argv[2]))
names = sorted(os.path.basename(f)[:-5] for f in glob.glob(d + "/*.json"))
assert names == sorted(["program_state.refuse_panics", "multisig.max_accounts", "perps.bound_payouts", "perps.sparse_windows+max_window_heights+max_pending_digests",
                        "perps.max_window_heights=257", "perps.engine_program_log_height+state_proof_keys", "perps.max_pending_digests", "tokens.incremental_root",
                        "perps.state_proof_keys", "perps.state_proof_keys.0.sha256",
                        "program_state.reference_block_window+beacon", "program_state.reference_block_window=257", "beacon", "beacon.commit_delay_blocks=257"]
                       + [f"beacon.commitments.{i:02d}" for i in range(25)]), names
v = json.load(open(d + "/program_state.reference_block_window+beacon.json"))
assert "reference_block_window" not in v["program_state"] and "beacon" not in v and v["program_state"]["refuse_panics"] is True
v = json.load(open(d + "/beacon.json"))
assert "beacon" not in v and v["program_state"]["reference_block_window"] == 256
assert json.load(open(d + "/program_state.reference_block_window=257.json"))["program_state"]["reference_block_window"] == 257
assert json.load(open(d + "/beacon.commit_delay_blocks=257.json"))["beacon"]["commit_delay_blocks"] == 257
held = [c["commitment"] for c in g["beacon"]["commitments"]]
for i in range(25):
    c = json.load(open(d + f"/beacon.commitments.{i:02d}.json"))["beacon"]["commitments"]
    now = [x["commitment"] for x in c]
    assert [j for j in range(25) if now[j] != held[j]] == [i] and now[i] not in held and len(set(now)) == 25, i
    assert [x["validator"] for x in c] == [x["validator"] for x in g["beacon"]["commitments"]]
v = json.load(open(d + "/perps.sparse_windows+max_window_heights+max_pending_digests.json"))
assert not {"sparse_windows", "max_window_heights", "max_pending_digests"} & set(v["perps"]) and v["perps"]["bound_payouts"] is True
v = json.load(open(d + "/perps.max_pending_digests.json"))
assert "max_pending_digests" not in v["perps"] and v["perps"]["sparse_windows"] is True and v["perps"]["max_window_heights"] == 256
assert json.load(open(d + "/perps.max_window_heights=257.json"))["perps"]["max_window_heights"] == 257
v = json.load(open(d + "/perps.engine_program_log_height+state_proof_keys.json"))["perps"]
assert not {"engine_program_log_height", "state_proof_keys"} & set(v) and v["max_pending_digests"] == 65536
v = json.load(open(d + "/perps.state_proof_keys.json"))["perps"]
assert "state_proof_keys" not in v and v["engine_program_log_height"] == 14
v = json.load(open(d + "/perps.state_proof_keys.0.sha256.json"))["perps"]["state_proof_keys"]
assert v[1:] == g["perps"]["state_proof_keys"][1:] and v[0]["sha256"] != g["perps"]["state_proof_keys"][0]["sha256"] and v[0]["sha256"][:-1] == g["perps"]["state_proof_keys"][0]["sha256"][:-1]
for f in glob.glob(d + "/*.json"):
    x = json.load(open(f))
    assert x != g and set(x) - {"beacon"} == set(g) - {"beacon"}, f   # only the beacon's own variants drop a top-level key
PY
  then ok "the field probe writes its 39 variants (refuse_panics, max_accounts, bound_payouts, sparse_windows+max_window_heights+max_pending_digests, max_window_heights 257, engine_program_log_height+state_proof_keys, state_proof_keys, a pinned key digest changed, max_pending_digests, incremental_root; reference_block_window+beacon, reference_block_window 257, beacon, commit_delay_blocks 257, and each of the 25 commitments changed alone to a value no validator holds)"
  else bad "field probe variants: $(find "$ST/vtmp/variants" -name '*.json' 2>&1 | sed 's|.*/||' | tr '\n' ' ')"; fi

  # AUDIT_V10_SKIPPED (DRY_RUN's path on a build before v0.8.2): the base and the section files as
  # such a build and this script would write them — none of the new fields but incremental_root —
  # cut, and said; the same inputs without the skip are refused; the skip with the fields refused.
  for f in "$ST/base.json" "$ST/tmp/perps.json" "$ST/tmp/multisig.json"; do cp "$f" "$f.keep"; done
  AUDIT_V10_SKIPPED=1 bash -c 'py_treasury' >/dev/null 2>&1
  python3 - "$ST/base.json" "$ST/tmp/perps.json" "$ST/tmp/multisig.json" <<'PY'
import json, sys
b, p, m = (json.load(open(f)) for f in sys.argv[1:4])
del b["program_state"]["refuse_panics"]; b["multisig"] = m
for k in ("bound_payouts", "sparse_windows", "max_window_heights", "engine_program_log_height", "max_pending_digests", "state_proof_keys"):
    del p[k]
json.dump(b, open(sys.argv[1], "w")); json.dump(p, open(sys.argv[2], "w"))
PY
  fresh
  # (a build before v0.8.2 has no block context or beacon either: BLOCK_CONTEXT_SKIPPED with it)
  mv "$ST/tmp/beacon.json" "$ST/tmp/beacon.json.away"
  if AUDIT_V10_SKIPPED=1 BLOCK_CONTEXT_SKIPPED=1 bash -c 'py_validators >/dev/null && py_splice' >"$ST/log" 2>&1 && grep -q 'AUDIT_V10 SKIPPED' "$ST/log" \
     && grep -q 'BLOCK CONTEXT SKIPPED' "$ST/log" \
     && python3 -c 'import json,os; g=json.load(open(os.environ["OUT"])); assert "refuse_panics" not in g["program_state"] and "max_accounts" not in g["multisig"] and "bound_payouts" not in g["perps"] and g["tokens"]["incremental_root"] is True and "reference_block_window" not in g["program_state"] and "beacon" not in g'; then
    ok "AUDIT_V10_SKIPPED=1 BLOCK_CONTEXT_SKIPPED=1 (DRY_RUN on a build before v0.8.2) cuts without refuse_panics / max_accounts / the perps fields / the window / the beacon, and says so"
    cp "$ST/out.json" "$ST/good-v10skipped.json"
  else bad "AUDIT_V10_SKIPPED path: $(tail -2 "$ST/log")"; fi
  mv "$ST/tmp/beacon.json.away" "$ST/tmp/beacon.json"
  fresh
  if bash -c 'py_validators >/dev/null && py_splice' >"$ST/log" 2>&1; then bad "a file without the audit-v10 fields accepted when not skipped"
  elif grep -q 'perps carries the fields' "$ST/log"; then ok "the same inputs without AUDIT_V10_SKIPPED are refused ($(grep -o 'cut-chain22: .*' "$ST/log" | tail -1 | cut -c1-80))"
  else bad "no-v10 inputs: $(tail -1 "$ST/log")"; fi
  for f in "$ST/base.json" "$ST/tmp/perps.json" "$ST/tmp/multisig.json"; do mv "$f.keep" "$f"; done
  fresh
  if AUDIT_V10_SKIPPED=1 bash -c 'py_validators >/dev/null && py_splice' >"$ST/log" 2>&1; then bad "AUDIT_V10_SKIPPED with the fields present accepted"
  elif grep -q 'perps carries the fields' "$ST/log"; then ok "AUDIT_V10_SKIPPED with the audit-v10 fields present is refused"
  else bad "AUDIT_V10_SKIPPED with the fields: $(tail -1 "$ST/log")"; fi
  rm -rf "$ST/vtmp"; mkdir -p "$ST/vtmp"
  if [ -f "$ST/good-v10skipped.json" ] && OUT=$ST/good-v10skipped.json TMP=$ST/vtmp bash -c py_variants && [ "$(cat "$ST/vtmp/variants/count")" = 1 ]; then
    ok "the field probe of an AUDIT_V10-skipped file has 1 variant (tokens.incremental_root)"
  else bad "field probe variants of the skipped file: $(cat "$ST/vtmp/variants/count" 2>&1)"; fi
  # PERPS_SKIPPED (DRY_RUN without PERP_PROVER): the section absent, and said; set while present, refused
  mv "$ST/tmp/perps.json" "$ST/tmp/perps.json.away"
  fresh
  if PERPS_SKIPPED=1 bash -c 'py_validators >/dev/null && py_splice' >"$ST/log" 2>&1 && grep -q 'PERPS SKIPPED' "$ST/log" \
     && python3 -c 'import json,os; assert "perps" not in json.load(open(os.environ["OUT"]))'; then
    ok "PERPS_SKIPPED=1 (DRY_RUN without PERP_PROVER) cuts without the perps section, and says so"
  else bad "PERPS_SKIPPED path: $(tail -2 "$ST/log")"; fi
  mv "$ST/tmp/perps.json.away" "$ST/tmp/perps.json"
  fresh
  if PERPS_SKIPPED=1 bash -c 'py_validators >/dev/null && py_splice' >"$ST/log" 2>&1; then bad "PERPS_SKIPPED with a perps section accepted"
  elif grep -q 'PERPS_SKIPPED yet a perps section is present' "$ST/log"; then ok "PERPS_SKIPPED with a perps section present is refused"
  else bad "PERPS_SKIPPED with a section: $(tail -1 "$ST/log")"; fi

  # every refusal the cut must make, one per case: <description> <file> <mutation> <expected reason phrase> [env]
  refuse() {
    local what=$1 file=$2 mutation=$3 phrase=$4; shift 4
    cp "$file" "$file.orig"
    python3 -c "import json,sys; p=sys.argv[1]; d=json.load(open(p)); $mutation; json.dump(d, open(p,'w'))" "$file"
    fresh
    if (env "$@" bash -c 'py_validators >/dev/null && py_splice' >"$ST/log" 2>&1); then
      bad "$what — accepted"
    else
      local msg; msg=$(grep -o 'cut-chain22: .*' "$ST/log" | tail -1 | cut -c1-110)
      if grep -qF -- "$phrase" "$ST/log"; then ok "$what — $msg"; else bad "$what — refused, but not for the expected reason (wanted \"$phrase\"): $msg"; fi
    fi
    mv "$file.orig" "$file"
  }
  mkdir -p "$ST/done-ok/2" "$ST/done-ok/5" "$ST/done-bad/5"; touch "$ST/done-ok/5/5" "$ST/done-ok/5/6" "$ST/done-bad/5/9"
  S=$ST/snap/chain21-state.json; B=$ST/base.json; G=$ST/genesis-chain21.json; PJ=$ST/tmp/perps.json
  # ── the new fields ──
  # PST-1: program_state.refuse_panics (in the base, as --program-state-refuse-panics writes it)
  refuse "no program_state.refuse_panics"          "$B" 'del d["program_state"]["refuse_panics"]' "--program-state-refuse-panics did not take"
  refuse "refuse_panics false"                     "$B" 'd["program_state"]["refuse_panics"] = False' "--program-state-refuse-panics did not take"
  refuse "refuse_panics as 1, not true"            "$B" 'd["program_state"]["refuse_panics"] = 1' "--program-state-refuse-panics did not take"
  refuse "a PROGRAM_STATE_REFUSE_PANICS off the decision" "$S" 'pass' "not the decided true (PST-1)" PROGRAM_STATE_REFUSE_PANICS=false
  # PERP-6 / PERP-101 / CON-60 (the section file the splice inserts)
  refuse "no perps.bound_payouts"                  "$PJ" 'del d["bound_payouts"]' "perps carries the fields"
  refuse "bound_payouts false"                     "$PJ" 'd["bound_payouts"] = False' "not true (PERP-6)"
  refuse "bound_payouts as 1, not true"            "$PJ" 'd["bound_payouts"] = 1' "not true (PERP-6)"
  refuse "an initial_collateral"                   "$PJ" 'd["initial_collateral"] = 5' "initial_collateral is for a seeded engine"
  refuse "sparse_windows false"                    "$PJ" 'd["sparse_windows"] = False' "not true (PERP-101)"
  refuse "no max_window_heights"                   "$PJ" 'del d["max_window_heights"]' "perps carries the fields"
  refuse "max_window_heights not the operator's"   "$PJ" 'd["max_window_heights"] = 128' "not PERPS_MAX_WINDOW_HEIGHTS '256'"
  refuse "max_window_heights below max_window_blocks" "$PJ" 'd["max_window_heights"] = 32' "max_window_blocks..=4096" PERPS_MAX_WINDOW_HEIGHTS=32
  refuse "max_window_heights above 4096"           "$PJ" 'd["max_window_heights"] = 4097' "max_window_blocks..=4096" PERPS_MAX_WINDOW_HEIGHTS=4097
  refuse "max_window_heights as a string"          "$PJ" 'd["max_window_heights"] = "256"' "not PERPS_MAX_WINDOW_HEIGHTS"
  refuse "engine_program_log_height 15"            "$PJ" 'd["engine_program_log_height"] = 15' "(CON-60)"
  refuse "no engine_program_log_height"            "$PJ" 'del d["engine_program_log_height"]' "perps carries the fields"
  refuse "a pin image-hc did not print"            "$S" 'pass' "(CON-60)" ENGINE_PROGRAM_LOG_HEIGHT=15
  refuse "an EXPECT_ENGINE_PROGRAM_LOG_HEIGHT off the decision" "$S" 'pass' "not the pinned engine's 14" EXPECT_ENGINE_PROGRAM_LOG_HEIGHT=15
  # PERP-5: max_pending_digests, the owner's 65536 (OPEN 8)
  refuse "no perps.max_pending_digests"            "$PJ" 'del d["max_pending_digests"]' "perps carries the fields"
  refuse "max_pending_digests 1048576, not 65536"  "$PJ" 'd["max_pending_digests"] = 1048576' "not the decided 65536"
  refuse "max_pending_digests 0"                   "$PJ" 'd["max_pending_digests"] = 0' "not the decided 65536"
  refuse "max_pending_digests as a string"         "$PJ" 'd["max_pending_digests"] = "65536"' "not the decided 65536"
  refuse "a PERPS_MAX_PENDING_DIGESTS off the decision" "$S" 'pass' "PERPS_MAX_PENDING_DIGESTS is '4096', not the decided 65536" PERPS_MAX_PENDING_DIGESTS=4096
  refuse "max_pending_digests before engine_program_log_height" "$PJ" 'e = d.pop("engine_program_log_height"); d["engine_program_log_height"] = e' "out of PerpsConfig's order"
  refuse "the new perps fields out of order"       "$PJ" 'd = {"bound_payouts": d.pop("bound_payouts"), **d}' "out of PerpsConfig's order"
  refuse "a PERPS_V10_JSON off the decision"       "$S" 'pass' "PERPS_V10_JSON is not the decided" PERPS_V10_JSON='{"bound_payouts": false, "sparse_windows": true}'
  refuse "a genesis root not the recorded set-11 root" "$S" 'pass' "is not the recorded set-11 root" FIXTURE_ROOT_OK=
  refuse "chain 21's set-9 genesis root"           "$PJ" 'd["genesis_root"] = "da0e3a53d93e50ec03fa40c6d2bd3dad8b9c7b4f542175e86a1dea567cbb9846"' "a rand of constraint set 9 derived it" PERP_GENESIS_ROOT=da0e3a53d93e50ec03fa40c6d2bd3dad8b9c7b4f542175e86a1dea567cbb9846
  refuse "chain 21's set-9 engine hc"              "$PJ" 'd["engine_hc"] = "f286a61171e274278ec8d18d7853e5f36799ed8dc5a3e31e0077ad89ef1d1573"' "is not the pinned engine"
  # MSA-4: multisig.max_accounts (in the base, as the --multisig file holds it)
  refuse "no multisig.max_accounts"                "$B" 'del d["multisig"]["max_accounts"]' "not the file this cut wrote"
  refuse "max_accounts not the operator's"         "$S" 'pass' "not MULTISIG_MAX_ACCOUNTS '2'" MULTISIG_MAX_ACCOUNTS=2
  refuse "max_accounts first (MultisigConfig order)" "$B" 'd["multisig"] = {"max_accounts": d["multisig"].pop("max_accounts"), **d["multisig"]}' "not MultisigConfig's order"
  # TOK-1: tokens.incremental_root (in the base, as --tokens-incremental-root writes it)
  refuse "no tokens.incremental_root"              "$B" 'del d["tokens"]["incremental_root"]' "--tokens-incremental-root did not take"
  refuse "tokens.incremental_root false"           "$B" 'd["tokens"]["incremental_root"] = False' "--tokens-incremental-root did not take"
  refuse "a TOKENS_INCREMENTAL_ROOT off the decision" "$S" 'pass' "not the recommended true" TOKENS_INCREMENTAL_ROOT=false
  # chain 21's genesis must be chain 21's: none of the new fields, every chain-21 section present
  refuse "refuse_panics in chain 21's genesis"     "$G" 'd["program_state"]["refuse_panics"] = True' "CHAIN21_GENESIS is not chain 21's"
  refuse "max_accounts in chain 21's genesis"      "$G" 'd["multisig"]["max_accounts"] = 5' "CHAIN21_GENESIS is not chain 21's"
  refuse "bound_payouts in chain 21's genesis"     "$G" 'd["perps"]["bound_payouts"] = True' "CHAIN21_GENESIS is not chain 21's"
  refuse "max_pending_digests in chain 21's genesis" "$G" 'd["perps"]["max_pending_digests"] = 65536' "CHAIN21_GENESIS is not chain 21's"
  refuse "incremental_root in chain 21's genesis"  "$G" 'd["tokens"]["incremental_root"] = True' "CHAIN21_GENESIS is not chain 21's"
  refuse "chain 21's genesis without fees"         "$G" 'del d["fees"]' "CHAIN21_GENESIS is not chain 21's"
  refuse "chain 21's genesis without perps"        "$G" 'del d["perps"]' "CHAIN21_GENESIS is not chain 21's"
  refuse "chain 21's genesis without multisig"     "$G" 'del d["multisig"]' "CHAIN21_GENESIS is not chain 21's"
  refuse "chain 21's genesis without hc_auth_multisig" "$G" 'del d["hc_auth_multisig"]' "CHAIN21_GENESIS is not chain 21's"
  refuse "chain 20's id on the chain-21 file"      "$G" 'd["chain_id"] = 20' "CHAIN21_GENESIS is not chain 21's"
  refuse "reference_block_window in chain 21's genesis" "$G" 'd["program_state"]["reference_block_window"] = 256' "CHAIN21_GENESIS is not chain 21's"
  refuse "a beacon in chain 21's genesis"          "$G" 'd["beacon"] = {"commit_delay_blocks": 256, "commitments": []}' "CHAIN21_GENESIS is not chain 21's"
  # ── #168 / #189: the window and the beacon (spliced; $BJ is the beacon section py_beacon wrote) ──
  BJ=$ST/tmp/beacon.json
  refuse "the beacon without a window (REFERENCE_BLOCK_WINDOW empty)" "$S" 'pass' "the beacon needs program_state.reference_block_window" REFERENCE_BLOCK_WINDOW=
  refuse "reference_block_window 255 (below the proof window)" "$S" 'pass' "is not in 256..=4096 (OPEN 9)" REFERENCE_BLOCK_WINDOW=255
  refuse "reference_block_window 4097"             "$S" 'pass' "is not in 256..=4096 (OPEN 9)" REFERENCE_BLOCK_WINDOW=4097
  refuse "reference_block_window not a number"     "$S" 'pass' "is not in 256..=4096 (OPEN 9)" REFERENCE_BLOCK_WINDOW=abc
  refuse "a window already in the base file"       "$B" 'd["program_state"]["reference_block_window"] = 256' "the base file already has program_state.reference_block_window"
  refuse "a beacon already in the base file"       "$B" 'd["beacon"] = json.load(open(sys.argv[1].replace("base.json", "tmp/beacon.json")))' "the base file already has program_state.reference_block_window or a beacon"
  refuse "a beacon delay not BEACON_COMMIT_DELAY_BLOCKS" "$BJ" 'd["commit_delay_blocks"] = 300' "not BEACON_COMMIT_DELAY_BLOCKS '256'"
  refuse "a beacon delay of 0"                     "$BJ" 'd["commit_delay_blocks"] = 0' "in 1..=1048576 (OPEN 10)" BEACON_COMMIT_DELAY_BLOCKS=0
  refuse "a beacon delay as a string"              "$BJ" 'd["commit_delay_blocks"] = "256"' "not BEACON_COMMIT_DELAY_BLOCKS"
  refuse "a beacon with 25 commitments"            "$BJ" 'd["commitments"].pop()' "exactly one each"
  refuse "a beacon with 27 commitments"            "$BJ" 'd["commitments"].append({"validator": "x", "commitment": "ee" * 32})' "exactly one each"
  refuse "a beacon commitment in upper case"       "$BJ" 'd["commitments"][3]["commitment"] = d["commitments"][3]["commitment"].upper()' "64 lowercase hex"
  refuse "a beacon commitment of 63 hex"           "$BJ" 'd["commitments"][3]["commitment"] = d["commitments"][3]["commitment"][:63]' "64 lowercase hex"
  refuse "a beacon commitment twice"               "$BJ" 'd["commitments"][3]["commitment"] = d["commitments"][4]["commitment"]' "a beacon validator or commitment twice"
  refuse "a beacon validator twice"                "$BJ" 'd["commitments"][3]["validator"] = d["commitments"][4]["validator"]' "a beacon validator or commitment twice"
  refuse "the beacon's validators out of order"    "$BJ" 'c = d["commitments"]; c[0], c[1] = c[1], c[0]' "not the chain-22 validators in order"
  refuse "an extra field in a beacon commitment"   "$BJ" 'd["commitments"][0]["note"] = 1' "is not {validator, commitment"
  refuse "an extra field in the beacon section"    "$BJ" 'd["extra"] = 1' "not BeaconConfig's"
  refuse "BLOCK_CONTEXT_SKIPPED with a beacon section present" "$S" 'pass' "BLOCK_CONTEXT_SKIPPED yet a beacon section is present" BLOCK_CONTEXT_SKIPPED=1
  mv "$BJ" "$BJ.away"; fresh
  if bash -c 'py_validators >/dev/null && py_splice' >"$ST/log" 2>&1; then bad "no beacon section to splice — accepted"
  elif grep -qF "no beacon section to splice" "$ST/log"; then ok "no beacon section to splice — $(grep -o 'cut-chain22: .*' "$ST/log" | tail -1 | cut -c1-110)"
  else bad "no beacon section — wrong refusal: $(tail -1 "$ST/log")"; fi
  mv "$BJ.away" "$BJ"
  # BEACON_TSV itself (py_beacon), each refusal before a section is written: <description> <phrase> <file content> [env…]
  TSV_OK=$(grep -v '^#' "$ST/beacon.tsv")
  read -r N0 C0 < <(sed -n 2p "$ST/beacon.tsv"); read -r N1 _ < <(sed -n 3p "$ST/beacon.tsv")
  tsv_with() {  # <name> [replacement line]: TSV_OK with that validator's line replaced (or dropped)
    awk -v n="$1" -v r="${2:-}" '$1 == n { if (r != "") print r; next } { print }' <<<"$TSV_OK"
  }
  beacon_refuses() {
    local what=$1 phrase=$2; printf '%s\n' "$3" > "$ST/beacon-case.tsv"; shift 3
    cp "$BJ" "$BJ.keep"
    if env BEACON_TSV="$ST/beacon-case.tsv" "$@" bash -c 'py_validators >/dev/null && py_beacon' >"$ST/log" 2>&1; then bad "BEACON_TSV: $what — accepted"
    elif grep -qF -- "$phrase" "$ST/log"; then ok "BEACON_TSV: $what — $(grep -o 'cut-chain22: .*' "$ST/log" | tail -1 | cut -c1-110)"
    else bad "BEACON_TSV: $what — wrong refusal (wanted \"$phrase\"): $(tail -1 "$ST/log")"; fi
    mv "$BJ.keep" "$BJ"
  }
  beacon_refuses "a validator missing"           "no commitment for $N0"          "$(tsv_with "$N0")"
  beacon_refuses "an extra name"                 "is not a chain-22 validator"    "$TSV_OK"$'\n'"stranger $(printf 'e1%.0s' $(seq 32))"
  beacon_refuses "a name twice"                  "$N0 is listed twice"            "$TSV_OK"$'\n'"$N0 $(printf 'e1%.0s' $(seq 32))"
  beacon_refuses "one commitment for two validators" "have the same commitment"   "$(tsv_with "$N1" "$N1 $C0")"
  beacon_refuses "a commitment in upper case"    "not 64 lowercase hex"           "$(tsv_with "$N0" "$N0 $(tr 'a-f' 'A-F' <<<"$C0")")"
  beacon_refuses "a commitment of 63 hex"        "not 64 lowercase hex"           "$(tsv_with "$N0" "$N0 ${C0:0:63}")"
  beacon_refuses "a commitment of 65 hex"        "not 64 lowercase hex"           "$(tsv_with "$N0" "$N0 ${C0}0")"
  beacon_refuses "a 0x-prefixed commitment"      "not 64 lowercase hex"           "$(tsv_with "$N0" "$N0 0x${C0:0:62}")"
  beacon_refuses "a line of three fields"        "is not \"<validator name> <commitment>\"" "$(tsv_with "$N0" "$N0 $C0 extra")"
  beacon_refuses "a name alone"                  "is not \"<validator name> <commitment>\"" "$(tsv_with "$N0" "$N0")"
  beacon_refuses "an all-zero commitment"        "an all-zero commitment"         "$(tsv_with "$N0" "$N0 $(printf '0%.0s' $(seq 64))")"
  beacon_refuses "an empty file"                 "no commitment for"              "# nothing"
  beacon_refuses "a delay of 0"                  "BEACON_COMMIT_DELAY_BLOCKS '0' is not in 1..=1048576" "$TSV_OK" BEACON_COMMIT_DELAY_BLOCKS=0
  beacon_refuses "a delay of 2^20 + 1"           "is not in 1..=1048576"          "$TSV_OK" BEACON_COMMIT_DELAY_BLOCKS=1048577
  # the addresses: the beacon lists what each public key derives; a listed address that differs is refused
  DA=$ST/tmp/derived-addresses.tsv; cp "$DA" "$DA.keep"
  sed "s/^\($N1\)[[:space:]].*/\1\tDERIVEDotheraddress/" "$DA.keep" > "$DA"
  beacon_refuses "a VALIDATORS_TSV address that is not its key's" "is not the address of its public key" "$TSV_OK"
  printf '%s\n' "$TSV_OK" > "$ST/beacon-case.tsv"; cp "$BJ" "$BJ.keep"
  if BEACON_TSV="$ST/beacon-case.tsv" FIXTURE_ADDRESSES_OK=1 bash -c 'py_validators >/dev/null && py_beacon' >"$ST/log" 2>&1 && grep -q 'FIXTURE_ADDRESSES_OK: 1 fixture address' "$ST/log" \
     && python3 -c 'import json,sys; assert [c["validator"] for c in json.load(open(sys.argv[1]))["commitments"]].count("DERIVEDotheraddress") == 1' "$BJ"; then
    ok "FIXTURE_ADDRESSES_OK=1 (the dry run's synthetic register) lists the key-derived address, with a warning"
  else bad "FIXTURE_ADDRESSES_OK: $(tail -1 "$ST/log")"; fi
  mv "$BJ.keep" "$BJ"
  mv "$DA" "$DA.case"; beacon_refuses "no derived addresses" "were not derived from their public keys" "$TSV_OK"; mv "$DA.keep" "$DA"; rm -f "$DA.case"
  # ── a pruned carry scan (PRUNED_SCAN_OK, owner 2026-11-19) in py_splice ──
  refuse "balances.json from a pruned node, no PRUNED_SCAN_OK" "$ST/snap/balances.json" 'd["prune_floor"] = 187556' "read from a node pruned below height 187556"
  refuse "PRUNED_SCAN_OK=1 on an unpruned scan"   "$S" 'pass' "neither the snapshot nor balances.json was read from a pruned node" PRUNED_SCAN_OK=1
  cp "$ST/snap/balances.json" "$ST/snap/balances.json.keep"
  python3 -c 'import json,sys; p=sys.argv[1]; d=json.load(open(p)); d["prune_floor"] = 187556; json.dump(d, open(p,"w"))' "$ST/snap/balances.json"
  fresh
  if PRUNED_SCAN_OK=1 bash -c 'py_validators >/dev/null && py_splice' >"$ST/log" 2>&1 && grep -q 'PRUNED SCAN (PRUNED_SCAN_OK=1): chain 21 was scanned from height 187556' "$ST/log"; then
    ok "balances.json from a pruned node with PRUNED_SCAN_OK=1 — accepted, with a warning naming the floor and what a pruned scan misses"
  else bad "pruned balances with PRUNED_SCAN_OK=1: $(tail -2 "$ST/log")"; fi
  mv "$ST/snap/balances.json.keep" "$ST/snap/balances.json"
  # ── archive2 dropped (owner, 2026-11-19): chain 22 is chain 21's register without it ──
  if [ ! -e "$ST/reg/archive2.txt" ]; then ok "no archive2 registration file exists in the fixture, and every step above ran without it"; else bad "the fixture wrote archive2's registration"; fi
  refuse "chain 21's register without archive2 (25)" "$S" 'n = [v for v in d["validators"] if v["address"] == "FIXTUREaddr19"]; assert n; d["validators"].remove(n[0])' "chain 21's register holds 25 validators"
  refuse "a stranger in place of archive2 in chain 21's register" "$S" 'n = [v for v in d["validators"] if v["address"] == "FIXTUREaddr19"][0]; n["payout"] = d["validators"][0]["payout"] + "x"' "the wrong validator is missing"
  fresh
  if bash -c 'py_validators' >"$ST/log" 2>&1 && grep -q 'DROPPED validator (archive2' "$ST/log" && grep -q '25 validators × 1000 RAND (quorum 17)' "$ST/log"; then
    ok "py_validators keeps 25 of chain 21's 26 (quorum 17) and says archive2's chain-21 stake is not recreated"
  else bad "archive2 dropped: $(tail -2 "$ST/log")"; fi
  # ── chain 21's state its cut never carried (OPEN 3–5): the register's RAND carried, the exchange
  #    carried empty, the program vaults dropped ──
  # the happy path above ran with no override: the register's RAND carried, the exchange carried (empty)
  fresh
  if env -u MULTISIG_NOT_CARRIED_OK -u PERPS_STATE_NOT_CARRIED_OK bash -c 'py_validators >/dev/null && py_splice' >"$ST/log" 2>&1 \
     && grep -q "exchange CARRIED (EMPTY)" "$ST/log" && grep -q "RAND carried from chain 21's multisig register" "$ST/log" && ! grep -q 'NOT carried (' "$ST/log"; then
    ok "perps empty on chain 21 — carried (empty) with no override, its root chain 21's; the register's RAND carried into the treasury with no override"
  else bad "perps empty / register carried, no override: $(tail -2 "$ST/log")"; fi
  refuse "MULTISIG_NOT_CARRIED_OK=1 with nothing to drop"  "$S" 'pass' "holds nothing the treasury does not carry" MULTISIG_NOT_CARRIED_OK=1
  refuse "PERPS_STATE_NOT_CARRIED_OK=1 on an empty exchange" "$S" 'pass' "it is carried (empty), nothing is dropped" PERPS_STATE_NOT_CARRIED_OK=1
  refuse "a zUSD balance in the treasury vault, no override" "$S" 'd["treasury"]["vault"].append({"asset": 1, "amount": "5"})' "only RAND is seeded at genesis"
  refuse "RAND in another register account, no override" "$S" 'd["supply"]["multisig_rand_held"] = str(int(d["supply"]["multisig_rand_held"]) + 7)' "in accounts other than the treasury"
  refuse "perps accounts on chain 21"              "$S" 'd["perps"]["accounts"] = 3' "chain 21's perps exchange is not empty"
  refuse "a listed perp account on chain 21"       "$S" 'd["perp_accounts"]["accounts"] = [{"account": "cd" * 32}]' "chain 21's perps exchange is not empty"
  refuse "a pending perp withdrawal on chain 21"   "$S" 'd["perps"]["pending_withdrawals"] = 1' "chain 21's perps exchange is not empty"
  refuse "perps collateral held on chain 21"       "$S" 'd["perps"]["collateral_held"] = "5"' "chain 21's perps exchange is not empty"
  refuse "perps nonzero (supply perps_collateral_held), no override" "$S" 'd["supply"]["perps_collateral_held"] = "5"' "perps_collateral_held 5"
  refuse "perps nonzero (supply perps_rand_held), no override" "$S" 'd["supply"]["perps_rand_held"] = "9"' "perps_rand_held 9"
  refuse "RAND in chain 21's program vaults"       "$S" 'd["supply"]["program_rand_held"] = "1000"' "program vaults hold"
  refuse "chain 22 seeding more than chain 21's total_supply" "$S" 'd["supply"]["total_supply"] = str(int(d["supply"]["total_supply"]) - 1000 * 10**9 - 1)' "something is counted twice"
  cp "$S" "$S.keep"
  python3 -c 'import json,sys; p=sys.argv[1]; d=json.load(open(p)); d["perps"]["accounts"] = 3; d["perp_accounts"]["accounts"] = [{"account": "cd" * 32}]; d["supply"]["program_rand_held"] = "1000"; d["treasury"]["vault"].append({"asset": 1, "amount": "5"}); json.dump(d, open(p,"w"))' "$S"
  fresh
  if MULTISIG_NOT_CARRIED_OK=1 PERPS_STATE_NOT_CARRIED_OK=1 PROGRAM_VAULTS_DROPPED_OK=1 bash -c 'py_validators >/dev/null && py_splice' >"$ST/log" 2>&1 \
     && grep -q 'NOT carried (PERPS_STATE_NOT_CARRIED_OK=1)' "$ST/log" && grep -q 'NOT carried (PROGRAM_VAULTS_DROPPED_OK=1)' "$ST/log" \
     && grep -q 'NOT carried (MULTISIG_NOT_CARRIED_OK=1)' "$ST/log" && grep -q 'exchange NOT carried' "$ST/log"; then
    ok "a vault token, a non-empty exchange and program vaults are dropped only on MULTISIG_NOT_CARRIED_OK / PERPS_STATE_NOT_CARRIED_OK / PROGRAM_VAULTS_DROPPED_OK, each with a warning"
  else bad "the *_NOT_CARRIED_OK drops: $(tail -2 "$ST/log")"; fi
  mv "$S.keep" "$S"
  # ── chain 21's sections, carried and asserted equal ──
  # fees
  refuse "no fees section"                   "$B" 'del d["fees"]' "--fees did not take"
  refuse "fees without burn_floor"           "$B" 'del d["fees"]["burn_floor"]' "--fees did not take"
  refuse "fees.burn_base false"              "$B" 'd["fees"]["burn_base"] = False' "--fees did not take"
  refuse "fees.burn_base as 1, not true"     "$B" 'd["fees"]["burn_base"] = 1' "--fees did not take"
  refuse "fees.subsidy_net_of_fees set"      "$B" 'd["fees"]["subsidy_net_of_fees"] = True' "re-measured against the hidden-asset bundle (b053a76)"
  refuse "a FEES_JSON off chain 21's"        "$S" 'pass' "FEES_JSON is" FEES_JSON='{"burn_base": true}'
  # perps
  mv "$PJ" "$PJ.away"; fresh
  if bash -c 'py_validators >/dev/null && py_splice' >"$ST/log" 2>&1; then bad "perps absent — accepted"
  elif grep -qF "no perps section to splice" "$ST/log"; then ok "perps absent — $(grep -o 'cut-chain22: .*' "$ST/log" | tail -1 | cut -c1-110)"
  else bad "perps absent — wrong refusal: $(tail -1 "$ST/log")"; fi
  mv "$PJ.away" "$PJ"
  refuse "perps written into the base (--perps)"   "$B" 'd["perps"] = json.load(open(sys.argv[1].replace("base.json", "tmp/perps.json")))' "the base file already has a perps section"
  refuse "a wrong engine_hc"                       "$PJ" 'd["engine_hc"] = "cd" * 32' "is not the pinned engine"
  refuse "a genesis_root the cut did not derive"   "$PJ" 'd["genesis_root"] = "cd" * 32' "is not the root this cut derived"
  refuse "collateral_asset 0 (RAND)"               "$PJ" 'd["collateral_asset"] = 0' "perps.collateral_asset is 0, not 1 (zUSD)"
  refuse "collateral 1 not zUSD (tokens[0] renamed)" "$G" 'd["tokens"]["tokens"][0]["symbol"] = "zEUR"' "is not zUSD"
  refuse "a second market"                         "$PJ" 'd["markets"].append(dict(d["markets"][0], id=1, symbol="ETH-PERP"))' "perps lists 2 markets"
  refuse "maintenance 500 bps at 20x (= initial)"  "$PJ" 'd["markets"][0]["maintenance_bps"] = 500' "at or above the initial margin 500 bps"
  refuse "max_block_inputs 25"                     "$PJ" 'd["max_block_inputs"] = 25' "max_block_inputs is 25, not 24"
  refuse "max_tier 20"                             "$PJ" 'd["max_tier"] = 20' "max_tier is 20, not 18"
  # CON-601: the pinned state-proof keys — the four canonical shapes, each at its shipped file's digest
  refuse "no perps.state_proof_keys (CON-601)"      "$PJ" 'del d["state_proof_keys"]' "perps carries the fields"
  refuse "a pinned key digest off its file"          "$PJ" 'd["state_proof_keys"][2]["sha256"] = "cd" * 32' "but the shipped file"
  refuse "three pinned keys, not four"               "$PJ" 'd["state_proof_keys"].pop()' "not the four canonical tier-18 shapes"
  refuse "a pinned key at tier 16"                   "$PJ" 'd["state_proof_keys"][0]["tier"] = 16' "not the four canonical tier-18 shapes"
  refuse "a pinned key at poseidon2 height 18"       "$PJ" 'd["state_proof_keys"][3]["poseidon2_log_height"] = 18' "not the four canonical tier-18 shapes"
  refuse "the pinned keys out of order"              "$PJ" 'd["state_proof_keys"].reverse()' "not the four canonical tier-18 shapes"
  refuse "a pinned key with a stray field"           "$PJ" 'd["state_proof_keys"][0]["note"] = 1' "not the four canonical tier-18 shapes"
  refuse "a key file this rand-node does not pin"    "$PJ" 'pass' "not this rand-node's pin" PERPS_KEY_PINS="$(sed '1s/ .*/ '"$(printf 'ee%.0s' $(seq 32))"'/' <<<"$PERPS_KEY_PINS")"
  refuse "no key file in PERPS_KEY_DIR"              "$PJ" 'pass' "no key file" PERPS_KEY_DIR="$ST/no-keys"
  refuse "a tick at nine decimals (10^9 = \$10)"   "$PJ" 'd["markets"][0]["tick"] = 1000000000' "perps is not chain 21's section: ['markets'] differ"
  refuse "min_deposit at nine decimals (10 zUSD)"  "$PJ" 'd["min_deposit"] = 1000000000' "perps is not chain 21's section: ['min_deposit'] differ"
  refuse "an unknown perps field"                  "$PJ" 'd["extra"] = 1' "perps carries the fields"
  refuse "a PERPS_JSON off chain 21's"             "$S" 'pass' "PERPS_JSON is not chain 21's" PERPS_JSON='{"collateral_asset": 0}'
  # multisig (in the base, as --multisig writes it)
  refuse "multisig absent"                         "$B" 'del d["multisig"]' "--multisig did not take"
  refuse "create_fee 0"                            "$B" 'd["multisig"]["create_fee"] = "0"' "a create_fee of 0 is refused at this cut"
  refuse "a MULTISIG_CREATE_FEE off chain 21's"    "$S" 'pass' "not chain 21's 1000000000" MULTISIG_CREATE_FEE=0
  refuse "threshold 4 (4 of 6)"                    "$B" 'd["multisig"]["accounts"][0]["threshold"] = 4' "threshold is 4, not 5"
  refuse "threshold 2 (chain 21's)"                "$B" 'd["multisig"]["accounts"][0]["threshold"] = 2' "threshold is 2, not 5"
  refuse "5 signers"                               "$B" 'd["multisig"]["accounts"][0]["signers"].pop()' "lists 5 signer(s), not 6"
  refuse "chain 21's 2 of 3 in the base"           "$B" 'a = d["multisig"]["accounts"][0]; a21 = json.load(open(sys.argv[1].replace("base.json", "genesis-chain21.json")))["multisig"]["accounts"][0]; a["signers"] = a21["signers"]; a["threshold"] = 2' "threshold is 2, not 5"
  refuse "a duplicate signer"                      "$B" 's = d["multisig"]["accounts"][0]["signers"]; s[2] = s[0]' "listed twice"
  refuse "a validator key as a signer"             "$B" 'd["multisig"]["accounts"][0]["signers"][1] = d["validators"][0]["public_key"]' "is a validator's key"
  refuse "one of chain 21's treasury signers"      "$B" 'd["multisig"]["accounts"][0]["signers"][3] = json.load(open(sys.argv[1].replace("base.json", "genesis-chain21.json")))["multisig"]["accounts"][0]["signers"][1]' "one of chain 21's treasury signers"
  refuse "a treasury balance not TREASURY's"       "$B" 'a = d["multisig"]["accounts"][0]; a["balance"] = str(int(a["balance"]) // 10**9)' "is not TREASURY's"
  refuse "a snapshot whose multisig_rand_held is not the treasury's balance" "$S" 'd["supply"]["multisig_rand_held"] = str(int(d["supply"]["multisig_rand_held"]) - 1); d["treasury"]["vault"][0]["amount"] = d["supply"]["multisig_rand_held"]' "is not chain 21's multisig_rand_held"
  refuse "a second seeded account"                 "$B" 'd["multisig"]["accounts"].append(dict(d["multisig"]["accounts"][0], salt="00" * 32))' "seeds 2 account(s)"
  refuse "a salt the cut did not write"            "$B" 'd["multisig"]["accounts"][0]["salt"] = "00" * 32' "not the file this cut wrote"
  refuse "chain 21's treasury salt"                "$B" 'd["multisig"]["accounts"][0]["salt"] = json.load(open(sys.argv[1].replace("base.json", "genesis-chain21.json")))["multisig"]["accounts"][0]["salt"]' "the treasury salt is chain 21's"
  # a treasury whose balance, beside the notes and stakes, overflows a u64: the section file, the
  # balance file, the base and the snapshot's register all say it (as a cut carrying such a register would)
  for f in "$B" "$ST/tmp/multisig.json" "$ST/tmp/treasury-balance" "$S"; do cp "$f" "$f.keep"; done
  python3 -c 'import json,sys
for p in sys.argv[1:3]:
    d = json.load(open(p)); m = d.get("multisig", d); m["accounts"][0]["balance"] = str(2**64 - 1); json.dump(d, open(p, "w"))
open(sys.argv[3], "w").write(str(2**64 - 1))
d = json.load(open(sys.argv[4])); d["supply"]["multisig_rand_held"] = d["treasury"]["vault"][0]["amount"] = str(2**64 - 1)
d["supply"]["total_supply"] = str(2**66); json.dump(d, open(sys.argv[4], "w"))' "$B" "$ST/tmp/multisig.json" "$ST/tmp/treasury-balance" "$S"
  fresh
  if bash -c 'py_validators >/dev/null && py_splice' >"$ST/log" 2>&1; then bad "a treasury that overflows the supply — accepted"
  elif grep -qF "overflows a u64" "$ST/log"; then ok "a treasury that overflows the supply — $(grep -o 'cut-chain22: .*' "$ST/log" | tail -1 | cut -c1-110)"
  else bad "a treasury that overflows the supply — wrong refusal: $(tail -1 "$ST/log")"; fi
  for f in "$B" "$ST/tmp/multisig.json" "$ST/tmp/treasury-balance" "$S"; do mv "$f.keep" "$f"; done
  # hc_auth_multisig (private multisig)
  refuse "hc_auth_multisig absent"                 "$B" 'del d["hc_auth_multisig"]' "--auth-multisig-guest did not take"
  refuse "hc_auth_multisig not this build's"       "$B" 'd["hc_auth_multisig"] = "cd" * 32' "is not this build's multisig auth guest"
  refuse "hc_auth_multisig equal to hc_auth"       "$B" 'd["hc_auth_multisig"] = d["hc_auth"]' "must differ from hc_auth"
  refuse "hc_auth missing beside hc_auth_multisig" "$B" 'del d["hc_auth"]' "is not constraint set 11's auth guest"
  refuse "max_proof_bytes under 4 MiB"             "$B" 'd["max_proof_bytes"] = 4194303' "cannot hold a multisig auth proof"
  refuse "hc_auth_multisig not what the node wrote" "$S" 'pass' "is not what this rand-node wrote" HC_AUTH_MULTISIG_REPORTED="$(printf 'cd%.0s' $(seq 32))"
  # the treasury file itself (py_treasury), each refusal before a section is written
  # six fixture keys (none of chain 21's), chain 21's three, a validator's and a guardian's
  for i in 1 2 3 4 5 6; do printf -v "K$i" '%s' "$(sed -n "s/^signer s$i //p" "$ST/treasury.txt")"; done
  read -r C1 C2 C3 < <(python3 -c 'import json,sys; print(*json.load(open(sys.argv[1]))["multisig"]["accounts"][0]["signers"])' "$ST/genesis-chain21.json")
  VPK=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["validators"][5]["public_key"])' "$ST/genesis-chain21.json")
  GPK=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["bridge"]["pq_guardians"][3])' "$ST/genesis-chain21.json")
  treasury_refuses() {  # <description> <phrase> <file content> [env…]
    local what=$1 phrase=$2; printf '%s' "$3" > "$ST/treasury-case.txt"; shift 3
    if env TREASURY="$ST/treasury-case.txt" "$@" bash -c 'py_validators >/dev/null && py_treasury' >"$ST/log" 2>&1; then bad "TREASURY: $what — accepted"
    elif grep -qF -- "$phrase" "$ST/log"; then ok "TREASURY: $what — $(grep -o 'cut-chain22: .*' "$ST/log" | tail -1 | cut -c1-110)"
    else bad "TREASURY: $what — wrong refusal (wanted \"$phrase\"): $(tail -1 "$ST/log")"; fi
  }
  sig() { local n=1 k; for k in "$@"; do printf 'signer s%s %s\n' "$n" "$k"; n=$((n + 1)); done; }   # signer lines s1… for the given keys
  T6=$(sig "$K1" "$K2" "$K3" "$K4" "$K5" "$K6")$'\n'
  OK_TAIL=$'threshold 5\nbalance 100000\n'
  # the happy file (six new keys, 5 of 6, the carried balance) passes; each case below changes one thing
  printf '%s' "$T6$OK_TAIL" > "$ST/treasury-case.txt"
  if TREASURY="$ST/treasury-case.txt" bash -c 'py_validators >/dev/null && py_treasury' >"$ST/log" 2>&1; then ok "TREASURY: six new keys, threshold 5, balance = multisig_rand_held — accepted"
  else bad "TREASURY: the six-key fixture: $(tail -1 "$ST/log")"; fi
  treasury_refuses "3 signers, threshold 2 (chain 21's shape)" "3 signer line(s) — the treasury is exactly 6 signers (5 of 6)" "$(sig "$K1" "$K2" "$K3")"$'\nthreshold 2\nbalance 100000\n'
  treasury_refuses "chain 21's three signers, 2 of 3"          "3 signer line(s)"                "$(sig "$C1" "$C2" "$C3")"$'\nthreshold 2\nbalance 100000\n'
  treasury_refuses "threshold 2"          "the treasury's threshold is 5" "$T6"$'threshold 2\nbalance 100000\n'
  treasury_refuses "threshold 4"          "the treasury's threshold is 5" "$T6"$'threshold 4\nbalance 100000\n'
  treasury_refuses "threshold 6 (6 of 6)" "the treasury's threshold is 5" "$T6"$'threshold 6\nbalance 100000\n'
  treasury_refuses "no threshold line"    "threshold missing"              "$T6"$'balance 100000\n'
  treasury_refuses "5 signers"            "5 signer line(s)"               "$(sig "$K1" "$K2" "$K3" "$K4" "$K5")"$'\n'"$OK_TAIL"
  treasury_refuses "7 signers"            "7 signer line(s)"               "$(sig "$K1" "$K2" "$K3" "$K4" "$K5" "$K6" "$C1")"$'\n'"$OK_TAIL"
  treasury_refuses "a duplicate signer"   "listed twice"                   "$(sig "$K1" "$K2" "$K3" "$K4" "$K5" "$K1")"$'\n'"$OK_TAIL"
  treasury_refuses "a reused chain-21 signer (its first)"  "is chain 21's treasury signer 0 (its genesis)" "$(sig "$K1" "$K2" "$K3" "$K4" "$K5" "$C1")"$'\n'"$OK_TAIL"
  treasury_refuses "a reused chain-21 signer (its third)"  "is chain 21's treasury signer 2 (its genesis)" "$(sig "$C3" "$K2" "$K3" "$K4" "$K5" "$K6")"$'\n'"$OK_TAIL"
  treasury_refuses "a validator's key"    "is validator"                   "$(sig "$K1" "$VPK" "$K3" "$K4" "$K5" "$K6")"$'\n'"$OK_TAIL"
  treasury_refuses "a guardian's key"     "is bridge PQ guardian 3's"      "$(sig "$K1" "$GPK" "$K3" "$K4" "$K5" "$K6")"$'\n'"$OK_TAIL"
  treasury_refuses "a short key"          "not a Dilithium2 public key"    "$(sig "${K1:0:64}" "$K2" "$K3" "$K4" "$K5" "$K6")"$'\n'"$OK_TAIL"
  treasury_refuses "balance 0"            "balance 0"                      "$T6"$'threshold 5\nbalance 0\n'
  treasury_refuses "a balance below the snapshot's multisig_rand_held" "is not chain 21's multisig_rand_held 100000 RAND = 100000000000000 units" "$T6"$'threshold 5\nbalance 99999.999999999\n'
  treasury_refuses "a balance above the snapshot's multisig_rand_held" "is not chain 21's multisig_rand_held" "$T6"$'threshold 5\nbalance 100001\n'
  treasury_refuses "the balance in units, not RAND (the units trap)" "is not chain 21's multisig_rand_held" "$T6"$'threshold 5\nbalance 100000000000000\n'
  treasury_refuses "a balance of 10 decimals" "at most 9 decimals"         "$T6"$'threshold 5\nbalance 1.0000000001\n'
  treasury_refuses "no balance line"      "0 balance line(s)"              "$T6"$'threshold 5\n'
  treasury_refuses "an unknown line"      "a line is \`signer\`"           "$T6$OK_TAIL"$'salt 00\n'
  treasury_refuses "chain 21's treasury salt" "the salt is chain 21's treasury salt" "$T6$OK_TAIL" \
    TREASURY_SALT="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["multisig"]["accounts"][0]["salt"])' "$ST/genesis-chain21.json")"
  treasury_refuses "MULTISIG_MAX_ACCOUNTS 0" "is not a count ≥ 1"         "$T6$OK_TAIL" MULTISIG_MAX_ACCOUNTS=0
  treasury_refuses "TREASURY_THRESHOLD/SIGNERS off the decided 5 of 6" "not the decided 6/5" "$(sig "$K1" "$K2" "$K3")"$'\nthreshold 2\nbalance 100000\n' TREASURY_THRESHOLD=2 TREASURY_SIGNERS=3
  # a rotation on chain 21: its live signers are chain 21's too, and refused as such
  cp "$S" "$S.keep"
  python3 -c 'import json,sys; p=sys.argv[1]; d=json.load(open(p)); d["treasury"]["signers"] = [sys.argv[2]] + d["treasury"]["signers"][1:]; json.dump(d, open(p,"w"))' "$S" "$K6"
  treasury_refuses "a key chain 21 rotated in (its live signers)" "is chain 21's treasury signer 0 (live, after a rotation)" "$T6$OK_TAIL"
  mv "$S.keep" "$S"
  # the snapshot without multisig_rand_held (an older snapshot) cannot say what to carry
  cp "$S" "$S.keep"
  python3 -c 'import json,sys; p=sys.argv[1]; d=json.load(open(p)); del d["supply"]["multisig_rand_held"]; json.dump(d, open(p,"w"))' "$S"
  treasury_refuses "a snapshot with no multisig_rand_held" "the snapshot has no rand_getSupply.multisig_rand_held" "$T6$OK_TAIL"
  mv "$S.keep" "$S"
  # chain 21's top-level fields, each still at its value
  refuse "no testnet marker"                 "$B" 'del d["testnet"]' "testnet is None, not true"
  refuse "binding_domain 0"                  "$B" 'd["binding_domain"] = 0' "binding_domain is 0, not 1"
  refuse "proof_window_blocks 256"           "$B" 'd["proof_window_blocks"] = 256' "proof_window_blocks is 256, not 1024"
  refuse "no max_gas_price"                  "$B" 'del d["gas"]["dynamic"]["max_gas_price"]' "--max-gas-price did not take"
  refuse "a max_byte_price off the value"    "$B" 'd["gas"]["dynamic"]["max_byte_price"] = "800000"' "--max-byte-price did not take"
  refuse "no paying byte load"               "$B" 'del d["gas"]["dynamic"]["byte_load"]' "--gas-byte-load paying did not take"
  refuse "no program_state"                  "$B" 'del d["program_state"]' "did not take"
  refuse "a program_state cell fee off docs" "$B" 'd["program_state"]["cell_fee"] = 1' "--program-state-cell-fee"
  refuse "a cell fee env off docs"           "$B" 'd["program_state"]["cell_fee"] = 5' "docs/program-state.md's 10000000" PROGRAM_STATE_CELL_FEE=5
  refuse "a rotation delay off 86400"        "$S" 'pass' "bridge.rotation is" ROTATION_DELAY_SECS=3600
  refuse "a mint fee off 10 bps"             "$S" 'pass' "bridge.fees is" BRIDGE_MINT_BPS=30
  refuse "no fee recipient loaded"           "$S" 'pass' "load_fee_recipient did not run" FEE_RECIPIENT=
  refuse "a validator payout (set 11) as fee recipient" "$S" 'pass' "a validator's payout address" FEE_RECIPIENT=rand1SELFTEST11payouta
  refuse "chain 21's (set-9) fee recipient in bridge.fees" "$S" 'pass' "bridge.fees.recipient is chain 21's (fingerprint 89DS-4Q4X-HXSX-MBYW)" FEE_RECIPIENT="$C21_FEE_RECIPIENT"
  refuse "a stake entry budget off 2500 bps" "$S" 'pass' "not 2500" STAKE_ENTRY_BPS=3333
  refuse "slashing in chain 21's staking"    "$G" 'd["staking"]["slashing"] = {"equivocation_bps": 500, "jail_epochs": 2}' "carries none"
  refuse "a vesting section on chain 21"     "$G" 'd["vesting"] = {"entries": []}' "vesting section"
  refuse "an aggregation section"            "$B" 'd["aggregation"] = {}' "aggregation"
  refuse "a field the script does not know"  "$B" 'd["extra_unknown"] = 1' "fields this script does not know"
  refuse "incremental_nullifier_root (OPEN 6)" "$B" 'd["incremental_nullifier_root"] = True' "fields this script does not know"
  refuse "gas prices that are not chain 21's" "$B" 'd["gas"]["gas_price"] = "200"; d["gas"]["dynamic"]["min_gas_price"] = "200"' "is not chain 21's {" GAS_PRICE=200
  refuse "a bundle_gas_limit off the pin"    "$B" 'd["gas"]["bundle_gas_limit"] = 16383' "not gas_max(14, 0, 0)"
  refuse "a byte target not half the block"  "$B" 'd["gas"]["dynamic"]["target_block_bytes"] = 4194304' "gas.dynamic targets are"
  # chain 21's limits (6 MiB proofs, 19 MiB blocks): others refused without LIMITS_CHANGED=1
  refuse "a 4 MiB proof cap, no LIMITS_CHANGED" "$B" 'd["max_proof_bytes"] = 4194304' "max_proof_bytes 4194304 differs from chain 21's 6291456" MAX_PROOF_BYTES=4194304
  refuse "a 20 MiB block, no LIMITS_CHANGED" "$B" 'd["max_block_bytes"] = 20971520; d["gas"]["dynamic"]["target_block_bytes"] = 10485760' \
    "max_block_bytes 20971520 differs from chain 21's 19922944" MAX_BLOCK_BYTES=20971520 GAS_DYNAMIC=10485760,262144,1250
  refuse "a block under 3 proofs + 1 MiB"    "$B" 'd["max_block_bytes"] = 18874368; d["gas"]["dynamic"]["target_block_bytes"] = 9437184' \
    "a v3 Call carries three proofs" MAX_BLOCK_BYTES=18874368 GAS_DYNAMIC=9437184,262144,1250 LIMITS_CHANGED=1
  cp "$B" "$B.orig"
  python3 -c 'import json,sys; p=sys.argv[1]; d=json.load(open(p)); d["max_proof_bytes"] = 4194304; json.dump(d, open(p,"w"))' "$B"
  fresh
  if LIMITS_CHANGED=1 MAX_PROOF_BYTES=4194304 bash -c 'py_validators >/dev/null && py_splice' >"$ST/log" 2>&1; then
    ok "a 4 MiB proof cap is accepted with LIMITS_CHANGED=1"
  else bad "a 4 MiB proof cap with LIMITS_CHANGED=1: $(tail -1 "$ST/log")"; fi
  mv "$B.orig" "$B"
  refuse "a validator payout that is not chain 21's" "$B" 'd["validators"][0]["payout"] = d["validators"][1]["payout"]' "not chain 21's shape: ['validators']"
  refuse "no envelope_bytes"                 "$B" 'del d["envelope_bytes"]' "envelope_bytes is None, not 1860"
  refuse "a legacy (1 348-B) RAND alloc"     "$B" 'd["alloc"][0]["envelope"]["body"] = d["alloc"][0]["envelope"]["body"][:-1024]' "sealed in the legacy format"
  # chain 21 carries three zUSD notes, so token-notes.jsonl has three lines: shorten the first one's envelope
  TN=$ST/tmp/token-notes.jsonl; cp "$TN" "$TN.orig"
  python3 -c 'import json,sys; p=sys.argv[1]; L=open(p).read().splitlines(); d=json.loads(L[0]); d["envelope"]["body"] = d["envelope"]["body"][:-1024]; L[0]=json.dumps(d); open(p,"w").write("\n".join(L) + "\n")' "$TN"
  fresh
  if bash -c 'py_validators >/dev/null && py_splice' >"$ST/log" 2>&1; then bad "a legacy (1 348-B) zUSD note — accepted"
  elif grep -qF "sealed in the legacy format" "$ST/log"; then ok "a legacy (1 348-B) zUSD note — $(grep -o 'cut-chain22: .*' "$ST/log" | tail -1 | cut -c1-110)"
  else bad "a legacy (1 348-B) zUSD note — wrong refusal: $(tail -1 "$ST/log")"; fi
  mv "$TN.orig" "$TN"
  refuse "hc_auth not set 11's"              "$G" 'd["hc_auth"] = "cd" * 32' "is not constraint set 11's auth guest"
  # the bridge: emitters, floors, custody
  refuse "a snapshot read at other emitters" "$S" 'd["source"]["emitters"]["2"] = "00" * 31 + "01"' "other emitters than this cut lists"
  refuse "a guardian rotation on chain 21"   "$S" 'd["bridge"]["guardian_set_index"] = 2' "BRIDGE_ROTATED=1"
  refuse "custody one unit below locked"     "$S" 'd["source"]["custody"][[k for k in d["source"]["custody"] if k.startswith("5:ce01")][0]]["custody"] -= 1' "source custody"
  refuse "custody at Tron above locked"      "$S" 'd["source"]["custody"][[k for k in d["source"]["custody"] if k.startswith("4:")][0]]["custody"] += 1' "source custody"
  refuse "zUSD supply above Σ locked"        "$S" 'd["tokens"]["tokens"][0]["total_supply"] = "1000000001"' "!= Σ locked"
  refuse "an explicit Ethereum floor of 0 reaching the splice" "$S" 'pass' "below 1" MIN_INBOUND_2=0
  refuse "a Solana floor below chain 21's"   "$S" 'pass' "below chain 21's own floor" MIN_INBOUND_5=3
  refuse "a BSC floor below chain 21's"      "$S" 'pass' "below chain 21's own floor" MIN_INBOUND_3=4
  refuse "a floor above the next sequence"   "$S" 'pass' "would NEVER mint on chain 22" MIN_INBOUND_3=6
  refuse "an unminted BSC lock (next seq 6, explicit floor 5)" "$S" 'd["source"]["next_sequence"]["3"] = 6' "will mint on chain 22" MIN_INBOUND_3=5
  refuse "the relayer's done/ disagreeing"   "$S" 'pass' "the relayer's done/ says" RELAYER_DONE_DIR="$ST/done-bad"
  # monorepo #97: the floors against what chain 21 minted (the snapshot's bridge_minted scan)
  refuse "an auto floor at a lock chain 21 minted (the endpoint read stale)" "$S" 'd["bridge_minted"] = {"from_height": 1, "to_height": 9, "complete": True, "highest": {"3": 5}, "count": {"3": 1}}' "which the endpoint has not emitted"
  refuse "a minted lock above the floor on a pruned scan (a lower bound still refuses)" "$S" 'd["bridge_minted"] = {"from_height": 500, "to_height": 900, "complete": False, "highest": {"5": 7}, "count": {"5": 1}}' "floor 7 is not above lock 7"
  refuse "a second bridged token with value locked from a source chain that has no floor" "$S" 'd["tokens"]["tokens"].append({"symbol": "wX", "index": 2, "total_supply": "5", "authority": {"backings": [{"chain": 6, "token": "ab" * 32, "decimals": 8, "locked": "5"}]}})' "source chain 6 has no replay floor" ALLOW_DROPPED_TOKENS=1
  refuse "a stake that is not 1000 RAND"     "$S" 'd["validators"][3]["stake"] = "2000000000000"' "not a plain"
  refuse "a validator bonded on chain 21"    "$S" 'd["validators"].append(dict(d["validators"][0], address="new"))' "chain 21's register holds"
  refuse "unwithdrawn validator rewards"     "$S" 'd["validators"][0]["rewards"] = "1"' "REWARDS_DROPPED_OK=1 to drop"
  # the RAND carry
  refuse "a scanned balance the list lacks"  "$ST/snap/balances.json" 'd["wallets"][0]["rand_units"] += 1' "!= Σ scanned balances"
  refuse "an uncovered genesis alloc"        "$ST/snap/balances.json" 'd["uncovered_genesis_allocs"] = [{"pk": "ab" * 32, "amount": 1}]' "UNCOVERED_ALLOCS_OK=1 to drop"
  refuse "no balances.json, no NO_BALANCES"  "$S" 'pass' "the carry-over rule" BALANCES_FILE=/nonexistent
  refuse "a changed faucet allowlist"        "$S" 'pass' "FAUCET_RECIPIENTS_CHANGED=1 if that is" FAUCET_RECIPIENTS="$ST/faucet-recipients-changed.txt"

  # floors: the auto path honours a moved endpoint; an explicit unminted-lock floor carries with a warning
  cp "$S" "$S.keep"
  python3 -c 'import json,sys; p=sys.argv[1]; d=json.load(open(p)); d["source"]["next_sequence"].update({"2": 5, "5": 9}); json.dump(d, open(p,"w"))' "$S"
  fresh
  if bash -c 'py_validators >/dev/null && py_splice' >"$ST/log" 2>&1 \
     && python3 -c 'import json,os; assert json.load(open(os.environ["OUT"]))["bridge"]["min_inbound_sequence"] == {"2": 5, "3": 5, "4": 3, "5": 9}' \
     && grep -q 'EXPECTED' "$ST/log"; then ok "auto floors follow the endpoints' next sequences (2:5, 5:9), with the expected-floor warning"
  else bad "auto floors: $(tail -2 "$ST/log")"; fi
  python3 -c 'import json,sys; p=sys.argv[1]; d=json.load(open(p)); d["source"]["next_sequence"]["4"] = 4; k=[k for k in d["source"]["custody"] if k.startswith("4:")][0]; d["source"]["custody"][k]["custody"] += 5000000; json.dump(d, open(p,"w"))' "$S"
  # monorepo #97: the flag alone no longer carries a floor below the endpoint's next sequence —
  # the snapshot must hold a complete scan showing chain 21 minted nothing at or above the floor.
  fresh
  if MIN_INBOUND_4=3 ALLOW_UNMINTED_LOCKS=1 bash -c 'py_validators >/dev/null && py_splice' >"$ST/log" 2>&1; then bad "a floor below the next sequence with no scan of chain 21's mints — accepted"
  elif grep -qF "no complete scan of what the previous chain minted" "$ST/log"; then ok "a floor below the endpoint's next sequence is refused without a complete scan of chain 21's mints (ALLOW_UNMINTED_LOCKS=1 alone)"
  else bad "a floor below the next sequence, no scan — wrong refusal: $(tail -1 "$ST/log")"; fi
  python3 -c 'import json,sys; p=sys.argv[1]; d=json.load(open(p)); d["bridge_minted"] = {"from_height": 187556, "to_height": 190000, "complete": False, "highest": {}, "count": {}}; json.dump(d, open(p,"w"))' "$S"
  fresh
  if MIN_INBOUND_4=3 ALLOW_UNMINTED_LOCKS=1 bash -c 'py_validators >/dev/null && py_splice' >"$ST/log" 2>&1; then bad "a floor below the next sequence on a pruned scan — accepted"
  elif grep -qF "no complete scan of what the previous chain minted" "$ST/log"; then ok "…and with a pruned scan (a lower bound, not a proof)"
  else bad "a floor below the next sequence, pruned scan — wrong refusal: $(tail -1 "$ST/log")"; fi
  python3 -c 'import json,sys; p=sys.argv[1]; d=json.load(open(p)); d["bridge_minted"] = {"from_height": 1, "to_height": 190000, "complete": True, "highest": {"4": 3}, "count": {"4": 1}}; json.dump(d, open(p,"w"))' "$S"
  fresh
  if MIN_INBOUND_4=3 ALLOW_UNMINTED_LOCKS=1 bash -c 'py_validators >/dev/null && py_splice' >"$ST/log" 2>&1; then bad "a floor at a lock chain 21 minted — accepted"
  elif grep -qF "floor 3 is not above lock 3, the highest lock the previous chain minted" "$ST/log"; then ok "…and with a complete scan that shows the lock at the floor WAS minted on chain 21 (it would mint twice)"
  else bad "a floor at a minted lock — wrong refusal: $(tail -1 "$ST/log")"; fi
  python3 -c 'import json,sys; p=sys.argv[1]; d=json.load(open(p)); d["bridge_minted"] = {"from_height": 1, "to_height": 190000, "complete": True, "highest": {"2": 2, "4": 2, "5": 8}, "count": {"2": 1, "4": 1, "5": 2}}; json.dump(d, open(p,"w"))' "$S"
  fresh
  if MIN_INBOUND_4=3 ALLOW_UNMINTED_LOCKS=1 bash -c 'py_validators >/dev/null && py_splice' >"$ST/log" 2>&1 \
     && python3 -c 'import json,os; assert json.load(open(os.environ["OUT"]))["bridge"]["min_inbound_sequence"]["4"] == 3' \
     && grep -q 'will mint on chain 22 (ALLOW_UNMINTED_LOCKS=1)' "$ST/log" && grep -q 'the unminted lock(s) on chain 4' "$ST/log"; then
    ok "an explicit floor below an unminted user lock carries with ALLOW_UNMINTED_LOCKS=1 and a complete scan (highest minted 2 < floor 3; custody above locked on that chain only), with warnings"
  else bad "ALLOW_UNMINTED_LOCKS path: $(tail -2 "$ST/log")"; fi
  mv "$S.keep" "$S"
  fresh
  if RELAYER_DONE_DIR="$ST/done-ok" bash -c 'py_validators >/dev/null && py_splice' >"$ST/log" 2>&1; then
    ok "the relayer's done/ agreeing with every floor is accepted (an empty done/<c> = chain 21's floor − 1)"
  else bad "RELAYER_DONE_DIR agreeing: $(tail -2 "$ST/log")"; fi
  fresh
  if MIN_INBOUND_2=3 MIN_INBOUND_FILE='' bash -c 'py_validators >/dev/null && py_splice' >"$ST/log" 2>&1; then ok "an explicit floor equal to the next sequence is accepted"; else bad "explicit floor 3: $(tail -1 "$ST/log")"; fi

  # monorepo #97: FLOOR_PY on its own — the scan of a chain's minted locks and the floor rules,
  # as the next cut script will call them (no fixture genesis, no network).
  if python3 - >"$ST/log" 2>&1 <<'PY'
import os
exec(os.environ["FLOOR_PY"])
def chain(blocks, render=True, page=3):
    # blocks: {height: [(kind, emitter_chain, sequence, amount)]}; a fake node over them
    calls = []
    def rand(method, params):
        calls.append(method)
        if method == "rand_getBlocks":
            lo, hi = params
            return [{"height": h, "public_notes": [{"hash": "00"}] * len(blocks.get(h, []))} for h in range(lo, min(hi, lo + page - 1) + 1)]
        assert method == "rand_getBlockByHeight" and params[0] in blocks, (method, params)
        txs = []
        for kind, c, seq, amount in blocks[params[0]]:
            a = {"kind": kind, "amount": amount}
            if render and kind == "bridge_attest":
                a.update(emitter_chain=c, sequence=seq)
            txs.append({"action": a})
        return {"height": params[0], "transactions": txs}
    return rand, calls
blocks = {2: [("bridge_attest", 2, 3, "100")], 5: [("token_mint", None, None, "7"), ("bridge_attest", 2, 5, "1"), ("bridge_attest", 5, 7, "9")],
          8: [("bridge_attest", 2, 4, "1")], 9: [("bridge_attest", 1, 44, None)]}   # 9: a guardian-set rotation (no deposit)
rand, calls = chain(blocks)
got = scan_minted(rand, 10, 0)
assert got == {"from_height": 1, "to_height": 10, "complete": True, "highest": {"2": 5, "5": 7}, "count": {"2": 3, "5": 1}}, got
assert calls.count("rand_getBlocks") == 4 and calls.count("rand_getBlockByHeight") == 4, calls   # pages of 3; only blocks with a public note are fetched
got = scan_minted(chain(blocks)[0], 10, 6)                                    # a pruned node: from its floor, a lower bound
assert got == {"from_height": 6, "to_height": 10, "complete": False, "highest": {"2": 4}, "count": {"2": 1}}, got
got = scan_minted(chain(blocks, render=False)[0], 10, 0)                      # a node before the sequence was rendered
assert got["complete"] is False and "does not render" in got["unreadable"], got
assert scan_minted(lambda m, p: [], 10, 0)["complete"] is False              # a walk that cannot advance is not a clean scan
assert scan_minted(chain({})[0], 0, 0) == {"from_height": 1, "to_height": 0, "complete": True, "highest": {}, "count": {}}

full = lambda high: {"complete": True, "highest": high}
P, N, L = {"2": 3, "3": 5, "4": 3, "5": 7}, {"2": 5, "3": 5, "4": 3, "5": 9}, {"2": 10, "5": 4}
case = lambda floor, minted=None, prev=P, nxt=N, locked=L, changed=(): floor_refusals(floor, prev, nxt, minted, locked, changed)
one = lambda r, phrase: len(r) == 1 and phrase in r[0] or (_ for _ in ()).throw(AssertionError((phrase, r)))
assert case(N) == [] and case(N, full({"2": 4, "5": 8})) == []                # the derived value: each endpoint's next sequence
one(case({**N, "2": 4}), "no complete scan")                                  # lower than that with no scan
one(case({**N, "2": 4}, {"complete": False, "highest": {"2": 3}}), "no complete scan")   # …or a pruned one
assert case({**N, "2": 4}, full({"2": 3})) == []                              # …accepted when a complete scan shows lock 4 unminted
one(case({**N, "2": 4}, full({"2": 4})), "floor 4 is not above lock 4")       # …refused when it shows lock 4 minted
one(case({**N, "5": 8}, {"complete": False, "highest": {"5": 8}})[:1], "floor 8 is not above lock 8")   # a pruned scan still refuses what it saw
one(case({**N, "3": 4}, full({})), "below the previous chain's own floor 5")
one(case({k: v for k, v in N.items() if k != "5"}), "source chain 5 has no replay floor, and the previous chain holds 4 units locked")
one(case({**N, "5": 0}), "source chain 5 has no replay floor")
one(case(N, locked={**L, "6": 1}), "source chain 6 has no replay floor, and the previous chain holds 1 units locked")
one(case(N, full({"7": 2})), "source chain 7 has no replay floor, and the previous chain minted lock 2")
one(case(N, full({"2": 5}))[:1], "which the endpoint has not emitted")
assert case({**N, "2": 1}, changed=("2",)) == []                              # a redeployed endpoint: a new sequence space, the operator's floor
one(case({k: v for k, v in N.items() if k != "2"}, changed=("2",)), "source chain 2 has no replay floor")   # …but never no floor
assert floor_refusals({}, {}, {}, None, {}) == []                             # a chain that never bridged needs none
PY
  then ok "FLOOR_PY: the scan of a chain's minted locks (pages, rotations skipped, pruned = a lower bound, an old node = unreadable) and every floor rule"
  else bad "FLOOR_PY: $(tail -3 "$ST/log")"; fi

  # check-limits against a fake chain-22 node serving the assembled file
  write_answers() {  # <genesis> <answers.json>
    python3 - "$1" "$2" <<'PY'
import json, sys
g = json.load(open(sys.argv[1])); d = g["gas"]["dynamic"]; p = g.get("perps") or {}; m = g["multisig"]
ml = {"create_fee": "1000000000", "max_signers": 10, "max_payouts": 4}
if "max_accounts" in m:
    ml["max_accounts"] = m["max_accounts"]
# #168 / #189 as the node serves them (rpc.rs): absent fields on a chain without them
pl = {"cell_fee": str(g["program_state"]["cell_fee"]), "max_reads": 8, "max_writes": 8, "max_payouts": 4}
w, b = g["program_state"].get("reference_block_window", 0), g.get("beacon")
if w:
    pl["reference_block_window"] = w
if b:
    pl["beacon_commit_delay_blocks"] = b["commit_delay_blocks"]
ctx = ({"enabled": True, "height": 3, "timestamp": 1794960123, "timestamp_ms": 1794960123456, "chain_id": 22, "basefee": "100",
        "has_randomness": b is not None, "randomness": "5e" * 32, "window": w, "oldest": 1, "newest": 3, "context_version": 2, "offset": 11,
        "words": [3] + [0] * 16} if w else {"enabled": False})
bk = ({"enabled": True, "height": 0, "value": "5e" * 32, "commit_delay_blocks": b["commit_delay_blocks"],
       "validators": [{"validator": c["validator"], "commitment": c["commitment"], "nonce": 0, "pending": None, "due": c["commitment"]}
                      for c in sorted(b["commitments"], key=lambda c: c["validator"])]} if b else {"enabled": False})
json.dump({"rand_getGenesisHash": "ab" * 32,
           "rand_getBlockContext": ctx, "rand_getBeacon": bk,
           "rand_status": {"chain_id": 22, "hc_bundle": g["hc_bundle"], "hc_auth": g["hc_auth"], "hc_auth_multisig": g["hc_auth_multisig"], "fri_profile": "production",
                           "perps_keys": {"source": "loaded" if p.get("state_proof_keys") else "absent", "keys": len(p.get("state_proof_keys", []))}},
           "rand_getLimits": {"proof_window_blocks": 1024, "binding_domain": 1, "testnet": True, "admission_by_vote": True, "slashing": None,
                              "max_gas_price": d["max_gas_price"], "max_byte_price": d["max_byte_price"], "byte_load": "paying",
                              "gas_metering": "circuit", "bundle_gas_limit": 22527, "adjust_bps": 1250, "envelope_bytes": 1860,
                              "hardening_v6": True, "hc_auth": g["hc_auth"], "max_proof_bytes": g["max_proof_bytes"], "max_block_bytes": g["max_block_bytes"],
                              "hc_auth_multisig": g["hc_auth_multisig"],
                              "program_state": pl,
                              "fee_rules": {"burn_base": True, "subsidy_net_of_fees": False, "burn_floor": True,
                                            "proposer_share_bps": None, "prove_base": None, "usd_subsidy": None},
                              "perps": {"collateral_asset": 1, "max_tier": 18, "max_window_blocks": 64, "max_payouts": 8, "max_block_inputs": 24, "min_deposit": "100000000"},
                              "multisig": ml},
           "rand_getSupply": {"base_fees_burned": "0", "burned": "0", "invariant_holds": True, "multisig_issued": m["accounts"][0]["balance"]},
           "rand_getPerps": {"enabled": True, "collateral_asset": 1, "max_tier": 18, "max_window_blocks": 64,
                             "sparse_windows": p.get("sparse_windows", False), "max_window_heights": p.get("max_window_heights", 0),
                             "engine_program_log_height": p.get("engine_program_log_height", 0), "max_pending_digests": p.get("max_pending_digests", 0),
                             "state_proof_keys": p.get("state_proof_keys", []),
                             "max_block_inputs": 24, "min_deposit": "100000000",
                             "engine_hc": p["engine_hc"], "genesis_root": p["genesis_root"], "markets": p["markets"],
                             "proved_root": p["genesis_root"], "proved_height": 0, "head_height": 0, "pending_heights": [], "medians": [],
                             "accounts": 0, "pending_withdrawals": 0, "bound_payouts": p.get("bound_payouts", False), "initial_collateral": "0",
                             "collateral_in": "0", "collateral_out": "0", "collateral_held": "0"},
           "rand_getMultisig": {"enabled": True, "id": "ef" * 32, "signers": m["accounts"][0]["signers"], "threshold": m["accounts"][0]["threshold"], "nonce": 0,
                                "vault": [{"asset": 0, "amount": m["accounts"][0]["balance"]}]},
           "rand_getTokens": {"enabled": True, "registration_fee": "1000000000", "next_index": 2, "max_tokens": 4096, "burn_registration_fee": True,
                              "bound_note_value": True, "incremental_root": g["tokens"].get("incremental_root", False), "tokens": []},
           "rand_getBridgeState": {"emitters": g["bridge"]["emitters"], "min_inbound_sequence": g["bridge"]["min_inbound_sequence"],
                                   "burn_sequence": g["bridge"]["burn_sequence"], "rotation_rules": {"delay_secs": 86400, "needs_possession": True},
                                   "fees": g["bridge"]["fees"]}},
          open(sys.argv[2], "w"))
PY
  }
  write_answers "$ST/good.json" "$ST/answers.json"
  fake_rpc "$ST/answers.json" "$ST/port"
  RPC=http://127.0.0.1:$(cat "$ST/port")
  check() {  # <genesis> [env…]: py_check_limits against the fake node
    local gen=$1; shift
    env TREASURY_ID="$(printf 'ef%.0s' $(seq 32))" CHECK_RPC="$RPC" CHECK_GENESIS="$gen" EXPECT_GENESIS_HASH="$(printf 'ab%.0s' $(seq 32))" "$@" bash -c py_check_limits >"$ST/log" 2>&1
  }
  export -f py_check_limits
  if check "$ST/good.json" && grep -q 'program_state.refuse_panics (PST-1)    not served' "$ST/log"; then
    ok "check-limits accepts a node serving chain 22 as cut ($(grep -c '^check-limits:   ' "$ST/log") values read; refuse_panics through the hash)"
  else bad "check-limits on a correct node: $(tail -3 "$ST/log")"; fi
  cp "$ST/answers.json" "$ST/answers.keep"
  python3 -c "import json,sys; p=sys.argv[1]; a=json.load(open(p)); a['rand_getSupply']['base_fees_burned'] = '4063900'; json.dump(a, open(p,'w'))" "$ST/answers.json"
  if check "$ST/good.json" BASE_FEES_BURNED_ANY=1; then
    ok "check-limits with BASE_FEES_BURNED_ANY=1 accepts a node that has burned since launch (base_fees_burned \"4063900\")"
  else bad "BASE_FEES_BURNED_ANY=1: $(tail -2 "$ST/log")"; fi
  mv "$ST/answers.keep" "$ST/answers.json"
  # #168 / #189 read-backs: every commitment exactly at height 0; before block 1 the block context
  # is -32001 (the window then read from rand_getLimits alone); above height 0 a validator that
  # proposed holds its reveal — at most `height` of them
  if check "$ST/good.json" && grep -q 'beacon at height 0: 25 of 25 commitments read back exactly' "$ST/log" \
     && grep -q 'block context window (#168)' "$ST/log" && grep -q 'beacon_commit_delay_blocks (#189)' "$ST/log"; then
    ok "check-limits reads back the window (rand_getLimits, rand_getBlockContext), the delay and all 25 commitments at height 0 (rand_getBeacon)"
  else bad "check-limits, the beacon read-back: $(grep -E 'beacon|block context|✗' "$ST/log" | tail -3)"; fi
  cp "$ST/answers.json" "$ST/answers.keep"
  python3 -c "import json,sys; p=sys.argv[1]; a=json.load(open(p)); a['rand_getBlockContext'] = {'__error__': {'code': -32001, 'message': 'no block has closed yet'}}; json.dump(a, open(p,'w'))" "$ST/answers.json"
  if check "$ST/good.json" && grep -q 'no block has closed yet (-32001)' "$ST/log"; then ok "check-limits before block 1 (rand_getBlockContext -32001) reads the window from rand_getLimits and says so"
  else bad "check-limits, -32001: $(tail -2 "$ST/log")"; fi
  python3 -c "import json,sys; p=sys.argv[1]; a=json.load(open(p)); K=a['rand_getBeacon']; K['height'] = 5
for i, r in enumerate(K['validators'][:3]): r['commitment'] = r['due'] = ('%02x' % (0xa0 + i)) * 32
json.dump(a, open(p,'w'))" "$ST/answers.json"
  if check "$ST/good.json" && grep -q 'beacon at height 5: 22 of 25 commitments read back exactly as the genesis lists them, 3 moved' "$ST/log"; then
    ok "check-limits at height 5 accepts 3 validators whose commitment moved to their reveal (≤ height), the other 22 read back exactly"
  else bad "check-limits, height 5 with 3 moved: $(grep -E 'beacon|✗' "$ST/log" | tail -2)"; fi
  python3 -c "import json,sys; p=sys.argv[1]; a=json.load(open(p)); a['rand_getBeacon']['height'] = 2; json.dump(a, open(p,'w'))" "$ST/answers.json"
  if check "$ST/good.json"; then bad "check-limits accepted 3 moved commitments at height 2"
  elif grep -q 'does NOT serve chain 22 as cut: beacon commitments moved since genesis' "$ST/log"; then ok "check-limits refuses more moved commitments than blocks (3 at height 2)"
  else bad "check-limits, 3 moved at height 2: $(tail -1 "$ST/log")"; fi
  mv "$ST/answers.keep" "$ST/answers.json"
  for m in 'L["proof_window_blocks"] = 256' 'L["binding_domain"] = 0' 'L["testnet"] = False' 'L["admission_by_vote"] = False' \
           'L["byte_load"] = None' 'L["max_gas_price"] = None' 'L["max_proof_bytes"] = 4194304' 'L["program_state"] = None' 'B["rotation_rules"] = None' 'B["fees"]["burn_bps"] = 20' \
           'L["fee_rules"] = None' 'L["fee_rules"]["burn_floor"] = False' 'L["fee_rules"]["subsidy_net_of_fees"] = True' 'L["proof_window_blocks"] = 1024.0' \
           'S["base_fees_burned"] = "1000000"' 'S["invariant_holds"] = False' \
           'L["perps"] = None' 'L["perps"]["max_block_inputs"] = 120' 'P["engine_hc"] = "cd" * 32' 'P["proved_height"] = 7' 'P["genesis_root"] = "cd" * 32' 'P.clear(); P["enabled"] = False' \
           'P["bound_payouts"] = False' 'del P["bound_payouts"]' 'P["initial_collateral"] = "5"' 'P["collateral_in"] = "1"' 'P["collateral_held"] = "1"' \
           'P["accounts"] = 1' 'P["pending_withdrawals"] = 1' 'P["sparse_windows"] = False' 'P["max_window_heights"] = 0' 'P["max_window_heights"] = 64' \
           'P["engine_program_log_height"] = 0' 'P["engine_program_log_height"] = 15' \
           'P["max_pending_digests"] = 0' 'P["max_pending_digests"] = 1048576' 'del P["max_pending_digests"]' \
           'P["state_proof_keys"] = []' 'del P["state_proof_keys"]' 'P["state_proof_keys"].pop()' 'P["state_proof_keys"][0]["sha256"] = "cd" * 32' \
           'a["rand_status"]["perps_keys"] = {"source": "absent", "keys": 0}' 'a["rand_status"]["perps_keys"]["keys"] = 3' 'del a["rand_status"]["perps_keys"]' \
           'L["multisig"] = None' 'L["multisig"]["create_fee"] = "0"' 'del L["multisig"]["max_accounts"]' 'L["multisig"]["max_accounts"] = 2' \
           'S["multisig_issued"] = "0"' 'M["threshold"] = 3' 'M["threshold"] = 2' 'M["signers"].reverse()' 'a["rand_getMultisig"] = None' \
           'T["incremental_root"] = False' 'del T["incremental_root"]' 'T["bound_note_value"] = False' \
           'L["hc_auth_multisig"] = None' 'a["rand_status"]["hc_auth_multisig"] = None' \
           'del L["program_state"]["reference_block_window"]' 'L["program_state"]["reference_block_window"] = 512' \
           'del L["program_state"]["beacon_commit_delay_blocks"]' 'L["program_state"]["beacon_commit_delay_blocks"] = 300' \
           'C.clear(); C["enabled"] = False' 'C["window"] = 4096' 'C["has_randomness"] = False' 'C["chain_id"] = 21' 'C["context_version"] = 1' \
           'a["rand_getBlockContext"] = {"__error__": {"code": -32602, "message": "too old"}}' \
           'K.clear(); K["enabled"] = False' 'K["commit_delay_blocks"] = 300' 'K["value"] = None' \
           'K["validators"].pop()' 'K["validators"].append(dict(K["validators"][0], validator="stranger"))' \
           'K["validators"][2]["commitment"] = "77" * 32; K["validators"][2]["due"] = "77" * 32' \
           'K["validators"][2]["nonce"] = 1' 'K["validators"][2]["pending"] = {"activates_at": 300, "commitment": "77" * 32}' \
           'K["validators"][2]["due"] = None' 'K["validators"][2]["commitment"] = None'; do
    cp "$ST/answers.json" "$ST/answers.keep"
    python3 -c "import json,sys; p=sys.argv[1]; a=json.load(open(p)); L=a['rand_getLimits']; B=a['rand_getBridgeState']; S=a['rand_getSupply']; P=a['rand_getPerps']; M=a['rand_getMultisig']; T=a['rand_getTokens']; C=a['rand_getBlockContext']; K=a['rand_getBeacon']; $m; json.dump(a, open(p,'w'))" "$ST/answers.json"
    if check "$ST/good.json"; then bad "check-limits accepted a node with $m"
    elif grep -q 'does NOT serve chain 22 as cut' "$ST/log"; then ok "check-limits refuses a node with $m"
    else bad "check-limits, $m: $(tail -1 "$ST/log")"; fi
    mv "$ST/answers.keep" "$ST/answers.json"
  done
  # AUDIT_V10_SKIPPED in the environment cannot loosen check-limits: skipped-ness is the file's
  cp "$ST/answers.json" "$ST/answers.keep"
  python3 -c "import json,sys; p=sys.argv[1]; a=json.load(open(p)); a['rand_getPerps']['bound_payouts'] = False; json.dump(a, open(p,'w'))" "$ST/answers.json"
  if check "$ST/good.json" AUDIT_V10_SKIPPED=1 PERPS_SKIPPED=1; then bad "check-limits with AUDIT_V10_SKIPPED=1 in the env accepted bound_payouts false on a genesis with it"
  elif grep -q 'does NOT serve chain 22 as cut: perps bound_payouts' "$ST/log"; then ok "check-limits with AUDIT_V10_SKIPPED=1 PERPS_SKIPPED=1 in the env still refuses bound_payouts false when the genesis has it"
  else bad "check-limits, env AUDIT_V10_SKIPPED: $(tail -1 "$ST/log")"; fi
  mv "$ST/answers.keep" "$ST/answers.json"
  # a genesis without the audit-v10 fields (a dry run that skipped them) wants each field's default, and says SKIPPED
  if [ -f "$ST/good-v10skipped.json" ]; then
    cp "$ST/answers.json" "$ST/answers.keep"
    write_answers "$ST/good-v10skipped.json" "$ST/answers.json"
    if check "$ST/good-v10skipped.json" && grep -q 'AUDIT_V10 SKIPPED' "$ST/log" && grep -q 'refuse_panics ABSENT' "$ST/log" \
       && grep -q 'BLOCK CONTEXT SKIPPED' "$ST/log"; then
      ok "check-limits on an AUDIT_V10 / BLOCK_CONTEXT-skipped genesis wants bound_payouts false, max_window_heights 0, engine_program_log_height 0, max_pending_digests 0, no max_accounts, no window and no beacon ({\"enabled\": false}), and says SKIPPED"
    else bad "check-limits, AUDIT_V10-skipped genesis: $(tail -1 "$ST/log")"; fi
    if check "$ST/good.json"; then bad "check-limits accepted a node without the audit-v10 fields for a genesis that has them"
    elif grep -q 'does NOT serve chain 22 as cut: perps bound_payouts (PERP-6)' "$ST/log"; then ok "check-limits refuses a node without the audit-v10 fields (a build before v0.8.2) for a genesis that has them"
    else bad "check-limits, node without the audit-v10 fields: $(tail -1 "$ST/log")"; fi
    mv "$ST/answers.keep" "$ST/answers.json"
  fi
  if check "$ST/good.json" EXPECT_GENESIS_HASH="$(printf 'cd%.0s' $(seq 32))"; then bad "check-limits accepted another genesis hash"
  else ok "check-limits refuses a node serving another genesis hash"; fi

  # ── issue #166: the constraint-set row — printed, recorded, and required by check-limits ──
  write_answers "$ST/good.json" "$ST/answers.json"   # the correct node again, whatever the cases above left
  AB=$(printf 'ab%.0s' $(seq 32)); N=$(sed -n 's/^pub const BUILD_CONSTRAINT_SET: u32 = \([0-9][0-9]*\);.*$/\1/p' crates/randprotocol-node/src/node.rs)
  CS=crates/randprotocol-node/src/constraint_set.rs; WANT_ROW="($CHAIN_ID, \"$AB\", $N),"
  cs_with() {  # <out file> <row…>: the committed table without chain $CHAIN_ID, the rows put after chain 21's
    local out=$1; shift
    grep -v "^    ($CHAIN_ID, " "$CS" | ROWS=$(printf '    %s\n' "$@") awk '{ print } /^    \(21, / && ENVIRON["ROWS"] != "    " { print ENVIRON["ROWS"] }' > "$out"
  }
  cs_with "$ST/cs-none.rs" ""
  cs_with "$ST/cs-row.rs" "$WANT_ROW"
  cs_with "$ST/cs-wrongset.rs" "($CHAIN_ID, \"$AB\", $((N - 1))),"
  cs_with "$ST/cs-otherhash.rs" "($CHAIN_ID, \"$(printf 'cd%.0s' $(seq 32))\", $N),"
  cs_with "$ST/cs-twice.rs" "$WANT_ROW" "($CHAIN_ID, \"$(printf 'cd%.0s' $(seq 32))\", $N),"
  cs_with "$ST/cs-otherchain.rs" "($((CHAIN_ID + 1)), \"$AB\", $N),"
  row_check() {  # <table> [extra args…]: check-constraint-set.sh for chain $CHAIN_ID at the fixture hash
    local t=$1; shift
    CONSTRAINT_SET_RS=$t deploy/check-constraint-set.sh --chain "$CHAIN_ID" --genesis-hash "$AB" "$@" >"$ST/log" 2>&1
  }
  if [ "$(deploy/check-constraint-set.sh --chain "$CHAIN_ID" --genesis-hash "$AB" --print-row 2>/dev/null)" = "$WANT_ROW" ] && [[ "$N" =~ ^[0-9]+$ ]]; then
    ok "check-constraint-set.sh --print-row prints the row alone: $WANT_ROW"
  else bad "--print-row printed '$(deploy/check-constraint-set.sh --chain "$CHAIN_ID" --genesis-hash "$AB" --print-row 2>&1 | tail -1)', not '$WANT_ROW'"; fi
  # Constraint set 11 is chain 22's alone: chain 21's row stays at set 9, and this tree's set-$N
  # build is refused it (check-constraint-set.sh wants the row at the tree's set and finds 9).
  if grep -qF "    (21, \"$CHAIN21_HASH\", 9)," "$CS" && ! deploy/check-constraint-set.sh --chain 21 --genesis-hash "$CHAIN21_HASH" --binary-set "$N" >"$ST/log" 2>&1 \
     && grep -qF "found for chain 21 or that hash: 21 $CHAIN21_HASH 9" "$ST/log"; then
    ok "the committed table holds chain 21's row at constraint set 9, and this tree (set $N) is not chain 21's"
  else bad "chain 21's row in the committed table: $(tail -1 "$ST/log")"; fi
  if row_check "$ST/cs-row.rs" --binary-set "$N"; then ok "a table with chain $CHAIN_ID's row at set $N is accepted"; else bad "a table with the row: $(tail -2 "$ST/log")"; fi
  for c in "none:a table without chain $CHAIN_ID's row" "wrongset:the row under another constraint set ($((N - 1)))" "otherhash:a chain-$CHAIN_ID row with another genesis hash" \
           "twice:two rows for chain $CHAIN_ID" "otherchain:the hash listed under another chain id"; do
    if row_check "$ST/cs-${c%%:*}.rs"; then bad "${c#*:} — accepted"
    elif grep -qF "does not hold chain $CHAIN_ID's row" "$ST/log" && grep -qF "wanted, exactly:   $WANT_ROW" "$ST/log"; then ok "${c#*:} is refused, naming the row to add"
    else bad "${c#*:} — wrong refusal: $(tail -1 "$ST/log")"; fi
  done
  if row_check "$ST/cs-row.rs" --binary-set "$((N + 1))"; then bad "a binary of constraint set $((N + 1)) — accepted"
  elif grep -q "binary is constraint set $((N + 1))" "$ST/log"; then ok "a rand-node of another constraint set ($((N + 1))) than the tree's is refused, row or no row"
  else bad "--binary-set $((N + 1)): $(tail -1 "$ST/log")"; fi
  if row_check "$ST/cs-row.rs" --binary-set "$((N + 1))" --print-row; then bad "--print-row for a binary of another set — printed a row"
  elif ! grep -qF "$WANT_ROW" "$ST/log"; then ok "--print-row prints no row for a rand-node of another constraint set"
  else bad "--print-row --binary-set $((N + 1)) printed the row"; fi
  # the record: the row lands once, as a field the policy's reader finds
  printf 'reason: fixture\nrollback: fixture' > "$ST/record-row.txt"   # no trailing newline
  record_constraint_set_row "$ST/record-row.txt" "$WANT_ROW"; record_constraint_set_row "$ST/record-row.txt" "$WANT_ROW"
  if [ "$(_cut_record_value "$ST/record-row.txt" constraint-set-row)" = "$WANT_ROW" ] && [ "$(grep -c '^constraint-set-row:' "$ST/record-row.txt")" = 1 ] \
     && grep -q '^# OPEN — printed by the cut (issue #166)' "$ST/record-row.txt" && [ "$(_cut_record_value "$ST/record-row.txt" rollback)" = fixture ]; then
    ok "the cut record gets the row once, as constraint-set-row: under an OPEN comment"
  else bad "record_constraint_set_row: $(tail -2 "$ST/record-row.txt")"; fi
  # check-limits end to end (the mode itself, a fake rand-node whose init prints the fixture hash
  # and writes FAKE_MARKER as the constraint-set marker), against the fake RPC above
  # shellcheck disable=SC2016  # the fake's own source
  printf '#!/usr/bin/env bash\ncase "$1 $2" in\n  "init --datadir") mkdir -p "$3"; [ -z "${FAKE_MARKER:-}" ] || echo "$FAKE_MARKER" > "$3/constraint-set"; echo "initialized $3: genesis %s (chain id 22)";;\n  "multisig id") echo %s;;\nesac\n' "$AB" "$(printf 'ef%.0s' $(seq 32))" > "$ST/fake-node-cl"; chmod +x "$ST/fake-node-cl"
  cl() {  # <table> [env…]: `check-limits` on the assembled file
    local t=$1; shift
    env SELFTEST=0 NODE="$ST/fake-node-cl" CONSTRAINT_SET_RS="$t" "$@" bash "$0" check-limits "$RPC" "$ST/good.json" >"$ST/log" 2>&1
  }
  if cl "$ST/cs-row.rs" FAKE_MARKER="$N" && grep -q 'serves chain 22 as cut' "$ST/log" && grep -q "chain $CHAIN_ID, genesis $AB, constraint set $N — the row is there" "$ST/log"; then
    ok "check-limits passes when the node serves chain 22 as cut and the tree holds the row at the binary's set"
  else bad "check-limits with the row: $(tail -3 "$ST/log")"; fi
  if cl "$ST/cs-none.rs" FAKE_MARKER="$N"; then bad "check-limits passed on a tree without chain $CHAIN_ID's row"
  elif grep -q 'serves chain 22 as cut' "$ST/log" && grep -qF "wanted, exactly:   $WANT_ROW" "$ST/log" && grep -q 'check-limits: REFUSED' "$ST/log"; then
    ok "check-limits REFUSES a tree without the row although the node serves chain 22 as cut (a release from it is not signed off)"
  else bad "check-limits without the row — wrong refusal: $(tail -3 "$ST/log")"; fi
  if cl "$ST/cs-wrongset.rs" FAKE_MARKER="$N"; then bad "check-limits passed with the row under another set"
  else ok "check-limits refuses the row under another constraint set"; fi
  if cl "$ST/cs-row.rs" FAKE_MARKER="$((N + 1))"; then bad "check-limits passed for a rand-node of constraint set $((N + 1))"
  elif grep -q "binary is constraint set $((N + 1))" "$ST/log"; then ok "check-limits refuses a rand-node whose marker names another constraint set than the tree's"
  else bad "check-limits, marker $((N + 1)): $(tail -2 "$ST/log")"; fi
  if cl "$ST/cs-row.rs" && grep -q 'wrote no constraint-set marker' "$ST/log"; then ok "check-limits on a rand-node before the guard (no marker) passes on the row, saying the binary's set is unchecked"
  else bad "check-limits, no marker: $(tail -2 "$ST/log")"; fi
  python3 -c "import json,sys; p=sys.argv[1]; a=json.load(open(p)); a['rand_getLimits']['testnet'] = False; json.dump(a, open(p,'w'))" "$ST/answers.json"
  if cl "$ST/cs-row.rs" FAKE_MARKER="$N"; then bad "check-limits passed on a node not serving chain 22 as cut because the row was there"
  elif grep -q 'does NOT serve chain 22 as cut: testnet' "$ST/log" && grep -q 'the row is there' "$ST/log"; then ok "check-limits still refuses a node that does not serve chain 22 as cut, row or no row (both checks run)"
  else bad "check-limits, wrong limits with the row: $(tail -2 "$ST/log")"; fi
  kill "$FAKE_RPC_PID" 2>/dev/null || true; FAKE_RPC_PID=

  # the bash-level guards, each refusing before anything runs
  bash_refuses() {  # <description> <phrase> <env…> -- <args…>
    local what=$1 phrase=$2; shift 2
    local envs=(); while [ "$1" != -- ]; do envs+=("$1"); shift; done; shift
    if env -u MIN_INBOUND_2 -u MIN_INBOUND_3 -u MIN_INBOUND_4 -u MIN_INBOUND_5 -u PERPS_MAX_WINDOW_HEIGHTS -u MULTISIG_MAX_ACCOUNTS \
         -u ENGINE_PROGRAM_LOG_HEIGHT -u TREASURY_SALT -u FIXTURE_ROOT_OK -u MULTISIG_NOT_CARRIED_OK \
         SELFTEST=0 "${envs[@]}" bash "$0" "$@" >"$ST/log" 2>&1; then bad "$what — accepted"
    elif grep -qF -- "$phrase" "$ST/log"; then ok "$what — refused before anything runs"
    else bad "$what — wrong refusal (wanted \"$phrase\"): $(tail -1 "$ST/log")"; fi
  }
  for c in 2 3 4 5; do
    bash_refuses "EMITTER_$c off chain 21's, no EMITTERS_CHANGED" "is not chain 21's endpoint" "EMITTER_$c=$NEW_EMITTER" --
  done
  bash_refuses "chain 18's old Ethereum endpoint, even with EMITTERS_CHANGED=1" "never again" EMITTER_2=000000000000000000000000d6ebd21c3df90c9175ebdc8d6b377a9361604892 EMITTERS_CHANGED=1 --
  for c in 2 3 4; do bash_refuses "MIN_INBOUND_$c=0 (the consume-step lock)" "is below 1" "MIN_INBOUND_$c=0" --; done
  bash_refuses "MIN_INBOUND_5=0" "is no floor" MIN_INBOUND_5=0 --
  bash_refuses "MIN_INBOUND_2=none" "its old locks would replay" MIN_INBOUND_2=none --
  printf '2 1\n3 0\n' > "$ST/floors-zero"; printf '2 3\n' > "$ST/floors-ok"; printf '6 1\n' > "$ST/floors-chain"
  bash_refuses "a floor file with chain 3 at 0" "is below 1" MIN_INBOUND_FILE="$ST/floors-zero" --
  bash_refuses "a floor given in env and in the file" "given twice" MIN_INBOUND_FILE="$ST/floors-ok" MIN_INBOUND_2=1 --
  bash_refuses "a floor file naming chain 6" "must be 2, 3, 4 or 5" MIN_INBOUND_FILE="$ST/floors-chain" --
  bash_refuses "PERPS_MAX_WINDOW_HEIGHTS=63 (below max_window_blocks)" "outside max_window_blocks..=MAX_WINDOW_HEIGHTS" PERPS_MAX_WINDOW_HEIGHTS=63 --
  bash_refuses "PERPS_MAX_WINDOW_HEIGHTS=4097" "outside max_window_blocks..=MAX_WINDOW_HEIGHTS" PERPS_MAX_WINDOW_HEIGHTS=4097 --
  bash_refuses "PERPS_MAX_WINDOW_HEIGHTS=abc" "outside max_window_blocks..=MAX_WINDOW_HEIGHTS" PERPS_MAX_WINDOW_HEIGHTS=abc --
  bash_refuses "MULTISIG_MAX_ACCOUNTS=0" "is not a count ≥ 1" MULTISIG_MAX_ACCOUNTS=0 --
  bash_refuses "BONDED with archive2 (chain 21's eight)" "archive2 is dropped (owner, 2026-11-19)" BONDED="obs1 archive2 g1 g2 g3 g4 g5 g6" --
  bash_refuses "BONDED without g3 (only archive2 is dropped)" "is not chain 21's bonded validators without archive2" BONDED="obs1 g1 g2 g4 g5 g6" --
  bash_refuses "REFERENCE_BLOCK_WINDOW=255 (below the proof window)" "REFERENCE_BLOCK_WINDOW='255' is outside 256..=4096" REFERENCE_BLOCK_WINDOW=255 --
  bash_refuses "REFERENCE_BLOCK_WINDOW=4097" "REFERENCE_BLOCK_WINDOW='4097' is outside 256..=4096" REFERENCE_BLOCK_WINDOW=4097 --
  bash_refuses "REFERENCE_BLOCK_WINDOW empty (the beacon needs it)" "the beacon needs it" REFERENCE_BLOCK_WINDOW= --
  bash_refuses "REFERENCE_BLOCK_WINDOW=0 (off)" "is outside 256..=4096" REFERENCE_BLOCK_WINDOW=0 --
  bash_refuses "REFERENCE_BLOCK_WINDOW=abc" "is outside 256..=4096" REFERENCE_BLOCK_WINDOW=abc --
  bash_refuses "BEACON_COMMIT_DELAY_BLOCKS=0" "BEACON_COMMIT_DELAY_BLOCKS='0' is outside 1..=1048576" BEACON_COMMIT_DELAY_BLOCKS=0 --
  bash_refuses "BEACON_COMMIT_DELAY_BLOCKS=1048577" "is outside 1..=1048576" BEACON_COMMIT_DELAY_BLOCKS=1048577 --
  bash_refuses "BEACON_COMMIT_DELAY_BLOCKS empty" "is outside 1..=1048576" BEACON_COMMIT_DELAY_BLOCKS= --
  bash_refuses "an EXPECT_ENGINE_PROGRAM_LOG_HEIGHT off the pin" "is not the pinned engine's program height" EXPECT_ENGINE_PROGRAM_LOG_HEIGHT=15 --
  bash_refuses "an EXPECT_HC_AUTH_MULTISIG off chain 21's guest" "is not constraint set 11's multisig auth guest" EXPECT_HC_AUTH_MULTISIG="$(printf 'cd%.0s' $(seq 32))" --
  bash_refuses "an EXPECT_ENGINE_HC off the decided engine" "is not the decided engine" EXPECT_ENGINE_HC="$(printf 'cd%.0s' $(seq 32))" --
  # A genesis dir holding chain 21's committed file and not chain 22's (once chain 22 is cut,
  # deploy/ holds genesis-chain22.json and `refuse_reused_chain_id 22` would fire first).
  mkdir -p "$ST/gendir-21"; cp "$CHAIN21_GENESIS" "$ST/gendir-21/genesis-chain21.json"
  bash_refuses "a valid floor file parses (and the cut then stops at its missing record)" "no cut record" CUT_POLICY_GENESIS_DIR="$ST/gendir-21" MIN_INBOUND_FILE="$ST/floors-ok" CUT_RECORD="$ST/no-such-record" --
  bash_refuses "the cut without a cut record (OPS-7)" "no cut record" CUT_POLICY_GENESIS_DIR="$ST/gendir-21" CUT_RECORD="$ST/no-such-record" CHAIN21_SNAPSHOT="$ST/snap" NODE=/usr/bin/true WALLET=/usr/bin/true --
  mkdir -p "$ST/gendir"; cp "$CHAIN21_GENESIS" "$ST/gendir/genesis-chain21.json"
  python3 -c 'import json,sys; json.dump({"chain_id": 22}, open(sys.argv[1] + "/gendir/genesis-chain22.json", "w"))' "$ST"
  bash_refuses "a chain id a committed genesis already has (OPS-7)" "already used by genesis-chain22.json" CUT_POLICY_GENESIS_DIR="$ST/gendir" CUT_RECORD="$ST/cut-record.txt" CHAIN21_SNAPSHOT="$ST/snap" NODE=/usr/bin/true WALLET=/usr/bin/true --
  bash_refuses "snapshot on a dead tunnel" "is not answering" CHAIN21_RPC=http://127.0.0.1:9 -- snapshot "$ST/snap-new"
  mkdir -p "$ST/wd"; echo '{}' > "$ST/wd/shielded-1.key.json"
  bash_refuses "balances without the relayer's key file" "relayer.key.json is in none of" WALLETS_DIRS="$ST/wd" WALLET=/usr/bin/true ALLOC_ADDRESSES="$ST/none.txt" CHAIN21_RPC=http://127.0.0.1:9 -- balances "$ST/snap-bal"
  echo '{}' > "$ST/wd/relayer.key.json"
  bash_refuses "balances on a dead tunnel (relayer present)" "is not answering" WALLETS_DIRS="$ST/wd" WALLET=/usr/bin/true ALLOC_ADDRESSES="$ST/none.txt" CHAIN21_RPC=http://127.0.0.1:9 -- balances "$ST/snap-bal"
  # Fake wallets of a constraint set (header, "EVERY SHIELDED ADDRESS"): `address` prints a
  # set-dependent address for a key file (its path hashed; FAKE_NO_ADDR=1: none) and, for the probe
  # key, that set's pinned probe fingerprint (FAKE_PROBE_FP_<set> overrides); `contacts add` the
  # address's fake fingerprint (fake_fp; FAKE_FP overrides); `keygen` writes a key file; `perp
  # image-hc` as v0.8.2 does (FAKE_HC, FAKE_EPLH); `balance` 5 RAND and `asset-balance` 0.
  fake_fp() { printf '%s' "$1" | shasum | cut -c1-16 | tr 'a-f' 'A-F' | sed 's/\(....\)\(....\)\(....\)\(....\)/\1-\2-\3-\4/'; }
  mkfake_wallet() {  # <set> <probe fingerprint> <path>
    cat > "$3" <<FAKE
#!/usr/bin/env bash
# selftest fake rand, constraint set $1
key=; args=()
while [ \$# -gt 0 ]; do case "\$1" in --key) key=\$2; shift 2;; --rpc) shift 2;; *) args+=("\$1"); shift;; esac; done
fp() { printf '%s' "\$1" | shasum | cut -c1-16 | tr 'a-f' 'A-F' | sed 's/\(....\)\(....\)\(....\)\(....\)/\1-\2-\3-\4/'; }
case "\${args[0]:-} \${args[1]:-}" in
  "perp image-hc") echo "\${FAKE_HC:-$ENGINE_HC_DECIDED}"; [ -z "\${FAKE_EPLH-14}" ] || echo "engine_program_log_height \${FAKE_EPLH-14}" >&2;;
  "contacts add") echo "fingerprint \${FAKE_FP:-\$(fp "\${args[3]}")}"; echo saved;;
  "keygen "*) ( umask 077; echo "{\"fake\": \"\$key\"}" > "\$key" ); echo "wrote \$key";;
  "address "*) [ -z "\${FAKE_NO_ADDR:-}" ] || exit 1
    if [ "\$(basename "\$key")" = probe.key.json ]; then a=rand1PROBEset$1; f=\${FAKE_PROBE_FP_$1:-$2}
    else a=rand1S$1x\$(printf '%s' "\$key" | shasum | cut -c1-20 | tr 0 z); f=\$(fp "\$a"); fi   # base58: no 0
    echo "\$a"; echo "fingerprint \$f" >&2;;
  "asset-balance "*) echo "asset 1: 0";;
  "balance "*) echo "balance: 5 RAND";;
esac
exit 0
FAKE
    chmod +x "$3"
  }
  mkfake_wallet 9 "$PROBE_FP_SET9" "$ST/fake-rand9"; mkfake_wallet 11 "$PROBE_FP_SET11" "$ST/fake-rand"; mkfake_wallet 10 ZZZZ-ZZZZ-ZZZZ-ZZZZ "$ST/fake-rand10"
  export -f check_wallet_sets probe_fingerprint fingerprint_of derive_wallet_addresses py_addresses record_address_derivation refuse_in_tree_key
  # A PRUNED chain-21 node (owner, 2026-11-19: e and obs1 report prune_floor 187556, rand-archive-2
  # abandoned): `snapshot` and `balances` refuse it without PRUNED_SCAN_OK=1 and accept it with it,
  # the floor printed loudly. A fake chain 21 on loopback and a fake `rand` that holds 5 RAND.
  python3 -c 'import json,sys; json.dump({"rand_getGenesisHash": sys.argv[2], "rand_status": {"height": 190000, "prune_floor": 187556}}, open(sys.argv[1], "w"))' "$ST/pruned.json" "$CHAIN21_HASH"
  fake_rpc "$ST/pruned.json" "$ST/pruned-port"; PRPC=http://127.0.0.1:$(cat "$ST/pruned-port")
  mkdir -p "$ST/snap-pruned-1" "$ST/snap-pruned-2"; cp "$ST/snap/chain21-state.json" "$ST/snap-pruned-1/"; cp "$ST/snap/chain21-state.json" "$ST/snap-pruned-2/"
  bash_refuses "balances on a pruned node without PRUNED_SCAN_OK (no unpruned chain-21 node exists)" "no unpruned chain-21 node exists since rand-archive-2 was abandoned" \
    WALLETS_DIRS="$ST/wd" WALLET="$ST/fake-rand9" WALLET22="$ST/fake-rand" ALLOC_ADDRESSES="$ST/pruned-alloc-1.txt" CHAIN21_RPC="$PRPC" CHAIN21_GENESIS=deploy/genesis-chain21.json -- balances "$ST/snap-pruned-1"
  if env -u PRUNED_SCAN_OK SELFTEST=0 PRUNED_SCAN_OK=1 WALLETS_DIRS="$ST/wd" WALLET="$ST/fake-rand9" WALLET22="$ST/fake-rand" ALLOC_ADDRESSES="$ST/pruned-alloc-2.txt" CHAIN21_RPC="$PRPC" \
       CHAIN21_GENESIS=deploy/genesis-chain21.json bash "$0" balances "$ST/snap-pruned-2" >"$ST/log" 2>&1 \
     && grep -q 'PRUNED SCAN (PRUNED_SCAN_OK=1).*below height 187556' "$ST/log" && grep -q 'scan-floor: 187556' "$ST/log" \
     && python3 -c 'import json,sys; b=json.load(open(sys.argv[1])); assert b["prune_floor"] == 187556 and b["carried_rand_units"] == 2 * 5 * 10**9' "$ST/snap-pruned-2/balances.json"; then
    ok "balances on a pruned node with PRUNED_SCAN_OK=1 — accepted, the floor 187556 printed loudly and written to balances.json"
  else bad "balances, pruned, PRUNED_SCAN_OK=1: $(tail -2 "$ST/log")"; fi
  # Constraint set 11: `balances` scans with WALLET (set 9) and writes each wallet at the address
  # WALLET22 (set 11) derives, its key file and its chain-21 address on the line; refused without a
  # WALLET22, with a set-9 one, or with a set-11 WALLET.
  if python3 - "$ST/pruned-alloc-2.txt" "$ST/snap-pruned-2/balances.json" "$ST/wd" <<'PY'
import json, os, sys
rows = [l.split() for l in open(sys.argv[1]) if l.strip() and not l.startswith("#")]
b = json.load(open(sys.argv[2]))
assert len(rows) == 2 and [r[0] for r in rows] == ["relayer", "shielded-1"], rows
for r in rows:
    assert len(r) == 5 and r[1].startswith("rand1S11x") and r[2] == "5" and r[3] == "key=" + os.path.join(os.path.abspath(sys.argv[3]), r[0] + ".key.json") and r[4].startswith("c21=rand1S9x"), r
assert all(w["address"].startswith("rand1S9x") and w["address22"].startswith("rand1S11x") for w in b["wallets"])
assert b["wallet22_sha256"] and b["wallet_sha256"] and b["wallet22_sha256"] != b["wallet_sha256"]
PY
  then ok "balances writes each wallet at its SET-11 address (WALLET22), with key=<its key file> and c21=<the chain-21 address scanned>; balances.json keeps both"
  else bad "balances' set-11 alloc lines: $(head -3 "$ST/pruned-alloc-2.txt" | cut -c1-120)"; fi
  bash_refuses "balances without WALLET22 (the scan would write set-9 addresses)" "WALLET22 is unset — the cut build's rand (v0.8.7, constraint set 11" \
    WALLETS_DIRS="$ST/wd" WALLET="$ST/fake-rand9" WALLET22= ALLOC_ADDRESSES="$ST/pruned-alloc-3.txt" CHAIN21_RPC="$PRPC" CHAIN21_GENESIS=deploy/genesis-chain21.json PRUNED_SCAN_OK=1 -- balances "$ST/snap-pruned-1"
  bash_refuses "balances with a set-9 WALLET22" "is a constraint-set-9 rand, chain 21's" \
    WALLETS_DIRS="$ST/wd" WALLET="$ST/fake-rand9" WALLET22="$ST/fake-rand9" ALLOC_ADDRESSES="$ST/pruned-alloc-3.txt" CHAIN21_RPC="$PRPC" CHAIN21_GENESIS=deploy/genesis-chain21.json PRUNED_SCAN_OK=1 -- balances "$ST/snap-pruned-1"
  bash_refuses "balances with a set-11 WALLET (it must read chain 21)" "WALLET=$ST/fake-rand is a constraint-set-11 rand" \
    WALLETS_DIRS="$ST/wd" WALLET="$ST/fake-rand" WALLET22="$ST/fake-rand" ALLOC_ADDRESSES="$ST/pruned-alloc-3.txt" CHAIN21_RPC="$PRPC" CHAIN21_GENESIS=deploy/genesis-chain21.json PRUNED_SCAN_OK=1 -- balances "$ST/snap-pruned-1"
  bash_refuses "snapshot on a pruned node without PRUNED_SCAN_OK" "no unpruned chain-21 node exists since rand-archive-2 was abandoned" \
    CHAIN21_RPC="$PRPC" CHAIN21_GENESIS=deploy/genesis-chain21.json -- snapshot "$ST/snap-pruned-3"
  # with it, `snapshot` passes the floor (and then stops at the fake's missing validators: no more is served)
  env -u PRUNED_SCAN_OK SELFTEST=0 PRUNED_SCAN_OK=1 CHAIN21_RPC="$PRPC" CHAIN21_GENESIS=deploy/genesis-chain21.json ETH_RPC="$PRPC" bash "$0" snapshot "$ST/snap-pruned-4" >"$ST/log" 2>&1 || true
  if grep -q 'PRUNED SCAN (PRUNED_SCAN_OK=1).*below height 187556' "$ST/log" && ! grep -q 'no unpruned chain-21 node exists' "$ST/log"; then
    ok "snapshot on a pruned node with PRUNED_SCAN_OK=1 — accepted past the floor check, the floor 187556 printed loudly"
  else bad "snapshot, pruned, PRUNED_SCAN_OK=1: $(tail -2 "$ST/log")"; fi
  kill "$FAKE_RPC_PID" 2>/dev/null || true; FAKE_RPC_PID=
  # The fee recipient (constraint set 11): the owner's set-11 address and fingerprint, checked by
  # WALLET22 ($ST/fake-rand, the set-11 fake); chain 21's recipient refused by address and by name.
  echo "rand1SELFTEST11feerecipient" > "$ST/fee-ok.txt"; echo "not-an-address" > "$ST/fee-bad.txt"; printf 'rand1a\nrand1b\n' > "$ST/fee-two.txt"
  printf '%s\n' "$C21_FEE_RECIPIENT" > "$ST/fee-c21.txt"
  FEE_FP_OK=$(fake_fp rand1SELFTEST11feerecipient)
  fp_case() {  # <description> <want ok|refuse> <phrase> <env…>
    local what=$1 want=$2 phrase=$3; shift 3
    # shellcheck disable=SC2016  # expanded by the child bash
    if env FEE_RECIPIENT_FINGERPRINT="$FEE_FP_OK" "$@" bash -c 'WALLET22=$FAKE_WALLET; load_fee_recipient' >"$ST/log" 2>&1; then r=ok; else r=refuse; fi
    if [ "$r" = "$want" ] && grep -qF -- "$phrase" "$ST/log"; then ok "$what — $(grep -o 'cut-chain22: .*' "$ST/log" | tail -1 | cut -c1-110)"
    else bad "$what — got $r: $(tail -1 "$ST/log")"; fi
  }
  export -f load_fee_recipient
  fp_case "the owner's set-11 fee recipient with its fingerprint is loaded (WALLET22)" ok "fingerprint $FEE_FP_OK (= FEE_RECIPIENT_FINGERPRINT; WALLET22)" FAKE_WALLET="$ST/fake-rand" FEE_RECIPIENT_FILE="$ST/fee-ok.txt"
  fp_case "the fingerprint given in lower case is accepted" ok "(= FEE_RECIPIENT_FINGERPRINT; WALLET22)" FAKE_WALLET="$ST/fake-rand" FEE_RECIPIENT_FILE="$ST/fee-ok.txt" FEE_RECIPIENT_FINGERPRINT="$(tr '[:upper:]' '[:lower:]' <<<"$FEE_FP_OK")"
  fp_case "no FEE_RECIPIENT_FINGERPRINT (no chain-21 default)" refuse "FEE_RECIPIENT_FINGERPRINT is unset — the owner's SET-11 fingerprint, no default" FAKE_WALLET="$ST/fake-rand" FEE_RECIPIENT_FILE="$ST/fee-ok.txt" FEE_RECIPIENT_FINGERPRINT=
  fp_case "chain 21's fingerprint 89DS-4Q4X-HXSX-MBYW, by name" refuse "FEE_RECIPIENT_FINGERPRINT is 89DS-4Q4X-HXSX-MBYW, chain 21's fee recipient — the owner's wallet at its SET-9 address" FAKE_WALLET="$ST/fake-rand" FEE_RECIPIENT_FILE="$ST/fee-ok.txt" FEE_RECIPIENT_FINGERPRINT=89DS-4Q4X-HXSX-MBYW
  fp_case "…and it tells the owner to run rand address with the v0.8.7 wallet" refuse "runs \`rand address --key <their key file>\` with the v0.8.7 wallet" FAKE_WALLET="$ST/fake-rand" FEE_RECIPIENT_FILE="$ST/fee-ok.txt" FEE_RECIPIENT_FINGERPRINT=89ds-4q4x-hxsx-mbyw
  fp_case "chain 21's fee recipient ADDRESS (chain 20's file), with any fingerprint" refuse "holds chain 21's fee recipient (fingerprint 89DS-4Q4X-HXSX-MBYW)" FAKE_WALLET="$ST/fake-rand" FEE_RECIPIENT_FILE="$ST/fee-c21.txt"
  fp_case "an address whose fingerprint is chain 21's" refuse "chain 21's recipient — its set-9 address" FAKE_WALLET="$ST/fake-rand" FAKE_FP=89DS-4Q4X-HXSX-MBYW FEE_RECIPIENT_FILE="$ST/fee-ok.txt"
  fp_case "no WALLET22 to fingerprint it" refuse "WALLET22=<unset> is not executable" FAKE_WALLET= FEE_RECIPIENT_FILE="$ST/fee-ok.txt"
  fp_case "a fee recipient whose fingerprint differs is refused" refuse "not FEE_RECIPIENT_FINGERPRINT" FAKE_WALLET="$ST/fake-rand" FAKE_FP=AAAA-BBBB-CCCC-DDDD FEE_RECIPIENT_FILE="$ST/fee-ok.txt"
  fp_case "a missing fee recipient file is refused" refuse "no fee recipient file" FAKE_WALLET="$ST/fake-rand" FEE_RECIPIENT_FILE="$ST/none.txt"
  fp_case "a fee recipient file of two lines is refused" refuse "more than one line" FAKE_WALLET="$ST/fake-rand" FEE_RECIPIENT_FILE="$ST/fee-two.txt"
  fp_case "a wallet that prints no fingerprint is refused" refuse "printed no fingerprint" FAKE_WALLET=/usr/bin/true FEE_RECIPIENT_FILE="$ST/fee-ok.txt"
  fp_case "a file that is no address" refuse "does not hold a rand1… address" FAKE_WALLET="$ST/fake-rand" FEE_RECIPIENT_FILE="$ST/fee-bad.txt"

  # ── constraint set 11: the two wallets (check_wallet_sets), by the probe key's fingerprint ──
  ws_case() {  # <description> <want ok|refuse> <phrase> <env…>
    local what=$1 want=$2 phrase=$3 r; shift 3
    if env WALLET="$ST/fake-rand9" WALLET22="$ST/fake-rand" "$@" bash -c 'check_wallet_sets' >"$ST/log" 2>&1; then r=ok; else r=refuse; fi
    if [ "$r" = "$want" ] && grep -qF -- "$phrase" "$ST/log"; then ok "check_wallet_sets: $what — $(grep -o 'cut-chain22: .*' "$ST/log" | tail -1 | cut -c1-110)"
    else bad "check_wallet_sets: $what — got $r: $(tail -1 "$ST/log")"; fi
  }
  ws_case "WALLET set 9 and WALLET22 set 11 (the probe's pinned fingerprints)" ok "WALLET22 is constraint set 11 (probe $PROBE_FP_SET11"
  ws_case "no WALLET22 (no default)" refuse "WALLET22 is unset" WALLET22=
  ws_case "a WALLET22 that is not executable" refuse "is not executable — the cut build's rand" WALLET22="$ST/no-such-rand"
  ws_case "a WALLET22 that derives the same address as WALLET (both set 9)" refuse "is a constraint-set-9 rand, chain 21's: it derives the probe key's set-9 address ($PROBE_FP_SET9), the SAME address as WALLET" WALLET22="$ST/fake-rand9"
  ws_case "the two swapped (WALLET set 11, WALLET22 set 9)" refuse "WALLET=$ST/fake-rand is a constraint-set-11 rand" WALLET="$ST/fake-rand" WALLET22="$ST/fake-rand9"
  ws_case "a set-11 WALLET (both set 11)" refuse "WALLET=$ST/fake-rand is a constraint-set-11 rand (probe $PROBE_FP_SET11): WALLET reads chain 21" WALLET="$ST/fake-rand"
  ws_case "a WALLET22 of an unknown set" refuse "neither set 11 ($PROBE_FP_SET11) nor set 9" WALLET22="$ST/fake-rand10"
  ws_case "a WALLET of an unknown set" refuse "not set 9 ($PROBE_FP_SET9), chain 21's" WALLET="$ST/fake-rand10"
  ws_case "a WALLET22 that prints no probe fingerprint" refuse "WALLET22=/usr/bin/true printed no fingerprint for the probe key" WALLET22=/usr/bin/true
  ws_case "a set-11 probe fingerprint off the pin (another set 11 build)" refuse "neither set 11" FAKE_PROBE_FP_11=AAAA-AAAA-AAAA-AAAA
  # the probe key file the binaries read: 0600, the pinned public spend key, version 2
  # shellcheck disable=SC2016  # the spy's own source
  printf '%s\n' '#!/usr/bin/env bash' 'while [ "$1" != --key ]; do shift; done' \
    'python3 -c "import os,sys; print(oct(os.stat(sys.argv[1]).st_mode & 0o777)[2:])" "$2" > "$PROBE_SEEN"; cat "$2" >> "$PROBE_SEEN"; echo "fingerprint X" >&2' > "$ST/probe-spy"; chmod +x "$ST/probe-spy"
  if PROBE_SEEN="$ST/probe-seen" bash -c 'probe_fingerprint "$0" >/dev/null' "$ST/probe-spy" \
     && [ "$(head -1 "$ST/probe-seen")" = 600 ] && python3 -c 'import json,sys; d=json.loads("".join(open(sys.argv[1]).read().splitlines(True)[1:])); assert d == {"version": 2, "spend_key": "01" * 32}' "$ST/probe-seen"; then
    ok "the probe key is written 0600 as {version 2, spend_key 01×32} (the pinned public probe, never funded) and removed after"
  else bad "the probe key file: $(cat "$ST/probe-seen" 2>/dev/null | head -2)"; fi

  # ── derive_wallet_addresses: every key file behind a chain-22 address, through both binaries ──
  mkdir -p "$ST/dw-tmp" "$ST/dw-pay"
  for n in $GENESIS_NAMES $BONDED; do echo '{}' > "$ST/dw-pay/$n.key.json"; done
  if env TMP="$ST/dw-tmp" WALLET="$ST/fake-rand9" WALLET22="$ST/fake-rand" PAYOUT_KEYS_DIRS="$ST/dw-pay $ST/no-such-dir" bash -c 'derive_wallet_addresses' >"$ST/log" 2>&1 \
     && python3 - "$ST/dw-tmp" "$ST/dw-pay" "$GENESIS_NAMES $BONDED" "$ALLOC_ADDRESSES" "$ZUSD_CARRY" "$FAUCET_RECIPIENTS" <<'PY'
import os, sys
t, pay, names = sys.argv[1], sys.argv[2], sys.argv[3].split()
d = [l.rstrip("\n").split("\t") for l in open(f"{t}/derived-wallets.tsv")]
keys = {tok[4:] for f in sys.argv[4:] for l in open(f) for tok in l.split() if tok.startswith("key=")}
assert len(d) == len({k for k, _, _ in d}) and {k for k, _, _ in d} == keys | {f"{pay}/{n}.key.json" for n in names}
assert len(names) == 25 and all(a11.startswith("rand1S11x") and a9.startswith("rand1S9x") for _, a11, a9 in d)
assert len([l for l in open(f"{t}/payout-keys.tsv")]) == 25 and open(f"{t}/given-fingerprints.tsv").read() == ""
PY
  then ok "derive_wallet_addresses: each key= file and each validator's payout key derived by WALLET22 (set 11) and WALLET (set 9); a missing PAYOUT_KEYS_DIRS entry skipped — $(tail -1 "$ST/log" | cut -c1-90)"
  else bad "derive_wallet_addresses: $(tail -2 "$ST/log")"; fi
  if env TMP="$ST/dw-tmp" WALLET="$ST/fake-rand9" WALLET22="$ST/fake-rand" FAKE_NO_ADDR=1 PAYOUT_KEYS_DIRS="$ST/dw-pay" bash -c 'derive_wallet_addresses' >"$ST/log" 2>&1; then bad "derive_wallet_addresses on a key file no wallet reads — accepted"
  elif grep -q 'derives no address from' "$ST/log"; then ok "derive_wallet_addresses: a key file WALLET22 cannot read is refused"
  else bad "derive_wallet_addresses, unreadable key: $(tail -1 "$ST/log")"; fi
  printf 'w0 rand1x 1 key=%s/no-such.key.json c21=rand1y\n' "$ST" > "$ST/alloc-missing-key.txt"
  if env TMP="$ST/dw-tmp" WALLET="$ST/fake-rand9" WALLET22="$ST/fake-rand" ALLOC_ADDRESSES="$ST/alloc-missing-key.txt" PAYOUT_KEYS_DIRS="$ST/dw-pay" bash -c 'derive_wallet_addresses' >"$ST/log" 2>&1; then bad "derive_wallet_addresses on a missing key file — accepted"
  elif grep -q 'key-guard: .*no-such.key.json does not exist' "$ST/log"; then ok "derive_wallet_addresses: a key= file that does not exist is refused"
  else bad "derive_wallet_addresses, missing key: $(tail -1 "$ST/log")"; fi
  printf 'w0 rand1x 1 key=%s/deploy/cut-chain22-genesis.sh c21=rand1y\n' "$PWD" > "$ST/alloc-in-tree.txt"
  if env TMP="$ST/dw-tmp" WALLET="$ST/fake-rand9" WALLET22="$ST/fake-rand" ALLOC_ADDRESSES="$ST/alloc-in-tree.txt" PAYOUT_KEYS_DIRS="$ST/dw-pay" bash -c 'derive_wallet_addresses' >"$ST/log" 2>&1; then bad "derive_wallet_addresses on a key file inside the repository — accepted"
  elif grep -q 'a validator key inside the repository' "$ST/log"; then ok "derive_wallet_addresses: a key= file inside the repository is refused (key-guard)"
  else bad "derive_wallet_addresses, in-tree key: $(tail -1 "$ST/log")"; fi

  # ── the carry lines against the derivations (check_carry_files; py_addresses, and py_splice again) ──
  # <description> <phrase> <var=file content…> — each case runs py_addresses, then the full splice
  GIVEN_FP=ANIS-H000-0000-0011
  printf 'rand1SELFTEST11anish\t%s\nrand1SELFTEST11owner\t%s\n%s\t%s\n' "$GIVEN_FP" "OWNE-R000-0000-0011" \
    "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["staking"]["faucet_recipients"][0])' "$CHAIN21_GENESIS")" CHAI-N210-0000-0000 > "$ST/tmp/given-fingerprints.tsv"
  A_OK=$(cat "$ALLOC_ADDRESSES"); Z_OK=$(cat "$ZUSD_CARRY"); F_OK=$(cat "$FAUCET_RECIPIENTS")
  A1=$(grep -m1 '^w0 ' "$ALLOC_ADDRESSES")
  read -r _ A1_11 A1_AMT A1_KEY A1_C21 <<<"$A1"
  Z1=$(grep -m1 '^holder ' "$ZUSD_CARRY"); read -r _ _ Z1_AMT _ <<<"$Z1"
  F0=$(grep -m1 '^f00 ' "$FAUCET_RECIPIENTS"); F21_0=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["staking"]["faucet_recipients"][0])' "$CHAIN21_GENESIS")
  carry_case() {  # <description> <want ok|refuse> <phrase> <which: A|Z|F> <file content> [env…]
    local what=$1 want=$2 phrase=$3 which=$4 content=$5 r v; shift 5
    case "$which" in A) v=ALLOC_ADDRESSES;; Z) v=ZUSD_CARRY;; F) v=FAUCET_RECIPIENTS;; esac
    printf '%s\n' "$content" > "$ST/carry-case.txt"
    fresh
    if env "$v=$ST/carry-case.txt" "$@" bash -c 'py_addresses && py_validators >/dev/null && py_splice' >"$ST/log" 2>&1; then r=ok; else r=refuse; fi
    if [ "$r" = "$want" ] && grep -qF -- "$phrase" "$ST/log"; then ok "$what — $(grep -o 'cut-chain22: .*' "$ST/log" | if [ "$want" = ok ]; then head -1; else tail -1; fi | cut -c1-110)"
    else bad "$what — got $r (wanted $want, \"$phrase\"): $(grep -o 'cut-chain22: .*' "$ST/log" | tail -1 | cut -c1-160)"; fi
  }
  # shellcheck disable=SC2001  # sed edits lines of the multi-line carry fixtures
  {
  carry_case "the fixture carry files (every line key=, re-derived)" ok "set-11 addresses: ALLOC_ADDRESSES 7, ZUSD_CARRY 3, FAUCET_RECIPIENTS 16 line(s)" A "$A_OK"
  # ALLOC_ADDRESSES
  carry_case "a chain-21-format alloc line (no key=, no given=)" refuse "neither key=<key file> nor given=<fingerprint>" A "$(sed 's/ key=.*//' <<<"$A_OK")"
  carry_case "an alloc line at its key file's CHAIN-21 address" refuse "is the CHAIN-21 (set-9) address of its key file" A "$(sed "s| $A1_11 | ${A1_C21#c21=} |" <<<"$A_OK")"
  carry_case "an alloc line at an address no held key derives" refuse "is not the set-11 address WALLET22 derives from its key file" A "$(sed "s| $A1_11 | rand1SELFTEST11someoneelse |" <<<"$A_OK")"
  carry_case "an alloc line whose key file was never derived" refuse "was not derived" A "$(sed "s|$A1_KEY|key=$ST/keys/unknown.key.json|" <<<"$A_OK")"
  carry_case "an alloc line with given= (RAND allocs are held keys only)" refuse "every RAND alloc comes from a held key file" A "$(sed "s|^w0 .*|w0 rand1SELFTEST11anish $A1_AMT given=$GIVEN_FP|" <<<"$A_OK")" SET11_GIVEN=w0
  carry_case "an alloc line without c21=" refuse "no c21= — \`balances\` writes each line" A "$(sed "s| $A1_C21||" <<<"$A_OK")"
  carry_case "an alloc line whose c21= is not its key file's chain-21 address" refuse "is not the chain-21 address of its key file" A "$(sed "s|$A1_C21|c21=rand1SELFTEST99|" <<<"$A_OK")"
  carry_case "an alloc line with key= and given= both" refuse "neither key=<key file> nor given=<fingerprint> (or both)" A "$(sed "s|^\(w0 .*\)|\1 given=$GIVEN_FP|" <<<"$A_OK")"
  carry_case "an alloc line with an unknown field" refuse "only key=, given= and c21=, each once" A "$(sed "s|^\(w0 .*\)|\1 note=hello|" <<<"$A_OK")"
  carry_case "an alloc line with key= twice" refuse "only key=, given= and c21=, each once" A "$(sed "s|^\(w0 .*\)|\1 $A1_KEY|" <<<"$A_OK")"
  carry_case "an alloc label that is no label" refuse "is not \"<label> <set-11 rand1…> <amount>" A "$(sed 's|^w0 |w0/x |' <<<"$A_OK")"
  carry_case "two alloc lines of one wallet" refuse "a label or an address twice" A "$(printf '%s\n%s' "$A_OK" "$(sed 's/^w0 /w0b /' <<<"$A1")")"
  # ZUSD_CARRY
  carry_case "a chain-21-format zUSD line" refuse "neither key=<key file> nor given=<fingerprint>" Z "$(sed 's/ key=.*//' <<<"$Z_OK")"
  Z_GIVEN=$(sed "1s|^holder .*|anish rand1SELFTEST11anish $Z1_AMT given=$GIVEN_FP|" <<<"$Z_OK")
  carry_case "a given zUSD holder (Anish) not in SET11_GIVEN" refuse "name anish in SET11_GIVEN (and on the set11-given: line of the cut record)" Z "$Z_GIVEN"
  carry_case "a given zUSD holder in SET11_GIVEN, its fingerprint matching" ok "given (SET11_GIVEN, fingerprint-checked): anish" Z "$Z_GIVEN" SET11_GIVEN=anish
  carry_case "a given zUSD holder whose fingerprint differs (a typo)" refuse "a typo or another wallet" Z "$(sed "s|given=$GIVEN_FP|given=ANIS-H000-0000-0099|" <<<"$Z_GIVEN")" SET11_GIVEN=anish
  carry_case "a given zUSD address that is chain 21's (Anish's set-9 address)" refuse "is an address chain 21 knew" Z "$(sed "s|rand1SELFTEST11anish $Z1_AMT given=$GIVEN_FP|$F21_0 $Z1_AMT given=CHAI-N210-0000-0000|" <<<"$Z_GIVEN")" SET11_GIVEN=anish
  carry_case "a given zUSD address never fingerprinted" refuse "was not fingerprinted" Z "$(sed "s|rand1SELFTEST11anish|rand1SELFTEST11nobody|" <<<"$Z_GIVEN")" SET11_GIVEN=anish
  carry_case "SET11_GIVEN naming a label no given= line uses" refuse "which no given= line uses" Z "$Z_GIVEN" SET11_GIVEN="anish owner"
  carry_case "a zUSD key= line at its key file's chain-21 address" refuse "is the CHAIN-21 (set-9) address of its key file" Z "$(sed 's| rand1SELFTEST11holder | rand1SELFTESTz |' <<<"$Z_OK")"
  # FAUCET_RECIPIENTS
  carry_case "chain 21's genesis allowlist as FAUCET_RECIPIENTS (set-9 lines)" refuse "neither key=<key file> nor given=<fingerprint>" F "$(python3 -c 'import json,sys; [print(f"r{i} {a}") for i, a in enumerate(json.load(open(sys.argv[1]))["staking"]["faucet_recipients"])]' "$CHAIN21_GENESIS")"
  carry_case "a faucet line at its key file's chain-21 address" refuse "is the CHAIN-21 (set-9) address of its key file" F "$(sed "s|^f00 rand1SELFTEST11f00 |f00 $F21_0 |" <<<"$F_OK")"
  carry_case "a faucet recipient given (Anish) in place of its chain-21 entry (c21=): unchanged" ok "set-11 addresses:" F "$(sed "s|^f00 .*|anish rand1SELFTEST11anish given=$GIVEN_FP c21=$F21_0|" <<<"$F_OK")" SET11_GIVEN=anish
  carry_case "a faucet recipient given without c21=: a changed allowlist" refuse "set FAUCET_RECIPIENTS_CHANGED=1 if that is the decision" F "$(sed "s|^f00 .*|anish rand1SELFTEST11anish given=$GIVEN_FP|" <<<"$F_OK")" SET11_GIVEN=anish
  carry_case "…accepted with FAUCET_RECIPIENTS_CHANGED=1" ok "set-11 addresses:" F "$(sed "s|^f00 .*|anish rand1SELFTEST11anish given=$GIVEN_FP|" <<<"$F_OK")" SET11_GIVEN=anish FAUCET_RECIPIENTS_CHANGED=1
  carry_case "a faucet allowlist out of chain 21's order" refuse "FAUCET_RECIPIENTS_CHANGED=1 if that is" F "$(printf '%s\n%s' "$(grep -v '^f00 ' <<<"$F_OK")" "$F0")"
  carry_case "an empty faucet allowlist" refuse "FAUCET_RECIPIENTS lists no recipient" F "# nothing" FAUCET_RECIPIENTS_CHANGED=1
  carry_case "a faucet recipient twice" refuse "a label or an address twice" F "$(printf '%s\n%s' "$F_OK" "$(sed 's/^f00 /f00b /' <<<"$F0")")" FAUCET_RECIPIENTS_CHANGED=1
  }

  # ── the validators' payouts at set-11 addresses (py_validators, from PAYOUT_KEYS_DIRS) ──
  cp "$ST/tmp/payout-keys.tsv" "$ST/payout-keys.keep"; cp "$ST/tmp/derived-wallets.tsv" "$ST/derived.keep"
  payout_case() {  # <description> <phrase> <python mutating the two tsv files>
    python3 -c "import sys; pk, dw = sys.argv[1], sys.argv[2]; $3" "$ST/tmp/payout-keys.tsv" "$ST/tmp/derived-wallets.tsv"
    fresh
    if bash -c 'py_validators >/dev/null && py_splice' >"$ST/log" 2>&1; then bad "$1 — accepted"
    elif grep -qF -- "$2" "$ST/log"; then ok "$1 — $(grep -o 'cut-chain22: .*' "$ST/log" | tail -1 | cut -c1-110)"
    else bad "$1 — wrong refusal (wanted \"$2\"): $(grep -o 'cut-chain22: .*' "$ST/log" | tail -1 | cut -c1-160)"; fi
    cp "$ST/payout-keys.keep" "$ST/tmp/payout-keys.tsv"; cp "$ST/derived.keep" "$ST/tmp/derived-wallets.tsv"
  }
  if py_validators >"$ST/log" 2>&1 && python3 - "$ST/tmp/validator-args" "$ST/tmp/validators.json" "$CHAIN21_GENESIS" <<'PY'
import json, sys
a = open(sys.argv[1]).read().split("\n")
pay = [l.split(",")[2] for l in a if l.count(",") == 2]
v = json.load(open(sys.argv[2])); g21 = json.load(open(sys.argv[3]))
assert len(pay) == 25 and all(p.startswith("rand1SELFTEST11payout") for p in pay) and [x["payout"] for x in v] == pay
assert not set(pay) & {x["payout"] for x in g21["validators"]} and all(x["payout21"] in {y["payout"] for y in g21["validators"]} for x in v)
PY
  then ok "py_validators: every --validator payout is the SET-11 address of the payout key file whose set-9 address is the chain-21 payout"
  else bad "py_validators' set-11 payouts: $(tail -1 "$ST/log")"; fi
  payout_case "a validator with no payout key file under PAYOUT_KEYS_DIRS" "c: no payout key file c.key.json under PAYOUT_KEYS_DIRS" 'l = [x for x in open(pk) if not x.startswith("c\t")]; open(pk, "w").writelines(l)'
  payout_case "a payout key file that is not that validator's (another chain-21 payout)" "none of its payout key files" 'l = open(dw).read().splitlines(True); l = [x if "/payout/a.key.json" not in x else x.rsplit("\t", 1)[0] + "\trand1SELFTESTnotapayout\n" for x in l]; open(dw, "w").writelines(l)'
  payout_case "a payout whose set-11 derivation is its chain-21 address (a set-9 WALLET22)" "the set-11 payout is the chain-21 one" 'l = open(dw).read().splitlines(True); l = [x if "/payout/a.key.json" not in x else "\t".join([x.split("\t")[0], x.split("\t")[2].strip(), x.split("\t")[2]]) for x in l]; open(dw, "w").writelines(l)'
  refuse "a chain-21 (set-9) payout in the written validators" "$B" 'd["validators"][0]["payout"] = json.load(open(sys.argv[1].replace("base.json", "genesis-chain21.json")))["validators"][0]["payout"]' "its payout is not the set-11"
  # ── the backstop on the finished file: no chain-21 pk in a note ──
  refuse "an alloc note sealed to a chain-21 pk" "$B" 'd["alloc"][0]["opening"]["pk"] = json.load(open(sys.argv[1].replace("base.json", "genesis-chain21.json")))["alloc"][0]["opening"]["pk"]' "sealed to a chain-21 (set-9) pk"
  refuse "a validator payout that is a chain-21 address of another kind (a faucet recipient's)" "$B" 'd["validators"][0]["payout"] = json.load(open(sys.argv[1].replace("base.json", "genesis-chain21.json")))["staking"]["faucet_recipients"][0]' "its payout is not the set-11"

  # ── the cut record's address-derivation line ──
  printf 'reason: fixture\nrollback: fixture' > "$ST/record-ad.txt"
  # shellcheck disable=SC2016  # expanded by the inner bash
  if env TMP="$ST/tmp" WALLET_SHA256="$(printf '9%.0s' $(seq 64))" WALLET22_SHA256="$(printf 'b%.0s' $(seq 64))" SET11_GIVEN="anish owner" \
       bash -c 'record_address_derivation "$1" && record_address_derivation "$1"' _ "$ST/record-ad.txt" \
     && [ "$(grep -c '^address-derivation: ' "$ST/record-ad.txt")" = 1 ] \
     && grep -qx "address-derivation: set 11 via WALLET22 sha256 $(printf 'b%.0s' $(seq 64)) (probe $PROBE_FP_SET11), chain 21 via WALLET sha256 $(printf '9%.0s' $(seq 64)) (probe $PROBE_FP_SET9); $(wc -l < "$ST/tmp/derived-wallets.tsv" | tr -d ' ') key file(s) re-derived; given: anish owner" "$ST/record-ad.txt" \
     && [ "$(_cut_record_value "$ST/record-ad.txt" rollback)" = fixture ]; then
    ok "the cut record gets one address-derivation: line (set 11 via WALLET22 sha256 …, the probe, the key files, the given labels)"
  else bad "record_address_derivation: $(tail -2 "$ST/record-ad.txt")"; fi
  # CON-601: perps_keys_step against a fake rand-node whose `keygen-perp-vk` answers from the
  # committed files (--print-pinned: PERPS_KEY_PINS, or FAKE_PINS; --check: the file's sha256;
  # --genesis-json: PERPS_STATE_PROOF_KEYS_JSON), and a copy of the files with one byte changed.
  # shellcheck disable=SC2016  # the fake's own source
  printf '#!/usr/bin/env bash\n[ "$1" = keygen-perp-vk ] || exit 1\n[ -z "${FAKE_NO_PVK:-}" ] || exit 2\ncase "$2" in\n  --help) echo usage;;\n  --print-pinned) printf "%%s\\n" "${FAKE_PINS:-$PERPS_KEY_PINS}";;\n  --check) shasum -a 256 "$3" 2>/dev/null | cut -c1-64;;\n  --genesis-json) printf "%%s\\n" "$FAKE_SPK_JSON";;\n  *) exit 1;;\nesac\n' > "$ST/fake-pvk-node"; chmod +x "$ST/fake-pvk-node"
  mkdir -p "$ST/pvk-bad"; cp "$PERPS_KEY_DIR"/perp-vk-production-*.bin "$ST/pvk-bad/"
  f=$(ls "$ST/pvk-bad"/perp-vk-production-t18-pg14-in16-pub8-p2h20.bin); printf '\001' | dd of="$f" bs=1 seek=100 conv=notrunc 2>/dev/null
  export -f perps_keys_step
  pk_case() {  # <description> <want ok|refuse> <phrase> <env…>
    local what=$1 want=$2 phrase=$3; shift 3
    # shellcheck disable=SC2016  # expanded by the child bash
    if env NODE="$ST/fake-pvk-node" FAKE_SPK_JSON="$PERPS_STATE_PROOF_KEYS_JSON" PERPS_STATE_PROOF_KEYS_JSON= RAND_PERPS_KEY_DIR= "$@" bash -c 'perps_keys_step && [ -n "$PERPS_STATE_PROOF_KEYS_JSON" ] && [ -d "$RAND_PERPS_KEY_DIR" ] && echo "json $PERPS_STATE_PROOF_KEYS_JSON"' >"$ST/log" 2>&1; then r=ok; else r=refuse; fi
    if [ "$r" = "$want" ] && grep -qF -- "$phrase" "$ST/log"; then ok "perps_keys_step: $what — $(grep -o 'cut-chain22: .*' "$ST/log" | tail -1 | cut -c1-110)"
    else bad "perps_keys_step: $what — got $r: $(tail -1 "$ST/log")"; fi
  }
  pk_case "the committed files, each this rand-node's pin" ok "4 files in"
  pk_case "a file with one byte changed" refuse "not this rand-node's pin" PERPS_KEY_DIR="$ST/pvk-bad"
  pk_case "a rand-node whose pins are pending (no key files yet)" refuse "no key file yet" FAKE_PINS="$(sed 's/ .*/ '"$(printf '0%.0s' $(seq 64))"'/' <<<"$PERPS_KEY_PINS")"
  pk_case "a rand-node pinning three files" refuse "pins 3 state-proof key files, not the four" FAKE_PINS="$(head -3 <<<"$PERPS_KEY_PINS")"
  pk_case "a missing PERPS_KEY_DIR" refuse "is not a directory" PERPS_KEY_DIR="$ST/no-keys"
  mkdir -p "$ST/pvk-three"; cp "$PERPS_KEY_DIR"/perp-vk-production-t18-pg14-in16-pub{7,8,9}-p2h20.bin "$ST/pvk-three/"
  pk_case "a PERPS_KEY_DIR without one of the files" refuse "no key file" PERPS_KEY_DIR="$ST/pvk-three"
  pk_case "a rand-node without keygen-perp-vk (before CON-601)" refuse "has no keygen-perp-vk" FAKE_NO_PVK=1
  # The perps genesis root step against a fake perp-prover (writes 26 words; FAKE_PROVER_FAIL fails
  # it) and a fake rand whose `perp genesis-root` prints FAKE_ROOT: only the recorded set-11 root passes.
  # shellcheck disable=SC2016  # the fakes' own source
  printf '#!/usr/bin/env bash\n[ -z "${FAKE_PROVER_FAIL:-}" ] || exit 3\n[ "$1" = genesis-state ] && [ -s "$3" ] || exit 1\necho "[2,0,0,0,0,0,0,1,0,100000,0,100000000,0,20,250,5,2,0,0,0,0,0,0,0,0,0]" > "$5"\n' > "$ST/fake-root-prover"
  printf '#!/usr/bin/env bash\n[ "$1 $2" = "perp genesis-root" ] && [ -s "$4" ] || exit 1\necho "$FAKE_ROOT"\n' > "$ST/fake-root-rand"
  chmod +x "$ST/fake-root-prover" "$ST/fake-root-rand"
  export -f perp_genesis_root_step py_perps
  gr_case() {  # <description> <want ok|refuse> <phrase> <env…>
    local what=$1 want=$2 phrase=$3 r; shift 3
    mkdir -p "$ST/gr-tmp"
    # shellcheck disable=SC2016  # expanded by the child bash
    if env TMP="$ST/gr-tmp" PERP_PROVER="$ST/fake-root-prover" WALLET22="$ST/fake-root-rand" PERP_GENESIS_ROOT= "$@" \
         bash -c 'perp_genesis_root_step && echo "root $PERP_GENESIS_ROOT"' >"$ST/log" 2>&1; then r=ok; else r=refuse; fi
    if [ "$r" = "$want" ] && grep -qF -- "$phrase" "$ST/log"; then ok "perp_genesis_root_step: $what — $(tail -1 "$ST/log" | cut -c1-110)"
    else bad "perp_genesis_root_step: $what — got $r: $(tail -1 "$ST/log")"; fi
  }
  gr_case "the recorded set-11 root" ok "root $PERP_GENESIS_ROOT_DECIDED" FAKE_ROOT="$PERP_GENESIS_ROOT_DECIDED"
  gr_case "chain 21's set-9 root (a rand of set 9)" refuse "a rand of constraint set 9" FAKE_ROOT="$PERP_GENESIS_ROOT_CHAIN21"
  gr_case "another root" refuse "not the recorded set-11 root" FAKE_ROOT="$(printf 'cd%.0s' $(seq 32))"
  gr_case "no root printed" refuse "not a root" FAKE_ROOT=
  gr_case "a failing perp-prover" refuse "genesis-state\` failed" FAKE_PROVER_FAIL=1 FAKE_ROOT="$PERP_GENESIS_ROOT_DECIDED"
  # A fake rand-node: `genesis --help` lists every flag the cut needs but FAKE_DROP (one flag left
  # out) and --program-state-refuse-panics only unless FAKE_V10_FLAG is set empty; `--version` says
  # FAKE_VERSION (default 0.8.5); nothing else answers (init prints no hash). A fake perp-prover and engine image.
  # shellcheck disable=SC2016  # the fake's own source
  printf '#!/usr/bin/env bash\ncase "$1" in\n  --version) echo "rand-node ${FAKE_VERSION:-0.8.5}";;\n  genesis) echo "--hardening-v6 --bundle-guest --auth-guest --gas-price --gas-dynamic --envelope-bytes --max-gas-price --max-byte-price --gas-byte-load --testnet --binding-domain --proof-window-blocks --program-state-cell-fee --fees --multisig --auth-multisig-guest --tokens-incremental-root ${FAKE_V10_FLAG---program-state-refuse-panics} ${FAKE_CTX_FLAGS---program-state-reference-block-window --beacon-commitment} ${FAKE_EXTRA:-}" | tr " " "\\n" | grep -vxF -- "${FAKE_DROP:-@none@}" | tr "\\n" " ";;\nesac\n' > "$ST/fake-node"; chmod +x "$ST/fake-node"
  printf '#!/usr/bin/env bash\nexit 1\n' > "$ST/fake-prover"; chmod +x "$ST/fake-prover"; echo image > "$ST/fake-image"
  for x in "treasury:the genesis fees section is a genesis-gated validity rule (PST-1, PERP-6, PERP-101); the treasury 5 of 6" \
           "pst1:audit v11 — PERP-6 bound_payouts, PERP-101 sparse windows" \
           "perp6:audit v11 — PST-1 refuse_panics, PERP-101 sparse windows" \
           "perp101:audit v11 — PST-1 refuse_panics, PERP-6 bound_payouts" \
           "con601:audit v11 — PST-1 refuse_panics, PERP-6 bound_payouts, PERP-101 sparse windows, CON-60"; do
    c="fixture register, bridge state and balances; the treasury carried"; [ "${x%%:*}" != treasury ] || c="fixture register, bridge state and balances"
    sed "s/^reason:.*/reason: ${x#*:}/; s/^carries:.*/carries: $c/" "$ST/cut-record.txt" > "$ST/cut-record-no-${x%%:*}.txt"
  done
  sed "s/^carries:.*/carries: fixture register, bridge state, balances; the treasury carried/" "$ST/cut-record.txt" > "$ST/cut-record-no-perps-carry.txt"
  sed 's/^drops:.*/drops: nothing/' "$ST/cut-record.txt" > "$ST/cut-record-drops-nothing.txt"
  sed 's/; #168 block context (reference_block_window) and #189/; #189/' "$ST/cut-record.txt" > "$ST/cut-record-no-ctx.txt"
  sed 's/ and #189 the randomness beacon//' "$ST/cut-record.txt" > "$ST/cut-record-no-beacon.txt"
  real_cut=(CUT_POLICY_GENESIS_DIR="$ST/gendir-21" CUT_RECORD="$ST/cut-record.txt" CHAIN21_SNAPSHOT="$ST/snap" CHAIN21_GENESIS=deploy/genesis-chain21.json
            OUT="$ST/not-yet.json" NODE="$ST/fake-node" WALLET="$ST/fake-rand9" WALLET22="$ST/fake-rand"
            FEE_RECIPIENT_FILE="$ST/fee-ok.txt" FEE_RECIPIENT_FINGERPRINT="$FEE_FP_OK"
            TREASURY="$ST/treasury.txt" PERP_PROVER="$ST/fake-prover" PERP_IMAGE="$ST/fake-image"
            PERPS_MAX_WINDOW_HEIGHTS=256 MULTISIG_MAX_ACCOUNTS=1)
  for f in --fees --multisig --auth-multisig-guest --tokens-incremental-root --gas-byte-load; do
    bash_refuses "the real cut on a rand-node without $f" "genesis has no $f —" "${real_cut[@]}" FAKE_DROP="$f" --
  done
  bash_refuses "the real cut on a rand-node with only --fees-like flags (--feesless)" "genesis has no --fees —" "${real_cut[@]}" FAKE_DROP=--fees FAKE_EXTRA=--feesless --
  bash_refuses "DRY_RUN on a rand-node without --multisig (no skip: chain 21 runs it)" "genesis has no --multisig —" "${real_cut[@]}" FAKE_DROP=--multisig DRY_RUN=1 --
  bash_refuses "the real cut on a rand-node without --program-state-refuse-panics (before v0.8.2)" "a build before v0.8.2" "${real_cut[@]}" FAKE_V10_FLAG= --
  bash_refuses "the real cut with a rand whose image-hc prints no engine_program_log_height" "a build before v0.8.2" "${real_cut[@]}" FAKE_EPLH= --
  bash_refuses "an engine image whose program height is not 14" "not EXPECT_ENGINE_PROGRAM_LOG_HEIGHT 14" "${real_cut[@]}" FAKE_EPLH=15 --
  bash_refuses "the real cut on a rand-node without --program-state-reference-block-window (#184)" "genesis has no --program-state-reference-block-window — a build before the EVM block context" "${real_cut[@]}" FAKE_DROP=--program-state-reference-block-window --
  bash_refuses "the real cut on a rand-node without --beacon-commitment (#189)" "genesis has no --beacon-commitment — a build before" "${real_cut[@]}" FAKE_DROP=--beacon-commitment --
  bash_refuses "BLOCK_CONTEXT_SKIPPED=1 from the environment on the real cut" "BLOCK_CONTEXT_SKIPPED=1 is set in the environment — refusing" "${real_cut[@]}" BLOCK_CONTEXT_SKIPPED=1 --
  bash_refuses "the real cut without a BEACON_TSV" "missing $ST/no-beacon.tsv" "${real_cut[@]}" BEACON_TSV="$ST/no-beacon.tsv" --
  bash_refuses "a cut record that does not name the block context" "names no the EVM block context (#168" "${real_cut[@]}" CUT_RECORD="$ST/cut-record-no-ctx.txt" --
  bash_refuses "a cut record that does not name the beacon" "names no the randomness beacon (#189" "${real_cut[@]}" CUT_RECORD="$ST/cut-record-no-beacon.txt" --
  bash_refuses "the real cut without PERPS_MAX_WINDOW_HEIGHTS (OPEN 1)" "PERPS_MAX_WINDOW_HEIGHTS is unset — the owner's decision (OPEN 1" "${real_cut[@]}" PERPS_MAX_WINDOW_HEIGHTS= --
  bash_refuses "the real cut without MULTISIG_MAX_ACCOUNTS (OPEN 2)" "MULTISIG_MAX_ACCOUNTS is unset — the owner's decision (OPEN 2" "${real_cut[@]}" MULTISIG_MAX_ACCOUNTS= --
  bash_refuses "PERPS_SKIPPED=1 from the environment on the real cut" "PERPS_SKIPPED=1 is set in the environment — refusing" "${real_cut[@]}" PERPS_SKIPPED=1 --
  bash_refuses "AUDIT_V10_SKIPPED=1 from the environment on the real cut" "AUDIT_V10_SKIPPED=1 is set in the environment — refusing" "${real_cut[@]}" AUDIT_V10_SKIPPED=1 --
  bash_refuses "the real cut with no EXPECT_NODE_VERSION" "EXPECT_NODE_VERSION is unset" "${real_cut[@]}" --
  bash_refuses "the real cut on a version other than EXPECT_NODE_VERSION" "not rand-node 0.8.3" "${real_cut[@]}" EXPECT_NODE_VERSION=0.8.3 --
  bash_refuses "the real cut on a rand-node before v0.8.5 (no max_pending_digests)" "below v0.8.5" "${real_cut[@]}" EXPECT_NODE_VERSION=0.8.4 FAKE_VERSION=0.8.4 --
  bash_refuses "the real cut on v0.8.4 with NODE_VERSION_OK=1 (the floor is not lifted)" "below v0.8.5" "${real_cut[@]}" NODE_VERSION_OK=1 FAKE_VERSION=0.8.4 --
  bash_refuses "an EXPECT_NODE_VERSION below v0.8.5" "EXPECT_NODE_VERSION=0.8.2 is below v0.8.5" "${real_cut[@]}" EXPECT_NODE_VERSION=0.8.2 NODE_VERSION_OK=1 --
  bash_refuses "DRY_RUN on a rand-node before v0.8.5 with the audit-v10 fields" "below v0.8.5" "${real_cut[@]}" DRY_RUN=1 FAKE_VERSION=0.8.4 --
  bash_refuses "a rand-node whose --version names no release" "below v0.8.5" "${real_cut[@]}" NODE_VERSION_OK=1 FAKE_VERSION=dev --
  bash_refuses "a rand-node that does not re-derive chain 21's hash" "not chain 21's ca76c276" "${real_cut[@]}" NODE_VERSION_OK=1 --
  bash_refuses "the real cut without PERP_PROVER" "PERP_PROVER is unset or not executable" "${real_cut[@]}" PERP_PROVER= --
  bash_refuses "the real cut without WALLET22 (constraint set 11)" "WALLET22 is unset — the cut build's rand (v0.8.7, constraint set 11" "${real_cut[@]}" WALLET22= --
  bash_refuses "the real cut with chain 21's rand as WALLET22" "is a constraint-set-9 rand, chain 21's" "${real_cut[@]}" WALLET22="$ST/fake-rand9" --
  bash_refuses "the real cut with the set-11 rand as WALLET (the old single-wallet call)" "is a constraint-set-11 rand" "${real_cut[@]}" WALLET="$ST/fake-rand" --
  bash_refuses "the real cut without a FAUCET_RECIPIENTS file (chain 21's allowlist is no longer the default)" "missing $ST/no-faucet.txt" "${real_cut[@]}" FAUCET_RECIPIENTS="$ST/no-faucet.txt" --
  bash_refuses "the real cut with chain 21's fee recipient file" "holds chain 21's fee recipient" "${real_cut[@]}" NODE_VERSION_OK=1 FEE_RECIPIENT_FILE="$ST/fee-c21.txt" --
  bash_refuses "the real cut without FEE_RECIPIENT_FINGERPRINT" "FEE_RECIPIENT_FINGERPRINT is unset" "${real_cut[@]}" NODE_VERSION_OK=1 FEE_RECIPIENT_FINGERPRINT= --
  bash_refuses "SET11_GIVEN without the record's set11-given: line" "names no the given set-11 address anish" "${real_cut[@]}" SET11_GIVEN=anish --
  printf 'set11-given: anish (sent 2026-11-20 with fingerprint ANIS-H000-0000-0011)\n' | cat "$ST/cut-record.txt" - > "$ST/cut-record-given.txt"
  bash_refuses "SET11_GIVEN named on set11-given: (passes, stops at EXPECT_NODE_VERSION)" "EXPECT_NODE_VERSION is unset" "${real_cut[@]}" SET11_GIVEN=anish CUT_RECORD="$ST/cut-record-given.txt" --
  bash_refuses "SET11_GIVEN holding a non-label" "SET11_GIVEN names 'a/b', not a carry label" "${real_cut[@]}" SET11_GIVEN=a/b --
  bash_refuses "an engine image whose hc is not the pinned engine" "not EXPECT_ENGINE_HC" "${real_cut[@]}" NODE_VERSION_OK=1 FAKE_HC="$(printf 'cd%.0s' $(seq 32))" --
  bash_refuses "no engine image" "missing $ST/no-image" "${real_cut[@]}" PERP_IMAGE="$ST/no-image" --
  bash_refuses "no treasury file" "missing $ST/no-treasury.txt" "${real_cut[@]}" TREASURY="$ST/no-treasury.txt" --
  bash_refuses "a cut record that does not name the treasury" "names no treasury" "${real_cut[@]}" CUT_RECORD="$ST/cut-record-no-treasury.txt" --
  bash_refuses "a cut record that does not name PST-1" "names no PST-1" "${real_cut[@]}" CUT_RECORD="$ST/cut-record-no-pst1.txt" --
  bash_refuses "a cut record that does not name PERP-6" "names no PERP-6" "${real_cut[@]}" CUT_RECORD="$ST/cut-record-no-perp6.txt" --
  bash_refuses "a cut record that does not name PERP-101" "names no PERP-101" "${real_cut[@]}" CUT_RECORD="$ST/cut-record-no-perp101.txt" --
  bash_refuses "a cut record that does not name the pinned tier-18 state-proof key (CON-601)" "names no CON-601" "${real_cut[@]}" CUT_RECORD="$ST/cut-record-no-con601.txt" --
  bash_refuses "MULTISIG_NOT_CARRIED_OK=1, the record's drops: silent" "names no dropped multisig register" "${real_cut[@]}" MULTISIG_NOT_CARRIED_OK=1 CUT_RECORD="$ST/cut-record-drops-nothing.txt" --
  bash_refuses "PERPS_STATE_NOT_CARRIED_OK=1, the record's drops: silent" "names no dropped perps exchange state" "${real_cut[@]}" PERPS_STATE_NOT_CARRIED_OK=1 --
  bash_refuses "PROGRAM_VAULTS_DROPPED_OK=1, the record's drops: silent" "names no dropped program vaults" "${real_cut[@]}" PROGRAM_VAULTS_DROPPED_OK=1 --
  bash_refuses "a cut record whose drops: does not name archive2's stake" "names no the dropped validator archive2" "${real_cut[@]}" CUT_RECORD="$ST/cut-record-drops-nothing.txt" --
  # the cut on a pruned scan: PRUNED_SCAN_OK and the record's scan-floor: (the floor as a number)
  mkdir -p "$ST/snap-pr"; cp "$ST/snap/chain21-state.json" "$ST/snap-pr/"
  python3 -c 'import json,sys; p=sys.argv[1]; d=json.load(open(p)); d["prune_floor"] = 187556; json.dump(d, open(p,"w"))' "$ST/snap-pr/chain21-state.json"
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d["prune_floor"] = 187556; json.dump(d, open(sys.argv[2],"w"))' "$ST/snap/balances.json" "$ST/snap-pr/balances.json"
  printf 'scan-floor: 187556\n' | cat "$ST/cut-record.txt" - > "$ST/cut-record-floor.txt"
  printf 'scan-floor: 18755\n' | cat "$ST/cut-record.txt" - > "$ST/cut-record-floor-wrong.txt"
  bash_refuses "the cut on a pruned scan without PRUNED_SCAN_OK" "read from a node pruned below height 187556 — set PRUNED_SCAN_OK=1" "${real_cut[@]}" CHAIN21_SNAPSHOT="$ST/snap-pr" CUT_RECORD="$ST/cut-record-floor.txt" --
  bash_refuses "the cut on a pruned scan, a record without scan-floor:" "names no the carry scan's floor 187556" "${real_cut[@]}" CHAIN21_SNAPSHOT="$ST/snap-pr" PRUNED_SCAN_OK=1 --
  bash_refuses "the cut on a pruned scan, a record naming another floor" "names no the carry scan's floor 187556" "${real_cut[@]}" CHAIN21_SNAPSHOT="$ST/snap-pr" PRUNED_SCAN_OK=1 CUT_RECORD="$ST/cut-record-floor-wrong.txt" --
  bash_refuses "the cut on a pruned scan with PRUNED_SCAN_OK and the floor on record (passes, stops at EXPECT_NODE_VERSION)" "EXPECT_NODE_VERSION is unset" "${real_cut[@]}" CHAIN21_SNAPSHOT="$ST/snap-pr" PRUNED_SCAN_OK=1 CUT_RECORD="$ST/cut-record-floor.txt" --
  bash_refuses "a cut record whose carries: does not say perps is carried (empty)" "names no perps on its carries: line" "${real_cut[@]}" CUT_RECORD="$ST/cut-record-no-perps-carry.txt" --
  sed 's/^carries:.*/carries: fixture register, bridge state and balances; perps carried (empty)/; s/^reason:.*/&; the treasury 5 of 6/' "$ST/cut-record.txt" > "$ST/cut-record-treasury-in-reason.txt"
  bash_refuses "a cut record naming the treasury on reason: only (it is a carry)" "names no treasury on its carries: line" "${real_cut[@]}" CUT_RECORD="$ST/cut-record-treasury-in-reason.txt" --
  # DRY_RUN on a build before v0.8.2 and without PERP_PROVER: two loud banners, then on (it stops
  # later, at the fake's init)
  dry=(env -u MIN_INBOUND_2 -u MIN_INBOUND_3 -u MIN_INBOUND_4 -u MIN_INBOUND_5 -u PERPS_MAX_WINDOW_HEIGHTS -u MULTISIG_MAX_ACCOUNTS
       -u ENGINE_PROGRAM_LOG_HEIGHT -u TREASURY_SALT -u FIXTURE_ROOT_OK -u MULTISIG_NOT_CARRIED_OK SELFTEST=0 DRY_RUN=1
       CHAIN21_GENESIS=deploy/genesis-chain21.json TREASURY="$ST/no-treasury.txt" NODE="$ST/fake-node" WALLET="$ST/fake-rand9" WALLET22="$ST/fake-rand"
       FEE_RECIPIENT_FILE="$ST/no-fee.txt")
  if "${dry[@]}" PERP_PROVER= FAKE_V10_FLAG= bash "$0" >"$ST/log" 2>&1; then bad "DRY_RUN on a fake rand-node finished"
  elif grep -q 'AUDIT_V10 SKIPPED ⚠⚠⚠' "$ST/log" && grep -q 'PERPS SKIPPED ⚠⚠⚠' "$ST/log" && grep -q "cutting with rand-node 0.8.5" "$ST/log" \
       && grep -q "six FIXTURE treasury signers (not chain 21's), 5 of 6" "$ST/log" && ! grep -q 'PLACEHOLDER 64' "$ST/log"; then
    ok "DRY_RUN on a build without --program-state-refuse-panics and without PERP_PROVER says AUDIT_V10 and PERPS SKIPPED loudly and goes on past the gates"
  else bad "DRY_RUN without the audit-v10 flag / PERP_PROVER: $(tail -2 "$ST/log")"; fi
  # DRY_RUN with *_SKIPPED=1 in the env on a v0.8.2 build with PERP_PROVER: ignored; the operator
  # inputs unset → each a loud PLACEHOLDER
  if "${dry[@]}" PERPS_SKIPPED=1 AUDIT_V10_SKIPPED=1 PERP_PROVER="$ST/fake-prover" PERP_IMAGE="$ST/fake-image" bash "$0" >"$ST/log" 2>&1; then bad "DRY_RUN on a fake rand-node finished"
  elif grep -q 'PERPS_SKIPPED=1 in the environment is IGNORED' "$ST/log" && grep -q 'AUDIT_V10_SKIPPED=1 in the environment is IGNORED' "$ST/log" \
       && ! grep -q 'SKIPPED ⚠⚠⚠' "$ST/log" && grep -q 'PERPS_MAX_WINDOW_HEIGHTS unset — DRY RUN PLACEHOLDER 64' "$ST/log" \
       && grep -q 'MULTISIG_MAX_ACCOUNTS unset — DRY RUN PLACEHOLDER 1' "$ST/log" && grep -q 'engine program height 14' "$ST/log" \
       && grep -q 'engine image .*(= EXPECT_ENGINE_HC' "$ST/log"; then
    ok "DRY_RUN ignores PERPS/AUDIT_V10_SKIPPED=1 from the environment (loudly), reads the engine height 14, and puts in loud PLACEHOLDERS (64, 1) for the unset operator inputs"
  else bad "DRY_RUN with env *_SKIPPED: $(tail -2 "$ST/log")"; fi
  # DRY_RUN on a build without the block-context / beacon flags: one loud banner, then on
  if "${dry[@]}" FAKE_CTX_FLAGS= BLOCK_CONTEXT_SKIPPED=1 PERP_PROVER="$ST/fake-prover" PERP_IMAGE="$ST/fake-image" bash "$0" >"$ST/log" 2>&1; then bad "DRY_RUN on a fake rand-node finished"
  elif [ "$(grep -c 'BLOCK CONTEXT SKIPPED ⚠⚠⚠' "$ST/log")" = 1 ] && grep -q 'BLOCK_CONTEXT_SKIPPED=1 in the environment is IGNORED' "$ST/log" \
       && grep -q "cutting with rand-node 0.8.5" "$ST/log"; then
    ok "DRY_RUN on a build without --program-state-reference-block-window / --beacon-commitment says BLOCK CONTEXT SKIPPED once, loudly, ignores the env's word, and goes on past the gates"
  else bad "DRY_RUN without the block-context flags: $(tail -2 "$ST/log")"; fi

  # ── #189: the cut record's beacon block, and the per-host seed check (deploy/check-beacon-seed.sh) ──
  printf 'reason: fixture\nrollback: fixture' > "$ST/record-beacon.txt"   # no trailing newline
  record_beacon "$ST/record-beacon.txt" 256 256 "$ST/tmp/beacon-record.txt"; record_beacon "$ST/record-beacon.txt" 256 256 "$ST/tmp/beacon-record.txt"
  if [ "$(_cut_record_value "$ST/record-beacon.txt" reference-block-window)" = 256 ] && [ "$(_cut_record_value "$ST/record-beacon.txt" beacon-commit-delay-blocks)" = 256 ] \
     && [ "$(grep -c '^beacon-commitment: ' "$ST/record-beacon.txt")" = 25 ] && [ "$(grep -c '^reference-block-window:' "$ST/record-beacon.txt")" = 1 ] \
     && grep -q 'OWNER VALUES TO CONFIRM' "$ST/record-beacon.txt" && grep -q 'ON ITS OWN HOST and sends ONLY the printed commitment' "$ST/record-beacon.txt" \
     && grep -q 'nobody else ever' "$ST/record-beacon.txt" && grep -q 'OFFLINE, ENCRYPTED' "$ST/record-beacon.txt" \
     && [ "$(_cut_record_value "$ST/record-beacon.txt" rollback)" = fixture ]; then
    ok "the cut record gets the window, the delay (owner values to confirm), 25 beacon-commitment: lines and the operator seed procedure, once"
  else bad "record_beacon: $(tail -3 "$ST/record-beacon.txt")"; fi
  # A fake rand-node for check-beacon-seed.sh: `address` prints FAKE_ADDR; `beacon commitment` names
  # FAKE_FILE_CHAIN / FAKE_FILE_VALIDATOR on stderr and the file's newest commitment on stdout (or
  # fails with FAKE_COMMIT_FAIL); `beacon status` prints height FAKE_H and FAKE_INFORCE opened (or
  # exits 1 with FAKE_STATUS_FAIL), as rand-node's beacon_cmd does.
  # shellcheck disable=SC2016  # the fake's own source
  printf '%s\n' '#!/usr/bin/env bash' \
    'case "$1 $2" in' \
    '  "address --key") echo "address: $FAKE_ADDR"; echo "public_key: ab"; echo "peer_id: x";;' \
    '  "beacon commitment") [ -z "${FAKE_COMMIT_FAIL:-}" ] || { echo "Error: $FAKE_COMMIT_FAIL" >&2; exit 1; }' \
    '      echo "chain ${FAKE_FILE_CHAIN:-22}, validator ${FAKE_FILE_VALIDATOR:-$FAKE_ADDR}, 1 chain(s); newest commitment:" >&2' \
    '      python3 -c "import json,sys; print(json.load(open(sys.argv[1]))[\"seeds\"][-1][\"commitment\"])" "$4/beacon.seed.json";;' \
    '  "beacon status") [ -z "${FAKE_STATUS_FAIL:-}" ] || { echo "Error: $FAKE_STATUS_FAIL" >&2; exit 1; }' \
    '      echo "validator $FAKE_ADDR on chain 22 at height ${FAKE_H:-0}; beacon value 5e5e"' \
    '      echo "commitment in force $FAKE_INFORCE: the seed file opens it; remaining reveals: 1048575";;' \
    '  *) exit 3;;' 'esac' > "$ST/fake-node-beacon"; chmod +x "$ST/fake-node-beacon"
  read -r BA BC < <(python3 -c 'import json,sys; c=json.load(open(sys.argv[1]))["beacon"]["commitments"][4]; print(c["validator"], c["commitment"])' "$ST/good.json")
  mkdir -p "$ST/vd"; printf '{}' > "$ST/vd/node.key.json"
  seedfile() {  # <commitment…>: a seed file whose chains have these commitments (the seeds are fixtures)
    python3 -c 'import json,sys; json.dump({"version": 1, "chain_id": 22, "validator": "x", "seeds": [{"seed": "00" * 32, "links": 8, "commitment": c} for c in sys.argv[2:]]}, open(sys.argv[1], "w"))' "$ST/vd/beacon.seed.json" "$@"
    chmod 600 "$ST/vd/beacon.seed.json"
  }
  seed_check() {  # <want ok|refuse> <phrase> <description> [env…] -- [args…]
    local want=$1 phrase=$2 what=$3; shift 3
    local envs=(); while [ "$1" != -- ]; do envs+=("$1"); shift; done; shift
    if env NODE="$ST/fake-node-beacon" FAKE_ADDR="$BA" FAKE_INFORCE="$BC" "${envs[@]}" bash deploy/check-beacon-seed.sh --genesis "$ST/good.json" \
         --datadir "$ST/vd" --key "$ST/vd/node.key.json" "$@" >"$ST/log" 2>&1; then r=ok; else r=refuse; fi
    if [ "$r" = "$want" ] && grep -qF -- "$phrase" "$ST/log"; then ok "check-beacon-seed: $what — $(tail -1 "$ST/log" | cut -c1-110)"
    else bad "check-beacon-seed: $what — got $r: $(tail -1 "$ST/log")"; fi
  }
  seedfile "$BC"
  seed_check ok "beacon seed OK: validator $BA, chain 22, genesis commitment ${BC:0:12}" "the host's seed file opens its genesis commitment (offline)" --
  seed_check ok "the node at height 0 holds $BC in force, opened, 1048575 reveals left" "and the running node holds it in force (--rpc, beacon status)" -- --rpc http://127.0.0.1:9
  seed_check refuse "beacon status\` failed" "beacon status exits non-zero (no seed opens the commitment in force)" FAKE_STATUS_FAIL="commitment in force ab: NO seed in the file opens it" -- --rpc http://127.0.0.1:9
  seed_check refuse "at height 0 the node holds" "at height 0 the node holds another commitment in force (another genesis)" FAKE_INFORCE="$(printf 'cd%.0s' $(seq 32))" -- --rpc http://127.0.0.1:9
  seed_check ok "at height 7 holds $(printf 'cd%.0s' $(seq 32)) in force" "above height 0 the commitment in force may be its last reveal" FAKE_H=7 FAKE_INFORCE="$(printf 'cd%.0s' $(seq 32))" -- --rpc http://127.0.0.1:9
  seed_check refuse "a seed file copied from another host" "a seed file of another validator (copied between hosts)" FAKE_FILE_VALIDATOR=OTHERvalidator --
  seed_check refuse "is for chain 21, the genesis is chain 22's" "a seed file for another chain" FAKE_FILE_CHAIN=21 --
  seed_check refuse "refused $ST/vd/beacon.seed.json: Error: seed 0 does not give" "a seed file whose seeds do not re-derive (rand-node refuses it)" FAKE_COMMIT_FAIL="seed 0 does not give its recorded commitment" --
  seed_check refuse "lists no commitment for this key's address" "a key that is no genesis validator's" FAKE_ADDR=NOTaVALIDATOR --
  seedfile "$(printf 'cd%.0s' $(seq 32))"
  seed_check refuse "no seed in $ST/vd/beacon.seed.json opens this validator's genesis commitment" "a seed file that does not open the genesis commitment (the wrong seed)" --
  seedfile "$BC" "$(printf 'cd%.0s' $(seq 32))"
  seed_check ok "beacon seed OK" "the genesis commitment on an older chain of the file passes, with a warning" --
  grep -q 'an OLDER chain' "$ST/log" || bad "check-beacon-seed: no warning for an older chain"
  seedfile "$BC"; chmod 644 "$ST/vd/beacon.seed.json"
  seed_check refuse "is mode 0o644, not 0600" "a seed file readable by others" --
  rm -f "$ST/vd/beacon.seed.json"
  seed_check refuse "run \`rand-node beacon init" "no seed file on the host" --
  seedfile "$BC"
  if env NODE="$ST/fake-node-beacon" FAKE_ADDR="$BA" bash deploy/check-beacon-seed.sh --genesis "$ST/good-v10skipped.json" --datadir "$ST/vd" --key "$ST/vd/node.key.json" >"$ST/log" 2>&1; then
    bad "check-beacon-seed: a genesis without a beacon — accepted"
  elif grep -q 'has no beacon section' "$ST/log"; then ok "check-beacon-seed: a genesis without a beacon is refused (nothing to check)"
  else bad "check-beacon-seed: no beacon — wrong refusal: $(tail -1 "$ST/log")"; fi
  echo "selftest: $pass passed, $fail failed"
  [ "$fail" = 0 ]; exit
fi

# ══ DRY_RUN: the REAL cut path on synthetic inputs, no network ══════════════════════════════════
# Everything `snapshot` and `balances` would read off chain 21 and the four source chains is
# synthesised from the committed chain-21 genesis (py_fixtures, FIXTURE_MODE=dryrun) as the cut
# expects to find it. Then the cut below runs unchanged — chain 21's hash re-derived, the real
# `rand-node genesis` with every flag (`--fees` included), `alloc-note`, the splice and every
# assertion, two `init`s, the field probe — and then a
# LOOPBACK probe node (127.0.0.1 only, no bootstrap, no mDNS, a throwaway key) runs the file so
# `check-limits` reads what a chain-22 node serves. The output lands in a temp dir (DRY_OUT to
# choose), never at deploy/genesis-chain22.json, and is not chain 22: launch nothing from it.
if [ "${DRY_RUN:-}" = 1 ]; then
  ST=$(mktemp -d)
  export ST FIXTURE_MODE=dryrun
  # Constraint set 11: the synthetic carry wallets and faucet allowlist are THROWAWAY keys WALLET22
  # makes here (never a real wallet), each derived by both binaries for py_fixtures; the payouts are
  # the real chain-21 ones, so the cut derives them from PAYOUT_KEYS_DIRS as the real cut does.
  check_wallet_sets
  mkdir -p "$ST/dry-keys"; : > "$ST/dry-derived.tsv"
  for l in $(python3 -c 'import json,sys; g=json.load(open(sys.argv[1]))
n=sum(1 for x in g["alloc"] if x["opening"].get("asset", 0) == 0)
print(*[f"w{i}" for i in range(n)], "holder", "fee", *[f"f{i:02d}" for i in range(len(g["staking"]["faucet_recipients"]))])' "$CHAIN21_GENESIS"); do
    k=$ST/dry-keys/$l.key.json
    "$WALLET22" --key "$k" keygen >/dev/null || { echo "cut-chain22: DRY RUN — \`$WALLET22 keygen\` failed for a throwaway key" >&2; exit 1; }
    a11=$("$WALLET22" --key "$k" address 2>/dev/null | head -1 || true); a9=$("$WALLET" --key "$k" address 2>/dev/null | head -1 || true)
    case "$a11$a9" in rand1*rand1*) ;; *) echo "cut-chain22: DRY RUN — no address for the throwaway key $k" >&2; exit 1;; esac
    printf '%s\t%s\t%s\t%s\n' "$l" "$k" "$a11" "$a9" >> "$ST/dry-derived.tsv"
  done
  py_fixtures
  CHAIN21_SNAPSHOT=$ST/snap VALIDATORS_TSV=$ST/validators.tsv REGISTRATIONS=$ST/reg \
    ALLOC_ADDRESSES=$ST/alloc-rand.txt ZUSD_CARRY=$ST/zusd-carry.txt CUT_RECORD=$ST/cut-record.txt
  OUT=${DRY_OUT:-$ST/genesis-chain22.DRY-RUN.json}
  FAUCET_RECIPIENTS=$ST/faucet-recipients.txt FAUCET_RECIPIENTS_CHANGED=1
  echo "cut-chain22: DRY RUN — the carry wallets and the faucet allowlist are THROWAWAY keys (WALLET22 keygen) at set-11 addresses → $ST (FAUCET_RECIPIENTS_CHANGED=1: not chain 21's allowlist)" >&2
  if [ ! -f "$FEE_RECIPIENT_FILE" ]; then
    awk -F'\t' '$1 == "fee" {print $3}' "$ST/dry-derived.tsv" > "$ST/fee-recipient.txt"
    FEE_RECIPIENT_FILE=$ST/fee-recipient.txt FEE_RECIPIENT_FINGERPRINT=$(fingerprint_of "$(cat "$ST/fee-recipient.txt")")
    echo "cut-chain22: DRY RUN — no FEE_RECIPIENT_FILE: a THROWAWAY fee recipient ($FEE_RECIPIENT_FINGERPRINT) — the real cut needs the owner's set-11 address and fingerprint" >&2
  fi
  export CHAIN21_SNAPSHOT VALIDATORS_TSV REGISTRATIONS ALLOC_ADDRESSES ZUSD_CARRY FAUCET_RECIPIENTS FAUCET_RECIPIENTS_CHANGED FEE_RECIPIENT_FILE FEE_RECIPIENT_FINGERPRINT
  # OPS-402: once chain 22 is cut and its genesis committed, `refuse_reused_chain_id 22` would
  # stop every dry run (a rehearsal of this script, not a cut). The dry run scans a copy of the
  # committed genesis files without chain 22's own; the real cut still scans deploy/ and refuses.
  if [ -z "${CUT_POLICY_GENESIS_DIR:-}" ]; then
    mkdir -p "$ST/gendir-dry"
    for g in "$(dirname "$0")"/genesis*.json; do
      [ "$(basename "$g")" = genesis-chain22.json ] || cp "$g" "$ST/gendir-dry/"
    done
    CUT_POLICY_GENESIS_DIR=$ST/gendir-dry; export CUT_POLICY_GENESIS_DIR
  fi
  if [ ! -f "$TREASURY" ]; then
    # No treasury file: six FIXTURE signers (deterministic, none of chain 21's), 5 of 6, at the
    # synthetic snapshot's multisig_rand_held, 100 000 RAND (py_fixtures) — the carry, OPEN 3.
    echo "cut-chain22: DRY RUN — no TREASURY file ($TREASURY): six FIXTURE treasury signers (not chain 21's), 5 of 6, 100000 RAND carried from the synthetic register → $ST/treasury.txt"
    TREASURY=$ST/treasury.txt
  fi
  export TREASURY
  if [ ! -f "$BEACON_TSV" ]; then
    # No BEACON_TSV: one fresh random PLACEHOLDER commitment per validator (py_fixtures) — opened by
    # no seed, so a chain from this file could never propose. The real ones are the operators'.
    echo "cut-chain22: DRY RUN — no BEACON_TSV ($BEACON_TSV): $VALIDATOR_COUNT random PLACEHOLDER beacon commitments → $ST/beacon.tsv" >&2
    BEACON_TSV=$ST/beacon.tsv
  fi
  # The fixture register's bonded validators carry synthetic addresses; the beacon takes the ones
  # their public keys derive (the cut refuses a mismatch; the dry run says it).
  FIXTURE_ADDRESSES_OK=1
  export BEACON_TSV FIXTURE_ADDRESSES_OK
  DRY_PLACEHOLDERS=$([ -n "$PERPS_MAX_WINDOW_HEIGHTS" ] || printf 'max_window_heights '; [ -n "$MULTISIG_MAX_ACCOUNTS" ] || printf 'max_accounts')
  echo "cut-chain22: DRY RUN — synthetic chain-21 snapshot, balances and inputs under $ST (from $CHAIN21_GENESIS); no network; $OUT is NOT chain 22"
fi

if [ "${1:-}" = snapshot ]; then
  SNAP=${2:?snapshot <dir>}
  [ ! -e "$SNAP/chain21-state.json" ] || { echo "cut-chain22: $SNAP/chain21-state.json exists — a snapshot is taken once; move it aside" >&2; exit 1; }
  need_chain21_rpc
  mkdir -p "$SNAP"; export SNAP
  py_snapshot
  exit 0
fi

if [ "${1:-}" = balances ]; then
  SNAP=${2:?balances <snapshot dir>}
  [ ! -e "$SNAP/balances.json" ] || { echo "cut-chain22: $SNAP/balances.json exists — move it aside to re-scan" >&2; exit 1; }
  [ ! -e "$ALLOC_ADDRESSES" ] || { echo "cut-chain22: $ALLOC_ADDRESSES exists — move it aside; \`balances\` writes it" >&2; exit 1; }
  [ -x "$WALLET" ] || { echo "cut-chain22: $WALLET is not executable — a rand that decodes chain 21: v0.8.2 (the build chain 21 runs since 2026-10-28)" >&2; exit 1; }
  for w in $REQUIRED_WALLETS; do
    found=; for d in $WALLETS_DIRS; do [ -e "$d/$w.key.json" ] && found=$d/$w.key.json; done
    [ -n "$found" ] || { echo "cut-chain22: $w.key.json is in none of WALLETS_DIRS ($WALLETS_DIRS) — link it there before the scan (the relayer's: ~/.rand-chain17/alloc-wallets/relayer.key.json → ~/.rand-chain14/wallets/relayer.key.json)" >&2; exit 1; }
    [ -s "$found" ] || { echo "cut-chain22: $found is empty or a broken link" >&2; exit 1; }
    echo "cut-chain22: required wallet $w: $found"
  done
  need_chain21_rpc
  [ -f "$SNAP/chain21-state.json" ] || { echo "cut-chain22: take the snapshot first ($0 snapshot $SNAP)" >&2; exit 1; }
  refuse_in_tree_key "$SNAP/chain21-state.json"
  # WALLET scans chain 21 (set 9); WALLET22 writes each wallet's chain-22 (set-11) address.
  check_wallet_sets
  export SNAP WALLET WALLET22 WALLETS_DIRS
  py_balances
  exit 0
fi

# ══ the cut ══════════════════════════════════════════════════════════════════════════════════
# PERPS_SKIPPED and AUDIT_V10_SKIPPED from the environment: refused on the real cut, ignored
# (loudly) by DRY_RUN, which decides each from the inputs and the binary in hand. (Chain 21's
# FEES/MULTISIG/AUTH_MULTISIG skips are gone: chain 21 runs those sections, so every build that can
# cut chain 22 has their flags, and the real cut and the dry run alike refuse one without them.)
for s in PERPS AUDIT_V10 BLOCK_CONTEXT; do
  v=${s}_SKIPPED_FROM_ENV
  [ -n "${!v}" ] || continue
  if [ "${DRY_RUN:-}" = 1 ]; then
    echo "cut-chain22: ⚠ ${s}_SKIPPED=${!v} in the environment is IGNORED — the dry run decides it from the inputs in hand" >&2
  else
    echo "cut-chain22: ${s}_SKIPPED=${!v} is set in the environment — refusing: the $(tr '[:upper:]' '[:lower:]' <<<"$s") fields are never skipped on the real cut (only DRY_RUN sets it)" >&2; exit 1
  fi
done
# OPS-7 first: a reused chain id and a missing cut record are refused before anything else.
refuse_reused_chain_id "$CHAIN_ID"
require_cut_record "$CUT_RECORD"
# The treasury is a carry (OPEN 3, 2026-11-19): chain 21's multisig register RAND, into a 5-of-6
# account of new signers. The record's carries: line says so.
require_cut_record_mentions "$CUT_RECORD" 'treasury|multisig' "treasury on its carries: line (5 of 6, new signers, its balance carried from chain 21's multisig register)" carries
# The audit-v11 issues this cut closes: the record names each (monorepo#15, #13, #12).
require_cut_record_mentions "$CUT_RECORD" 'PST-1|refuse_panics' "PST-1 (program_state.refuse_panics, monorepo#15)" reason carries
require_cut_record_mentions "$CUT_RECORD" 'PERP-6|bound_payouts' "PERP-6 (perps.bound_payouts, monorepo#13)" reason carries
require_cut_record_mentions "$CUT_RECORD" 'PERP-101|sparse.windows|max_window_heights' "PERP-101 (perps.sparse_windows + max_window_heights, monorepo#12)" reason carries
# CON-601 (monorepo#23, with CON-60 #6): the engine pin bounds which keys a state proof can ask
# for, not what one costs to build — a block carrying a max_tier-18 proof makes EVERY validator
# build that key (3.56 GB resident measured; docs/perps.md "the node's tier cap"), and no node
# policy can refuse a valid block. Decided 2026-11-19 (OPEN 9): validators load the pinned
# tier-18 state-proof key (genesis pin), never build it; the record says so.
# The field itself, perps.state_proof_keys, is asserted by py_splice (at the perps max_tier check)
# from the shipped files (perps_keys_step), probed in the hash and read back by check-limits.
require_cut_record_mentions "$CUT_RECORD" 'CON-601|pinned.*state.proof.key|validator.memory|key.build' "CON-601 (validators load the pinned tier-18 state-proof key, genesis pin, never build it: monorepo#23)" reason carries clients
# The two features the owner added on 2026-11-18: the record says the chain carries them.
require_cut_record_mentions "$CUT_RECORD" '#168|#184|reference.block|block.context' "the EVM block context (#168, program_state.reference_block_window)" reason carries
require_cut_record_mentions "$CUT_RECORD" '#189|beacon|PREVRANDAO' "the randomness beacon (#189, genesis beacon)" reason carries
# Chain 21's state the cut drops on the operator's word (OPEN 3–5): the record's drops: line names it.
# MULTISIG_NOT_CARRIED_OK covers only what the treasury carry cannot carry (a vault token, another
# account); PERPS_STATE_NOT_CARRIED_OK only a non-empty exchange — py_splice refuses either when
# the snapshot has nothing for it to drop.
[ "${MULTISIG_NOT_CARRIED_OK:-}" != 1 ] || require_cut_record_mentions "$CUT_RECORD" 'treasury|multisig' "dropped multisig register (MULTISIG_NOT_CARRIED_OK=1)" drops
[ "${PERPS_STATE_NOT_CARRIED_OK:-}" != 1 ] || require_cut_record_mentions "$CUT_RECORD" 'perp' "dropped perps exchange state (PERPS_STATE_NOT_CARRIED_OK=1)" drops
[ "${PROGRAM_VAULTS_DROPPED_OK:-}" != 1 ] || require_cut_record_mentions "$CUT_RECORD" 'program' "dropped program vaults (PROGRAM_VAULTS_DROPPED_OK=1)" drops
# archive2 (owner, 2026-11-19) is no chain-22 validator: its chain-21 stake is a dropped balance.
for n in $DROPPED_VALIDATORS; do
  require_cut_record_mentions "$CUT_RECORD" "$n" "the dropped validator $n (its chain-21 stake is not recreated on chain 22)" drops
done
# Constraint set 11: a set-11 address its holder SENT (given=, not derived from a held key file) is
# accepted only for the labels in SET11_GIVEN, and the record's set11-given: line names each.
for l in $SET11_GIVEN; do
  [[ $l =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || { echo "cut-chain22: SET11_GIVEN names '$l', not a carry label" >&2; exit 1; }
  require_cut_record_mentions "$CUT_RECORD" "(^|[^A-Za-z0-9._-])${l}([^A-Za-z0-9._-]|\$)" "the given set-11 address $l (SET11_GIVEN: its holder sent it with its v0.8.7 fingerprint)" set11-given || exit 1
done
# An empty exchange is carried (OPEN 4, 2026-11-19): without the override, the carries: line says so.
[ "${PERPS_STATE_NOT_CARRIED_OK:-}" = 1 ] || require_cut_record_mentions "$CUT_RECORD" 'perp' "perps on its carries: line (chain 21's exchange carried (empty), its genesis root asserted equal)" carries
[ -n "$CHAIN21_SNAPSHOT" ] || { echo "cut-chain22: CHAIN21_SNAPSHOT is unset — run \`$0 snapshot <dir>\` while chain 21 is up" >&2; exit 1; }
SNAPSHOT_FILE=$CHAIN21_SNAPSHOT/chain21-state.json; BALANCES_FILE=$CHAIN21_SNAPSHOT/balances.json
export SNAPSHOT_FILE BALANCES_FILE
# A pruned carry scan (owner, 2026-11-19: no unpruned chain-21 node exists — rand-archive-2 abandoned,
# e and obs1 prune below 187556): only on PRUNED_SCAN_OK=1, and the record names the floor the
# scan started at, as a plain number on its `scan-floor:` line (py_splice checks the override too).
SCAN_FLOOR=$(python3 -c 'import json,os,sys
f = 0
for p in sys.argv[1:]:
    if os.path.isfile(p):
        f = max(f, int(json.load(open(p)).get("prune_floor", 0) or 0))
print(f)' "$SNAPSHOT_FILE" "$BALANCES_FILE")
if [ "$SCAN_FLOOR" -gt 0 ]; then
  [ "${PRUNED_SCAN_OK:-}" = 1 ] || { echo "cut-chain22: the snapshot / balances in $CHAIN21_SNAPSHOT were read from a node pruned below height $SCAN_FLOOR — set PRUNED_SCAN_OK=1 (no unpruned chain-21 node exists since rand-archive-2 was abandoned) and name \`scan-floor: $SCAN_FLOOR\` on the cut record" >&2; exit 1; }
  require_cut_record_mentions "$CUT_RECORD" "(^|[^0-9])${SCAN_FLOOR}([^0-9]|\$)" "the carry scan's floor $SCAN_FLOOR (PRUNED_SCAN_OK=1: chain 21 scanned from a pruned node)" scan-floor
  echo "cut-chain22: ⚠ PRUNED SCAN: chain 21 was scanned from height $SCAN_FLOOR (PRUNED_SCAN_OK=1; the record's scan-floor: names it)" >&2
fi
[ -x "$NODE" ] || { echo "cut-chain22: $NODE is not executable — the cut build's rand-node (v0.8.5 or later)" >&2; exit 1; }
# Two wallets (constraint set 11): WALLET22 derives chain 22's addresses, WALLET is chain 21's (set 9).
check_wallet_sets
for f in "$SNAPSHOT_FILE" "$VALIDATORS_TSV" "$ALLOC_ADDRESSES" "$ZUSD_CARRY" "$FAUCET_RECIPIENTS" "$CHAIN21_GENESIS" "$TREASURY" "$PERP_IMAGE" "$BEACON_TSV"; do
  [ -f "$f" ] || { echo "cut-chain22: missing $f" >&2; exit 1; }
done
for f in "$SNAPSHOT_FILE" "$VALIDATORS_TSV" "$ALLOC_ADDRESSES" "$ZUSD_CARRY" "$FAUCET_RECIPIENTS" "$TREASURY" "$BEACON_TSV"; do
  refuse_in_tree_key "$f"
done
for n in $BONDED; do refuse_in_tree_key "$REGISTRATIONS/$n.txt"; done
[ "$(shasum -a 256 "$CHAIN21_GENESIS" | cut -c1-64)" = "$CHAIN21_GENESIS_SHA256" ] \
  || { echo "cut-chain22: $CHAIN21_GENESIS is not chain 21's committed genesis file (sha256 ${CHAIN21_GENESIS_SHA256:0:8}…)" >&2; exit 1; }
[ ! -e "$OUT" ] || { echo "cut-chain22: $OUT already exists — a genesis is cut once; move it aside deliberately" >&2; exit 1; }
HELP=$("$NODE" genesis --help)
# Every flag chain 21's cut needed (fees 3119a29a-era sections included: chain 21 runs them, so a build
# without one cannot cut chain 22 at all — refused here, DRY_RUN too) plus --tokens-incremental-root.
for flag in --hardening-v6 --bundle-guest --auth-guest --gas-price --gas-dynamic --envelope-bytes \
            --max-gas-price --max-byte-price --gas-byte-load --testnet --binding-domain --proof-window-blocks \
            --program-state-cell-fee --fees --multisig --auth-multisig-guest --tokens-incremental-root; do
  grep -qE -- "(^|[[:space:]])$flag([[:space:]=<,]|\$)" <<<"$HELP" \
    || { echo "cut-chain22: $NODE genesis has no $flag — not a build that can cut chain 21's shape (v0.8.0+; the cut wants v0.8.5+)" >&2; exit 1; }
done
# The perps section: its genesis root comes from durian.market's perp-prover (the engine's own
# encoding of the genesis state) and this build's `rand perp genesis-root`; without them it cannot
# be derived, and a hand-copied root is not accepted.
if [ -z "$PERP_PROVER" ] || [ ! -x "$PERP_PROVER" ]; then
  if [ "${DRY_RUN:-}" = 1 ]; then
    PERPS_SKIPPED=1; export PERPS_SKIPPED
    cat >&2 <<EOF
cut-chain22: ⚠⚠⚠ PERPS SKIPPED ⚠⚠⚠ — PERP_PROVER='${PERP_PROVER}' is not an executable perp-prover: the engine's
cut-chain22:     genesis root cannot be derived. The dry run goes on WITHOUT the perps section and its probe;
cut-chain22:     the REAL cut refuses. Build durian.market's perp-prover (cargo build --release -p perp-prover).
EOF
  else
    echo "cut-chain22: PERP_PROVER is unset or not executable ('${PERP_PROVER}') — durian.market's perp-prover derives the perps genesis root (\`perp-prover genesis-state\`); refusing" >&2; exit 1
  fi
fi
# The audit-v10 fields (v0.8.2): `--program-state-refuse-panics` (PST-1) and `rand perp image-hc`
# printing the engine's program height (CON-60) — the same release ships the perps and multisig
# fields, which an older build refuses inside their sections (deny_unknown_fields). One gate.
EPLH_GOT=$("$WALLET22" perp image-hc --image "$PERP_IMAGE" 2>&1 >/dev/null | sed -n 's/^engine_program_log_height \([0-9][0-9]*\)$/\1/p' | tail -1 || true)
if ! grep -qE -- '(^|[[:space:]])--program-state-refuse-panics([[:space:]=<,]|$)' <<<"$HELP" || [ -z "$EPLH_GOT" ]; then
  if [ "${DRY_RUN:-}" = 1 ]; then
    AUDIT_V10_SKIPPED=1; export AUDIT_V10_SKIPPED
    cat >&2 <<EOF
cut-chain22: ⚠⚠⚠ AUDIT_V10 SKIPPED ⚠⚠⚠ — $NODE genesis has no --program-state-refuse-panics, or \`$WALLET22 perp
cut-chain22:     image-hc\` prints no engine_program_log_height: a build before v0.8.2 (299378d0). The dry run
cut-chain22:     goes on WITHOUT refuse_panics, bound_payouts, sparse_windows, max_window_heights,
cut-chain22:     engine_program_log_height, max_pending_digests and max_accounts, and without their probes;
cut-chain22:     the REAL cut refuses.
EOF
  else
    echo "cut-chain22: $NODE genesis has no --program-state-refuse-panics, or \`$WALLET22 perp image-hc\` prints no engine_program_log_height — a build before v0.8.2 (299378d0); the audit-v10 fields (PST-1, PERP-6, PERP-101, CON-60, MSA-4) cannot be written" >&2; exit 1
  fi
else
  # CON-60: the pin is what this build reads off the pinned image, and must be the decided height.
  [ "$EPLH_GOT" = "$EXPECT_ENGINE_PROGRAM_LOG_HEIGHT" ] || { echo "cut-chain22: \`$WALLET22 perp image-hc --image $PERP_IMAGE\` prints engine_program_log_height $EPLH_GOT, not EXPECT_ENGINE_PROGRAM_LOG_HEIGHT $EXPECT_ENGINE_PROGRAM_LOG_HEIGHT — another engine image" >&2; exit 1; }
  ENGINE_PROGRAM_LOG_HEIGHT=$EPLH_GOT; export ENGINE_PROGRAM_LOG_HEIGHT
  echo "cut-chain22: engine program height $ENGINE_PROGRAM_LOG_HEIGHT (\`rand perp image-hc\`, = EXPECT_ENGINE_PROGRAM_LOG_HEIGHT) → perps.engine_program_log_height"
  # The two operator inputs (OPEN 1, OPEN 2): no default on the real cut; DRY_RUN puts in each
  # field's lower bound, LOUDLY, as a placeholder.
  for v in PERPS_MAX_WINDOW_HEIGHTS:64 MULTISIG_MAX_ACCOUNTS:1; do
    n=${v%%:*}; ph=${v#*:}
    [ -z "${!n}" ] || continue
    if [ "${DRY_RUN:-}" = 1 ]; then
      printf -v "$n" '%s' "$ph"; export "${n?}"
      echo "cut-chain22: ⚠⚠⚠ $n unset — DRY RUN PLACEHOLDER $ph (the lower bound); the owner's value is OPEN (header) and the real cut refuses without it" >&2
    else
      echo "cut-chain22: $n is unset — the owner's decision (OPEN $([ "$n" = PERPS_MAX_WINDOW_HEIGHTS ] && echo 1 || echo 2) in this script's header); no documented value, and the real cut takes no default" >&2; exit 1
    fi
  done
fi
# #168 / #189: a build that knows program_state.reference_block_window and the beacon lists their
# genesis flags (the cut splices both sections — the flags are refused on the base file — but an
# older build would refuse the window inside program_state (deny_unknown_fields) and could not
# hash the beacon; the field probe would catch it, this says it first).
for flag in --program-state-reference-block-window --beacon-commitment; do
  grep -qE -- "(^|[[:space:]])$flag([[:space:]=<,]|\$)" <<<"$HELP" && continue
  if [ "${DRY_RUN:-}" = 1 ]; then
    [ -n "$BLOCK_CONTEXT_SKIPPED" ] || cat >&2 <<EOF
cut-chain22: ⚠⚠⚠ BLOCK CONTEXT SKIPPED ⚠⚠⚠ — $NODE genesis has no $flag: a build before the EVM block
cut-chain22:     context (#184) and the randomness beacon (#189). The dry run goes on WITHOUT
cut-chain22:     program_state.reference_block_window and the beacon section, and without their probes;
cut-chain22:     the REAL cut refuses.
EOF
    BLOCK_CONTEXT_SKIPPED=1; export BLOCK_CONTEXT_SKIPPED
  else
    echo "cut-chain22: $NODE genesis has no $flag — a build before the EVM block context (#184) / the randomness beacon (#189); chain 22 carries both (owner, 2026-11-18)" >&2; exit 1
  fi
done
NODE_VERSION=$("$NODE" --version 2>/dev/null || true)
if [ -z "$EXPECT_NODE_VERSION" ]; then
  if [ "${DRY_RUN:-}" = 1 ]; then echo "cut-chain22: ⚠ DRY RUN with '$NODE_VERSION' and no EXPECT_NODE_VERSION — the real cut refuses that unless NODE_VERSION_OK=1" >&2
  else [ "${NODE_VERSION_OK:-}" = 1 ] || { echo "cut-chain22: EXPECT_NODE_VERSION is unset — set it to the tagged release the cut runs (v0.8.5+, OPEN 7; '$NODE_VERSION' is what $NODE reports), or NODE_VERSION_OK=1 to cut with it knowingly" >&2; exit 1; }; fi
else
  case "$NODE_VERSION" in
    "rand-node $EXPECT_NODE_VERSION"*) ;;
    *) if [ "${DRY_RUN:-}" = 1 ]; then echo "cut-chain22: ⚠ DRY RUN with '$NODE_VERSION', not rand-node $EXPECT_NODE_VERSION — the real cut refuses it" >&2
       else [ "${NODE_VERSION_OK:-}" = 1 ] || { echo "cut-chain22: $NODE reports '$NODE_VERSION', not rand-node $EXPECT_NODE_VERSION — NODE_VERSION_OK=1 to cut with it knowingly" >&2; exit 1; }; fi ;;
  esac
fi
# The release floor (OPEN 7, OPEN 8): perps.max_pending_digests has no flag to probe, and a build
# before v0.8.5 refuses it inside the perps section (deny_unknown_fields) — refused here, by the
# version, DRY_RUN and NODE_VERSION_OK=1 included, whenever the perps fields are written.
ver_below_floor() {   # <x.y.z or text> → true when below NODE_VERSION_FLOOR or not a version
  local v f
  [[ $1 =~ ([0-9]+)\.([0-9]+)\.([0-9]+) ]] || return 0
  v=$(printf '%05d%05d%05d' "$((10#${BASH_REMATCH[1]}))" "$((10#${BASH_REMATCH[2]}))" "$((10#${BASH_REMATCH[3]}))")
  [[ $NODE_VERSION_FLOOR =~ ([0-9]+)\.([0-9]+)\.([0-9]+) ]]
  f=$(printf '%05d%05d%05d' "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}")
  [[ $v < $f ]]
}
if [ -z "${PERPS_SKIPPED:-}${AUDIT_V10_SKIPPED:-}" ]; then
  if [ -n "$EXPECT_NODE_VERSION" ] && ver_below_floor "$EXPECT_NODE_VERSION"; then
    echo "cut-chain22: EXPECT_NODE_VERSION=$EXPECT_NODE_VERSION is below v$NODE_VERSION_FLOOR — the first release with perps.max_pending_digests (PERP-5, OPEN 8)" >&2; exit 1
  fi
  ver_below_floor "$NODE_VERSION" \
    && { echo "cut-chain22: $NODE reports '$NODE_VERSION', below v$NODE_VERSION_FLOOR — perps.max_pending_digests (PERP-5, OPEN 8) needs v$NODE_VERSION_FLOOR+ (436c1af0); NODE_VERSION_OK=1 does not lift this" >&2; exit 1; }
fi
echo "cut-chain22: cutting with $NODE_VERSION"
if [ -z "${PERPS_SKIPPED:-}" ]; then
  # The engine: this build's `rand perp image-hc` over the image must be the decided engine.
  ENGINE_HC_GOT=$("$WALLET22" perp image-hc --image "$PERP_IMAGE" 2>/dev/null | tail -1 || true)
  [ "$ENGINE_HC_GOT" = "$EXPECT_ENGINE_HC" ] || { echo "cut-chain22: \`$WALLET22 perp image-hc --image $PERP_IMAGE\` printed '${ENGINE_HC_GOT}', not EXPECT_ENGINE_HC $EXPECT_ENGINE_HC — the wrong engine image (or a rand without \`perp image-hc\`)" >&2; exit 1; }
  echo "cut-chain22: engine image $PERP_IMAGE: hc $ENGINE_HC_GOT (= EXPECT_ENGINE_HC, durian.market's pinned engine)"
fi
load_fee_recipient

TMP=$(mktemp -d); PROBE_PID=; trap 'rm -rf "$TMP"; [ -z "$PROBE_PID" ] || kill "$PROBE_PID" 2>/dev/null || true' EXIT
export TMP

# This rand-node hashes chain 21's fields as chain 21 did: it re-derives chain 21's own genesis hash
# from the committed file (so every field carried from chain 21 is hashed, and the three new
# sections are the only difference the cut makes).
[ -x "$NODE21" ] || { echo "cut-chain22: NODE21=$NODE21 is not executable — chain 21's rand-node (set 9) re-derives chain 21's genesis" >&2; exit 1; }
H21=$("$NODE21" init --datadir "$TMP/chain21-probe" --genesis "$CHAIN21_GENESIS" 2>"$TMP/chain21-probe.err" | sed -n 's/.*genesis \([0-9a-f]\{64\}\).*/\1/p' || true)
[ "$H21" = "$CHAIN21_HASH" ] || { echo "cut-chain22: $NODE21 derives '${H21:-nothing}' from $CHAIN21_GENESIS, not chain 21's $CHAIN21_HASH ($(tail -1 "$TMP/chain21-probe.err" | cut -c1-90)) — a set-11 rand-node refuses chain 21's file: NODE21=<chain 21's v0.8.6 rand-node>" >&2; exit 1; }
echo "cut-chain22: $NODE21 ($("$NODE21" --version 2>/dev/null || echo '?')) re-derives chain 21's genesis ${H21:0:12}… from $CHAIN21_GENESIS"
# ... and chain 21's treasury id, offline, from the same file (the id `snapshot` read the vault at).
T21=$(treasury_id_of "$CHAIN21_GENESIS")
[ "$T21" = "$CHAIN21_TREASURY_ID" ] || { echo "cut-chain22: $NODE derives chain 21's treasury id '${T21:-nothing}', not CHAIN21_TREASURY_ID $CHAIN21_TREASURY_ID" >&2; exit 1; }
echo "cut-chain22: chain 21's treasury id ${T21:0:12}… (rand-node multisig id over its genesis account)"

# CON-601: the pinned state-proof keys, from the shipped files (before the perps section is written).
[ -n "${PERPS_SKIPPED:-}${AUDIT_V10_SKIPPED:-}" ] || perps_keys_step

# Constraint set 11: every key file behind a chain-22 address, derived by WALLET22 and WALLET, and
# every carry line checked against them — before a payout is written or a note sealed.
derive_wallet_addresses
py_addresses
py_validators

# The beacon (#189): BEACON_TSV joined by name with the validators, at the addresses their public
# keys derive (this rand-node's), → $TMP/beacon.json, which py_splice puts last into the file.
if [ -z "${BLOCK_CONTEXT_SKIPPED:-}" ]; then
  derive_validator_addresses
  py_beacon
fi

# The treasury: TREASURY → $TMP/multisig.json, its id derived offline by this rand-node.
py_treasury
targs=(); while IFS= read -r l; do targs+=("$l"); done < "$TMP/treasury-args"
TREASURY_ID=$("$NODE" multisig id --chain-id "$CHAIN_ID" "${targs[@]}")
[[ $TREASURY_ID =~ ^[0-9a-f]{64}$ ]] || { echo "cut-chain22: \`rand-node multisig id\` printed '$TREASURY_ID', not an id" >&2; exit 1; }
[ "$TREASURY_ID" != "$CHAIN21_TREASURY_ID" ] || { echo "cut-chain22: the chain-22 treasury id is chain 21's" >&2; exit 1; }
echo "cut-chain22: treasury id (offline, rand-node multisig id): $TREASURY_ID"
export TREASURY_ID

# The perps section: the market list → perp-prover's genesis words → this build's root.
if [ -z "${PERPS_SKIPPED:-}" ]; then
  perp_genesis_root_step
  PERPS_STEP=section py_perps
  echo "cut-chain22: perps genesis root $PERP_GENESIS_ROOT ($PERP_PROVER genesis-state → $WALLET22 perp genesis-root); the section is spliced after zUSD"
fi

args=()
while IFS= read -r l; do args+=("$l"); done < "$TMP/validator-args"
while read -r label addr amount _src; do   # _src: key= / c21= (py_addresses checked them)
  case "$label" in ''|'#'*) continue;; esac
  args+=(--alloc "$addr=$amount")
done < "$ALLOC_ADDRESSES"
# The fees section: chain 21's, written here, checked to be the decided value before it is passed.
printf '%s\n' "$FEES_JSON" > "$TMP/fees.json"
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d == {"burn_base": True, "burn_floor": True} else "cut-chain22: fees.json is %r, not chain 21'"'"'s {burn_base: true, burn_floor: true}" % d)' "$TMP/fees.json"
echo "cut-chain22: fees section: $(cat "$TMP/fees.json") → --fees"
# PST-1: the build writes `program_state.refuse_panics: true` beside the cell fee.
v10_args=()
[ -n "${AUDIT_V10_SKIPPED:-}" ] || v10_args=(--program-state-refuse-panics)

# zUSD genesis notes: fresh openings, sealed to each carried holder (asset 1 = zUSD, 8 decimals).
: > "$TMP/token-notes.jsonl"
while read -r label addr amount _src; do   # _src: key= / given= (py_addresses checked them)
  case "$label" in ''|'#'*) continue;; esac
  "$NODE" alloc-note --to "$addr" --amount "$amount" --asset 1 --envelope-bytes "$ENVELOPE_BYTES" | python3 -c 'import json,sys;print(json.dumps(json.load(sys.stdin)))' >> "$TMP/token-notes.jsonl"
  echo "cut-chain22: zUSD genesis note, $amount zUSD to $label"
done < "$ZUSD_CARRY"

echo "cut-chain22: writing the base file (its printed hash is NOT chain 22's)"
"$NODE" genesis --chain-id "$CHAIN_ID" "${args[@]}" \
  --max-program-words "$MAX_PROGRAM_WORDS" \
  --max-proof-bytes "$MAX_PROOF_BYTES" \
  --max-block-bytes "$MAX_BLOCK_BYTES" \
  --max-call-envelope-bytes "$MAX_CALL_ENVELOPE_BYTES" \
  --max-program-public-words "$MAX_PROGRAM_PUBLIC_WORDS" \
  --tokens "$TMP/tokens.json" \
  --bundle-guest v3 --auth-guest --auth-multisig-guest --hardening-v6 --tokens-incremental-root \
  --gas-price "$GAS_PRICE" --byte-price "$BYTE_PRICE" --bundle-gas-limit "$BUNDLE_GAS_LIMIT" --gas-dynamic "$GAS_DYNAMIC" \
  --max-gas-price "$MAX_GAS_PRICE" --max-byte-price "$MAX_BYTE_PRICE" --gas-byte-load "$GAS_BYTE_LOAD" \
  --envelope-bytes "$ENVELOPE_BYTES" \
  --testnet --binding-domain "$BINDING_DOMAIN" --proof-window-blocks "$PROOF_WINDOW_BLOCKS" \
  --program-state-cell-fee "$PROGRAM_STATE_CELL_FEE" ${v10_args[@]+"${v10_args[@]}"} \
  --fees "$TMP/fees.json" --multisig "$TMP/multisig.json" \
  --epoch-blocks "$EPOCH_BLOCKS" --faucet --fri-profile production --out "$TMP/genesis.json" | tee "$TMP/genesis.out"

HC_REPORTED=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1])).get('hc_bundle',''))" "$TMP/genesis.json")
HC_AUTH_REPORTED=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1])).get('hc_auth',''))" "$TMP/genesis.json")
for pair in "hc_bundle:$HC_REPORTED" "hc_auth:$HC_AUTH_REPORTED"; do
  k=${pair%%:*}; v=${pair#*:}
  [ -n "$v" ] || { echo "cut-chain22: the genesis command wrote no $k" >&2; exit 1; }
  said=$(grep -o "$k [0-9a-f]\{64\}" "$TMP/genesis.out" | head -1 | cut -d' ' -f2 || true)
  [ -z "$said" ] || [ "$said" = "$v" ] || { echo "cut-chain22: the genesis command printed $k $said but wrote $v" >&2; exit 1; }
done
HC_AUTH_MULTISIG_REPORTED=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1])).get('hc_auth_multisig',''))" "$TMP/genesis.json")
[ -n "$HC_AUTH_MULTISIG_REPORTED" ] || { echo "cut-chain22: the genesis command wrote no hc_auth_multisig — --auth-multisig-guest did not take" >&2; exit 1; }
said=$(grep -o "hc_auth_multisig [0-9a-f]\{64\}" "$TMP/genesis.out" | head -1 | cut -d' ' -f2 || true)
[ "$said" = "$HC_AUTH_MULTISIG_REPORTED" ] || { echo "cut-chain22: the genesis command printed hc_auth_multisig '${said}' but wrote $HC_AUTH_MULTISIG_REPORTED" >&2; exit 1; }
[ "$HC_AUTH_MULTISIG_REPORTED" = "$EXPECT_HC_AUTH_MULTISIG" ] || { echo "cut-chain22: this rand-node's multisig auth guest is $HC_AUTH_MULTISIG_REPORTED, not EXPECT_HC_AUTH_MULTISIG $EXPECT_HC_AUTH_MULTISIG — another build's guest" >&2; exit 1; }
echo "cut-chain22: this rand-node reports hc_bundle $HC_REPORTED, hc_auth $HC_AUTH_REPORTED, hc_auth_multisig $HC_AUTH_MULTISIG_REPORTED (= EXPECT_HC_AUTH_MULTISIG)"
# `genesis --multisig` prints `  multisig <id> <balance> RAND, 5 of 6 signers`: the same id, the same balance, 5 of 6.
said=$(sed -n 's/^  multisig \([0-9a-f]\{64\}\) .*/\1/p' "$TMP/genesis.out")
[ "$said" = "$TREASURY_ID" ] || { echo "cut-chain22: rand-node genesis --multisig printed treasury id '${said}', the offline derivation $TREASURY_ID" >&2; exit 1; }
said_bal=$(sed -n "s/^  multisig [0-9a-f]\{64\} \([0-9.]*\) RAND, $TREASURY_THRESHOLD of $TREASURY_SIGNERS signers\$/\1/p" "$TMP/genesis.out")
want_bal=$(python3 -c 'import os,sys; exec(os.environ["UNITS_PY"]); print(fmt(int(open(sys.argv[1]).read())))' "$TMP/treasury-balance")
[ -n "$said_bal" ] && [ "$said_bal" = "$want_bal" ] || { echo "cut-chain22: rand-node genesis printed the treasury as '${said_bal:-nothing}' RAND ($TREASURY_THRESHOLD of $TREASURY_SIGNERS), TREASURY says $want_bal RAND" >&2; exit 1; }
echo "cut-chain22: rand-node genesis --multisig prints the same treasury id and $said_bal RAND, $TREASURY_THRESHOLD of $TREASURY_SIGNERS"
export HC_REPORTED HC_AUTH_MULTISIG_REPORTED
# Built in $TMP; lands at $OUT only once it has passed every check, `init` and the field probe.
FINAL_OUT=$OUT; OUT=$TMP/genesis.json; export OUT

py_splice
# OPS-6 (docs/deploy.md, "Cut policy" / "Key separation"): while deploy/key-separation says
# `met: no`, the finished file must carry `"testnet": true` (py_splice asserts it too).
require_key_separation_or_testnet "$OUT"
echo "cut-chain22: key separation: $(sed -n 's/^met:[[:space:]]*//p' deploy/key-separation | head -1) — the finished file carries testnet: true (OPS-6)"

INIT=$("$NODE" init --datadir "$TMP/probe" --genesis "$OUT")
echo "$INIT"
HASH=$(printf '%s\n' "$INIT" | sed -n 's/.*genesis \([0-9a-f]\{64\}\).*/\1/p')
[ -n "$HASH" ] || { echo "cut-chain22: rand-node init printed no genesis hash" >&2; exit 1; }
[ "$HASH" != "$CHAIN21_HASH" ] || { echo "cut-chain22: init derived chain 21's hash" >&2; exit 1; }
grep -q "(chain id $CHAIN_ID)" <<<"$INIT" || { echo "cut-chain22: init does not say chain id $CHAIN_ID" >&2; exit 1; }
# What `init` prints of chain 21's carried gas fields: its gas line names the ceilings and the byte load.
grep -qF "ceiling $MAX_GAS_PRICE/$MAX_BYTE_PRICE, byte load paying" <<<"$INIT" \
  || { echo "cut-chain22: init's gas line does not say 'ceiling $MAX_GAS_PRICE/$MAX_BYTE_PRICE, byte load paying'" >&2; exit 1; }
HASH2=$("$NODE" init --datadir "$TMP/probe2" --genesis "$OUT" | sed -n 's/.*genesis \([0-9a-f]\{64\}\).*/\1/p')
[ "$HASH2" = "$HASH" ] || { echo "cut-chain22: init re-derived $HASH2, first $HASH" >&2; exit 1; }
# `init` prints no line for the new fields — but it has run Genesis::validate over them
# (PerpsConfig::check's max_window_heights range and engine height bound, max_accounts ≥ the
# seeded accounts). The field probe proves each is in the hash, and `check-limits` reads them back
# from a running node (rand_getPerps, rand_getLimits.multisig, rand_getTokens; refuse_panics
# through the hash alone).
probe_fields "$OUT" "$HASH"
# Issue #166: the row chain $CHAIN_ID needs in CHAIN_CONSTRAINT_SETS, at this tree's
# BUILD_CONSTRAINT_SET (the vendored zkVM's, or check-constraint-set.sh refuses) — and at this
# binary's, where its init wrote the marker: a NODE of another set was not built from this
# checkout, and the cut refuses before the file lands rather than print a row with the wrong set.
BIN_SET=$(binary_constraint_set "$TMP/probe")
CS_ROW=$(deploy/check-constraint-set.sh --chain "$CHAIN_ID" --genesis-hash "$HASH" ${BIN_SET:+--binary-set "$BIN_SET"} --print-row)
[ -n "$BIN_SET" ] || echo "cut-chain22: ⚠ $NODE's init wrote no constraint-set marker (a build before the guard): the row's set is this tree's BUILD_CONSTRAINT_SET, not checked against the binary" >&2

if [ "${DRY_RUN:-}" = 1 ] && [ "${DRY_RUN_NO_PROBE:-}" != 1 ]; then
  # A loopback probe node: 127.0.0.1 only, no bootstrap, no mDNS, a throwaway key, a temp datadir.
  read -r P2P RPCP < <(python3 -c 'import socket
s=[socket.socket() for _ in range(2)]
[x.bind(("127.0.0.1",0)) for x in s]; print(*[x.getsockname()[1] for x in s])')
  "$NODE" keygen --out "$TMP/probe-node.key.json" >/dev/null
  "$NODE" run --datadir "$TMP/probe" --key "$TMP/probe-node.key.json" --listen "/ip4/127.0.0.1/tcp/$P2P" \
    --rpc "127.0.0.1:$RPCP" --no-mdns > "$TMP/probe-node.log" 2>&1 &
  PROBE_PID=$!
  for _ in $(seq 1 60); do
    curl -s -m 2 -X POST "127.0.0.1:$RPCP" -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"rand_getHealth","params":[]}' | grep -q result && break
    kill -0 "$PROBE_PID" 2>/dev/null || { echo "cut-chain22: the loopback probe node exited: $(tail -3 "$TMP/probe-node.log") — a genesis with hc_auth_multisig needs the msauth verifier key: RAND_MSAUTH_VK=<msauth-vk-production.bin> (crates/randprotocol-zkvm/keys/)" >&2; exit 1; }
    sleep 1
  done
  echo "cut-chain22: loopback probe node up on 127.0.0.1:$RPCP — check-limits:"
  CHECK_RPC=http://127.0.0.1:$RPCP CHECK_GENESIS=$OUT EXPECT_GENESIS_HASH=$HASH TREASURY_ID=$TREASURY_ID py_check_limits
  kill "$PROBE_PID" 2>/dev/null || true; wait "$PROBE_PID" 2>/dev/null || true; PROBE_PID=
fi

[ ! -e "$FINAL_OUT" ] || { echo "cut-chain22: $FINAL_OUT appeared during the cut — refusing to overwrite it" >&2; exit 1; }
cp "$OUT" "$FINAL_OUT"; OUT=$FINAL_OUT
CS_RECORDED="appended to $CUT_RECORD as constraint-set-row:, an OPEN item"
record_constraint_set_row "$CUT_RECORD" "$CS_ROW" || CS_RECORDED="⚠ NOT written to $CUT_RECORD (append failed) — copy it there by hand"
BC_RECORDED="no beacon (BLOCK CONTEXT SKIPPED)"
if [ -z "${BLOCK_CONTEXT_SKIPPED:-}" ]; then
  BC_RECORDED="appended to $CUT_RECORD (reference-block-window:, beacon-commit-delay-blocks:, $VALIDATOR_COUNT beacon-commitment: lines, the operator procedure)"
  record_beacon "$CUT_RECORD" "$REFERENCE_BLOCK_WINDOW" "$BEACON_COMMIT_DELAY_BLOCKS" "$TMP/beacon-record.txt" \
    || BC_RECORDED="⚠ NOT written to $CUT_RECORD (append failed) — copy $TMP/beacon-record.txt there by hand"
fi
AD_RECORDED="appended to $CUT_RECORD (address-derivation:)"
record_address_derivation "$CUT_RECORD" || AD_RECORDED="⚠ NOT written to $CUT_RECORD (append failed) — add the address-derivation: line by hand"
TS=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['timestamp_ms'])" "$OUT")
AGE=$(( ( $(date +%s) * 1000 - TS ) / 1000 ))

cat <<EOF

cut-chain22: wrote $OUT (sha256 $(shasum -a 256 "$OUT" | cut -c1-64))
cut-chain22: genesis hash $HASH
cut-chain22: chain id $CHAIN_ID, hc_bundle $HC_REPORTED (guest v3), hc_auth $HC_AUTH_REPORTED, hc_auth_multisig $HC_AUTH_MULTISIG_REPORTED, hardening_v6, consensus_domain 1, no aggregation, no vesting
cut-chain22: limits: max_proof_bytes $MAX_PROOF_BYTES, max_block_bytes $MAX_BLOCK_BYTES (chain 21's; 6 MiB pending the measured msauth proof)
cut-chain22: testnet: true; binding_domain: $BINDING_DOMAIN; proof_window_blocks: $PROOF_WINDOW_BLOCKS
cut-chain22: gas: $GAS_PRICE/gas, $BYTE_PRICE/KiB, bundle limit $BUNDLE_GAS_LIMIT, dynamic $GAS_DYNAMIC, ceilings $MAX_GAS_PRICE/$MAX_BYTE_PRICE, byte load $GAS_BYTE_LOAD
cut-chain22: envelope_bytes $ENVELOPE_BYTES — every genesis note sealed in the 1 860-B form
cut-chain22: bridge.fees: mint $BRIDGE_MINT_BPS bps, burn $BRIDGE_BURN_BPS bps, recipient fingerprint $FEE_RECIPIENT_FINGERPRINT (set 11, from $FEE_RECIPIENT_FILE)
cut-chain22: addresses: constraint set 11 — every payout, alloc, zUSD holder and faucet recipient derived by WALLET22 (sha256 $WALLET22_SHA256) from its key file (given: ${SET11_GIVEN:-none}); $AD_RECORDED
cut-chain22: staking: chain 21's (max_stake_entry_bps_per_epoch $STAKE_ENTRY_BPS, admission_by_vote); no slashing
cut-chain22: program_state: cell_fee $PROGRAM_STATE_CELL_FEE$([ -n "${AUDIT_V10_SKIPPED:-}" ] && echo ", refuse_panics SKIPPED — NOT what chain 22 will be" || echo ", refuse_panics true (PST-1)")
cut-chain22: tokens: incremental_root true (TOK-1)
cut-chain22: block context: $([ -n "${BLOCK_CONTEXT_SKIPPED:-}" ] && echo "SKIPPED — NOT what chain 22 will be" || echo "program_state.reference_block_window $REFERENCE_BLOCK_WINDOW (#168) — OWNER VALUE TO CONFIRM (OPEN 9)")
cut-chain22: beacon: $([ -n "${BLOCK_CONTEXT_SKIPPED:-}" ] && echo "SKIPPED — NOT what chain 22 will be" || echo "$VALIDATOR_COUNT commitments from $BEACON_TSV, commit_delay_blocks $BEACON_COMMIT_DELAY_BLOCKS (#189) — OWNER VALUE TO CONFIRM (OPEN 10); $BC_RECORDED")
cut-chain22: fees: $FEES_JSON (no subsidy_net_of_fees: aggregation is refused until re-measured)
cut-chain22: perps: $([ -n "${PERPS_SKIPPED:-}" ] && echo "SKIPPED (no PERP_PROVER) — NOT what chain 22 will be" || echo "BTC-PERP on zUSD (asset 1), lot 100000, tick 100000000, 20x, maintenance 250 bps, fees 5/2 bps; max_tier 18, 24 inputs a block, 64 blocks a proof, min deposit 100000000 (1 zUSD)")
cut-chain22: perps audit v10: $([ -n "${PERPS_SKIPPED:-}${AUDIT_V10_SKIPPED:-}" ] && echo "SKIPPED — NOT what chain 22 will be" || echo "bound_payouts true (PERP-6), initial_collateral absent (0), sparse_windows true + max_window_heights $PERPS_MAX_WINDOW_HEIGHTS (PERP-101), engine_program_log_height $ENGINE_PROGRAM_LOG_HEIGHT (CON-60), max_pending_digests $PERPS_MAX_PENDING_DIGESTS (PERP-5, decided 2026-11-05), state_proof_keys: the four tier-18 keys from $PERPS_KEY_DIR (CON-601)")
cut-chain22: perps engine_hc: $([ -n "${PERPS_SKIPPED:-}" ] && echo "SKIPPED" || echo "$EXPECT_ENGINE_HC ($PERP_IMAGE)")
cut-chain22: PERPS GENESIS ROOT ${PERP_GENESIS_ROOT:-SKIPPED}
cut-chain22: multisig: create_fee $MULTISIG_CREATE_FEE (1 RAND)$([ -n "${AUDIT_V10_SKIPPED:-}" ] && echo ", max_accounts SKIPPED" || echo ", max_accounts $MULTISIG_MAX_ACCOUNTS (MSA-4)"); the treasury $TREASURY_THRESHOLD of $TREASURY_SIGNERS (six new signers, none of chain 21's), $(python3 -c 'import os,sys; exec(os.environ["UNITS_PY"]); print(fmt(int(open(sys.argv[1]).read())))' "$TMP/treasury-balance") RAND carried from chain 21's multisig register (= its multisig_rand_held), salt $(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["accounts"][0]["salt"])' "$TMP/multisig.json")
cut-chain22: TREASURY ID $TREASURY_ID
cut-chain22: $VALIDATOR_COUNT validators × $STAKE_RAND RAND (quorum $VALIDATOR_QUORUM; chain 21's 26 without $DROPPED_VALIDATORS, whose chain-21 stake is not recreated); faucet minters: $FAUCET_MINTERS
cut-chain22: bridge: $(python3 -c "import json,sys;b=json.load(open(sys.argv[1]))['bridge'];print('emitters', json.dumps(b['emitters'], sort_keys=True), '| min_inbound_sequence', json.dumps(b['min_inbound_sequence'], sort_keys=True), '| burn_sequence', b['burn_sequence'], '| guardian set', b['guardian_set_index'], '| rotation', json.dumps(b['rotation']))" "$OUT")
cut-chain22: carried beside the notes: chain 21's multisig register RAND (into the new 5-of-6 treasury; chain 21's account, id and signers are replaced) and its perps exchange, empty (the same genesis root).
cut-chain22: NOT carried: shielded notes of wallets the operator does not hold, any unwithdrawn validator rewards, program vaults (durian's AMM is redeployed; PROGRAM_VAULTS_DROPPED_OK) and anything an override named — the cut record's drops: line.
cut-chain22: next: the second operator rebuilds the hash from this file on another machine and writes \`second-hash: $HASH\` into $CUT_RECORD — deploy/cutover-fleet-chain22.sh (to be derived from chain 21's) push refuses without it.
cut-chain22: record in $CUT_RECORD: the genesis hash, the TREASURY ID and the PERPS GENESIS ROOT above (treasury-id: / perps-genesis-root: lines).
cut-chain22: CONSTRAINT-SET ROW — OPEN (issue #166): add this line to CHAIN_CONSTRAINT_SETS in crates/randprotocol-node/src/constraint_set.rs (raise the array's length), run \`cargo test -p randprotocol-node --lib constraint_set\`, commit; $CS_RECORDED; check-limits (next line) refuses until the tree has it:
    $CS_ROW
cut-chain22: before each validator's node starts, ON ITS HOST: deploy/check-beacon-seed.sh --genesis $OUT --datadir <datadir> --key <node key> (its beacon.seed.json opens its genesis commitment); after the start, the same with --rpc 127.0.0.1:8545
cut-chain22: after launch: NODE=… $0 check-limits <first node's RPC> $OUT   (before the first bundle, deposit and state proof)
cut-chain22: operations: msauth-vk-production.bin (sha256 168d79a8…71b3, constraint set 11) and the four perp-vk-production-t18-*.bin (perps.state_proof_keys, CON-601) beside rand-node on every chain-22 node; NTP on every validator (perps block time is consensus input); a perp-view service and a prover host (~22 GB a proof) whose perp-prover builds sparse jobs (durian 28cebfb+); token collateral is outside the supply audit (M6).

⚠  Stamped $AGE s ago; the chain's clock starts there. Launch within MINUTES, or delete $OUT and re-cut.
EOF
[ "${DRY_RUN:-}" != 1 ] || echo "cut-chain22: DRY RUN — every step above ran on synthetic inputs; $OUT is NOT chain 22, launch nothing from it. max_window_heights $PERPS_MAX_WINDOW_HEIGHTS and max_accounts $MULTISIG_MAX_ACCOUNTS are $([ -n "$DRY_PLACEHOLDERS" ] && echo "PLACEHOLDERS ($DRY_PLACEHOLDERS)" || echo "the operator's").$([ -n "${PERPS_SKIPPED:-}" ] && echo ' ⚠ PERPS SKIPPED.')$([ -n "${AUDIT_V10_SKIPPED:-}" ] && echo ' ⚠ AUDIT_V10 SKIPPED.')$([ -n "${BLOCK_CONTEXT_SKIPPED:-}" ] && echo ' ⚠ BLOCK CONTEXT SKIPPED.')"
