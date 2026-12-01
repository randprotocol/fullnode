#!/usr/bin/env bash
# deploy/sync-zkvm.sh — copy the research zkVM into crates/randprotocol-zkvm. Run from the repo root.
#
# Local additions (executor.rs, codec.rs, address.rs, call_envelope.rs, hidden.rs, the extended
# guests.rs and asm.rs, tests/executor.rs, tests/shielded.rs, tests/call_envelope.rs,
# tests/hidden_bundle.rs, tests/hidden_cheating.rs) are preserved;
# machine.rs gets a small post-sync patch exposing log_ext_degrees_pub (constraint set 6: now a
# seven-argument (tier, program_log_height, input_log_height, keccak_log_height,
# sha256_log_height, public_log_height, mem_log_height) function — see the cs6 patch comment
# below). tests/asm.rs, tests/backend.rs, tests/cheating.rs, tests/e2e.rs, tests/emulator.rs,
# tests/isa.rs, tests/keccak.rs, tests/sha256.rs, tests/tables.rs, tests/zk.rs, the four
# tests/evm_*.rs, the four tests/sbpf_*.rs and tests/common/ are vendored wholesale, as before.
#
# Shielded pool S1: the note layer — `notes.rs`, `viewing.rs`, `ledger.rs` — IS vendored now. The
# node's shielded pool is built on exactly the research crate's note commitments, nullifiers,
# key hierarchy, envelope format and commitment tree, so a second hand-written copy on this side
# would be a soundness bug waiting to happen; `crates/randprotocol-zkvm/Cargo.toml` therefore carries
# `ml-kem`/`chacha20poly1305` (the same pinned versions upstream uses) and `src/lib.rs` names the
# three modules. Node-specific code that bridges them to `randprotocol-core`'s pure data types lives in
# the hand-maintained `src/address.rs`; the three vendored files are never hand-edited.
#
# Still not vendored: arx.rs (no longer exists upstream since M3.3's Poseidon2 switch, kept in the
# exclude list anyway, harmless); lib.rs and main.rs (hand-maintained on this side — they name
# modules that only exist on one side or the other); and, on the test side, `tests/viewing.rs` and
# `tests/bundle.rs`. Those two are excluded purely for runtime: each proves several `bundle`/
# `transfer` guests at tier 14 and takes minutes, so they stay upstream, where they are the
# authority on the note layer's behaviour. `crates/randprotocol-zkvm/tests/shielded.rs` is this side's
# own, much smaller check that the vendored layer agrees with `randprotocol-core`'s types (trees, the
# pinned `hc_bundle`, one end-to-end bundle proof).
#
# `hash.rs` IS vendored (M3.4): it is core, not note-layer-specific — the program digest `hc`
# `isa::Program::digest` computes and the `POSEIDON2` syscall's reference sponge both live there.
# M4.1 added a second sponge, `input_digest` (`H_IN`, the salted private-input commitment), which
# reads a second domain tag the same way `program_digest` does, and constraint set 6 a third,
# `public_digest` (`H_PUB`, the unsalted public-segment commitment, tag `notes::domain::PUB`).
# All three tags live in `notes.rs` upstream (`notes::domain::{HC, IN, PUB}`) and
# `tables/cpu.rs`'s matching in-circuit copies of them; all are still patched below to local
# `hash::{HC_DOMAIN, IN_DOMAIN, PUB_DOMAIN}` constants. That patch predates the note layer being
# vendored and is deliberately kept rather than reverted: it is one `sed` line per tag plus a
# three-constant insertion, whereas reverting it would mean re-patching
# `hash.rs`/`tables/cpu.rs` in the opposite direction on every resync. What keeps the two copies
# honest is `tests/shielded.rs`, which asserts all three `notes::domain` tags equal the
# `hash::*_DOMAIN` constants — now that `notes.rs` is vendored, a drifting tag is a test failure
# on this side rather than a silent divergence.
#
# M4.1 also vendors `tables/input.rs` (new — the salted-input-commitment witness table) and picks
# up `isa.rs`'s new `Program::from_flat_binary`/`to_flat_binary` loader automatically, since
# `isa.rs` is not excluded. `guests.rs` IS excluded (hand-maintained), so upstream's new
# `guests::compiled` module — `tests/e2e.rs` (vendored wholesale) now calls
# `guests::compiled::fib()` — is mirrored by hand into the local `guests.rs`, with its
# `include_bytes!` path adjusted for this crate's shallower layout (`guests-compiled/` sits
# directly under `crates/randprotocol-zkvm/`, not two levels up as it does from `research/src/`). The
# compiled binary itself, `guests-compiled/bin/fib.bin`, is not part of `research/src` or
# `research/tests` either, so it needs its own copy step (below) rather than riding along with
# either rsync.
#
# M4.2 (constraint set 5, upstream ffd9e1e) changes five things this script has to know about.
# (1) A ninth AIR table, `tables/keccak.rs` (Keccak-f[1600]), plus its host reference `src/keccak.rs`
# and its own `tests/keccak.rs`: all three ride along with the two rsyncs, but `src/lib.rs` is
# hand-maintained on this side, so `pub mod keccak;` has to be added there by hand, and
# `crates/randprotocol-zkvm/Cargo.toml` needs upstream's `p3-keccak = "=0.7.0"` (the table's AIR) and the
# `hex = "0.4"` dev-dependency `tests/keccak.rs`'s known-answer vectors use.
# (2) The keccak table is *optional per proof*: `Proof::keccak_log_height == 0` means the batch has
# eight instances and no keccak table at all, and `Proof::mem_log_height` is proof-declared too.
# Both are untrusted words, both are range-checked by `machine::check_declared_heights` before
# anything is sized from them — the chain executor calls that same function rather than restating
# its rules (`src/executor.rs`).
# (3) `Machine::verifier_key` is keyed on four components now, `(tier, program_log_height,
# input_log_height, keccak_log_height)`, while `log_ext_degrees` takes five (the declared
# `mem_log_height` as well, which `verifier_key` deliberately does not take — every valid memory
# height yields the same `CommonData`). The `log_ext_degrees_pub` patch below follows both.
# (4) The 2026-09-12 zk-audit port (ZC1/ZC2 cpu hash row-group entry gates and the HASH_FIN pin,
# ZM2's additive memory sort key, ZM3's `Instr::encode` immediate-range asserts, ZM4's Poseidon2
# pointer bound, ZH1-ZH4's tier/length caps) arrives entirely through the rsyncs — nothing here.
# (5) The production FRI profile is back to 80 queries / blowup 8 / 20 PoW bits, so proofs are
# ~1.20 MB (tier 10) / ~1.25 MB (tier 12) and a keccak-bearing proof is ~1.91 MB larger. That is
# not a sync-script concern, but it is why `randprotocol-core`'s `MAX_PROOF_BYTES` moved to 2 MiB.
# `guests.rs` and `asm.rs` stay excluded, so M4.2's `guests::compiled::keccak256()`,
# `guests::keccak_demo()` and `asm::call_keccak()` are mirrored by hand into the local copies —
# the vendored `tests/{asm,cheating,e2e,emulator}.rs` call all three by name.
#
# Constraint set 6 (upstream 0200877) carries three upstream milestones and changes five things
# this script has to know about. (1) M4.3 (the EVM guest) and M4.4 (the sha256 table and the
# sBPF guest) ride along in the rsyncs: `src/evm.rs`, `src/sbpf.rs`, `src/sha256.rs`,
# `tables/sha256.rs`, `tests/{evm_u256,evm_storage,evm_interp,evm_abi}.rs`,
# `tests/{sbpf_isa,sbpf_interp,sbpf_elf,sbpf_abi}.rs`, `tests/sha256.rs` and
# `tests/common/{sbpf_oracle,sbpf_elf_builder}.rs`. `src/lib.rs` is hand-maintained, so
# `pub mod {evm,sbpf,sha256}` go in by hand, and `crates/randprotocol-zkvm/Cargo.toml` needs
# upstream's pins: `evm-core`/`sbpf-core` as *path* dependencies (`../../../circuits/
# guests-compiled/{evm-core,sbpf-core}` — beside the repo, like `rand-zkvm-cuda`, but NOT
# optional: `src/evm.rs`/`src/sbpf.rs` are library code) and the dev-dependencies
# `num-bigint = "0.4"`, `revm = "=43.0.2"` (default-features off, `std` on), `sha2 = "=0.10.9"`
# (`compress`), `solana-sbpf = "=0.11.1"` (default-features off). (2) The compiled-guest copy
# step is now four guests (fib, keccak256, evm, sbpf) plus the two assets the vendored sources
# `include!` directly: `evm/contracts/erc20.runtime.hex` (`src/evm.rs`) and
# `sbpf/programs/spl_token.so` (`src/sbpf.rs`). Those includes — and `tests/isa.rs`'s
# `keccak256.bin` one, which arrived with M4.3's image container — spell the path
# `../../guests-compiled/`, upstream's two-levels-up layout; a sed below rewrites them to this
# crate's shallower `../guests-compiled/`, the same adjustment `guests.rs` has always had by
# hand. `tests/sbpf_elf.rs` reads the same `spl_token.so` at *runtime* from
# `env!("CARGO_MANIFEST_DIR")` + `/../guests-compiled/...` and gets the same adjustment spelled
# `"/../guests-compiled/` -> `"/guests-compiled/` (this crate's `guests-compiled/` is inside the
# crate root, not beside it). (3) Constraint set 6 proper: a ninth **mandatory** table, `tables/public.rs` (the
# public input segment, `PUBLIC_DIGEST`/`PUBLIC_READ` buses, `SYS_READ_PUBLIC = 6`, `H_PUB` in
# `pv::PUB0..7` — unsalted, so `Machine::verify_public(hc, public_words, proof)` can recompute
# it), `pv::NUM` 26 -> 34 and cpu `col::WIDTH` 224 -> 275, all of which ride along in the
# rsyncs. `guests.rs`/`asm.rs` being excluded means `guests::compiled::{evm,sbpf}()`,
# `guests::public_echo()`, `guests::sha256_demo()` + `SHA256_DEMO_MSG` and
# `asm::ops::{read_public,call_sha256}()` are mirrored by hand into the local copies, same as
# M4.2's mirrors. (4) `Machine::verifier_key` is a **6-tuple** now, `(tier,
# program_log_height, input_log_height, keccak_log_height, sha256_log_height,
# public_log_height)` — the `log_ext_degrees_pub` patch below is re-anchored on the new
# signature line and its wrapper forwards all seven of `log_ext_degrees`'s arguments.
# (5) The domain-tag inlining gains a third tag: `hash::public_digest`'s header and
# `tables/cpu.rs`'s pubdigest region read `crate::notes::domain::PUB` (= 15), patched below to
# `hash::PUB_DOMAIN` exactly the way `HC`/`IN` already were. One more exclusion joined the
# rsyncs: `call_envelope.rs` (src and tests) is node-local S3 code that arrived after the cs5
# sync script's exclude list was written — without it `--delete` would remove both files.
#
# The hidden-asset bundle (2026-09-19, spec `docs/superpowers/specs/2026-09-19-hidden-asset-bundle-
# design.md`, task H1) adds two more node-local files, both excluded below: `src/hidden.rs` (the
# guest's private-input layout, its digest under domain tag 64 and the wallet's witness builder)
# and `tests/hidden_bundle.rs`. The layout and digest would naturally sit beside `bundle_input`/
# `bundle_digest` in `notes.rs`, but `notes.rs` is vendored and a resync would erase them — so they
# live in their own module; the guest itself is in the (already excluded) `guests.rs`, its prover
# and verifier in `executor.rs`. The digest's tag, 64, was chosen to stay clear of upstream's
# allocation range: `notes::domain` hands out tags sequentially from 1 (upstream is already at 16,
# `KEM_SEED_VERSION`, not vendored here) plus `TEST = 0xff`. `tests/hidden_bundle.rs` asserts the
# tag is outside `1..=0x3f`, not `0xff`, and distinct from every vendored tag, so a resync that
# ever reached it would fail there rather than collide silently.
#
# Task H2 adds `tests/hidden_cheating.rs` (excluded below, same reason): the guest's cheating
# suite — real Production proofs of each spec §6 cheat, which verify but publish a digest the
# ledger refuses, and a seeded mutation fuzz over every private-input word against a host model of
# spec §3.3. Upstream has no such file; without the exclusion `--delete` would remove it.
#
# RPL-3 (perps) adds two node-local files, both excluded below: `src/perps.rs` (the Poseidon2
# domain tags `PERP_BLOCK`/`PERP_STATE`/`PERP_PAYOUTS` = 21/22/23 a perps guest hashes under, and
# the test pinning them to `randprotocol_core::ledger::perps::domain`) and `tests/perps_vectors.rs`
# (the multi-chunk `perp_digest` vectors in `randprotocol-core/tests/vectors/perps-v1.json`). The
# tags first sat in the vendored `notes.rs`'s `domain` module, where a resync would erase them —
# so, like `hidden.rs`, they live in their own module, declared in the hand-maintained `lib.rs`.
# 17–20 are left free between upstream's last tag (16) and these.
#
# Audit v6 HB-4 (issue #100) adds `tests/hidden_trace_forgery.rs` (excluded below, same reason):
# real proofs of an honest v3 bundle run whose traces are edited after emulation — the Merkle
# read-index redirect, a leaf-index bit, a nullifier, an output amount, the derived `pk` — which the
# verifier must refuse, and a real v3 proof in a real `Ledger` under another binding, anchor or
# `auth_commit`. Upstream has no such file.
#
# Delegated proving, Phase 2 (spec `docs/superpowers/specs/2026-09-28-delegated-proving-design.md`
# §4) adds `src/auth.rs` (the auth guest's input layout and `c = H(AUTH, nk, salt)`, node-local tag
# 65) and `tests/auth*.rs` (the P2-0 spike and what follows it), both excluded below for the same
# reason; the guest itself is `guests::auth()` in the already-excluded `guests.rs`.
# CON-601 adds `tests/perp_vk.rs` (excluded below): the chain-22 pinned state-proof key files'
# checks, against `executor::perp_vk` in the (already excluded) `executor.rs`.
#
# Audit finding ZKV-2 (circuits 224960c): the Poseidon2 round constants are a committed literal
# table, `src/poseidon2_constants.rs`, instead of a seeded `StdRng` draw (`rand` does not promise
# `StdRng` is stable across releases, so a dependency bump could have moved every hash). The file
# rides along with the src rsync; `src/lib.rs` is hand-maintained, so `pub mod poseidon2_constants;`
# went in by hand. The numbers are the old draw's, so no hash moves (the `hc` pins in
# `tests/shielded.rs` and `rand-node`'s `the_genesis_hash_is_pinned` are what show it).
# `rand-zkvm-cuda` compiles the *circuits* checkout's copy of the same file by `#[path]` (it
# cannot depend on the research crate); the two are one file as long as this crate is synced from
# the checkout it builds against. That sync took the ZKV-2 hunks only: research's older drift
# (`notes.rs`/`viewing.rs`'s `KEM_SEED_VERSION`, `ledger.rs`'s comments, `tests/{evm,sbpf}_abi.rs`
# and the new `tests/{evm,sbpf}_rt.rs`) and recursion's two hand-fixed files were restored after
# it, as before.
#
# Constraint set 7 (circuits `b9ffc39`, fullnode v0.6.1) needs nothing new from this script beyond
# the two hand mirrors every cs has needed: `asm::ops::call_poseidon2_len` and
# `guests::poseidon2_len_demo` (HCS-4's `SYS_POSEIDON2_LEN = 7`). The new `tables/blind.rs` rides
# the rsync as a submodule of `tables/`; `key_derivation_v2.rs` was already named in `lib.rs`. The
# research drift earlier syncs restored by hand is settled: `tests/{evm,sbpf}_abi.rs` are taken
# whole (the evm one drives `evm_core::ffi`, so `evm-core` is a dev-dependency again with its `ffi`
# feature, as upstream has it), while `tests/{evm,sbpf}_rt.rs` are excluded above — they test
# upstream's sibling `evm-rt`/`sbpf-rt` crates through paths relative to `research/`
# (`../evm-rt`, `../guests-compiled/...`) that do not exist from this crate's root. `ledger.rs`'s
# RAND comments and recursion's two hand fixes are restored after the rsync, as before.
#
# Constraint set 8 (circuits `f95a1ce`, branch `feat/cs8-gas`, the gas model — fullnode spec
# 2026-09-28 §4.2): the gas meter `src/gas.rs` (`gas_of`, `row_gas`, `gas_max`, the weights) and
# its `tests/gas.rs` ride the rsyncs; `src/lib.rs` is hand-maintained, so `pub mod gas;` went in
# by hand. The rest is in vendored files: the cpu `GAS` column, `pv::GAS = 34`/`pv::NUM = 35`,
# `ProveOptions.gas_limit`, `VerifyError::GasLimit`, `ProveError::GasLimitBelowRun`/
# `GasLimitAboveHeader`. One signature moved under the local (excluded) `executor.rs`:
# `machine::build_traces_salted` takes an explicit `gas_limit` now, so the executor calls
# `build_traces_salted_with(.., ProveOptions::default())` — the header's own ceiling
# (`gas::gas_max`), what every `Machine::prove*` declares by default. No patch below changed.
# The recursion section at `f95a1ce` is byte-identical to `b9ffc39`'s; the rVM's own cs8 re-pin
# landed at `6d4f124` (the 35-word-per-proof aggregate interface and the staged-absorb sponge fix;
# the research section is unchanged since `f95a1ce`) and is vendored by the recursion section below.
# Then at `18c2627` (the cs8 final review): `gas::gas_max` gains the Poseidon2 absorb term
# `2^(t−2)` (tier-14 hash-free ceiling 16 383 → 20 479, tier 10 1 023 → 1 279), the tier is clamped
# and `check_public_values` refuses a tier outside `TIERS`; sister GAS cheating tests. The rVM is
# unchanged; only its fixture cache's GAS values (so the stub interface list and digest) moved.
# Then at `75b7893` (circuits main, the merge of `fix/cs6-2` = `feat/rvm-phase2`, 2026-10-04): research
# is byte-identical to `aeacf31`'s apart from `license = "GPL-3.0-only"` in its manifest (the LICENSE
# commit `bf15bbb`, also in `rand-zkvm-cuda/Cargo.toml` — which is why `CUDA_REV` has to move to
# `75b7893` with it) and its AGENTS.md; the rVM is what moved (the recursion section below).
# Then at `5ff7676` (circuits main, the merge of `feat/rvm-quotient-layout`, 2026-10-05): research
# is byte-identical to `75b7893`'s apart from its AGENTS.md; the rVM is what moved (the recursion
# section below). `5ff7676` was synced before it was pushed to zkp-circuits, with
# `CUDA_REV=75b78938c5b81851cad3fe2d21de1f8378360bc1` (the pushed commit; `rand-zkvm-cuda/` and
# `research/src/poseidon2_constants.rs` are identical between the two), so `CIRCUITS_PIN` names
# `5ff7676` while both manifests' `rand-zkvm-cuda` rev stays `75b7893` — the split CI's provenance
# job allows, since it checks the backend is the same at both.
#
# Constraint set 9 (circuits `57fb9dc`, branch `feat/private-multisig`: rVM phase 4's Merkle spans
# and the MODQ chip, private multisig phase 4; fullnode spec 2026-10-11-private-multisig-phase4
# §4–§5): research gains `src/{modq,msauth,dilithium_host}.rs` (named in the hand-maintained
# `lib.rs`), `src/tables/modq.rs`, the `dilithium-verify` and `msauth` guests (copied by the guest
# loop) and a third vendored crate, `guests-compiled/dilithium-core` (no dependencies; the workspace
# excludes it like the other two). The hand mirrors: `asm::ops::call_modq` and
# `guests::compiled::{dilithium_verify, msauth}`. Upstream's forge hooks sit behind a `cheating`
# feature this crate declares but the node never enables: `tests/modq_cheating.rs` (its only user)
# is excluded, `tests/common/modq_harness.rs` is `#[cfg(feature = "cheating")]` in `common/mod.rs`,
# and `tests/cheating.rs` was split upstream to need no feature; the hooks guard below enforces it.
# `tests/{dilithium,msauth,modq_reference}.rs` (the Dilithium KAT suite) need the dev-dependencies
# `crystals-dilithium = "=2.0.0"` and `sha3 = "=0.10.9"`. 57fb9dc was synced unpushed with
# `CUDA_REV=71e1a0411748cbb7ba74b204acaafe37587e613a` (backend and constants identical). The rVM
# moved on purpose (the recursion section below), so `crates/randprotocol-rvm` is NOT reverted.
#
# Audit v6 PROC-2 (issue #109, 2026-10-01): a clone of this repository alone has to build, so no
# manifest here may name a path outside the repository — cargo loads every path dependency's
# manifest, optional or not, and `cargo metadata` failed on the first sibling path a lone clone
# lacked. Two things changed. (1) `evm-core` and `sbpf-core` (circuits' `guests-compiled/`, no
# dependencies of their own) are VENDORED: the section after the guest copy below copies the two
# crates whole, less `Cargo.lock` and `target/`, into `vendor/circuits/<crate>/`, lists every file
# in `vendor/circuits/SHA256SUMS` and names the circuits commit in `vendor/circuits/PROVENANCE.md`,
# the same manifest-and-pin shape `guests-compiled/` has (`tests/guest_provenance.rs` holds both
# copies to their manifests and both pins to ci.yml's `CIRCUITS_PIN`; CI's `guest-provenance` job
# byte-compares both against circuits at the pin). The two crates' manifests carry their own
# `[workspace]` table (they are workspace roots upstream, so the guests' target builds never sweep
# research in); the root `Cargo.toml` lists them under `[workspace] exclude` for that reason, and
# the workspace depends on them by path like any external crate. (2) The CUDA backend
# `rand-zkvm-cuda` is still NOT vendored (it `#[path]`-includes research's
# `poseidon2_constants.rs` and carries the kernels); both manifests that name it
# (`crates/randprotocol-zkvm/Cargo.toml`, hand-maintained, and `crates/randprotocol-rvm/Cargo.toml`,
# written by the recursion section below) take it as an optional GIT dependency on the public
# zkp-circuits repository at `CUDA_REV`, which cargo fetches itself (a few MB; the revision goes
# into Cargo.lock whether or not a cuda feature is on). `CUDA_REV` defaults to the circuits commit
# being synced and must be reachable from the public remote, or every `cargo metadata` fails until
# it is pushed: set `CUDA_REV=<pushed commit>` to sync research from a commit that is not pushed
# yet, and the script checks that `rand-zkvm-cuda/` and `research/src/poseidon2_constants.rs` are
# identical between the two (CI's `guest-provenance` job checks the same). Building with
# `--features cuda` / `mock-cuda` / `reference-backend` needs no sibling checkout any more.
set -euo pipefail
SRC=${1:-../circuits/research}
DST=crates/randprotocol-zkvm
# Issue #166: the vendored zkVM's constraint set before anything is copied; the script's last
# step prints it beside the one after and fails if the node's BUILD_CONSTRAINT_SET was left behind.
CS_BEFORE=$(sed -n 's/^pub const CONSTRAINT_SET: u32 = \([0-9][0-9]*\);.*$/\1/p' "$DST/src/machine.rs" 2>/dev/null || true)
mkdir -p "$DST/src" "$DST/tests"
rsync -a --delete --exclude target --exclude .git --exclude Cargo.lock --exclude rust-toolchain.toml \
      --exclude executor.rs --exclude codec.rs --exclude guests.rs --exclude asm.rs \
      --exclude address.rs --exclude arx.rs --exclude call_envelope.rs --exclude hidden.rs --exclude auth.rs \
      --exclude perps.rs --exclude pq_kem.rs \
      --exclude lib.rs --exclude main.rs "$SRC/src/" "$DST/src/"
# Tests: the node-side suites above are this side's. `agents_counts.rs` (constraint set 11) counts
# circuits' own `research/AGENTS.md`, which is not vendored, so it is not copied either.
rsync -a --delete --exclude executor.rs --exclude shielded.rs --exclude call_envelope.rs \
      --exclude viewing.rs --exclude bundle.rs --exclude hidden_bundle.rs \
      --exclude hidden_cheating.rs --exclude hidden_trace_forgery.rs --exclude guest_provenance.rs --exclude 'auth*.rs' --exclude evm_rt.rs --exclude sbpf_rt.rs \
      --exclude perps_vectors.rs --exclude modq_cheating.rs --exclude perp_vk.rs \
      --exclude counter_rng.rs --exclude decode_memo.rs --exclude agents_counts.rs --exclude invoke_at_context.rs \
      "$SRC/tests/" "$DST/tests/"
[ -f "$DST/src/guests.rs" ] || cp "$SRC/src/guests.rs" "$DST/src/guests.rs"
# M4.1/M4.2: vendor the compiled guest binaries the vendored `tests/e2e.rs` and the local
# `guests::compiled::{fib,keccak256}()` (see the header comment) need — `fib.bin` since M4.1,
# `keccak256.bin` since M4.2. Constraint set 6 extends the set to four: `evm.bin` (M4.3) and
# `sbpf.bin` (M4.4) join them, plus the two assets the *vendored* sources `include!` directly —
# `evm/contracts/erc20.runtime.hex` (`src/evm.rs`'s test contract) and
# `sbpf/programs/spl_token.so` (`src/sbpf.rs`'s `SPL_TOKEN_ELF`). They live beside `research/`,
# not inside it, so `$SRC/../guests-compiled` — fail loudly rather than leaving a stale/missing
# binary that only shows up as a runtime `include_bytes!` compile error far from this script.
mkdir -p "$DST/guests-compiled/bin" "$DST/guests-compiled/evm/contracts" "$DST/guests-compiled/sbpf/programs"
# Constraint set 11 (circuits 76a48dc) adds a seventh: `evm-v1.bin`, the EVM guest under storage
# layout 1 (ZKVM-105), which research's `guests::compiled::evm_images()` `include_bytes!`s beside
# `evm.bin`.
for GUEST in fib keccak256 evm evm-v1 sbpf dilithium-verify msauth; do
  BIN_SRC="$SRC/../guests-compiled/bin/$GUEST.bin"
  if [ ! -f "$BIN_SRC" ]; then
    echo "sync-zkvm.sh: expected compiled guest binary at $BIN_SRC — not found" >&2
    exit 1
  fi
  cp "$BIN_SRC" "$DST/guests-compiled/bin/$GUEST.bin"
  [ -f "$BIN_SRC.sha256" ] && cp "$BIN_SRC.sha256" "$DST/guests-compiled/bin/$GUEST.bin.sha256" || true
done
for ASSET in evm/contracts/erc20.runtime.hex sbpf/programs/spl_token.so; do
  if [ ! -f "$SRC/../guests-compiled/$ASSET" ]; then
    echo "sync-zkvm.sh: expected guest asset at $SRC/../guests-compiled/$ASSET — not found" >&2
    exit 1
  fi
  cp "$SRC/../guests-compiled/$ASSET" "$DST/guests-compiled/$ASSET"
done
# Audit CS6-1: the manifest. `guests-compiled/SHA256SUMS` lists every file just copied and
# `guests-compiled/PROVENANCE.md`'s `circuits: <commit>` line names the circuits commit they came
# from; `tests/guest_provenance.rs` (excluded from the rsync above) holds the copies to both and
# the commit to ci.yml's `CIRCUITS_PIN`, and CI byte-compares the copies with circuits at that pin
# and rebuilds the guests there. A copy taken from uncommitted circuits files would be named after
# a commit it is not from, so that is refused. The rest of PROVENANCE.md (per-file table, the two
# third-party assets' origins) is prose: check it by hand when a guest or asset changes.
CIRCUITS_ROOT="$SRC/.."
if [ -n "$(git -C "$CIRCUITS_ROOT" status --porcelain -- guests-compiled/bin guests-compiled/evm/contracts guests-compiled/sbpf/programs 2>/dev/null)" ]; then
  echo "sync-zkvm.sh: circuits' guests-compiled/ has uncommitted changes; PROVENANCE.md would name a commit these files are not from" >&2
  exit 1
fi
CIRCUITS_COMMIT=$(git -C "$CIRCUITS_ROOT" rev-parse HEAD)
( cd "$DST/guests-compiled" && find . -type f ! -name SHA256SUMS ! -name PROVENANCE.md | sed 's|^\./||' | LC_ALL=C sort \
    | while read -r f; do shasum -a 256 "$f"; done > SHA256SUMS )
sed -i '' "s|^circuits: .*|circuits: $CIRCUITS_COMMIT|" "$DST/guests-compiled/PROVENANCE.md"
echo "guests-compiled/SHA256SUMS regenerated; PROVENANCE.md names circuits $CIRCUITS_COMMIT — set ci.yml's CIRCUITS_PIN to it in the same commit"
# Audit v6 PROC-2 (#109): the two interpreter cores, vendored whole (see the header). Copied from
# the same checkout and refused under the same uncommitted-changes rule as the guests above, so
# `vendor/circuits/PROVENANCE.md` names a commit the files are from. `Cargo.lock` is dropped (the
# workspace's lock is the one cargo reads) and `target/` is never copied. Their manifests are
# taken verbatim, `[workspace]` table included: the root `Cargo.toml` excludes the two paths from
# membership, which is what lets a package with its own `[workspace]` sit inside this one.
VENDOR=vendor/circuits
if [ -n "$(git -C "$CIRCUITS_ROOT" status --porcelain -- guests-compiled/evm-core guests-compiled/sbpf-core guests-compiled/dilithium-core 2>/dev/null)" ]; then
  echo "sync-zkvm.sh: circuits' guests-compiled/{evm-core,sbpf-core,dilithium-core} have uncommitted changes; $VENDOR/PROVENANCE.md would name a commit these files are not from" >&2
  exit 1
fi
for CRATE in evm-core sbpf-core dilithium-core; do
  if [ ! -f "$CIRCUITS_ROOT/guests-compiled/$CRATE/Cargo.toml" ]; then
    echo "sync-zkvm.sh: expected crate at $CIRCUITS_ROOT/guests-compiled/$CRATE — not found" >&2
    exit 1
  fi
  mkdir -p "$VENDOR/$CRATE"
  rsync -a --delete --exclude target --exclude Cargo.lock "$CIRCUITS_ROOT/guests-compiled/$CRATE/" "$VENDOR/$CRATE/"
  if grep -q '^\[dependencies\]' "$VENDOR/$CRATE/Cargo.toml" && awk '/^\[dependencies\]/{f=1;next} /^\[/{f=0} f && NF && $1 !~ /^#/' "$VENDOR/$CRATE/Cargo.toml" | grep -q .; then
    echo "sync-zkvm.sh: $CRATE grew a dependency; the vendored copy was chosen because it has none — read its manifest before vendoring it" >&2
    exit 1
  fi
done
( cd "$VENDOR" && find . -type f ! -name SHA256SUMS ! -name PROVENANCE.md | sed 's|^\./||' | LC_ALL=C sort \
    | while read -r f; do shasum -a 256 "$f"; done > SHA256SUMS )
sed -i '' "s|^circuits: .*|circuits: $CIRCUITS_COMMIT|" "$VENDOR/PROVENANCE.md"
echo "$VENDOR/{evm-core,sbpf-core,dilithium-core} re-copied; $VENDOR/SHA256SUMS regenerated; $VENDOR/PROVENANCE.md names circuits $CIRCUITS_COMMIT"
# The CUDA backend's git revision (see the header): the commit being synced unless the caller
# names one, and it has to be on the public remote or cargo cannot fetch it. The remote-tracking
# check is against whatever remotes this checkout has; it cannot see a push it has not fetched.
if [ -z "${CUDA_REV:-}" ]; then
  CUDA_REV=$CIRCUITS_COMMIT
  if [ -z "$(git -C "$CIRCUITS_ROOT" branch -r --contains "$CUDA_REV" 2>/dev/null)" ]; then
    echo "sync-zkvm.sh: circuits $CUDA_REV is on no remote-tracking branch of $CIRCUITS_ROOT, so cargo could not fetch it as rand-zkvm-cuda's revision; push it, or pass CUDA_REV=<a pushed commit at which rand-zkvm-cuda/ and research/src/poseidon2_constants.rs are identical to this one>" >&2
    exit 1
  fi
else
  CUDA_REV=$(git -C "$CIRCUITS_ROOT" rev-parse --verify "$CUDA_REV^{commit}")
  if ! git -C "$CIRCUITS_ROOT" diff --quiet "$CUDA_REV" "$CIRCUITS_COMMIT" -- rand-zkvm-cuda research/src/poseidon2_constants.rs; then
    echo "sync-zkvm.sh: rand-zkvm-cuda/ or research/src/poseidon2_constants.rs differ between CUDA_REV=$CUDA_REV and the synced commit $CIRCUITS_COMMIT; the backend would build against a different constants table than the vendored crate" >&2
    exit 1
  fi
fi
# `crates/randprotocol-zkvm/Cargo.toml` is hand-maintained; its `rand-zkvm-cuda` line is rewritten
# here so the two manifests name one revision (cargo treats two revisions as two crates).
sed -i '' -E "s|^(rand-zkvm-cuda = \{ git = \"https://github.com/randprotocol/zkp-circuits\", rev = \")[0-9a-f]+(\", optional = true \})$|\1$CUDA_REV\2|" "$DST/Cargo.toml"
grep -q "rev = \"$CUDA_REV\"" "$DST/Cargo.toml" || { echo "sync-zkvm.sh: $DST/Cargo.toml's rand-zkvm-cuda line did not match the pattern this script rewrites; update one of them" >&2; exit 1; }
echo "rand-zkvm-cuda is zkp-circuits at $CUDA_REV in $DST/Cargo.toml (and in crates/randprotocol-rvm/Cargo.toml, below)"
# rand_zkvm -> randprotocol_zkvm, but the *dependency* rand_zkvm_cuda keeps its own name (it is an
# unmodified external crate), so park it behind a placeholder while the rename runs.
grep -rl "rand_zkvm" "$DST/src" "$DST/tests" | xargs -I{} sed -i '' \
      -e 's/rand_zkvm_cuda/@@RAND_ZKVM_CUDA@@/g' \
      -e 's/rand_zkvm/randprotocol_zkvm/g' \
      -e 's/@@RAND_ZKVM_CUDA@@/rand_zkvm_cuda/g' {} 2>/dev/null || true
# Private multisig phase 4 (MODQ chip): circuits gates its forge hooks behind a `cheating` feature
# the node never enables. Only `tests/modq_cheating.rs` (excluded above) and the feature-gated
# `tests/common/modq_harness.rs` may call them; `tests/cheating.rs` was split upstream so that it
# builds without the feature. Comment lines are skipped (`modq_run.rs` names `ModqAirWithout` in prose).
if grep -nE 'forge_block|build_traces_forged|ModqAirWithout|call_unchecked|execute_unchecked_modq|memory_trace_forged|range_counts_without' "$DST"/tests/*.rs "$DST"/tests/common/*.rs \
     | grep -vE '^[^:]+:[0-9]+:[[:space:]]*//' | cut -d: -f1 | grep -vE '/common/modq_harness\.rs$' | grep -q .; then
  echo "sync-zkvm.sh: a vendored test other than tests/common/modq_harness.rs calls a cheating hook; give it its own [[test]] required-features = [\"cheating\"] entry in $DST/Cargo.toml (or exclude it) first" >&2; exit 1
fi
# Constraint set 6 (M4.3/M4.4): three vendored files `include!` assets from upstream's
# `guests-compiled/`, spelled `../../guests-compiled/` (two levels up from `research/src` and
# `research/tests`). This crate's layout is one level shallower — the copy step above puts the
# same files under `crates/randprotocol-zkvm/guests-compiled/` — so the paths become
# `../guests-compiled/`, the same adjustment hand-maintained `guests.rs` has always had. A
# no-match here means upstream moved the asset; the include would then fail at compile time
# naming the file, which is loud enough — so this patches whatever matches and asserts nothing.
for f in "$DST/src/evm.rs" "$DST/src/sbpf.rs" "$DST/tests/isa.rs"; do
  if [ -f "$f" ] && grep -q '\.\./\.\./guests-compiled/' "$f"; then
    sed -i '' 's|\.\./\.\./guests-compiled/|../guests-compiled/|g' "$f"
  fi
done
# The same adjustment once more, spelled differently: `tests/sbpf_elf.rs` reads the SPL Token
# ELF at runtime from `env!("CARGO_MANIFEST_DIR")` + `/../guests-compiled/...` — one level up
# from upstream's `research/` crate root, but this crate's `guests-compiled/` is *inside* the
# crate root, so the vendored copy drops the `..` (caught by
# `spl_token_elf_loads_with_relocations_applied` failing with a plain file-not-found).
if [ -f "$DST/tests/sbpf_elf.rs" ] && grep -q '"/\.\./guests-compiled/' "$DST/tests/sbpf_elf.rs"; then
  sed -i '' 's|"/\.\./guests-compiled/|"/guests-compiled/|g' "$DST/tests/sbpf_elf.rs"
fi
# Constraint set 6: `verifier_key`'s key grew to six components — it is `(tier,
# program_log_height, input_log_height, keccak_log_height, sha256_log_height,
# public_log_height)` now, M4.4's sha256 table joining M4.2's keccak one as an optional
# proof-declared height (`0` = no such table) and cs6's public table as a *mandatory* one
# (every proof commits to a public segment, even an empty one). `log_ext_degrees` takes a
# *seventh* argument on top of those six, the declared `mem_log_height`: `verifier_key`
# deliberately does not take it (every valid memory height yields the same `CommonData` — see
# that function's doc comment) but the degree-bit vector does depend on it, and
# `Machine::verify` compares `proof.batch.degree_bits` against the seven-argument call. The
# wrapper therefore forwards all seven, or the chain executor's degree-bits pre-check
# (`ZkExecutor::decode_and_check`) could not reproduce what `verify` checks.
#
# The anchor is the exact `verifier_key` signature line — patched *in front of* it, so the wrapper
# lands next to the function whose arity it tracks; if upstream's signature ever changes again
# without this script being updated, `str.replace` would silently no-op and the build would fail
# downstream with a much more confusing "no method named `log_ext_degrees_pub`" error far from
# here — so this asserts the anchor is present and aborts the sync (non-zero exit) instead.
if ! grep -q "log_ext_degrees_pub" "$DST/src/machine.rs"; then
  python3 - "$DST/src/machine.rs" <<'PY'
import sys; p=sys.argv[1]; s=open(p).read()
anchor = "    pub fn verifier_key(&self, tier: Tier, program_log_height: u8, input_log_height: u8, keccak_log_height: u8, sha256_log_height: u8, public_log_height: u8) -> Arc<CommonData<Config>> {"
wrapper = (
    "    /// Public wrapper used by the chain executor to check a proof's degree bits. Takes the\n"
    "    /// declared `mem_log_height` as well as `verifier_key`'s six key components: the degree\n"
    "    /// vector depends on it even though the verifier key does not, and `verify` compares\n"
    "    /// `proof.batch.degree_bits` against exactly this call.\n"
    "    pub fn log_ext_degrees_pub(&self, tier: Tier, program_log_height: u8, input_log_height: u8, keccak_log_height: u8, sha256_log_height: u8, public_log_height: u8, mem_log_height: u8) -> Vec<usize> "
    "{ self.log_ext_degrees(tier, program_log_height, input_log_height, keccak_log_height, sha256_log_height, public_log_height, mem_log_height) }\n\n"
)
assert anchor in s, (
    "machine.rs's verifier_key signature no longer matches the anchor this script patches on "
    "(expected the constraint-set-6 6-arg (tier, program_log_height, input_log_height, "
    "keccak_log_height, sha256_log_height, public_log_height) form) — update "
    "deploy/sync-zkvm.sh's log_ext_degrees_pub patch to match the new signature before re-running"
)
s = s.replace(anchor, wrapper + anchor, 1)
open(p, 'w').write(s)
PY
fi
grep -q 'pub fn verifier_key(&self, tier: Tier, program_log_height: u8, input_log_height: u8, keccak_log_height: u8, sha256_log_height: u8, public_log_height: u8)' "$DST/src/machine.rs" \
  && grep -q 'pub fn log_ext_degrees_pub' "$DST/src/machine.rs" \
  && echo "anchors: verifier_key 6-arg ok; log_ext_degrees_pub ok" \
  || { echo "sync-zkvm.sh: an anchor moved (verifier_key 6-arg or log_ext_degrees_pub)" >&2; exit 1; }
# CON-60 (fullnode audit): `Machine::check_pre_key`, every refusal `Machine::verify` makes before
# it builds a verifier key, factored out so the chain executor's `perp_proof_admissible` (a
# node's pool, deciding whether a state proof would cost a key build) runs exactly verify's
# prefix and cannot drift from it. `verify` then calls it first. Asserts its anchors and aborts
# the sync when upstream's `verify` moved.
# Constraint set 11 (circuits 76a48dc): `verify` delegates to `verify_under(hc, proof, layout)`
# (ZKVM-111's layout test hook), whose prefix ends at the shape's chips — the shape now carries the
# declared poseidon2 height (ZKVM-112), so the prefix binds `shape` and the body rebinds it.
python3 - "$DST/src/machine.rs" <<'PY'
import sys; p=sys.argv[1]; s=open(p).read()
if "pub fn check_pre_key" in s:
    sys.exit(0)
head = "    fn verify_under(&self, hc: &[u32; 8], proof: &Proof, layout: p3_batch_stark::QuotientLayout) -> Result<(), VerifyError> {\n"
start = head + "        check_public_values(hc, proof)?;\n"
end = "        let airs = shape.chips();\n"
assert start in s, "machine.rs: Machine::verify_under's opening no longer matches the check_pre_key anchor"
assert s.count(start) == 1
a = s.index(start) + len(head)
b = s.index(end, a)
prefix = s[a:b]
assert "self.verifier_key" not in prefix, "check_pre_key prefix would include the key build"
assert "let shape = VerifierKeyShape::of_proof(proof);\n" in prefix, "check_pre_key prefix lost its shape binding"
s = s[:a] + "        self.check_pre_key(hc, proof)?;\n        let shape = VerifierKeyShape::of_proof(proof);\n" + s[b:]
head = "    pub fn verify(&self, hc: &[u32; 8], proof: &Proof) -> Result<(), VerifyError> {\n"
assert s.count(head) == 1, "machine.rs: Machine::verify's signature moved (check_pre_key placement)"
fn = (
    "    /// Every refusal [`Self::verify`] makes before it builds or looks up a verifier key — the\n"
    "    /// public values against `hc`, the declared shape, the pc window, the commit PoW witnesses\n"
    "    /// and the degree bits — in `verify`'s order. `verify` runs exactly this first, so a caller\n"
    "    /// that must not spend a key build on a proof `verify` would refuse for free (a node's pool,\n"
    "    /// fullnode CON-60) asks the same function and cannot drift from it.\n"
    "    pub fn check_pre_key(&self, hc: &[u32; 8], proof: &Proof) -> Result<(), VerifyError> {\n"
    + prefix +
    "        Ok(())\n"
    "    }\n\n"
)
i = s.index(head)
# place the new fn in front of verify's doc comment block: find the start of the doc comment
j = s.rfind("\n\n", 0, i) + 2
s = s[:j] + fn + s[j:]
open(p, "w").write(s)
PY
grep -q 'pub fn check_pre_key' "$DST/src/machine.rs" && grep -q 'self.check_pre_key(hc, proof)?;' "$DST/src/machine.rs" \
  && echo "anchors: check_pre_key ok" \
  || { echo "sync-zkvm.sh: Machine::verify moved; update the check_pre_key patch" >&2; exit 1; }
# CON-60 (fullnode audit, round 5): an optional key-build gate. A hook set once on a machine
# (`Machine::set_key_build_gate`) wraps every verifier-key build — the `get_or_init` closure, and
# nothing else — so the chain executor can hold all its state-proof machines to one build at a
# time across every thread (a tier-18 build peaks at ~3.3–4 GB). Unset, nothing changes.
# Asserts its anchors and aborts the sync when upstream's struct or key build moved.
python3 - "$DST/src/machine.rs" <<'PY'
import sys; p=sys.argv[1]; s=open(p).read()
if "pub fn set_key_build_gate" in s:
    sys.exit(0)
def rep(old, new):
    global s
    assert s.count(old) == 1, "machine.rs: the key-build gate anchor moved: " + old[:60]
    s = s.replace(old, new)
# Constraint set 11 (circuits 76a48dc): the struct gained ZKVM-110's prover-key cache and the key
# build moved into `verifier_key_for(shape)` (every `verifier_key*` entry point calls it).
rep("pub struct Machine { pub config: Config, pub profile: FriProfile, keys: Mutex<KeyCache>, key_builds: std::sync::atomic::AtomicUsize, prover_keys: Mutex<ByteLru<ProverKey, ProverData<Config>>>, prover_key_builds: std::sync::atomic::AtomicUsize }\n",
    "pub struct Machine { pub config: Config, pub profile: FriProfile, keys: Mutex<KeyCache>, key_builds: std::sync::atomic::AtomicUsize, prover_keys: Mutex<ByteLru<ProverKey, ProverData<Config>>>, prover_key_builds: std::sync::atomic::AtomicUsize, build_gate: std::sync::OnceLock<KeyBuildGate> }\n\n"
    "/// A wrapper every verifier-key build of a machine runs inside ([`Machine::set_key_build_gate`]):\n"
    "/// called with the build, it must run it exactly once (fullnode CON-60 holds it to one build at\n"
    "/// a time across its state-proof machines).\n"
    "pub type KeyBuildGate = Arc<dyn Fn(&mut dyn FnMut()) + Send + Sync>;\n")
rep("            prover_key_builds: std::sync::atomic::AtomicUsize::new(0),\n        }\n    }\n",
    "            prover_key_builds: std::sync::atomic::AtomicUsize::new(0),\n            build_gate: std::sync::OnceLock::new(),\n        }\n    }\n\n"
    "    /// Run every later verifier-key build of this machine inside `gate` (set once; a second call\n"
    "    /// is ignored). Only builds: a cached key is returned without it.\n"
    "    pub fn set_key_build_gate(&self, gate: KeyBuildGate) { let _ = self.build_gate.set(gate); }\n")
old = ("            self.key_builds.fetch_add(1, std::sync::atomic::Ordering::SeqCst);\n"
       "            Arc::new(ProverData::from_airs_and_degrees(&key_config(self.profile), &shape.chips(), &self.log_ext_degrees_for(shape, mem_log_height)).common)\n")
new = ("            let mut built = None;\n"
       "            let mut build = || {\n"
       "                self.key_builds.fetch_add(1, std::sync::atomic::Ordering::SeqCst);\n"
       "                built = Some(Arc::new(ProverData::from_airs_and_degrees(&key_config(self.profile), &shape.chips(), &self.log_ext_degrees_for(shape, mem_log_height)).common));\n"
       "            };\n"
       "            match self.build_gate.get() { Some(gate) => gate(&mut build), None => build() }\n"
       "            built.expect(\"a key-build gate runs the build\")\n")
rep(old, new)
open(p, "w").write(s)
PY
grep -q 'pub fn set_key_build_gate' "$DST/src/machine.rs" && grep -q 'match self.build_gate.get()' "$DST/src/machine.rs" \
  && echo "anchors: key-build gate ok" \
  || { echo "sync-zkvm.sh: Machine or its key build moved; update the key-build gate patch" >&2; exit 1; }
# `rand perp prove --cuda` (fullnode): `Machine::prove_with_backend_options`, `prove_with` under
# explicit `ProveOptions`, threaded into `prove_on`'s `build_traces_salted_with`. Upstream's
# backend path builds its traces under the default options, so a GPU proof could not declare the
# canonical state-proof shape (the tier's full poseidon2 height, `executor::prove_perp`) and no
# pinned key would verify it. `prove_with` keeps its signature and behaviour. Asserts its anchors
# and aborts the sync when upstream's `prove_with`/`prove_on` moved.
python3 - "$DST/src/machine.rs" <<'PY'
import sys; p=sys.argv[1]; s=open(p).read()
if "pub fn prove_with_backend_options" in s:
    sys.exit(0)
def rep(old, new, n=1):
    global s
    assert s.count(old) == n, "machine.rs: the backend-options anchor moved: " + old[:70]
    s = s.replace(old, new)
rep("    pub fn prove_with(&self, backend: Backend, program: &Program, inputs: &[u32], public: &[u32], tier: Option<Tier>) -> Result<(Proof, Execution), ProveError> {\n"
    "        match backend {\n"
    "            Backend::Cpu => self.prove(program, inputs, public, tier),\n",
    "    pub fn prove_with(&self, backend: Backend, program: &Program, inputs: &[u32], public: &[u32], tier: Option<Tier>) -> Result<(Proof, Execution), ProveError> {\n"
    "        self.prove_with_backend_options(backend, program, inputs, public, tier, ProveOptions::default())\n"
    "    }\n\n"
    "    /// [`Self::prove_with`] under explicit [`ProveOptions`] (fullnode: `rand perp prove --cuda`, whose\n"
    "    /// canonical state-proof shape declares the tier's full poseidon2 height). `Backend::Cpu` is\n"
    "    /// exactly [`Self::prove_with_options`]; the other backends build their traces with `opts` —\n"
    "    /// the same `build_traces_salted_with` call the CPU prover makes — so a proof declares the same\n"
    "    /// shape on every backend and verifies under the same key.\n"
    "    pub fn prove_with_backend_options(&self, backend: Backend, program: &Program, inputs: &[u32], public: &[u32], tier: Option<Tier>, opts: ProveOptions) -> Result<(Proof, Execution), ProveError> {\n"
    "        match backend {\n"
    "            Backend::Cpu => self.prove_with_options(program, inputs, public, tier, opts),\n")
rep("self.prove_on(&cfg, &key, program, inputs, public, tier)", "self.prove_on(&cfg, &key, program, inputs, public, tier, opts)", 2)
rep("    fn prove_on<SC>(&self, cfg: &SC, key_cfg: &SC, program: &Program, inputs: &[u32], public: &[u32], tier: Option<Tier>) -> Result<(Proof, Execution), ProveError>\n",
    "    #[allow(clippy::too_many_arguments)]\n"
    "    fn prove_on<SC>(&self, cfg: &SC, key_cfg: &SC, program: &Program, inputs: &[u32], public: &[u32], tier: Option<Tier>, opts: ProveOptions) -> Result<(Proof, Execution), ProveError>\n")
rep("        let traces = build_traces_salted_with(program, inputs, public, salt, &exec, tier, ProveOptions::default())?;\n",
    "        let traces = build_traces_salted_with(program, inputs, public, salt, &exec, tier, opts)?;\n")
# A device failure while the backend builds its preprocessed (key) commitment panicked the process
# (exit 101): only `prove_batch` was inside `catch_unwind`. It is a `ProveError::Backend` now, as
# a failure inside `prove_batch` already was.
rep("        let prover_data = ProverData::from_airs_and_degrees(key_cfg, &airs, &self.log_ext_degrees_for(shape, traces.mem_log_height));\n",
    "        let prover_data = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| ProverData::from_airs_and_degrees(key_cfg, &airs, &self.log_ext_degrees_for(shape, traces.mem_log_height))))\n"
    "            .map_err(|p| ProveError::Backend(panic_message(p)))?;\n")
open(p, "w").write(s)
PY
grep -q 'pub fn prove_with_backend_options' "$DST/src/machine.rs" && grep -q 'build_traces_salted_with(program, inputs, public, salt, &exec, tier, opts)?;' "$DST/src/machine.rs" \
  && echo "anchors: backend options ok" \
  || { echo "sync-zkvm.sh: Machine::prove_with or prove_on moved; update the backend-options patch" >&2; exit 1; }
# CON-60 (fullnode review): `Machine::export_cached_verifier_key_with_modq`, the export of a key
# that is cached now and `None` otherwise — never a build — so the chain executor's
# `keep_perp_key`, which runs on the node loop, cannot rebuild a key evicted between its check
# and its export. Placed in front of `install_verifier_key`'s doc comment; aborts the sync when
# that anchor moved.
# Constraint set 11 (circuits 76a48dc): a key's shape is a `VerifierKeyShape` with the declared
# poseidon2 height (ZKVM-112), and upstream's export is `export_verifier_key(shape)`, so the cached
# export takes the shape too.
python3 - "$DST/src/machine.rs" <<'PY'
import sys; p=sys.argv[1]; s=open(p).read()
if "pub fn export_cached_verifier_key" in s:
    sys.exit(0)
anchor = "    /// Installs `blob`'s key into the cache slot for `blob.shape` without building it, so\n"
assert s.count(anchor) == 1, "machine.rs: install_verifier_key's doc comment moved (export_cached anchor)"
assert "    pub fn export_verifier_key(&self, shape: VerifierKeyShape) -> VerifierKeyBlob {\n" in s, "machine.rs: export_verifier_key(shape) moved (export_cached anchor)"
fn = (
    "    /// [`Self::export_verifier_key`] for a key that is built and cached now, and `None`\n"
    "    /// otherwise: never a build (fullnode CON-60's keep, which runs on the node loop).\n"
    "    pub fn export_cached_verifier_key(&self, shape: VerifierKeyShape) -> Option<VerifierKeyBlob> {\n"
    "        let common = self.keys.lock().unwrap().map.get(&shape.key()).and_then(|(slot, _, _)| slot.get().cloned())?;\n"
    "        Some(VerifierKeyBlob {\n"
    "            format_version: VERIFIER_KEY_BLOB_FORMAT,\n"
    "            profile: self.profile,\n"
    "            shape,\n"
    "            constraint_set: CONSTRAINT_SET,\n"
    "            common: common_to_bytes(&common),\n"
    "        })\n"
    "    }\n\n"
)
s = s.replace(anchor, fn + anchor)
open(p, "w").write(s)
PY
grep -q 'pub fn export_cached_verifier_key(' "$DST/src/machine.rs" \
  && echo "anchors: export_cached ok" \
  || { echo "sync-zkvm.sh: install_verifier_key moved; update the export_cached patch" >&2; exit 1; }
# Fullnode #151 (v0.8.3): the prover's random columns and Merkle salts are counter-mode streams
# (`vendor/p3-merkle-tree/src/counter_rng.rs`), which `key_derivation_v2::{KeyRngV2, SaltRng}` opt
# into (`impl CounterModeRng`), and `prove_traces` takes its `ProverData` from a process-wide cache
# (`machine::cached_prover_data`). Both were made on this side first and are not yet in circuits'
# `research/`; a sync from a circuits commit without them would silently put the serial RNG and
# the per-proof preprocessed rebuild back (and not compile: `HidingFriPcs` needs `SaltRng:
# CounterModeRng`). So the sync stops until circuits carries them. `tests/counter_rng.rs` and
# `tests/prover_data_cache.rs` are this side's and are kept by the rsync above.
#
# Constraint set 11 (circuits 76a48dc) carries the second half upstream, its own way: ZKVM-110's
# per-machine prover-key cache (`Machine::prover_key`, a byte-budgeted LRU; `tests/prover_cache.rs`),
# so the local `cached_prover_data` and its `tests/prover_data_cache.rs` are retired, not patched
# back. The first half — the counter-mode salt streams — is not upstream (circuits' `vendor/` has
# no `counter_rng.rs`), so it is applied here as a patch: `KeyRngV2` remembers whether it is
# seed-keyed and only then hands out counter-mode keys (a label stream, a verifier key's, is drawn
# serially as before: no key moves), `SaltRng` forwards, and `machine::config_with_rngs` is the
# seeded-config test instrument `tests/counter_rng.rs` uses. Each anchor is asserted.
python3 - "$DST/src/key_derivation_v2.rs" "$DST/src/machine.rs" <<'PY'
import sys
kd, mp = sys.argv[1], sys.argv[2]
s = open(kd).read()
if "impl CounterModeRng for SaltRng" not in s:
    def rep(old, new):
        global s
        assert s.count(old) == 1, "key_derivation_v2.rs: a #151 anchor moved: " + old[:70]
        s = s.replace(old, new)
    rep("use p3_field::{PrimeCharacteristicRing, PrimeField64};\n",
        "use p3_field::{PrimeCharacteristicRing, PrimeField64};\nuse p3_merkle_tree::CounterModeRng;\n")
    rep("    out: [u32; 4],\n    pos: usize,\n}\n",
        "    out: [u32; 4],\n    pos: usize,\n"
        "    /// Keyed by a secret seed ([`SeedableRng::from_seed`]) rather than a public label: only then\n"
        "    /// does it hand out counter-mode keys ([`CounterModeRng`], fullnode #151). A label stream is a\n"
        "    /// verifier key's, public and pinned, and keeps its serial output bit for bit.\n"
        "    seeded: bool,\n}\n")
    rep("    fn from_parts(marker: &[u8], bytes: &[u8]) -> Self {\n", "    fn from_parts(marker: &[u8], bytes: &[u8], seeded: bool) -> Self {\n")
    rep("        Self { state, out: [0; 4], pos: 4 }\n", "        Self { state, out: [0; 4], pos: 4, seeded }\n")
    rep("    pub fn from_label(label: &[u8]) -> Self { Self::from_parts(b\"label\", label) }\n",
        "    pub fn from_label(label: &[u8]) -> Self { Self::from_parts(b\"label\", label, false) }\n")
    rep("    fn from_seed(seed: [u8; 32]) -> Self { Self::from_parts(b\"seed\", &seed) }\n}\n",
        "    fn from_seed(seed: [u8; 32]) -> Self { Self::from_parts(b\"seed\", &seed, true) }\n}\n\n"
        "/// Fullnode #151 (v0.8.3): a seed-keyed stream (a proving config's clone, keyed by OS entropy)\n"
        "/// hands the hiding PCS and MMCS one fresh 256-bit key per call, squeezed from this sponge, and\n"
        "/// they expand it in parallel with ChaCha20 (`p3_merkle_tree::counter_rng`). A label stream — a\n"
        "/// verifier key's, which is public and pinned by consensus — hands out none and is drawn from\n"
        "/// serially exactly as before, so no verifier key moves.\n"
        "impl CounterModeRng for KeyRngV2 {\n"
        "    fn counter_mode_key(&mut self) -> Option<[u8; 32]> {\n"
        "        self.seeded.then(|| p3_merkle_tree::counter_rng::draw_key(self))\n"
        "    }\n}\n")
    rep("impl TryCryptoRng for SaltRng {}\n",
        "impl TryCryptoRng for SaltRng {}\n\n"
        "/// Fullnode #151: OS entropy (`Fresh`) and a seed-keyed sponge hand out counter-mode keys; a\n"
        "/// label stream does not ([`KeyRngV2`]'s impl).\n"
        "impl CounterModeRng for SaltRng {\n"
        "    fn counter_mode_key(&mut self) -> Option<[u8; 32]> {\n"
        "        match self {\n"
        "            SaltRng::Fresh(r) => r.counter_mode_key(),\n"
        "            SaltRng::Key(r) => r.counter_mode_key(),\n"
        "        }\n"
        "    }\n}\n")
    open(kd, "w").write(s)
m = open(mp).read()
if "pub fn config_with_rngs" not in m:
    anchor = "pub fn make_config(profile: FriProfile) -> Config {\n"
    assert m.count(anchor) == 1, "machine.rs: make_config moved (config_with_rngs anchor)"
    assert "fn build_config(profile: FriProfile, mmcs_rng: SaltRng, pcs_rng: SaltRng) -> Config {" in m, "machine.rs: build_config's signature moved"
    m = m.replace(anchor,
        "/// A test instrument (fullnode #151): a `Config` over explicit generators — a seeded pair makes a\n"
        "/// proof reproducible (`tests/counter_rng.rs`). Never a production path: `make_config` (fresh\n"
        "/// entropy) proves, `key_config` (label streams) keys.\n"
        "#[doc(hidden)]\n"
        "pub fn config_with_rngs(profile: FriProfile, mmcs_rng: SaltRng, pcs_rng: SaltRng) -> Config {\n"
        "    build_config(profile, mmcs_rng, pcs_rng)\n"
        "}\n\n" + anchor)
    open(mp, "w").write(m)
PY
grep -q 'impl CounterModeRng for SaltRng' "$DST/src/key_derivation_v2.rs" && grep -q 'pub fn config_with_rngs' "$DST/src/machine.rs" \
  && grep -q 'fn prover_key(&self, shape: VerifierKeyShape)' "$DST/src/machine.rs" \
  && echo "anchors: #151 counter-mode RNG ok; prover-data cache is upstream's (ZKVM-110)" \
  || { echo "sync-zkvm.sh: the #151 counter-mode patch or upstream's prover-key cache (Machine::prover_key) is missing" >&2; exit 1; }
# M3.4/M4.1: `hash.rs`'s program-digest header and `tables/cpu.rs`'s in-circuit copy of the same
# constant both read `crate::notes::domain::HC` upstream; M4.1 added a second such pair for the
# input digest, `crate::notes::domain::IN`. Constraint set 6 added a third: `crate::notes::
# domain::PUB` (= 15), in `hash.rs`'s `public_digest` header and `tables/cpu.rs`'s pubdigest
# region (the in-circuit copy of the same constant). The patch predates `notes.rs` being
# vendored and is kept rather than reversed (see the header comment above): one `sed` line per
# tag and one inserted constant block, versus re-patching in the opposite direction on every
# resync.
if grep -Eq "crate::notes::domain::(HC|IN|PUB)" "$DST/src/hash.rs" "$DST/src/tables/cpu.rs" 2>/dev/null; then
  grep -rl "crate::notes::domain::HC" "$DST/src" | xargs -I{} sed -i '' 's/crate::notes::domain::HC/crate::hash::HC_DOMAIN/g' {}
  # No word-boundary anchor needed: `domain::IN` has no colliding sibling constant (NK, PK, NF,
  # CM, OVK, KEM_SEED, NODE, HC, OUT, IN, BUNDLE, STORAGE_LEAF, EVM_OUT, SBPF_OUT, PUB, TEST —
  # nothing else starts with "IN"), and BSD sed (macOS) does not support `\b` — a `\b`-anchored
  # pattern here would silently fail to match at all rather than fail loudly, which is worse
  # than the (nonexistent) collision risk it guards. `domain::PUB` is collision-free the same
  # way (nothing else starts with "PUB").
  grep -rl "crate::notes::domain::IN" "$DST/src" | xargs -I{} sed -i '' 's/crate::notes::domain::IN/crate::hash::IN_DOMAIN/g' {}
  grep -rl "crate::notes::domain::PUB" "$DST/src" | xargs -I{} sed -i '' 's/crate::notes::domain::PUB/crate::hash::PUB_DOMAIN/g' {}
fi
if ! grep -q "const HC_DOMAIN" "$DST/src/hash.rs"; then
  python3 - "$DST/src/hash.rs" <<'PY'
import sys; p=sys.argv[1]; s=open(p).read()
anchor = "use std::sync::OnceLock;\n"
const = anchor + (
    "\n/// `notes::domain::HC` (= 8), `notes::domain::IN` (= 10) and `notes::domain::PUB` (= 15),\n"
    "/// inlined: `program_digest`/`input_digest`/`public_digest` below and `tables::cpu`'s\n"
    "/// digest-row prefixes both need these exact domain tags to agree, and this patch predates\n"
    "/// `notes.rs` being vendored — it is kept rather than reversed; see `deploy/sync-zkvm.sh`'s\n"
    "/// header comment.\n"
    "///\n"
    "/// `pub`, not `pub(crate)`: `tests/shielded.rs` asserts these equal the vendored\n"
    "/// `notes::domain::HC` / `notes::domain::IN` / `notes::domain::PUB`, which is what keeps the\n"
    "/// two copies from drifting across a resync, and an integration test is a separate crate.\n"
    "pub const HC_DOMAIN: u32 = 8;\n"
    "pub const IN_DOMAIN: u32 = 10;\n"
    "pub const PUB_DOMAIN: u32 = 15;\n"
)
assert anchor in s, "hash.rs no longer has the expected anchor line; update the sync script's patch"
s = s.replace(anchor, const, 1)
open(p, 'w').write(s)
PY
fi
# The one hand fix the research section used to need after every sync, done here instead
# (2026-10-01): upstream's `ledger.rs` doc comments still call the coin SHRUGG (three comments on
# `fees_collected`/`burned`/`FeeInForeignAsset`); this side's copy says RAND. Comments only — the
# file has no SHRUGG identifier — and `notes.rs`'s two SHRUGG comment lines are deliberately left
# as upstream has them, as they always were.
grep -q 'pub const HC_DOMAIN: u32 = 8;' "$DST/src/hash.rs" \
  && ! grep -rq 'crate::notes::domain::\(HC\|IN\|PUB\)\b' "$DST/src/hash.rs" "$DST/src/tables/cpu.rs" \
  && echo "anchors: notes::domain HC/IN/PUB -> hash::*_DOMAIN ok" \
  || { echo "sync-zkvm.sh: an anchor moved (HC_DOMAIN in hash.rs)" >&2; exit 1; }
sed -i '' 's/SHRUGG/RAND/g' "$DST/src/ledger.rs"
REV=$(git -C "$SRC" rev-parse --short HEAD 2>/dev/null || echo unknown)
echo "synced zkVM from $SRC at $REV into $DST"
echo "reminder: --features cuda / mock-cuda / reference-backend fetch rand-zkvm-cuda from zkp-circuits at $CUDA_REV; no sibling checkout is needed"

# ── the recursion VM (rVM) → crates/randprotocol-rvm ────────────────────────────────────────────────
# M5.3/M5.4's recursion VM, vendored at circuits main `271679d` ("Merge zkvm-m5-4") and re-vendored
# at `573ef2e` (audit v3 AGG-2, the aggregate binding), then at `224960c` (ZKV-2: the backends' seed
# names research's `poseidon2_constants::PERM_SEED`; comments), then at `b786aae` (RVM-1: STOREE
# reads the high lane of the stored pair from `rd + 1`; the aggregate program's digest does not
# move, the rVM verifier does), then at `971b96b` (the rest of the 2026-09-27 zk scan: the reduce
# chip's clock chain, real-row-only row kinds, run-end rule and address range checks; the public
# table's four real rows; both ends of every multi-cell access range-checked; `Machine::verify`
# runs `check_program`; a Poseidon2 known-answer test — again no aggregate-digest move), then at
# `b9ffc39` (constraint set 7: the verifier program refuses a non-zero commit-phase PoW word
# (VERIFIER-1), every chip's writes bound on its row (#58), keys salted from `key_derivation_v2`,
# new inner vk / interface digests — the aggregate program digest DOES move here), then at
# `6d4f124` (constraint set 8: the interface carries 35 public values a proof, `pv::GAS` the 35th;
# `dsl::hash::absorb_staged` defers each permutation so a list ending on a block boundary digests
# right; aggregate program digest `66a8094f…` → `1831f036…`), then at `18c2627` (byte-identical;
# the regenerated cache moves the interface digest `36b414c0…` → `5e3d7fb2…`), then at `75b7893`
# (phase 2 row cuts, 2026-10-04, `recursion/docs/04-phase2-row-cuts.md`: hint rows straight into
# the height-group sponge buffers, `HINTN` = 26 (eight tape words a row), `COMPRESS` = 27 (a Merkle
# level as one cpu row and one Poseidon2-chip row); cpu width 72 → 82, poseidon2 341 → 343, a ninth
# bus; the production inner proof 2 047 268 → 893 606 cpu rows, tier 21 → 20; the aggregate program
# digest `1831f036…` → `c90b3f0a…`, `inner_vk_digest` unchanged (the admission stub's interface
# vectors were re-pinned on the fixture cache re-proved 2026-10-03 — data, not program); a
# `parallel` feature (optional `p3-maybe-rayon`/`rayon`, Plonky3's rayon for the prover) and the two
# patched Plonky3 crates as a `[patch.crates-io]` in upstream's manifest — cut here with the
# profiles, since this workspace's root carries the identical patch on `vendor/`; and upstream's
# own `license` line, rewritten to the workspace form below), then at `5ff7676` (the quotient-layout
# fork, 2026-10-05, `recursion/docs/05-quotient-layout.md`: `machine::QUOTIENT_LAYOUT = PerInstance`,
# `VerifierShape::quotient_layout`, `tests/quotient_layout.rs`; the aggregate program digest and the
# admission vectors unchanged; upstream's `[patch.crates-io]` now names three crates — the third
# circuits' `vendor/p3-batch-stark` fork — and is cut with the profiles as before; the workspace
# root carries the same three), then at `71e1a04` (2026-10-08; two circuits changes at once:
# **rVM phase 3**, `recursion/docs/06-phase3-fold-reduce.md` — the reduce chip's preprocessed
# layout and its FOLD / POW row kinds, thirteen buses, `tests/fold_identity.rs`; the aggregate
# program digest `c90b3f0a…74d8` → `dc350ecf…8ba0` at the production bundle shape,
# `inner_vk_digest` and the admission vectors unchanged; `Machine::verifier_key` takes a reduce
# log-height instead of a reduce flag, the height is canonical in (program, N)
# (`machine::canonical_reduce_log_height`, `Machine::verify_n`), and N has a ceiling
# (`machine::max_reduce_n`: production N ≤ 5, test N ≤ 26) — the node's `agg_executor` follows
# all three — and **the rate-¼ rVM profile**, `recursion/docs/07-rvm-rate-quarter.md` —
# `RvmFri` (log_blowup 2, 92 queries, 24 grinding bits), `tests/security.rs`, a `p3-security`
# dev-dependency; rVM keys and proofs move, no digest and no tier does), then at `92b750e`
# (2026-10-09, tree aggregation, `recursion/docs/08-tree-aggregation.md`, branch
# `feat/tree-aggregation`, synced before it was pushed to zkp-circuits — the way `5ff7676` was —
# with `CUDA_REV=71e1a0411748cbb7ba74b204acaafe37587e613a` (research and `rand-zkvm-cuda/` are identical between the two; only
# `recursion/` moved): `programs/rv32t.rs` (the 2-to-1 step over a compile-time child shape),
# `aggregate::{TreeKeys, TreeShapes, verify_tree, tree_root_digest, prove_tree_step,
# aggregate_tree, VerifyTreeError}`, `shape::RvmHeights`, `tests/{tree,tree_measure}.rs` and
# `tests/heap/`; no flat-path digest, key shape or opcode moves), re-synced at `4a244b6` (the final review's fixes: `tests/common`'s
# `aggregation_tree_json`, the `TreeConfig` JSON the genesis printers emit, and `tests/tree-test-genesis.json`;
# no `src/` change). Re-vendoring the rVM alone is this section alone: the research
# section above rewrites `guests-compiled/PROVENANCE.md` and would carry research's older drift. Two vendored files carry hand fixes this
# section does not reproduce — keep them when re-syncing: `Cargo.toml`'s `license.workspace`
# line and `tests/backend.rs`'s doc comment (`randprotocol-zkvm`, not the old crate name). What the
# rename has to achieve (the block-aggregation plan's R1): recursion's own
# `rand_zkvm = { path = "../research" }` dependency must land on the *vendored*
# `crates/randprotocol-zkvm`, not on `circuits/research` — a path dependency on this repo from
# `crates/randprotocol-rvm` to `circuits/recursion` would drag `circuits/research` in as a second,
# distinct `rand_zkvm` crate beside the vendored one, and `recursion::InnerProof` and
# `randprotocol_zkvm::machine::Proof` would then be *different types* (the aggregate's covered bundles
# could never be handed to the verifier). The two-step rename below — the same one the research
# sync runs, over the whole vendored tree plus its Cargo.toml — makes the vendored recursion's
# `rand_zkvm` references point at the vendored `randprotocol_zkvm`, so the proof types unify.
#
# `rand-zkvm-cuda` is an *optional* path dependency of recursion (`reference-backend` /
# `mock-cuda` / `cuda` features, all off by default): the vendored copy repoints it to the public
# zkp-circuits repository at `CUDA_REV` (the git form `crates/randprotocol-zkvm`'s own optional
# cuda dep has; PROC-2, see the header) — default features off, the CUDA feature stays
# unvendored, and no path leaves the repository. Building the
# vendored crate's *tests* wants the fixture cache: `RECURSION_FIXTURES` pointing at a warm
# `recursion/target/recursion-fixtures` saves the first run's re-proving (the cache re-verifies
# every proof it loads, so a stale entry is a reprove, never a wrong pass). The two heavy test
# functions in `tests/aggregate.rs` (the tier-19 round-trip and the tier-20 two-proof prove)
# are NOT `#[ignore]`d upstream; keep them out of gate runs with
# `--skip round_trips --skip two_test_profile` (they are the M5.3 exit's own runs, not this
# repo's gate).
RVM_SRC=${RVM_SRC:-../circuits/recursion}
RVM_DST=crates/randprotocol-rvm
mkdir -p "$RVM_DST/src" "$RVM_DST/tests"
rsync -a --delete --exclude target --exclude .git --exclude Cargo.lock --exclude rust-toolchain.toml \
      "$RVM_SRC/src/" "$RVM_DST/src/"
rsync -a --delete --exclude target "$RVM_SRC/tests/" "$RVM_DST/tests/"
cp "$RVM_SRC/Cargo.toml" "$RVM_DST/Cargo.toml"
if grep -q 'features = \["cheating"\]' "$RVM_DST/Cargo.toml"; then
  echo "sync-zkvm.sh: recursion's Cargo.toml enables rand_zkvm's cheating feature; the node must never link the hooks — strip it upstream or here" >&2; exit 1
fi
# The rename, over the vendored tree and the manifest alike: `rand_zkvm` -> `randprotocol_zkvm`, with
# the external `rand_zkvm_cuda` parked behind the placeholder as above; then the three path
# adjustments the manifest and the crate name need.
grep -rl "rand_zkvm" "$RVM_DST" | xargs -I{} sed -i '' \
      -e 's/rand_zkvm_cuda/@@RAND_ZKVM_CUDA@@/g' \
      -e 's/rand_zkvm/randprotocol_zkvm/g' \
      -e 's/@@RAND_ZKVM_CUDA@@/rand_zkvm_cuda/g' {} 2>/dev/null || true
sed -i '' \
      -e 's|^name = "recursion"|name = "randprotocol-rvm"|' \
      -e 's|path = "../research"|path = "../randprotocol-zkvm"|' \
      -e "s|path = \"../rand-zkvm-cuda\"|git = \"https://github.com/randprotocol/zkp-circuits\", rev = \"$CUDA_REV\"|" \
      "$RVM_DST/Cargo.toml"
grep -q "^rand-zkvm-cuda = { git = \"https://github.com/randprotocol/zkp-circuits\", rev = \"$CUDA_REV\", optional = true }$" "$RVM_DST/Cargo.toml" \
  || { echo "sync-zkvm.sh: recursion's rand-zkvm-cuda line no longer matches the form this script rewrites (expected \`rand-zkvm-cuda = { path = \"../rand-zkvm-cuda\", optional = true }\`)" >&2; exit 1; }
# Two manifest adjustments the rename cannot express: the dependency key must match the
# *package* name (`randprotocol-zkvm`, hyphenated) even though the lib it links is `randprotocol_zkvm` —
# the rename underscored it too — and recursion's own `[profile.*]` sections have to go: they
# were written for recursion as its own workspace root, cargo ignores (and warns on) profile
# tables in a member manifest, and this workspace's root profiles already cover it (the
# `profile.dev.package.randprotocol-rvm` entry mirrors the zkVM's).
sed -i '' 's|^randprotocol_zkvm = { path = "../randprotocol-zkvm" }|randprotocol-zkvm = { path = "../randprotocol-zkvm" }|' "$RVM_DST/Cargo.toml"
# Constraint set 11 (circuits 76a48dc): recursion's `parallel` feature forwards research's
# (`"rand_zkvm/parallel"`), which the rename made `randprotocol_zkvm/parallel`; a feature names the
# dependency by its key, hyphenated.
sed -i '' 's|"randprotocol_zkvm/|"randprotocol-zkvm/|g' "$RVM_DST/Cargo.toml"
python3 - "$RVM_DST/Cargo.toml" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
anchor = "\n# `research`'s profiles, verbatim. This crate is its own package root, so cargo reads *these*"
if anchor in s:
    s = s[:s.index(anchor)]
    open(p, 'w').write(s.rstrip() + "\n")
PY
# The lib name and every test-side `recursion::` path become `randprotocol_rvm` (the vendored sources
# use `crate::` internally; only the integration tests name the crate).
python3 - "$RVM_DST/Cargo.toml" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
anchor = '[lib]\npath = "src/lib.rs"'
want = '[lib]\nname = "randprotocol_rvm"\npath = "src/lib.rs"'
assert anchor in s, "recursion's Cargo.toml lost its [lib] path anchor; update sync-zkvm.sh"
s = s.replace(anchor, want, 1)
open(p, 'w').write(s)
PY
grep -rl "recursion::" "$RVM_DST/tests" | xargs -I{} sed -i '' 's/recursion::/randprotocol_rvm::/g' {} 2>/dev/null || true
# Since `75b7893` upstream's manifest carries `license = "GPL-3.0-only"` itself (`bf15bbb`); this
# workspace's licence is the same one, so the line takes the workspace form (the insert-if-absent
# step below then has nothing to add; two `license` keys would be a duplicate-key manifest error).
sed -i '' 's|^license = "GPL-3.0-only"$|license.workspace = true|' "$RVM_DST/Cargo.toml"
# Recursion's two hand fixes, done here instead of by hand after every sync (2026-10-01): the
# manifest's `license.workspace = true` (the workspace licence, which upstream's own-root manifest
# has no reason to carry) and `tests/backend.rs`'s doc comment naming this crate's sibling by its
# current name.
python3 - "$RVM_DST/Cargo.toml" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
if "license.workspace = true" not in s:
    anchor = 'edition = "2021"\n'
    assert anchor in s, "recursion's Cargo.toml lost its edition line; update sync-zkvm.sh"
    s = s.replace(anchor, anchor + "license.workspace = true\n", 1)
    open(p, 'w').write(s)
PY
sed -i '' 's|crates/shrugg-zkvm/tests/backend.rs|crates/randprotocol-zkvm/tests/backend.rs|' "$RVM_DST/tests/backend.rs"
RVM_REV=$(git -C "$RVM_SRC" rev-parse --short HEAD 2>/dev/null || echo unknown)
echo "synced recursion VM from $RVM_SRC at $RVM_REV (pin $RVM_REV) into $RVM_DST"
# Issue #166 (ZKVM-201), last so that everything above is in place when it speaks: the constraint
# set before and after, and a non-zero exit when the vendored zkVM's number is no longer the
# node's BUILD_CONSTRAINT_SET. A sync that moved the constraint set is a chain cut, not a
# re-vendor: `deploy/check-constraint-set.sh` says what has to change with it.
deploy/check-constraint-set.sh --before "${CS_BEFORE:-unknown}"
