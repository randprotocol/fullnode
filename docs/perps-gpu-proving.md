# Perps state proofs on a GPU

`rand perp prove --cuda` proves a perps state proof — the canonical tier-18 `PerpStateProof` every
chain-22 window is — on the CUDA backend, circuits' `rand-zkvm-cuda`. This page says what that
backend does and does not run on the device, what was checked without a GPU, how to build it on a
CUDA host from the backend's own documents, and the one command that makes the first real
measurement.

Status (2026-11-29): wired and checked on the host mock driver only. **No GPU has run a perps state
proof yet**; every device number below is a model, not a measurement.

## What runs where

`--cuda` selects `Backend::Cuda` (`randprotocol_prover::proving::choose_backend`, the same choice
every other `--cuda` command makes: no CPU fallback, a build without the feature refuses with
`built without CUDA support; rebuild with --features cuda`). The proof is then
`executor::prove_perp_on(.., Backend::Cuda)` → `Machine::prove_with_backend_options` →
`Machine::prove_on` with the CUDA config (`machine.rs`, `cuda_cfg`). That config is the CPU
prover's FRI/PCS setup (`generic_config`) with two engines swapped:

| stage | where it runs on `--cuda` |
|---|---|
| emulation, trace generation, LogUp blinds | host (the same code as the CPU path) |
| preprocessed (key) commitment | device engines, rebuilt every proof (`ProverData::from_airs_and_degrees` in `prove_on`; the CPU path caches it per process) |
| `randomize polys` (the hiding PCS's random rows) | host — serial, one generator |
| coset LDEs / DFTs (`Dft<CudaNttEngine>`) | **device**: upload, `dif_stage`/`dif_tiles`, `bit_reverse`, `scale_pow`, `zero_extend`, download — per call, column-chunked to fit `free_bytes` |
| Merkle commits of every round — main, permutation, quotient, each FRI commit-phase layer (`HidingMmcs<CudaHashEngine>`) | **device** hashing (`poseidon2_rows`, `poseidon2_compress`, `poseidon2_inject`); salts drawn and leaves kept on the host for the openings |
| quotient evaluation (`compute quotient`) | host |
| FRI folding, query phase, openings (`evaluate matrix`, `reduce matrix quotient`) | host |
| proof serialisation | host; the backend's proof is re-typed to the CPU `Config` by a postcard round trip (`prove_on`) |

Nothing stays resident on the device between calls: each LDE uploads its block and downloads the
result, each commit uploads its salted matrices, hashes them, downloads every digest layer and frees
the buffers (only the twiddle tables and the Poseidon2 constants stay). So the host still holds
every LDE and tree as on the CPU path — host RSS does not drop — and each committed LDE crosses the
bus three times: the trace up, the LDE down, the salted LDE up again to be hashed.

## Shape and keys

A chain-22 state proof must declare one of the four pinned shapes
(`rand_getPerps.state_proof_keys`: tier 18, program 14, input 16, public 7–10, poseidon2 20) and
verify under the key file whose SHA-256 the genesis pins; a node never builds a state-proof key.
Upstream's backend path built its traces under the default `ProveOptions`, i.e. the *smallest*
admitted poseidon2 height, so a GPU proof would have declared an unpinned shape and been refused.
This change threads the options through (`Machine::prove_with_backend_options`, applied to the
vendored `machine.rs` by `deploy/sync-zkvm.sh` so a re-vendor keeps it): `prove_perp_on` passes the
canonical `poseidon2_log_height = t + 2`, and the trace set — hence the shape and the key — is the
CPU path's. The backend's own preprocessed commitment is computed with the key-derivation salt
streams (`key_rngs`), so it equals the pinned key's; a mismatch fails verification at once.

`rand perp verify-proof <file> --job <job.json>` checks a written proof the way a node does — the
job's segment, the engine-height pin, the declared shape against the pins, every pinned
`perp-vk-*.bin` against its SHA-256, the STARK under the installed key (never built), the engine's
two outputs — and submits nothing. It is the check for every GPU proof before it is sent.

## Checked without a GPU (prover host, 2026-11-29)

One real chain-22 job on the prover host (16 cores, 128 GB, Ubuntu 24.04; job
`162560-162816`, one recorded block, the canonical tier-18 shape at public height 7), each run at
`nice 19` beside the live prove-ahead orchestrator, which keeps all 16 cores busy — so every time
here is a loaded-machine time, longer than the ~222 s an idle 16-core host takes.

**The CPU path, stage by stage** (`RAND_PROVE_PROFILE=1 rand --cpu perp prove … --out cpu.tx`):
294.7 s, peak RSS 55.1 GB (`time -v`), 1 461 511 bytes, verified by `perp verify-proof` under the
pinned key (0.10 s).

| stage (Plonky3 span) | wall s | share | on `--cuda` |
|---|---:|---:|---|
| Merkle commits, all rounds (`build merkle tree`: key, main, permutation, quotient, FRI) | 145.5 | 49.4 % | device |
| — of which the main-trace commit | 80.2 | 27.2 % | device |
| LDEs outside the quotient (`coset_lde_batch_with_transform`: key, main, permutation) | 18.0 | 6.1 % | device |
| `compute quotient` (8 instances in parallel), whole window | 93.6 | 31.8 % | host, except its DFTs |
| — DFTs inside it (`get_evaluations_on_domain`, quotient-chunk LDEs) | 46.6 | 15.8 % | device, but overlapped by constraint evaluation |
| `randomize polys` | 1.3 | 0.4 % | host |
| FRI folding and query phase (3.4 s, less its 2.7 s of commits counted above) | 0.7 | 0.2 % | host |
| openings (`evaluate matrix`, `reduce matrix quotient`) | 3.4 | 1.2 % | host |
| emulation, trace generation, blinds (26.1 s before `prove_batch`) and unspanned work inside it | ≈ 32 | ≈ 11 % | host |

The union of every LDE/DFT and Merkle span is 219.7 s (74.5 %): **Amdahl bound 3.9×** if the
device made all of it free. That bound is loose — the quotient's DFTs run while other instances
evaluate constraints, and the quotient window lasts 93.6 s whatever its DFTs take. Counting only
the stages the device removes from the critical path (all Merkle commits and the LDEs outside the
quotient, 163.5 s), **the bound is about 2.25×** (294.7 → ≈ 131 s on this loaded host). The device
path also adds what the CPU path does not do — a host↔device copy of every LDE and every committed
matrix, `u64` conversions and column chunking on the host, and a preprocessed commitment rebuilt
per proof (the CPU path builds it once per process; `rand` proves once per process either way) —
so expect less than that before the quotient moves to the device or matrices stay resident.

### On the mock driver

`--features mock-cuda` builds the whole `Backend::Cuda` path against `rand-zkvm-cuda`'s host mock
of the driver: the same kernel bodies, run sequentially on the CPU, with "device" buffers in host
memory. It shows that the code path runs and what it allocates, not how fast a card is. The mock
still requires `RAND_ZKVM_PTX` to name an existing file (any contents), and reports 1 GiB free
unless told otherwise.

- **`perp prove --cuda` at the canonical tier-18 shape, mock at its default 1 GiB**: refused with
  `device allocation of 1140850688 bytes failed (1073741824 bytes free); use a lower tier` while
  building the preprocessed commitment (the 17 × 2^23 key matrix, 1.14 GB). Before this branch that
  failure was a panic (exit 101) — see `deploy/sync-zkvm.sh`, it is a `ProveError::Backend` now.
- **The same job with the mock's free memory set to 19.5 GiB** (a test-only override on the prover
  host, not committed): ran the preprocessed, main-trace and permutation commits and was inside the
  quotient stage at 53 min (4 threads, nice 19) when it was stopped by hand — the live orchestrator
  started a proof and the two together would have exhausted the host's 125 GB. **The measured
  device peak was 21.01 GiB, during the main-trace commit**, which is the model below to within
  rounding. Host RSS reached 78 GB (the CPU path's 55 GB plus the mock's device buffers, which on a
  real card are on the card). No mock proof of the tier-18 job completed, so its end-to-end time
  and its verification are not measured; the canonical shape and verification on the CUDA path are
  shown at a small tier by
  `cargo test -p randprotocol-zkvm --features mock-cuda --test executor backend_options`.

## Device memory

The backend holds nothing between calls, so device memory is set by the largest single call. The
largest is the main-trace Merkle commit (`rand-zkvm-cuda/src/merkle/{mmcs,mod}.rs`): every salted
LDE of the round is uploaded and kept until the tree is built, the tallest group is concatenated
once more for the leaf layer (`leaf_mat`, alive to the end), and each injected group is
concatenated again while its layer is hashed. The canonical tier-18 state proof's main commit, read
off `build merkle tree`'s `dimensions` on the CPU run (columns × rows, salt columns included):

| committed matrix | elements | bytes |
|---|---:|---:|
| 297 × 2^21 | 622.9 M | 4.98 GB |
| 47 × 2^23 | 394.3 M | 3.15 GB |
| 77 × 2^22 | 323.0 M | 2.58 GB |
| 25 × 2^23 | 209.7 M | 1.68 GB |
| 121 × 2^17, 21 × 2^19, and three under 2^12 rows | 27.0 M | 0.22 GB |
| **the round** | **1 576.8 M** | **12.61 GB** |

Peak while hashing: the uploads (12.61 GB) + the 2^23 leaf group concatenated (72 columns, 4.83 GB)
+ the 2^21 group concatenated when it is injected (297 columns, 4.98 GB) + digest layers (≈ 0.1 GB)
≈ **22.5 GB (21.0 GiB)**, before the CUDA context and allocator slack. The other rounds are smaller
(the next three rounds under `prove_batch` — permutation, quotient, and a 10-column round — commit
5.13, 5.32 and 1.90 GB of matrices; each FRI layer under 0.3 GB; the preprocessed key 1.14 GB); the LDEs are
column-chunked to half the probe-time free memory, so they adapt to the card.

So by this model **a 20 GB card (RTX 4000 Ada) does not hold the main commit**, a 24 GB card holds it
with little room, and 32 GB or more is comfortable; the backend's one hardware run was on an 80 GB
H100. The upload guard checks each matrix against the probe-time free figure, not the round's sum,
so on a card that is too small the failure is an allocation error inside the commit
(`device allocation of … bytes failed …; use a lower tier`), reported as a backend error, not a
wrong proof. What would make 20 GB enough: dropping each upload once it is concatenated (the
uploads and the concatenations are two copies of the same columns), or hashing the leaf layer from
the uploads in place — a `rand-zkvm-cuda` change, not made here. The quotient stage also calls the
DFT from up to eight instances at once (rayon), each sizing its column chunks from the same
free-memory snapshot, so concurrent calls can together ask for more than the card has.

The mock run measured **21.01 GiB** live device bytes at the peak of the main-trace commit
(the mock counts every buffer it hands out and frees on drop; the CUDA context, the allocator's
rounding and the twiddle tables come on top on a card). Note that the mock run passed only because
the guard compares each single allocation with the free figure (19.5 GiB) rather than the sum: a
real card with 19.5 GiB free would have failed. Plan on **at least 24 GB, preferably a 32–48 GB
card** (L40S, RTX 6000 Ada, A100 40/80 GB, H100) for the first measurement.

## Building on a CUDA host

From `rand-zkvm-cuda/ptx/PTX_BUILD.md` and `gpu-kernels/` at the circuits revision fullnode pins for
the backend (`rand-zkvm-cuda`'s `rev` in `crates/randprotocol-zkvm/Cargo.toml`, `41d64ac` today).
The one hardware run on record used an H100 80 GB (sm_90), Ubuntu 22.04, CUDA 13.1 (V13.1.115),
driver 580.173.02, LLVM 21.1.8, rustc nightly-2026-08-28, cuda-oxide `26754ae5`.

Requirements: Linux x86-64, an NVIDIA driver R580 or newer, the CUDA 13 toolkit (≥ 13.0:
`cuda-bindings` refuses older headers; it finds the toolkit through `CUDA_TOOLKIT_PATH` or
`CUDA_HOME`, and needs libclang for bindgen), LLVM 21 and the pinned nightly for the PTX, sm_80 or
newer. Two builds: the PTX (nightly, cuda-oxide) and `rand` (the repository's pinned stable).

```sh
# 1. The kernels' PTX (no PTX is committed; PTX_BUILD.md "The committed-PTX question").
git clone https://github.com/randprotocol/zkp-circuits circuits && cd circuits
git checkout 41d64acd0fec1c6b15be18a8c7707ddce61ff790    # the rev fullnode pins
rustup toolchain install nightly-2026-08-28 --component rust-src,rustc-dev,llvm-tools
cargo +nightly-2026-08-28 install --git https://github.com/NVlabs/cuda-oxide.git \
  --rev 26754ae52c26c097dc1c465a1e42c4c5d05a3d40 cargo-oxide
cargo install just
cd gpu-kernels && just kernels sm_80     # → ../rand-zkvm-cuda/ptx/kernels.sm_80.ptx, checked by check-ptx.sh
cd ..
# PTX_BUILD.md checklist steps 1–3 before trusting a proof: the parameter ABI of to_col_major (6
# params) and poseidon2_rows (8), then the hardware suite (GPU NTT and Merkle vs the CPU twins and
# Plonky3, dif_tiles at 2^20 and 2^22):
grep -A12 '\.visible \.entry to_col_major' rand-zkvm-cuda/ptx/kernels.sm_80.ptx
cargo test -p rand-zkvm-cuda --release --features cuda-hw
# the device side of the backend's own timing harness at the main-trace commit's four widest
# matrices (log2 rows before the rate-1/4 LDE x columns before the four salt columns):
TIMING_SHAPES=19x293,20x73,21x43,21x21 RAND_ZKVM_PTX=$PWD/rand-zkvm-cuda/ptx/kernels.sm_80.ptx \
  cargo test -p rand-zkvm-cuda --release --features cuda-hw --test timing measure -- --ignored --nocapture

# 2. rand with the backend (fullnode at this branch or later).
export CUDA_HOME=/usr/local/cuda
cd ../fullnode && cargo build --release -p randprotocol-client --features cuda
cp /path/to/perp-vk-production-t18-*.bin target/release/    # the pinned keys, for verify-proof
```

`RAND_ZKVM_PTX` must name the PTX at run time for any binary that is not run from the build tree
(the default path is the cargo checkout's `rand-zkvm-cuda/ptx/kernels.sm_80.ptx`). An sm_80 PTX is
JIT-compiled by the driver for a newer card (sm_89 Ada, sm_90 Hopper).

## The first real measurement

One command on the GPU host, with a recent `perp-prover` job (`/root/perp-prover/job-*.json` on the
prover host; a job ahead of the chain's proved height is fine with `--out`):

```sh
RAND_PROVE_PROFILE=1 RAND_ZKVM_PTX=$HOME/circuits/rand-zkvm-cuda/ptx/kernels.sm_80.ptx \
  /usr/bin/time -v target/release/rand --rpc https://rpc.randprotocol.org perp prove --cuda \
  --image perp-engine.image.bin --job job.json --fri production --out gpu.tx \
  && target/release/rand --rpc https://rpc.randprotocol.org perp verify-proof gpu.tx --job job.json
```

What to record: the `proved … on Cuda: <bytes> bytes in <s> s` line; the `RAND_PROVE_PROFILE`
table (on the device path the LDE/Merkle time is the part of `prove_batch` no Plonky3 span covers);
`Maximum resident set size` from `time -v`; peak device memory (`nvidia-smi --query-gpu=memory.used
--format=csv -lms 500` beside it); and the `verified …` line. Then the same job on the same host with
`--cpu` for the like-for-like ratio. A failure of the form `device allocation of N bytes failed (M
bytes free); use a lower tier` is the VRAM limit below, not a bug in the proof.

## What a GPU cannot be shown to do from here

- that the PTX builds and passes `cuda-hw` at revision `41d64ac` (the hardware run on record was at
  an earlier branch, 2026-09-28);
- the device time of the tier-18 LDEs and commits, and therefore the real speed-up (bounded above
  in "Checked without a GPU");
- the device memory peak (modelled in "Device memory"), including whether the probe-time
  `free_bytes` snapshot leaves room for the concurrent buffers of one commit;
- that a device proof verifies under the pinned key — shown on the mock driver, which runs the same
  kernel bodies on the host, not on a card.
