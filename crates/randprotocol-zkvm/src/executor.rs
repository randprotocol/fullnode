//! The chain-side verifier: implements randprotocol-core's executor trait with the zkVM.
//!
//! M3.4: the verifier no longer holds the program at all — `Machine::verify` takes `hc`, the
//! in-circuit Poseidon2 digest of the program (`isa::Program::digest`), never `words`. The
//! verifier key it needs is `(tier, program_log_height)`-keyed and program-*content*-independent
//! (`Machine::verifier_key`'s own doc comment), so `Machine` already caches it end to end; there
//! is no second, program-keyed cache to maintain here any more (see `warm`'s doc comment for
//! what "warm" means now). Since CPUV-1 (2026-09-28) the bundle guest's one key sits in a
//! `Machine` of its own (`ZkExecutor::bundle_machine`), so no program shape can evict it.
//!
//! M4.1: the verifier key grew a third key component, `input_log_height` — the input table's
//! declared height, exactly as `program_log_height` already was (`tables::input::input_log_height`'s
//! doc comment mirrors `tables::program::program_log_height`'s rule). `verify_call`'s degree-bits
//! pre-check and `warm` both bound and thread it through the same way they already did for
//! `program_log_height`.
//!
//! M4.2 (constraint set 5): a proof now declares *four* table heights, not two. The keccak
//! table's `keccak_log_height` joins the key as a fourth component — and is **optional**: `0`
//! means the proof declares no keccak table at all, an eight-instance batch. `mem_log_height`
//! is proof-declared too, but is deliberately *not* part of the verifier key (every valid
//! memory height yields the same `CommonData`; see `Machine::verifier_key`) — it only enters
//! the degree-bit vector. `decode_and_check` therefore delegates every range check on the
//! declared shape to `machine::check_declared_heights`, the exact function `Machine::verify`
//! runs, rather than restating its rules here: the chain's bound on a keccak-bearing proof
//! *is* upstream's (`klh ∈ [5, min(tier + 5, 20)]`), and what keeps an absurd declaration cheap
//! is that the degree-bits pre-check below rejects it before any verifier key is built.
//!
//! Constraint set 6: two more declared heights join the key — M4.4's `sha256_log_height`
//! (optional, on the keccak table's exact terms, `0` = no sha256 table) and the public input
//! segment's `public_log_height` (**mandatory**: every proof commits to a public segment, even
//! an empty one, which declares `tables::public::MIN_LOG_HEIGHT`). The public segment also
//! changes *what* verification means: `H_PUB` (`pv::PUB0..7`) is unsalted, so a verifier that
//! holds the words can recompute it — `Machine::verify_public`. `verify_bundle` runs
//! `verify_public(hc, &binding, proof)`, which pins `H_PUB` to `hash::public_digest(&binding)`:
//! since Task 5b (the transaction binding, a hard fork like constraint set 6) every bundle proof is
//! made over, and verified against, the eight words of `Transaction::binding` of the transaction it
//! rides in — so a proof copied onto a transaction with a changed action, changed envelopes or a
//! different companion bundle no longer verifies. The bundle guest never reads the segment
//! (`SYS_READ_PUBLIC`); it does not need to, because the public table's `PUBLIC_DIGEST` bus binds
//! the committed words into `H_PUB` whether or not the guest reads them. Since the
//! call limits (spec §5) a program may be deployed with a public input, whose digest the ledger
//! records once at deploy (`ProgramRecord::public_digest`); `verify_call` runs `verify` and then
//! compares `pv::PUB0..7` with that digest, or with `public_digest(&[])` for a program without
//! one — the same check as `verify_public`, without re-hashing the words on every call. Plain `verify` would leave `pv::PUB0..7`
//! unchecked against anything outside the proof — a guest reading a prover-chosen public
//! segment the chain never saw — and every honest proof by today's guests (none of which calls
//! `SYS_READ_PUBLIC`) has the empty segment anyway, so the stronger check costs nothing.
//!
//! Verifying a proof costs ~16-20 ms once its `(tier, program_log_height, input_log_height,
//! keccak_log_height, sha256_log_height, public_log_height)` verifier key is known; computing
//! that key (the range/nibble/Poseidon2-round-constant preprocessed commitment, FRI-expanded) is
//! the dominant cost of an uncached verify (`docs/03-privacy.md`).

use crate::isa::{Instr, Program};
use crate::machine::{Backend, FriProfile, Machine, Proof, Tier, TIERS};
use crate::tables::cpu::pv;
use crate::tables::{input, program, public};
use randprotocol_core::confidential::{ConfidentialError, ConfidentialExecutor};
use randprotocol_core::notes::{BundleDigestInput, Word8};
use randprotocol_core::program::{CallOutcome, ProgramRecord};
use randprotocol_core::types::TX_BINDING_WORDS;

/// M4.2: the `keccak_log_height` of a proof that declares no keccak table — the batch shape
/// every guest this chain deploys produces, and the only keccak class `warm`/`warm_bundle`
/// precompute a verifier key for. Named rather than inlined as `0` because `0` is a *value* of
/// that key component, not the absence of one (`Machine::verifier_key`'s doc comment).
const NO_KECCAK: u8 = 0;

/// M4.4 (arrived with constraint set 6): the sha256 table's analogue of `NO_KECCAK` — no guest
/// this chain deploys calls `SYS_SHA256`, and `warm`/`warm_bundle` precompute no sha256 class.
const NO_SHA256: u8 = 0;

/// Constraint set 9 (private multisig phase 4): the modq table's analogue of `NO_KECCAK` — `0`
/// declares no modq table. Every proof but the multisig auth guest's must declare it: a bundle and
/// a single-key auth proof by the exact pin (`check_decoded`), every call, hardened call, invoke
/// and state proof by its own refusal, before any key is built; and no aggregate path hands a
/// modq-bearing inner proof to the chip-free recursion verifier (`randprotocol-node`'s
/// `agg_executor`). Only [`ZkExecutor::msauth_heights`] declares another value.
const NO_MODQ: u8 = 0;

/// The one tier a bundle proof may declare (zkvm I1). The hidden-asset guest has a single
/// execution shape up to the dummy skip and the Merkle bit branch, so *every* witness a prover
/// can build — the ten input shapes and the adversarial cycle-worst one — lands here, measured by
/// `tests/hidden_bundle.rs`'s `every_shape_lands_at_tier_14_with_identical_table_heights`. It is
/// a function of cycles and permutations alone (`Tier::for_workload`), so it does not vary with
/// the FRI profile: `warm_bundle` precomputes this tier's key and `decode_and_check` refuses any
/// other, which is what keeps a junk header from making a node build one.
const BUNDLE_TIER: usize = 14;

/// The one tier an auth proof (split authorisation, `guests::auth`) may declare: the guest is
/// straight-line — 250 cycles and 55 permutations for every witness (`tests/auth_spike.rs`,
/// `the_auth_guest_publishes_c_and_lands_at_tier_10`) — so, like [`BUNDLE_TIER`], it is pinned,
/// and a junk header cannot make a node build another key.
pub const AUTH_TIER: usize = 10;

/// The one tier a multisig auth proof (private multisig phase 4, `guests::compiled::msauth`) may
/// declare: the vendored `msauth::MSAUTH_TIER` (the MODQ ruling: tier 18 only), pinned like
/// [`AUTH_TIER`]; `guest_provenance.rs` pins 18 and core mirrors it as `MSAUTH_PROOF_TIER`.
pub const MSAUTH_TIER: usize = crate::msauth::MSAUTH_TIER.0;

/// The multisig auth guest's refusal sentinel: guest-sdk's panic word, written to output 7 when a
/// witness does not authorise (below threshold, a bad signature, a path off the policy root).
pub const MSAUTH_REFUSAL: u32 = 0xdead_beef;

/// The whole header a multisig auth proof must declare (spec §3.1): the tier and all seven log
/// heights, each compared **exactly** — `mem_log_height` included (R-hide: it would otherwise
/// grow with the number of signers). [`ZkExecutor::msauth_heights`] is the one value. Serde
/// because it is also the header shape of the precomputed verifier key blob ([`msauth_vk`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MsauthShape {
    pub tier: usize,
    pub program_log_height: u8,
    pub input_log_height: u8,
    pub keccak_log_height: u8,
    pub sha256_log_height: u8,
    pub modq_log_height: u8,
    pub public_log_height: u8,
    pub mem_log_height: u8,
    /// Constraint set 11 (ZKVM-112): the declared poseidon2 height, `msauth::PINNED_POSEIDON2_LOG_HEIGHT`.
    pub poseidon2_log_height: u8,
}

/// The precomputed msauth verifier key (plan Task 2b, spec §3.6).
///
/// The tier-18 msauth key costs 78.6 s and ~4 GB to build (Task 2's measurement), and the fleet's
/// validators are `s-2vcpu-4gb`, so a node **loads** it instead. The key file is exactly the
/// vendored machine's `VerifierKeyBlob::to_bytes()` (no wrapper of ours), so its pin is the
/// SHA-256 of the file bytes — the digest `Machine::install_verifier_key_pinned` checks on the
/// raw bytes before it decodes anything (the blob is a trust root: a crafted preprocessed
/// commitment could make forged proofs verify). There is one location, beside the binary
/// (`/usr/local/bin/msauth-vk-production.bin`; `--msauth-vk` / `RAND_MSAUTH_VK` override it), and
/// a node on a chain naming `hc_auth_multisig` refuses to start without the pinned blob.
pub mod msauth_vk {
    use super::{MsauthShape, ZkExecutor};
    use crate::machine::{FriProfile, Machine, Tier};
    pub use crate::machine::{InstallKeyError, VerifierKeyBlob, VerifierKeyShape};
    use serde::Serialize;

    /// No blob hashes to this: the value a pin holds until its blob exists.
    pub const PIN_PENDING: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    /// SHA-256 of `msauth-vk-production.bin`, the release asset every validator installs at
    /// `/usr/local/bin/msauth-vk-production.bin`. Consensus-critical (a wrong commitment could let
    /// a forged multisig proof verify): `tests/guest_provenance.rs` and `deploy/roll-all.sh` check
    /// it. 23 851 bytes, from `rand-node keygen-msauth-vk --profile production` at circuits
    /// 76a48dc (constraint set 11: Grain constants, the declared poseidon2 height 16 in the key's
    /// shape, blob format 2); deterministic, so any host regenerates it byte for byte. Through
    /// constraint set 9 (chain 21) it was 23 754 bytes, `68facb06…cd30`.
    pub const MSAUTH_VK_SHA256_PRODUCTION: &str = "168d79a880b13b6d3e5b1f2a0f50561590712179c63189b52038cb2172a971b3";
    /// SHA-256 of `crates/randprotocol-zkvm/keys/msauth-vk-test.bin` (tests only).
    pub const MSAUTH_VK_SHA256_TEST: &str = "d30472df55cea4d4d7dadae006e914482781fbaedb7b7f7445a43de7588ddb3d";

    /// This build's pin for `profile`.
    pub fn pin(profile: FriProfile) -> &'static str {
        match profile {
            FriProfile::Production => MSAUTH_VK_SHA256_PRODUCTION,
            FriProfile::Test => MSAUTH_VK_SHA256_TEST,
        }
    }

    /// The fixed file name for `profile`, beside the running binary: `msauth-vk-<profile>.bin`.
    pub fn file_name(profile: FriProfile) -> &'static str {
        match profile {
            FriProfile::Production => "msauth-vk-production.bin",
            FriProfile::Test => "msauth-vk-test.bin",
        }
    }

    /// The SHA-256 of `bytes`, lowercase hex: what every pin and every deploy check compares, and
    /// the digest the vendored `Machine::install_verifier_key_pinned` checks on the raw bytes
    /// (`crate::sha256::sha256`, the same function) before it decodes anything.
    pub fn digest(bytes: &[u8]) -> String {
        hex(&crate::sha256::sha256(bytes))
    }

    fn hex(d: &[u8; 32]) -> String {
        d.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// A 64-hex-character pin as the 32 bytes the machine compares; `None` if malformed.
    pub fn pin_bytes(pin: &str) -> Option<[u8; 32]> {
        if pin.len() != 64 {
            return None;
        }
        let mut out = [0u8; 32];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(pin.get(2 * i..2 * i + 2)?, 16).ok()?;
        }
        Some(out)
    }

    /// The machine's key-cache shape for the msauth header (the memory height is not part of a
    /// key: every valid memory height yields the same `CommonData`).
    pub fn key_shape(s: MsauthShape) -> VerifierKeyShape {
        VerifierKeyShape {
            tier: Tier(s.tier),
            program_log_height: s.program_log_height,
            input_log_height: s.input_log_height,
            keccak_log_height: s.keccak_log_height,
            sha256_log_height: s.sha256_log_height,
            modq_log_height: s.modq_log_height,
            public_log_height: s.public_log_height,
            poseidon2_log_height: s.poseidon2_log_height,
        }
    }

    /// Where the msauth key came from: `rand_status.msauth_key`.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
    #[serde(rename_all = "snake_case")]
    pub enum MsauthKeySource {
        /// Installed from the pinned blob.
        Loaded,
        /// Built on this host (`--build-msauth-key`, development only).
        Built,
        /// The chain has no `hc_auth_multisig`, so there is no key.
        #[default]
        Absent,
    }
    impl MsauthKeySource {
        pub fn as_str(self) -> &'static str {
            match self {
                MsauthKeySource::Loaded => "loaded",
                MsauthKeySource::Built => "built",
                MsauthKeySource::Absent => "absent",
            }
        }
    }

    /// Why a blob was refused. Each refusal names its field; the node turns any of them into a
    /// startup failure.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum MsauthVkError {
        Digest { got: String, want: String },
        Decode(String),
        Profile { got: FriProfile, want: FriProfile },
        Shape { got: VerifierKeyShape, want: VerifierKeyShape },
        /// The machine's own install refused it (format, constraint set, structure, lookups,
        /// a filled slot).
        Install(String),
    }
    impl std::fmt::Display for MsauthVkError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                MsauthVkError::Digest { got, want } => write!(f, "msauth key blob digest: has sha256 {got}, not the pinned {want}"),
                MsauthVkError::Decode(e) => write!(f, "msauth key blob does not decode: {e}"),
                MsauthVkError::Profile { got, want } => write!(f, "msauth key blob profile is {got:?}, this node runs {want:?}"),
                MsauthVkError::Shape { got, want } => write!(f, "msauth key blob shape {got:?} is not the pinned msauth shape {want:?}"),
                MsauthVkError::Install(e) => write!(f, "the machine refused the msauth key: {e}"),
            }
        }
    }
    impl std::error::Error for MsauthVkError {}

    /// The checks the node names itself, in order: the SHA-256 of the file bytes equals
    /// `want_digest` (before anything is decoded); the bytes decode; the header's profile is
    /// `profile`; its shape is exactly [`ZkExecutor::msauth_heights`]. The machine's install
    /// repeats the digest check and adds format, constraint set, structure and lookups.
    pub fn check(blob: &[u8], want_digest: &str, profile: FriProfile) -> Result<VerifierKeyBlob, MsauthVkError> {
        let got = digest(blob);
        if got != want_digest {
            return Err(MsauthVkError::Digest { got, want: want_digest.to_string() });
        }
        let b = VerifierKeyBlob::from_bytes(blob).map_err(|e| MsauthVkError::Decode(format!("{e:?}")))?;
        if b.profile != profile {
            return Err(MsauthVkError::Profile { got: b.profile, want: profile });
        }
        let want = key_shape(ZkExecutor::msauth_heights());
        if b.shape != want {
            return Err(MsauthVkError::Shape { got: b.shape, want });
        }
        Ok(b)
    }

    /// The key file for `profile`: the full build on a fresh machine, exported at the pinned
    /// msauth shape (the `rand-node keygen-msauth-vk` body; a big host only — 78.6 s / ~4 GB at
    /// Production).
    pub fn blob(profile: FriProfile) -> Result<Vec<u8>, MsauthVkError> {
        Ok(machine_export(&Machine::new(profile), ZkExecutor::msauth_heights()))
    }

    pub(super) fn machine_export(machine: &Machine, s: MsauthShape) -> Vec<u8> {
        machine.export_verifier_key(key_shape(s)).to_bytes()
    }

    /// `machine.install_verifier_key_pinned(bytes, pin)`. After `Ok`, `verify`/`verify_public` at
    /// that shape use the installed (non-evictable) key and build nothing.
    pub(super) fn machine_install(machine: &Machine, bytes: &[u8], pin: &str) -> Result<(), MsauthVkError> {
        let want = pin_bytes(pin).ok_or_else(|| MsauthVkError::Digest { got: digest(bytes), want: pin.to_string() })?;
        machine.install_verifier_key_pinned(bytes, &want).map_err(|e| match e {
            InstallKeyError::Pin { got } => MsauthVkError::Digest { got: hex(&got), want: pin.to_string() },
            InstallKeyError::Decode(d) => MsauthVkError::Decode(d),
            InstallKeyError::Profile { blob, machine } => MsauthVkError::Profile { got: blob, want: machine },
            other => MsauthVkError::Install(format!("{other:?}")),
        })
    }
}

/// CON-601: the precomputed state-proof verifier keys (chain 22 on).
///
/// A block carrying a tier-18 state proof made every validator build its key — ~3.3–4 GB at
/// tier 18, more than a 2 GB or 4 GB validator holds — and node policy cannot refuse a valid
/// block. So a chain whose genesis lists `perps.state_proof_keys` (each a shape and the SHA-256
/// of its key file) admits only those shapes, and a node **loads** each key from its file instead
/// of building it, as it loads the msauth key ([`msauth_vk`]). The file is exactly the vendored
/// machine's `VerifierKeyBlob::to_bytes()` for the shape, so its pin is the SHA-256 of the file
/// bytes, checked before anything is decoded. Files live beside the binary
/// (`/usr/local/bin/perp-vk-production-t18-pg14-in16-pub7-p2h20.bin`, …), or in
/// `--perps-key-dir` / `RAND_PERPS_KEY_DIR`.
///
/// Unlike the msauth key, the pin that binds is the **genesis'**: a node installs exactly the
/// files its genesis names. The digests below are this build's, of the chain-22 set
/// ([`CHAIN22_SHAPES`]), for the release workflow, the roll scripts and the cut script to check a
/// shipped file against (`rand-node keygen-perp-vk --print-pinned production`).
pub mod perp_vk {
    use crate::machine::{FriProfile, Machine};
    pub use crate::machine::{InstallKeyError, VerifierKeyBlob, VerifierKeyShape};
    use randprotocol_core::confidential::ProofShape;

    /// The chain-22 perps sizing the shipped keys are for: `max_tier` 18, the pinned engine
    /// image's program height 14, windows of 1..=64 recorded blocks.
    pub const CHAIN22_MAX_TIER: u8 = 18;
    pub const CHAIN22_ENGINE_PROGRAM_LOG_HEIGHT: u8 = 14;
    pub const CHAIN22_MAX_WINDOW_BLOCKS: u64 = 64;

    /// The chain-22 pinned shapes: the canonical shapes of tier 18 (input 16, poseidon2 20), one
    /// per public height 7, 8, 9, 10 (`ledger::perps::canonical_state_proof_shapes`).
    pub fn chain22_shapes() -> Vec<ProofShape> {
        randprotocol_core::ledger::perps::canonical_state_proof_shapes(CHAIN22_MAX_TIER, CHAIN22_ENGINE_PROGRAM_LOG_HEIGHT, CHAIN22_MAX_WINDOW_BLOCKS)
    }

    /// No blob hashes to this: the value a pin holds until its blob exists.
    pub const PIN_PENDING: &str = super::msauth_vk::PIN_PENDING;

    /// SHA-256 of each chain-22 key file at the Production profile, in [`chain22_shapes`]'
    /// order (public height 7, 8, 9, 10). Consensus-critical once a genesis names them (a crafted
    /// preprocessed commitment could let a forged state proof verify): `deploy/cut-chain22-genesis.sh`
    /// pins these into `perps.state_proof_keys`, and `tests/perp_vk.rs` regenerates them.
    pub const CHAIN22_SHA256_PRODUCTION: [&str; 4] = [
        "4dc1f18bdd6d9104ba1622710cf2c146f71759676dbdcb70dad036152242e8b4",
        "6392e5e9b7348f3729ba2031e0e3ec9788d6ed62a14521526482c92615f55106",
        "c31636aa281004163e6fe0debd81854f11d7bca6c8062a91b1501c7e593e5bf0",
        "ae3d0dc276061fd2a87b2e91b239f6dcccb746b49dedeecfdb2aab977c95c370",
    ];

    /// This build's digests of the chain-22 key files for `profile`, as `(shape, sha256)`; Test
    /// has none (its tier-18 build costs as much as Production's; tests pin their own small keys).
    pub fn chain22_pins(profile: FriProfile) -> Vec<(ProofShape, &'static str)> {
        match profile {
            FriProfile::Production => chain22_shapes().into_iter().zip(CHAIN22_SHA256_PRODUCTION).collect(),
            FriProfile::Test => Vec::new(),
        }
    }

    fn profile_name(profile: FriProfile) -> &'static str {
        match profile {
            FriProfile::Production => "production",
            FriProfile::Test => "test",
        }
    }

    /// The fixed file name of `shape`'s key for `profile`:
    /// `perp-vk-<profile>-t<tier>-pg<program>-in<input>-pub<public>-p2h<poseidon2>.bin`.
    pub fn file_name(profile: FriProfile, shape: &ProofShape) -> String {
        format!(
            "perp-vk-{}-t{}-pg{}-in{}-pub{}-p2h{}.bin",
            profile_name(profile),
            shape.tier,
            shape.program_log_height,
            shape.input_log_height,
            shape.public_log_height,
            shape.poseidon2_log_height
        )
    }

    /// The SHA-256 of `bytes`, lowercase hex ([`super::msauth_vk::digest`], the same function).
    pub fn digest(bytes: &[u8]) -> String {
        super::msauth_vk::digest(bytes)
    }

    /// The machine's key shape for a state proof's shape (no modq table).
    pub fn key_shape(shape: &ProofShape) -> VerifierKeyShape {
        super::perp_key_shape(shape)
    }

    /// The key file for `shape` at `profile`: the full build on a fresh machine, exported (the
    /// `rand-node keygen-perp-vk` body; a big host at tier 18 — ~3.3–4 GB). Refused for a shape
    /// the verifier would refuse or one with a hash table (the engine calls neither).
    pub fn blob(profile: FriProfile, shape: &ProofShape) -> Result<Vec<u8>, String> {
        if shape.keccak_log_height != 0 || shape.sha256_log_height != 0 {
            return Err(format!("{shape:?}: a state-proof key has no keccak or sha256 table"));
        }
        let ks = key_shape(shape);
        if !crate::machine::TIERS.contains(&(shape.tier as usize)) {
            return Err(format!("{shape:?}: tier {} is not one of {:?}", shape.tier, crate::machine::TIERS));
        }
        ks.check().map_err(|e| format!("{shape:?}: {e:?}"))?;
        Ok(Machine::new(profile).export_verifier_key(ks).to_bytes())
    }

    /// The checks a pinned blob passes before the machine installs it: its SHA-256 is
    /// `want_digest` (on the raw bytes, first), it decodes, its profile is `profile`, and its shape
    /// is `shape`'s key shape. The machine's install repeats the digest check and adds format,
    /// constraint set, structure and lookups.
    pub fn check(blob: &[u8], want_digest: &[u8; 32], profile: FriProfile, shape: &ProofShape) -> Result<VerifierKeyBlob, String> {
        let got = crate::sha256::sha256(blob);
        if &got != want_digest {
            return Err(format!("has sha256 {}, not the pinned {}", hex(&got), hex(want_digest)));
        }
        let b = VerifierKeyBlob::from_bytes(blob).map_err(|e| format!("does not decode: {e:?}"))?;
        if b.profile != profile {
            return Err(format!("is for the {:?} profile; this node runs {profile:?}", b.profile));
        }
        let want = key_shape(shape);
        if b.shape != want {
            return Err(format!("holds the key for {:?}, not the pinned shape {want:?}", b.shape));
        }
        Ok(b)
    }

    pub fn hex(d: &[u8; 32]) -> String {
        d.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// The highest tier a *call* proof may declare (deep scan 2026-09-24, zkvm), enforced by
/// `verify_call` before any verifier key is built, so it is a validity rule (admission and block
/// apply both run `verify_call`). It is the highest tier `warm` pre-builds, and that is the
/// point: `Machine::verify` builds the key for whatever tier a header declares, the build grows
/// ~4× per tier step (production profile, `tests/executor.rs`'s
/// `measure_a_call_verifier_key_build_at_the_production_profile`: tier 14 ≈ 3.6 s / 227 MB,
/// tier 16 ≈ 13.7 s / 893 MB, tier 20 ≈ 216 s / 6.5 GB), and the validators are 2–4 GB droplets — so every tier past what is
/// warmed is a header an attacker submits for the price of one fee bundle and a node builds
/// synchronously, and the largest is an out-of-memory kill. `gas::MAX_TIER` (20) stays the
/// prover-side ceiling; a call that needs more than this tier is refused as
/// `ConfidentialError::CallTierTooHigh` with the remedy in the message. Raising it means
/// raising what `warm` covers with it (`TIERS[..N]` below) and re-measuring the worst
/// admissible shape at the new tier on a fleet droplet.
///
/// **A precondition for raising it (audit v6, ZKV-6; recorded 2026-09-30).** This cap is also
/// what keeps evm-core's storage-index weakness dormant. evm-core places a storage leaf by the
/// top 32 bits of `keccak256(slot)` (circuits `guests-compiled/evm-core/src/storage.rs`), so a
/// slot colliding with a chosen victim slot costs about 2^32 Keccaks, and while the attacker's
/// slot holds a non-zero value the victim's can be neither read nor written — a targeted,
/// persistent denial of one slot (no forgery, no lost value). It is unreachable today only
/// because the EVM interpreter (18 009 words) exceeds [`max_callable_program_words`] at this
/// tier. **Before any chain lifts this cap, or admits an EVM runtime small enough to call under
/// it, the storage index must be deepened and `evm.bin` and its digest re-pinned**
/// (`guests-compiled/PROVENANCE.md`, `tests/guest_provenance.rs`); it would then be a Medium.
pub const MAX_CALL_TIER: u8 = 14;

/// The highest `keccak_log_height` a call proof may declare — 2^12 rows, 128 permutations
/// (deep scan 2026-09-24, zkvm: the second half of the finding, found by costing the worst
/// header `MAX_CALL_TIER` alone still admits). `check_declared_heights` bounds the keccak table
/// by the tier's honest need, `klh ≤ t + 5`, and the flat `tables::keccak::MAX_LOG_HEIGHT` of
/// 20 was chosen upstream as "unreachable-but-finite" — but the key's cost is the table's 99
/// *preprocessed* columns, FRI-expanded, and at the production profile a tier-14 key with
/// `klh = 19` (the tier's own bound) measures 128 s and 8.7 GB, worse than the tier-20 header
/// the finding started from; with the sha256 table at its 2^20 as well, 209 s and 10 GB
/// (`tests/executor.rs`'s `measure_a_call_verifier_key_build_at_the_production_profile`). The
/// program, input and public heights cost nothing by comparison (2^16/2^16/2^15 is the same
/// 3.9 s / 227 MB as the base), so the two hash tables are the whole of what is capped here.
///
/// 12 is a policy bound, not an honest-shape one: a tier-14 guest could honestly make 16 383
/// keccak calls. What real calls need is far smaller — the translated ERC-20's harness hashes
/// a handful of storage slots and ABI words, the EVM interpreter additionally binds its code
/// (136 bytes a permutation, so 128 covers a 17 KB contract), and the suite's largest is 40
/// permutations (`tests/e2e.rs`). A call past it is refused as `InvalidProof` naming the cap.
///
/// With every pin in place the worst header a call may still declare — tier 14, program and
/// input tables at 2^16, public at 2^15, both hash tables at their caps — builds in 4.7 s at
/// 312 MB peak, and eight such keys retained by `Machine`'s cache together peak at 711 MB
/// (~60 MB a key in process RSS; the same harness, `;`-separated shapes). That is resident
/// memory the allocator kept from the builds, not the keys: a counting allocator measures a
/// stored key (`CommonData`: a commitment and per-chip lookup data, nothing trace-sized) at
/// ~100 KB live heap at every tier (CON-60 round 5, [`PERP_GENERAL_KEYS`]).
pub const MAX_CALL_KECCAK_LOG_HEIGHT: u8 = 12;
/// The sha256 table's twin — 2^13 rows, 128 compressions (8 KB hashed). Its preprocessed trace
/// is ten columns to keccak's 99, so it is the cheaper of the two at equal height (2^16 costs
/// 5.1 s / 366 MB against keccak's 2^15 at 14 s / 702 MB), but 2^20 is still 48.7 s and 3.3 GB.
/// No guest this chain deploys calls `SYS_SHA256`; the sBPF interpreter's PDA derivations are
/// the intended user.
pub const MAX_CALL_SHA256_LOG_HEIGHT: u8 = 13;

/// COV-2 (2026-09-28): the smallest log height a call proof's input, keccak or sha256 table may
/// declare and keep its contents private — 128 rows. The PCS is hiding, but a table of `h` rows is
/// opened at 92 FRI queries (80 through set 10) plus two out-of-domain points, and once that is more evaluations than
/// the `h` random rows mask, the openings determine the table: at 2^3 rows (every four-word call
/// today) the proof carries its private inputs. The prover is being fixed upstream to floor all
/// three tables here. **Not a validity rule**: `verify_call` does not check it, so a block carrying
/// such a call still applies; it is the node's pool policy (`call_private_table_under_floor`,
/// `admission::call_reveals_private_inputs`), non-permanent. Bundles are exempt — their shape is
/// pinned (`decode_and_check`): a 2048-row input table and no hash tables.
pub const MIN_PRIVATE_TABLE_LOG_HEIGHT: u8 = 7;

/// The first private table a *call* proof declares under [`MIN_PRIVATE_TABLE_LOG_HEIGHT`], as
/// `(table, declared log height)` — `"input"`, then `"keccak"` and `"sha256"` when present (a `0`
/// declares no such table and nothing to leak). `None` for a header at or above the floor, and for
/// bytes that do not decode canonically — those are the ledger's to refuse (`decode_and_check`).
/// Reads the header only; nothing is verified. Next to the call caps `verify_call` enforces, but
/// policy, not one of them (see the constant's doc comment).
pub fn call_private_table_under_floor(proof: &[u8]) -> Option<(&'static str, u8)> {
    let proof = decode_canonical_shared(proof).ok()?;
    let min = MIN_PRIVATE_TABLE_LOG_HEIGHT;
    if proof.input_log_height < min {
        return Some(("input", proof.input_log_height));
    }
    if proof.keccak_log_height != NO_KECCAK && proof.keccak_log_height < min {
        return Some(("keccak", proof.keccak_log_height));
    }
    if proof.sha256_log_height != NO_SHA256 && proof.sha256_log_height < min {
        return Some(("sha256", proof.sha256_log_height));
    }
    None
}

/// The eight outputs a call (or invoke) proof publishes (`pv::OUT0..7`), read off its header —
/// `None` for bytes that do not decode canonically. Nothing is verified: what a verified proof
/// publishes is `CallOutcome::outputs`; this is for a pool policy that refuses on an output, where
/// a forged header can only get its own transaction refused (PST-1:
/// `program_state::panicked`).
pub fn call_proof_outputs(proof: &[u8]) -> Option<[u32; 8]> {
    let proof = decode_canonical_shared(proof).ok()?;
    let mut out = [0u32; 8];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u32::try_from(*proof.public_values.get(pv::OUT0 + i)?).ok()?;
    }
    Some(out)
}

/// The v0.6 canonical-proof rules: the first field of a decoded bundle or call proof that is not
/// the value the honest prover writes, named — `None` for a proof the honest prover could have
/// made. Header and transcript fields only; nothing here verifies anything, and every other
/// check (`decode_and_check`, the verify) still runs.
///
/// Why it exists: a field `Machine::verify` accepts at more than one value, without the statement
/// changing, makes the proof malleable — anyone who relays the transaction can re-encode it, the
/// copy has another transaction id (`Transaction::hash` takes the proof by digest), and if it
/// commits first the sender's wallet reports its own payment as not committed. It also lets a
/// bundle take a shape the aggregate program was not built for, which no aggregate can then cover
/// (VERIFIER-2 / V-VERIFIER-1). The rules, each the honest prover's own:
///
/// - **The memory table's height** (INT-5 / HB-2). The prover declares
///   `max(t + 2, log2_ceil(accesses + 1))` (`build_traces_salted`) and the verifier only ranges it
///   (`t + 2 ≤ mem ≤ MAX_MEM_LOG_HEIGHT`, one-sidedly sound: extra rows are padding). Without a
///   keccak or sha256 table every access is one of a cpu row's four slots and a tier holds
///   `2^t − 1` rows, so `accesses + 1 ≤ 4·2^t − 3 < 2^(t+2)` and the honest height is exactly
///   `t + 2` — 16 for every bundle (tier 14, no hash tables, pinned by `decode_and_check`). A
///   bundle declaring 17 verified (the review demonstrated it); it fingerprints the wallet that
///   made it and cannot be aggregated. A proof with a hash table has a data-dependent honest
///   height, so it is capped instead, at [`hash_bearing_mem_log_height_ceiling`] of its declared
///   shape (issue #56): the verifier's range above that is no honest prover's.
/// - **The FRI folding schedule** (VERIFIER-2 / V-VERIFIER-1): the per-round `log_arity` the
///   verifier accepts at any value in `1..=max_log_arity` that folds onto every input height, so
///   any finer schedule than the prover's greedy one verifies too; pinned to
///   [`honest_fri_arities`], re-derived from the declared shape.
/// - **The random-codeword openings** (V-VERIFIER-1): the hiding PCS's count of random values
///   per opened point, which its verifier nests but does not count — four at every point of a
///   randomised round, none in the preprocessed round.
///
/// - **The commit-phase proof-of-work words** (VERIFIER-1): read and dropped at 0 grinding bits,
///   outside the Fiat-Shamir transcript, so a relayer can rewrite one and the copy verifies with
///   another transaction id — the sender's wallet then reports its own payment as not committed.
///   Pinned to zero, what `grind(0)` writes. (The *query* proof-of-work word is ground at the
///   profile's bits, observed, and has no single honest value; it is left alone.)
///
/// Which proofs this runs on, and when, is the caller's: every node's pool refuses a transaction
/// carrying such a proof (`admission::non_canonical_proofs`), and the ledger refuses it under
/// genesis `hardening_v6` (`ConfidentialExecutor::non_canonical_proof`).
pub fn non_canonical(proof: &Proof) -> Option<String> {
    // ZKV-4: before anything sizes a loop, a shift or a sum on a word of the proof's own.
    if let Some(bits) = proof.batch.degree_bits.iter().find(|&&bits| bits > MAX_HONEST_DEGREE_BITS) {
        return Some(format!("degree bits {bits} where no accepted proof declares more than {MAX_HONEST_DEGREE_BITS}"));
    }
    let no_table = proof.keccak_log_height == NO_KECCAK && proof.sha256_log_height == NO_SHA256 && proof.modq_log_height == NO_MODQ;
    if no_table
        && TIERS.contains(&proof.tier.0)
        && proof.mem_log_height != proof.tier.min_mem_log_height()
    {
        return Some(format!(
            "memory height {} where the honest prover declares {} (tier {}, no hash table)",
            proof.mem_log_height,
            proof.tier.min_mem_log_height(),
            proof.tier.0
        ));
    }
    // INT-5 residual (issue #56): with a hash table the honest height depends on how many
    // accesses the run made, which the header does not carry, so it is capped rather than pinned
    // — at the most the declared shape can honestly need.
    //
    // Constraint set 9: a modq table is traffic too (five `MEMORY` interactions a row), so a
    // modq-bearing proof takes the ceiling rule, never the plain `t + 2` pin.
    if !no_table && TIERS.contains(&proof.tier.0) {
        let ceiling = hash_bearing_mem_log_height_ceiling_with_modq(
            proof.tier,
            proof.keccak_log_height,
            proof.sha256_log_height,
            proof.modq_log_height,
        );
        if proof.mem_log_height > ceiling {
            return Some(format!(
                "memory height {} above the {ceiling} the honest prover can need (tier {}, keccak {}, sha256 {}, modq {})",
                proof.mem_log_height, proof.tier.0, proof.keccak_log_height, proof.sha256_log_height, proof.modq_log_height
            ));
        }
    }
    // VERIFIER-1: the commit-phase proof-of-work words. The chain's FRI parameters grind 0 bits
    // per commit round (`commit_proof_of_work_bits: 0`, `machine::build_config`), and at 0 bits
    // `GrindingChallenger::check_witness` returns `true` without even observing the word — so it
    // is outside the transcript, anyone relaying the proof can rewrite it, and the copy verifies
    // under another transaction id. The honest prover's `grind(0)` writes zero.
    let fri = &proof.batch.opening_proof.1;
    if let Some(round) = fri.commit_pow_witnesses.iter().position(|w| *w != <crate::machine::Val as p3_field::PrimeCharacteristicRing>::ZERO) {
        return Some(format!("FRI commit-phase proof-of-work word {round} is not zero, the honest prover's (0 grinding bits)"));
    }
    // VERIFIER-2 / V-VERIFIER-1: the folding schedule, re-derived from the declared shape.
    let schedule: Vec<u8> = fri.commit_phase_openings.iter().map(|step| step.log_arity).collect();
    if let Some(honest) = honest_fri_arities(proof) {
        if schedule != honest {
            return Some(format!("FRI folding schedule {schedule:?} where the honest prover folds {honest:?}"));
        }
    }
    // And the hiding PCS's random openings: `NUM_RANDOM_CODEWORDS` values at every opened point
    // of every randomised round, none in the one round that is not randomised (the preprocessed
    // traces, one matrix per chip that has any). The verifier checks only the nesting — round,
    // matrix, point — and appends whatever it finds; the count per point is the prover's to
    // choose as far as that layer is concerned.
    //
    // Constraint set 9 (pre-flight finding 1): the modq table has 16 preprocessed columns, so a
    // modq-bearing proof's preprocessed round holds one more matrix; counting `chips(t, k, s)`
    // named every honest msauth proof non-canonical (refused by the pool, and by consensus under
    // `hardening_v6`). `tests/auth_modq_canonical.rs` guards it.
    let preprocessed = crate::machine::chips_with_modq(
        if TIERS.contains(&proof.tier.0) { proof.tier } else { Tier(TIERS[0]) },
        clamped_hash_log_height(proof.keccak_log_height, crate::tables::keccak::MAX_LOG_HEIGHT),
        clamped_hash_log_height(proof.sha256_log_height, crate::tables::sha256::MAX_LOG_HEIGHT),
        clamped_hash_log_height(proof.modq_log_height, crate::tables::modq::MAX_LOG_HEIGHT),
    )
    .iter()
    .filter(|c| p3_air::BaseAir::<crate::machine::Val>::preprocessed_width(*c) > 0)
    .count();
    let mut unrandomised_rounds = 0;
    for round in &proof.batch.opening_proof.0 {
        let counts: Vec<usize> = round.iter().flatten().map(|point| point.len()).collect();
        if !counts.is_empty() && counts.iter().all(|&c| c == 0) && round.len() == preprocessed {
            unrandomised_rounds += 1;
        } else if let Some(bad) = counts.iter().find(|&&c| c != NUM_RANDOM_CODEWORDS) {
            return Some(format!("random-codeword opening of {bad} values where the honest prover opens {NUM_RANDOM_CODEWORDS}"));
        }
    }
    if unrandomised_rounds > 1 {
        return Some(format!("{unrandomised_rounds} unrandomised opening rounds where the honest prover has one"));
    }
    None
}

/// INT-5 residual (issue #56): the tallest memory table an honest prover declares for a proof of
/// tier `t` with keccak and sha256 tables of the declared log heights (`0` = no such table).
///
/// The prover declares `max(t + 2, log2_ceil(accesses + 1))` (`build_traces_salted`), counting
/// every row `memory_trace` pushes: at most four a cpu event (its four slots), and a tier runs at
/// most `2^t − 1` events; 100 more for each keccak permutation (`2 · keccak::WORDS`, the 50-word
/// state read and written back by the keccak chip) and 32 for each sha256 compression
/// (`sha256::WORDS` reads, `sha256::STATE_WORDS` write-backs). A keccak table of `2^klh` rows
/// holds at most `2^klh / keccak BLOCK` permutations and a sha256 table at most
/// `2^slh / sha256 BLOCK` compressions, so the sum below bounds every honest run of that shape.
///
/// **Why a ceiling, not a pin.** The declared hash heights are powers of two over the call count
/// (and floored at 2^7 for privacy, COV-2), so one shape covers runs whose access counts differ
/// by more than a factor of two, and the honest height is not a function of the header. Pinning
/// it would need the prover to declare this ceiling itself — padding the memory table to the
/// shape's worst case, one extra bit at most (tier 14 with the call keccak cap: 2^16 → 2^17) —
/// which is a prover change in the vendored machine (circuits), for the next constraint set
/// (#52). Until then the ceiling leaves at most `ceiling − (t + 2) + 1` encodings (two or three)
/// in place of the verifier's `MAX_MEM_LOG_HEIGHT − (t + 2) + 1` (up to a dozen), and the height
/// still says, to within that bit, whether the run's accesses spilled past `2^(t+2)`.
pub fn hash_bearing_mem_log_height_ceiling(tier: Tier, keccak_log_height: u8, sha256_log_height: u8) -> u8 {
    hash_bearing_mem_log_height_ceiling_with_modq(tier, keccak_log_height, sha256_log_height, NO_MODQ)
}

/// [`hash_bearing_mem_log_height_ceiling`] with the modq table's declared height (constraint set
/// 9): its traffic is at most five `MEMORY` interactions a row (MODQ spec §0), so `rows(m) · 5`
/// more accesses. `0` declares no modq table and adds nothing.
pub fn hash_bearing_mem_log_height_ceiling_with_modq(tier: Tier, keccak_log_height: u8, sha256_log_height: u8, modq_log_height: u8) -> u8 {
    let rows = |log_height: u8| if log_height == 0 { 0u128 } else { 1u128 << log_height.min(63) };
    let cpu = 4 * (tier.cpu_height() as u128 - 1);
    let keccak = rows(keccak_log_height) / crate::tables::keccak::BLOCK as u128 * (2 * crate::keccak::WORDS) as u128;
    let sha256 = rows(sha256_log_height) / crate::tables::sha256::BLOCK as u128
        * (crate::sha256::WORDS + crate::sha256::STATE_WORDS) as u128;
    let modq = rows(modq_log_height) * 5;
    let needed = (cpu + keccak + sha256 + modq + 1).next_power_of_two().trailing_zeros() as u8;
    tier.min_mem_log_height().max(needed).min(crate::machine::MAX_MEM_LOG_HEIGHT)
}

/// CON-601: the first rule of the FRI transcript's *structure* a proof breaks, named — `None` for
/// a proof whose counts and lengths are the ones `p3_fri::verifier::verify_fri` requires. Every
/// rule here is one `verify_fri` itself applies, unconditionally and with no key, transcript or
/// state behind it, so a proof refused here is refused by `Machine::verify` too and the verdict
/// never moves; what moves is *when*: `verify_fri` runs after `Machine::verify` has built (or
/// fetched) the verifier key, and a state-proof key build at tier 18 is gigabytes. The rules
/// (`verify_fri`'s errors in brackets):
///
/// - as many commit-phase openings as commitments (`CommitPhaseOpeningsCountMismatch`), and as
///   many commit-phase proof-of-work words as commitments (`CommitPowWitnessCountMismatch`) —
///   `Machine::check_pre_key` pins each word to zero but not their count;
/// - at least one commit round. With none the fold's height is `log_blowup + log_final_poly_len`,
///   while every table's committed domain holds at least two points, so the input's height is
///   larger and `GlobalMaxHeightMismatch` refuses it;
/// - every round's `log_arity` in `1..=max_log_arity` (`InvalidLogArity`);
/// - every round opening exactly the profile's `num_queries` (`CommitPhaseQueryCountMismatch`);
/// - a final polynomial of `2^log_final_poly_len` coefficients (`FinalPolyLengthMismatch`).
pub fn fri_structure_violation(proof: &Proof, num_queries: usize) -> Option<String> {
    let fri = &proof.batch.opening_proof.1;
    let rounds = fri.commit_phase_commits.len();
    if rounds == 0 {
        return Some("FRI transcript with no commit round".into());
    }
    if fri.commit_phase_openings.len() != rounds {
        return Some(format!("{} FRI commit-phase openings for {rounds} commitments", fri.commit_phase_openings.len()));
    }
    if fri.commit_pow_witnesses.len() != rounds {
        return Some(format!("{} FRI commit-phase proof-of-work words for {rounds} commitments", fri.commit_pow_witnesses.len()));
    }
    for (round, step) in fri.commit_phase_openings.iter().enumerate() {
        if step.checked_log_arity(FRI_MAX_LOG_ARITY).is_none() {
            return Some(format!("FRI round {round} folds at log arity {}, outside 1..={FRI_MAX_LOG_ARITY}", step.log_arity));
        }
        if step.sibling_values.len() != num_queries {
            return Some(format!("FRI round {round} opens {} queries where the profile samples {num_queries}", step.sibling_values.len()));
        }
    }
    if fri.final_poly.len() != 1 << FRI_LOG_FINAL_POLY_LEN {
        return Some(format!("FRI final polynomial of {} coefficients where {} are folded to", fri.final_poly.len(), 1 << FRI_LOG_FINAL_POLY_LEN));
    }
    None
}

/// The FRI parameters `machine::build_config` proves and verifies with — `log_blowup`,
/// `log_final_poly_len`, `max_log_arity` — and the hiding PCS's random-codeword count
/// (`HidingFriPcs::new(.., 4, ..)`). `machine.rs` keeps them as literals inside a private
/// function; restated here for [`honest_fri_arities`], and pinned by
/// `tests::verifier2_…`, which re-derives honest proofs' schedules from them (a re-vendor that
/// moves one fails there).
/// Constraint set 11: rate ¼ (`machine::LOG_BLOWUP` = 2; 3, rate ⅛, through set 10), read from the
/// machine rather than restated now that it is public.
const FRI_LOG_BLOWUP: usize = crate::machine::LOG_BLOWUP;
const FRI_LOG_FINAL_POLY_LEN: usize = 0;
const FRI_MAX_LOG_ARITY: usize = 3;
const NUM_RANDOM_CODEWORDS: usize = 4;

/// ZKV-4 (audit v6): the largest `degree_bits` entry a proof `Machine::verify` accepts can carry.
/// `verify` requires the proof's `degree_bits` to equal `Machine::log_ext_degrees` of its declared
/// shape, whose entries are a table's log height plus the zk doubling: the memory table's
/// declared height is the tallest any table reaches (`MAX_MEM_LOG_HEIGHT`, 24), so 25. The
/// asserts below fail the build if a re-vendor raises another table's ceiling past the memory
/// table's, which is what would make this bound refuse an honest proof.
///
/// Why a bound at all: the entries are the proof's own words, `usize` each, and
/// [`honest_fri_arities`] walks from the largest of them down in steps of at most three. It runs
/// before any signature or proof check — on the node's event loop for every gossiped or submitted
/// transaction (`Mempool::precheck`), and in block validation under genesis `hardening_v6` — so
/// without the bound one message costs the node as much time and memory as its sender writes
/// into that field.
pub const MAX_HONEST_DEGREE_BITS: usize = crate::machine::MAX_MEM_LOG_HEIGHT as usize + 1;
const _: () = {
    let mem = crate::machine::MAX_MEM_LOG_HEIGHT;
    assert!(crate::tables::program::MAX_LOG_HEIGHT <= mem);
    assert!(crate::tables::input::MAX_LOG_HEIGHT <= mem);
    assert!(crate::tables::public::MAX_LOG_HEIGHT <= mem);
    assert!(crate::tables::keccak::MAX_LOG_HEIGHT <= mem);
    assert!(crate::tables::sha256::MAX_LOG_HEIGHT <= mem);
    assert!(crate::tables::modq::MAX_LOG_HEIGHT <= mem);
    // cpu 2^t, alu 2^(t+1), poseidon2 2^(t+2), the memory floor t+2: the tallest tier's.
    assert!(TIERS[TIERS.len() - 1] + 2 <= mem as usize);
    assert!(crate::tables::range::HEIGHT <= 1 << mem && crate::tables::nibble::HEIGHT <= 1 << mem);
};
// Constraint set 9 (pre-flight finding 18): the modq table's extended height (its log height plus
// the zk doubling) is inside the bound too.
const _: () = assert!(crate::tables::modq::MAX_LOG_HEIGHT as usize + 1 <= MAX_HONEST_DEGREE_BITS);

/// ZKV-4: a declared keccak or sha256 height as `machine::chips` may be handed it before
/// `check_declared_heights` has run. `chips` shifts by the height to size the table (a debug-build
/// panic at 64 and above) and the canonical-proof rules need only whether the table exists and
/// how many instances the batch has — neither of which the clamp changes: `0` stays "no table",
/// anything else stays a table. A height past the ceiling is refused by the verifier, as before.
fn clamped_hash_log_height(declared: u8, ceiling: u8) -> u8 {
    declared.min(ceiling)
}

/// VERIFIER-2: the FRI folding schedule the honest prover writes for a proof of this declared
/// shape, or `None` for a shape that has no batch (a tier outside `TIERS`, an instance count the
/// chip set does not have — refused elsewhere).
///
/// The schedule is proof-supplied (`CommitPhaseMultiStep::log_arity`, one per round) and the FRI
/// verifier checks only that each arity is in `1..=max_log_arity`, that they sum to the global
/// height, and that every input height is folded onto exactly — so every *finer* schedule than the
/// prover's is accepted too, a second encoding of the same statement. The prover's own rule
/// (`p3_fri::prover::commit_phase` → `compute_log_arity_for_round`) is greedy: from the tallest
/// input, fold by `min(max_log_arity, to the next input height, to the final height)` each round.
/// The input heights are the batch's committed LDE heights: every instance's extended trace domain
/// (`degree_bits`, which already counts the zk doubling) plus `log_blowup` — main trace, quotient
/// chunks, permutation and randomization polynomials, and a chip's preprocessed columns, all live
/// at their instance's one height. (A first draft also placed the preprocessed traces one height
/// lower, un-extended; every call proof agreed by coincidence — range and nibble's would-be 11 was
/// the input table's own height at tier 10 — and the bundle, where it is not, showed it wrong.)
pub fn honest_fri_arities(proof: &Proof) -> Option<Vec<u8>> {
    if !TIERS.contains(&proof.tier.0) {
        return None;
    }
    // ZKV-4: the walk below is one turn per three units of the largest entry, so the entries are
    // bounded before it starts. `non_canonical` names the refusal; here it is "no schedule".
    if proof.batch.degree_bits.iter().any(|&bits| bits > MAX_HONEST_DEGREE_BITS) {
        return None;
    }
    // Constraint set 9: with the modq table, or a modq-bearing proof's instance count never
    // matches, the schedule is `None` and the arity rule silently skips it (VERIFIER-2).
    let chips = crate::machine::chips_with_modq(
        proof.tier,
        clamped_hash_log_height(proof.keccak_log_height, crate::tables::keccak::MAX_LOG_HEIGHT),
        clamped_hash_log_height(proof.sha256_log_height, crate::tables::sha256::MAX_LOG_HEIGHT),
        clamped_hash_log_height(proof.modq_log_height, crate::tables::modq::MAX_LOG_HEIGHT),
    );
    if chips.len() != proof.batch.degree_bits.len() {
        return None;
    }
    let heights: std::collections::BTreeSet<usize> = proof.batch.degree_bits.iter().map(|db| db + FRI_LOG_BLOWUP).collect();
    let final_height = FRI_LOG_BLOWUP + FRI_LOG_FINAL_POLY_LEN;
    let mut current = *heights.iter().next_back()?;
    let mut schedule = Vec::new();
    while current > final_height {
        let to_next = heights.range(..current).next_back().map_or(current - final_height, |next| current - next);
        let arity = FRI_MAX_LOG_ARITY.min(to_next).min(current - final_height);
        schedule.push(arity as u8);
        current -= arity;
    }
    Some(schedule)
}

/// [`non_canonical`] over proof bytes: `None` for bytes that do not decode canonically — those
/// are refused as `MalformedProof` wherever they are verified.
pub fn non_canonical_proof(bytes: &[u8]) -> Option<String> {
    non_canonical(&*decode_canonical_shared(bytes).ok()?)
}

/// The largest `input_log_height` a call at `tier` can honestly declare — the input table's
/// analogue of `Tier::max_keccak_log_height` (deep scan 2026-09-24, zkvm). Every private-input
/// word is absorbed by an `IS_INDIGEST` cpu row, four words a row plus the salt row
/// (`hash::input_digest_row_count`), and each of those rows is a cycle inside the tier's
/// `2^t − 1` budget, so `n_in ≤ 4·(2^t − 2)` and `input_log_height(n_in) ≤ t + 2`. The flat
/// 16-bit `HASH_LEFT` cap (65 535 words, `tables::input::MAX_LOG_HEIGHT`'s doc comment) is the
/// other ceiling; the bound is the smaller of the two. `verify_call` refuses a declaration past
/// it before any verifier key is built.
pub fn max_input_log_height(tier: Tier) -> u8 {
    ((tier.0 + 2) as u8).min(input::input_log_height(u16::MAX as usize))
}

/// CPU-1 (the 2026-09-27 zkVM/ISA review, medium, live): the most program words a call at
/// [`MAX_CALL_TIER`] can hold, when its public segment is `public_segment_words` long.
///
/// Every proof pays for its three digests before the guest executes a single instruction: one
/// Poseidon2 permutation per four program words (`Program::digest_rows`, at least one), one per
/// four private-input words plus the salt row (`hash::input_digest_row_count`, at least one — the
/// salt — for a call that reads nothing), and one per four public words (`hash::
/// public_digest_row_count`, at least one — the header — for an empty segment). The Poseidon2
/// table of tier `t` holds `poseidon2_height / BLOCK = 2^(t+2) / 32 = 2^(t-3)` permutations, which
/// `Machine::prove` refuses to exceed (`TooManyPoseidon2Permutations`) and `verify_call` caps `t` at
/// `MAX_CALL_TIER`. So at tier 14 there are 2 048 slots; the empty input and the empty public
/// segment take one each, and a program has at most `2 046` digest rows — **8 184 words**, the
/// report's number: `4 · (2^(14-3) − 1 − 1)`. A public segment of `n` words takes
/// `max(1, ⌈n/4⌉)` slots instead of one, and every input word a call reads lowers it further,
/// which is the caller's own affair — this is the bound for the lightest call there can be.
///
/// The cycle budget (`2^t − 1`, every digest row one cycle, plus at least the halting `ecall`) is
/// checked too, for completeness; at every tier it is the looser of the two by a factor of eight.
///
/// Nothing here is a guess at the machine: the terms are the vendored functions the prover itself
/// counts with (`build_traces_salted`), and `tests::cpu1_…` checks the bound against the prover's
/// own refusal one word either side of it. A program past it deploys and is charged `deploy_fee`
/// but no call can ever prove it — the shipped EVM interpreter (18 009 words) and sBPF interpreter
/// (8 317) among them — so a deploy past it is refused: the node's pool policy on every chain
/// (`admission::deploy_uncallable`), and a validity rule under genesis `hardening_v6`.
///
/// ZKV-6 (audit v6): this limit, with [`MAX_CALL_TIER`], is the only thing between the chain and
/// evm-core's 32-bit storage index — see the precondition recorded on `MAX_CALL_TIER`. A change
/// that lets the EVM interpreter, or a smaller EVM runtime, become callable needs the deeper
/// index and a re-pinned `evm.bin` first.
pub fn max_callable_program_words(public_segment_words: usize) -> usize {
    let tier = Tier(MAX_CALL_TIER as usize);
    let slots = tier.poseidon2_height() / crate::tables::poseidon2::BLOCK;
    let mandatory = crate::hash::input_digest_row_count(0) + crate::hash::public_digest_row_count(public_segment_words);
    let by_permutations = slots.saturating_sub(mandatory);
    // One executed instruction at least (the halt), on top of every digest row.
    let by_cycles = tier.max_cycles().saturating_sub(mandatory + 1);
    4 * by_permutations.min(by_cycles)
}

pub struct ZkExecutor {
    /// Every call proof's verifier keys: `warm` fills it, `verify_call` reads it (and builds a
    /// missing key into it).
    machine: Machine,
    /// The bundle guest's own `Machine` (CPUV-1 / ZKV-10, 2026-09-28), used by the bundle verify
    /// and `warm_bundle` and by nothing else. `Machine`'s key cache is a 64-entry FIFO whose
    /// `get` does not refresh an entry, and `warm` builds six keys (tiers 10/12/14 × two input
    /// heights) for every new (program height, public height) pair a deploy brings — so with one
    /// shared cache, eleven deploys of new shapes evicted the bundle key `warm_bundle` put in
    /// first at startup, and the next bundle not already in the verified set (B5) paid a tier-14
    /// key build synchronously inside consensus (3.3 s measured at the production profile, on
    /// every validator at once when a proposal carries it). `decode_and_check` pins every
    /// component of a bundle proof's key (tier, all three heights the prover chooses, both hash
    /// tables absent), so this cache only ever holds that one key and nothing a program can
    /// deploy reaches it. (The history above is the FIFO cache of the time; the vendored cache is
    /// now LRU and single-flight per shape — each slot an `Arc<OnceLock>`, #54 — and is
    /// upstream's either way.)
    bundle_machine: Machine,
    /// The auth guest's own `Machine` (split authorisation), for the same reason as
    /// `bundle_machine`: `decode_and_check` pins every component of an auth proof's key
    /// ([`AUTH_TIER`], the guest's heights, no hash table), so this cache holds that one key and
    /// neither a deploy nor a bundle can evict it.
    auth_machine: Machine,
    /// The msauth guest's own `Machine` (private multisig phase 4), for `auth_machine`'s reason:
    /// [`ZkExecutor::verify_msauth_proof`] pins every component of a multisig auth proof's key
    /// before it asks, so its cache only ever holds the one tier-18 key, which neither a deploy,
    /// a bundle nor a single-key auth proof can evict.
    msauth_machine: Machine,
    /// CON-60: the perps engine's state proofs' own `Machine`, so no call, bundle or auth shape
    /// evicts an engine key and no junk state-proof shape evicts theirs. Its LRU bounds what junk
    /// can hold (each shape is built once while cached); a shape whose proof verified is pinned
    /// here ([`ZkExecutor::keep_perp_key`], at most [`PERP_GENERAL_PINS`]) and never evicted.
    perp_machine: Machine,
    /// CON-60: keys of the chain's canonical state-proof shapes ([`ZkExecutor::is_perp_canonical`])
    /// — their own small LRU ([`PERP_CANONICAL_KEYS`]), which no other shape reaches, with their
    /// own pins ([`PERP_CANONICAL_PINS`]), which no other shape can take.
    perp_lineage_machine: Machine,
    /// CON-60: the genesis `engine_program_log_height` pin (0 = none) and `max_tier`, set once by
    /// [`ConfidentialExecutor::set_perp_config`].
    perp_engine_plh: std::sync::atomic::AtomicU8,
    perp_max_tier: std::sync::atomic::AtomicU8,
    /// CON-60: the shapes pinned (and the pins a warm or a keep has reserved while it builds or
    /// installs), each with whether the pin is in `perp_lineage_machine` (true) or `perp_machine`
    /// (false) — counted per machine against its own cap.
    perp_pinned: std::sync::Mutex<PerpPins>,
    /// CON-601: the genesis `perps.state_proof_keys` — each pinned shape and its key file's
    /// SHA-256 — set once by [`ConfidentialExecutor::set_perp_pinned_keys`]. Set, a state proof
    /// verifies only under a key installed from its pinned file
    /// ([`ConfidentialExecutor::install_perp_vk`], into `perp_lineage_machine`), and no state-proof
    /// key is ever built: an unpinned shape, or a pinned one whose file was not installed, is
    /// refused before any key.
    perp_key_pins: std::sync::OnceLock<std::collections::BTreeMap<randprotocol_core::confidential::ProofShape, [u8; 32]>>,
    /// CON-601: the pinned shapes whose keys were installed from their files.
    perp_keys_installed: std::sync::Mutex<std::collections::BTreeSet<randprotocol_core::confidential::ProofShape>>,
    /// The tier-18 msauth verifier key, built once (spec §3.5, pre-flight finding 3): measured at
    /// Production on the 48 GB laptop at 78.6 s and ~4.0 GB peak (and resident after, on macOS's
    /// allocator — the key itself is a commitment and lookups), on 2–4 GB validators, so four
    /// verify workers and the warm thread must never each build one; Task 2b has the node LOAD a
    /// precomputed key instead of building it. `get_or_init` is the single flight: the first caller
    /// builds, every other waits for it and receives the same `Arc`. Filled by
    /// [`ZkExecutor::warm_auth_multisig`] (which `node::warm` runs first on a chain naming
    /// `hc_auth_multisig`) or by the first msauth verify; [`ZkExecutor::msauth_key_ready`] is the
    /// mempool's "warm yet?" read.
    msauth_key: std::sync::OnceLock<std::sync::Arc<p3_batch_stark::CommonData<crate::machine::Config>>>,
    /// How many times the `msauth_key` initialiser ran — at most once ([`ZkExecutor::msauth_key_builds`]).
    msauth_key_builds: std::sync::atomic::AtomicUsize,
    /// Where the msauth key came from (Task 2b): set once, `Loaded` by
    /// [`ZkExecutor::install_msauth_vk`], `Built` by the build; unset reads as `Absent`.
    msauth_key_source: std::sync::OnceLock<msauth_vk::MsauthKeySource>,
    /// Whether this executor runs a chain whose genesis names `hc_auth_multisig` (plan Task 3, the
    /// Task 2b review's carried note): set once by [`ZkExecutor::enable_auth_multisig`] — which
    /// `node::load_genesis` calls exactly for such a genesis — and never cleared. Off, the msauth
    /// path of `verify_auth` is unreachable: a multisig-`hc` verify is refused by name before any
    /// decode, so no crafted auth proof can make a node on another chain build the ~4 GB key.
    msauth_enabled: std::sync::atomic::AtomicBool,
    /// Held across the whole body of `warm` and `warm_bundle` (CPUV-1): at most one warm-up
    /// builds keys at a time on this node, whoever calls it. `node::warm_new_programs` spawns a
    /// blocking task per deploy-carrying commit and the startup warm runs beside them, so before
    /// this the builds overlapped — six at once peaked at 1.58 GB against 2 GB droplets. A queued
    /// warm-up waits here holding nothing but a blocking-pool thread. It does not serialise the
    /// admission workers' own key builds on a cache miss; those are single-flight per shape in
    /// the vendored cache (#54: concurrent callers of one shape wait for one build) and bounded
    /// across shapes by the four verify workers.
    warm_lock: std::sync::Mutex<()>,
    /// How many `warm`/`warm_bundle` bodies are running right now, and the most that ever ran at
    /// once — [`ZkExecutor::peak_concurrent_warms`], the observable CPUV-1's serialisation is
    /// tested by.
    warms_in_flight: std::sync::atomic::AtomicUsize,
    peak_warms: std::sync::atomic::AtomicUsize,
    /// CON-601: the FRI profile every machine here verifies under — what the pre-key FRI
    /// structure rule ([`fri_structure_violation`]) reads the query count from.
    profile: FriProfile,
}

impl ZkExecutor {
    pub fn new(profile: FriProfile) -> ZkExecutor {
        let zk = ZkExecutor::unguarded(profile, PERP_GENERAL_KEYS, PERP_CANONICAL_KEYS);
        zk.gate_perp_key_builds();
        zk
    }

    /// CON-60 round 5: both state-proof machines build their keys inside the process-wide
    /// [`PERP_KEY_BUILD_GATE`] — one state-proof key build at a time across every executor, verify
    /// worker and the startup warm.
    fn gate_perp_key_builds(&self) {
        self.perp_machine.set_key_build_gate(std::sync::Arc::new(perp_key_build));
        self.perp_lineage_machine.set_key_build_gate(std::sync::Arc::new(perp_key_build));
    }

    fn unguarded(profile: FriProfile, general_keys: usize, canonical_keys: usize) -> ZkExecutor {
        ZkExecutor {
            machine: Machine::new(profile),
            bundle_machine: Machine::new(profile),
            auth_machine: Machine::new(profile),
            msauth_machine: Machine::new(profile),
            perp_machine: Machine::with_key_cache_capacity(profile, general_keys),
            perp_lineage_machine: Machine::with_key_cache_capacity(profile, canonical_keys),
            perp_engine_plh: std::sync::atomic::AtomicU8::new(0),
            perp_max_tier: std::sync::atomic::AtomicU8::new(0),
            perp_pinned: std::sync::Mutex::new(PerpPins::default()),
            perp_key_pins: std::sync::OnceLock::new(),
            perp_keys_installed: std::sync::Mutex::new(std::collections::BTreeSet::new()),
            msauth_key: std::sync::OnceLock::new(),
            msauth_key_builds: std::sync::atomic::AtomicUsize::new(0),
            msauth_key_source: std::sync::OnceLock::new(),
            msauth_enabled: std::sync::atomic::AtomicBool::new(false),
            warm_lock: std::sync::Mutex::new(()),
            warms_in_flight: std::sync::atomic::AtomicUsize::new(0),
            peak_warms: std::sync::atomic::AtomicUsize::new(0),
            profile,
        }
    }

    /// CON-60, a test instrument: [`ZkExecutor::new`] with a `capacity`-key perp machine, so
    /// eviction (and pinning against it) is observable in a few builds.
    #[doc(hidden)]
    pub fn with_perp_key_capacity(profile: FriProfile, capacity: usize) -> ZkExecutor {
        let zk = ZkExecutor::unguarded(profile, capacity, capacity);
        zk.gate_perp_key_builds();
        zk
    }

    /// CON-60, a test instrument: how many state-proof verifier keys this executor has built.
    #[doc(hidden)]
    pub fn perp_key_builds(&self) -> usize {
        self.perp_machine.key_builds() + self.perp_lineage_machine.key_builds()
    }

    /// The most `warm`/`warm_bundle` bodies this executor ever ran at the same time.
    pub fn peak_concurrent_warms(&self) -> usize {
        self.peak_warms.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Runs one warm-up body under `warm_lock`, counted in [`ZkExecutor::peak_concurrent_warms`].
    /// A poisoned lock (a warm-up that panicked) still serialises: the guard is taken back
    /// rather than the panic spread to every later deploy's warm-up.
    fn warming<R>(&self, body: impl FnOnce() -> R) -> R {
        use std::sync::atomic::Ordering::SeqCst;
        let _serial = self.warm_lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let now = self.warms_in_flight.fetch_add(1, SeqCst) + 1;
        self.peak_warms.fetch_max(now, SeqCst);
        let out = body();
        self.warms_in_flight.fetch_sub(1, SeqCst);
        out
    }

    pub fn profile(&self) -> FriProfile {
        self.machine.profile
    }

    pub fn profile_from_str(s: &str) -> Option<FriProfile> {
        match s {
            "production" => Some(FriProfile::Production),
            "test" => Some(FriProfile::Test),
            _ => None,
        }
    }

    /// Decode the `hc` (`isa::Program::digest`) a `ProgramRecord`'s `code_hash` stores — 8
    /// little-endian `u32` words, 32 bytes total (see `check_program`). Any other length means
    /// the record predates M3.4 or is otherwise corrupt; neither is a program this executor can
    /// verify a call against.
    fn hc_of(record: &ProgramRecord) -> Result<[u32; 8], ConfidentialError> {
        if record.code_hash.len() != 32 {
            return Err(ConfidentialError::WrongProgram);
        }
        let mut hc = [0u32; 8];
        for (i, word) in hc.iter_mut().enumerate() {
            *word = u32::from_le_bytes(record.code_hash[4 * i..4 * i + 4].try_into().unwrap());
        }
        Ok(hc)
    }

    /// Number of `(tier, program_log_height, input_log_height, keccak_log_height,
    /// sha256_log_height, public_log_height)` call verifier keys this executor's `Machine`
    /// currently has cached — `Machine`'s own cache, not a second one kept here (see the module
    /// doc comment). The bundle key is not among them: it lives in `bundle_machine` (CPUV-1),
    /// counted by [`ZkExecutor::cached_bundle_keys`].
    pub fn cached_keys(&self) -> usize {
        self.machine.cached_keys()
    }

    /// Number of verifier keys the bundle guest's own `Machine` holds: 0 before `warm_bundle` or
    /// the first bundle verify, 1 after, and never more (`decode_and_check` pins the key).
    pub fn cached_bundle_keys(&self) -> usize {
        self.bundle_machine.cached_keys()
    }

    /// Decode a proof and run every check that must precede `Machine::verify_public` — the
    /// cheap, purely structural ones, none of which touch the constraint system.
    ///
    /// The tier and all six declared table heights (`program_log_height`, `input_log_height`,
    /// `keccak_log_height`, `sha256_log_height`, `public_log_height`, `mem_log_height`) are
    /// attacker-chosen words inside the proof, and both the degree-bits comparison below and
    /// `Machine`'s verifier-key lookup shift by them, so each has to be bounded before it is
    /// used to size anything. That bounding is `machine::check_declared_heights`, called
    /// verbatim rather than restated — it is the same function `Machine::verify` runs, in the
    /// same order (tier, then program, then input, then the keccak table's flat range and
    /// keccak-vs-tier relation, then the sha256 table's pair, then the public table's plain
    /// range — mandatory, so there is no `0` escape — then memory), and the chain has no reason
    /// to want a different rule. `keccak_log_height == 0` and `sha256_log_height == 0` are
    /// legitimate and mean the proof declares no such table at all, which is every proof this
    /// chain has produced so far: neither the deployed guests nor the bundle guest uses either
    /// syscall.
    ///
    /// `exact` is what separates the two callers, and it still applies only to the program and
    /// input heights. A *call* proof's are merely range-checked here; `verify_call` then pins
    /// the program height to the deployed record's word count, bounds the input height by the
    /// tier and caps the tier itself (`MAX_CALL_TIER`), all before `Machine::verify` — which
    /// binds the heights cryptographically via the program and input digests, but only after
    /// building a key for them. A *bundle* proof is against one pinned guest with one fixed input width,
    /// so both heights are known up front and anything else is a proof for a different shape —
    /// rejected here rather than paying for a verifier key that could never match. Since zkvm I1
    /// the exact case also pins `tier` ([`BUNDLE_TIER`]) and both optional hash-table heights
    /// (`NO_KECCAK`/`NO_SHA256`), which are the *only* other prover-chosen words in a proof
    /// header that feed `Machine::verifier_key`; `mem_log_height` stays merely ranged here, since
    /// it is the one header word `verifier_key` does not key on — and pinning it here would be a
    /// validity change on every chain. Its pin (INT-5: exactly `t + 2`, 16 for a bundle) is one of
    /// the canonical-proof rules instead ([`non_canonical`]): every node's pool policy, and a
    /// validity rule under genesis `hardening_v6`.
    ///
    /// Size is no defence here and never was: chain 13 and 14 set `max_proof_bytes` to 8 MiB
    /// (`deploy/genesis-chain13.json`), and a junk header need not carry a large body at all —
    /// the key is built from the header before any proof body is looked at.
    ///
    /// The public height *is* pinned in the exact case since Task 5b: a bundle proof carries the
    /// transaction binding — always [`TX_BINDING_WORDS`] words — so its public table has exactly
    /// one honest height, `public_log_height(TX_BINDING_WORDS)` (`public_log_height`, passed in
    /// here). Any other declared height is a proof over a segment of some other length, which
    /// `verify_public` would refuse anyway, but only after building (and caching, evicting an
    /// honest one) a verifier key for the junk height; refusing it here is deterministic and costs
    /// a comparison. Since constraint set 7 floors every table at 2^7, a segment of up to 128
    /// words — the empty one of a pre-fork bundle proof among them — declares the binding's height
    /// too, and is refused by `verify_public`'s `H_PUB` comparison instead (the key it needs is the
    /// honest one, so nothing is evicted).
    fn decode_and_check(
        &self,
        proof: &[u8],
        program_log_height: u8,
        input_log_height: u8,
        public_log_height: u8,
        exact: bool,
        pinned_tier: usize,
    ) -> Result<std::sync::Arc<Proof>, ConfidentialError> {
        // #152: the memoised decode — one decode per proof per admission, shared by every check.
        let proof = decode_canonical_shared(proof)?;
        self.check_decoded_ref(&proof, program_log_height, input_log_height, public_log_height, exact, pinned_tier)?;
        Ok(proof)
    }

    /// [`Self::decode_and_check`] on a proof already decoded (by [`decode_canonical`]): for
    /// [`Self::check_perp`], which reads the tier off the header before anything else.
    fn check_decoded(
        &self,
        proof: Proof,
        program_log_height: u8,
        input_log_height: u8,
        public_log_height: u8,
        exact: bool,
        pinned_tier: usize,
    ) -> Result<Proof, ConfidentialError> {
        self.check_decoded_ref(&proof, program_log_height, input_log_height, public_log_height, exact, pinned_tier)?;
        Ok(proof)
    }

    /// [`Self::check_decoded`] by reference (#152: on a memoised decode, which is shared).
    fn check_decoded_ref(
        &self,
        proof: &Proof,
        program_log_height: u8,
        input_log_height: u8,
        public_log_height: u8,
        exact: bool,
        pinned_tier: usize,
    ) -> Result<(), ConfidentialError> {
        // Constraint set 9: a modq table is the multisig auth guest's alone, and that guest has
        // its own path (`decode_and_check_msauth`). A call, hardened call, invoke or state proof
        // (`exact` false) declaring one is refused here, before anything is sized from the header
        // and before any key — otherwise any caller could make a validator build modq-bearing
        // call keys, the DoS the call tier cap closed. No deployed program issues `SYS_MODQ`.
        if proof.modq_log_height != NO_MODQ && !exact {
            return Err(ConfidentialError::InvalidProof("a call proof declares no modq table".into()));
        }
        // Constraint set 11 (ZKVM-112): the poseidon2 height is declared too, and ranged with the
        // rest — one of the tier's admitted heights — before anything is sized from it.
        crate::machine::check_declared_heights_with_modq(
            proof.tier,
            proof.program_log_height,
            proof.input_log_height,
            proof.keccak_log_height,
            proof.sha256_log_height,
            NO_MODQ,
            proof.public_log_height,
            proof.mem_log_height,
            proof.poseidon2_log_height,
        )
        .map_err(|e| ConfidentialError::InvalidProof(format!("declared shape: {e:?}")))?;
        if exact && proof.program_log_height != program_log_height {
            return Err(ConfidentialError::InvalidProof("program height not the pinned guest's".into()));
        }
        if exact && proof.input_log_height != input_log_height {
            return Err(ConfidentialError::InvalidProof("input height not the pinned guest's".into()));
        }
        if exact && proof.public_log_height != public_log_height {
            return Err(ConfidentialError::InvalidProof("public height not the transaction binding's".into()));
        }
        // And the last three prover-chosen words of a bundle proof's header (zkvm I1). `tier`,
        // `keccak_log_height` and `sha256_log_height` were merely *ranged* by
        // `check_declared_heights`, so any of a few hundred legal triples reached
        // `Machine::verify` — which builds the verifier key for the declared shape *before*
        // verifying anything. That preprocessing pass is multi-second at the high tiers and the
        // key cache is a 64-entry FIFO, so 65 junk headers (free: no funds, no valid proof, no
        // deployed program — only a digest that matches the plaintext, which `check_bundle_proof`
        // compares cheaply) evict the honest bundle key `warm_bundle` built, and a Byzantine
        // proposer can make every validator rebuild it synchronously inside `on_proposal`.
        //
        // The hidden guest closes it because it has exactly one honest shape: every witness a
        // prover can construct lands at tier 14 — measured over all ten input shapes plus the
        // cycle-worst adversarial one in `tests/hidden_bundle.rs`
        // (`every_shape_lands_at_tier_14_with_identical_table_heights`; the lightest shape needs
        // 1 330 permutations, past tier 12's cap, and the worst fits tier 14 with 2 141 cycles
        // and 238 permutations to spare) — and it issues neither hash syscall, so both optional
        // tables are absent. `Tier::for_workload` reads cycles and permutations only, so this
        // holds at every FRI profile: the test profile's proofs are the same tier 14.
        //
        // `pinned_tier` is that one tier: [`BUNDLE_TIER`] for a bundle proof, [`AUTH_TIER`] for
        // an auth proof (split authorisation, whose guest is straight-line). Unread when `exact`
        // is false.
        //
        // Constraint set 9: and the modq table, absent (`NO_MODQ`) — a bundle and a single-key
        // auth proof declare none (MODQ spec §6 item 5).
        //
        // Constraint set 11 (ZKVM-112): and the poseidon2 height, at the tier's full `t + 2` —
        // what the honest prover declares for both pinned guests (the bundle guest's 1 330+
        // permutations need 2^16 at tier 14, the auth guest's 55 need 2^12 at tier 10:
        // `Tier::poseidon2_log_height_for`), so a header declaring a shorter admitted table is
        // refused here rather than buying a second key build.
        if exact
            && (proof.tier != Tier(pinned_tier)
                || proof.keccak_log_height != NO_KECCAK
                || proof.sha256_log_height != NO_SHA256
                || proof.modq_log_height != NO_MODQ
                || proof.poseidon2_log_height != Tier(pinned_tier).max_poseidon2_log_height())
        {
            return Err(ConfidentialError::InvalidProof("tier, hash-table, modq or poseidon2 height not the pinned guest's".into()));
        }
        // Reproduces `Machine::verify`'s own equality check, which is simultaneously the check
        // that the batch's *instance count* matches what `chips` would build — nine mandatory
        // tables (the public table since constraint set 6), plus one per optional hash table
        // declared — so a header that claims `keccak_log_height = 0` while carrying ten
        // instances dies here, before any verifier key is built.
        if proof.batch.degree_bits != self.machine.log_ext_degrees_for(crate::machine::VerifierKeyShape::of_proof(proof), proof.mem_log_height) {
            return Err(ConfidentialError::InvalidProof("degree bits".into()));
        }
        // The eight published output words are read as `u32`s by both callers, and since S3 so
        // are the eight `H_IN` words (`CallOutcome::h_in`, which a call receipt publishes); a
        // slot outside 32 bits cannot come from an honest trace — an output is a register word
        // and `H_IN` is a digest encoded as byte sums. The eight `H_PUB` words need no range
        // check of their own: `verify_call` and `verify_bundle` compare them against an expected
        // digest wholesale, and `Machine::verify` has already insisted every public
        // value is a canonical field element.
        if proof.public_values.len() != pv::NUM {
            return Err(ConfidentialError::MalformedProof);
        }
        if proof.public_values[pv::OUT0..pv::OUT0 + 8].iter().any(|v| *v > u32::MAX as u64) {
            return Err(ConfidentialError::InvalidProof("output not a u32".into()));
        }
        if proof.public_values[pv::IN0..pv::IN0 + 8].iter().any(|v| *v > u32::MAX as u64) {
            return Err(ConfidentialError::InvalidProof("H_IN word not a u32".into()));
        }
        Ok(())
    }

    /// The chain's bundle guest: since chain 14 the hidden-asset guest
    /// ([`Self::hidden_bundle_program`], spec
    /// `docs/superpowers/specs/2026-09-19-hidden-asset-bundle-design.md` §3.10). Every
    /// shielded-pool proof on the chain is against it, and [`Self::hc_bundle`] is what a genesis
    /// pins.
    pub fn bundle_program() -> &'static Program {
        Self::hidden_bundle_program()
    }

    /// Digest of the chain's bundle guest (the hidden-asset guest) — the value a genesis pins as
    /// `hc_bundle`.
    pub fn hc_bundle() -> Word8 {
        Self::hc_hidden_bundle()
    }

    /// The `(program_log_height, input_log_height, public_log_height)` a bundle proof must
    /// declare: the hidden guest's ([`Self::hidden_bundle_heights`]). All three are fixed: the
    /// guest is one pinned program, its private-input vector is always
    /// `hidden::hidden_input::COUNT` words wide (a dummy slot is a zero-amount note, not a shorter
    /// witness — that is the whole point of the fixed 4-in-4-out shape), and its public segment
    /// is always the transaction binding, [`TX_BINDING_WORDS`] words (Task 5b). Through constraint
    /// set 6 that height, `public_log_height(8) == 4`, was not the empty segment's 2, so a
    /// pre-fork bundle proof was refused on the declared height alone; constraint set 7 floors
    /// both at `MIN_LOG_HEIGHT == 7`, and such a proof is refused at `verify_bundle`
    /// (`PublicValues`, its `H_PUB` is the empty segment's).
    pub fn bundle_heights() -> (u8, u8, u8) {
        Self::hidden_bundle_heights()
    }

    /// The retired 2-in-2-out bundle guest (`guests::bundle`), vendored verbatim from the research
    /// crate. **Off the chain path since the hidden-asset bundle** (chain 14): no executor method
    /// verifies against it. Kept only for the tests that still need it — `tests/shielded.rs` pins
    /// its digest to upstream's (`RESEARCH_HC_BUNDLE_HEX`), and `tests/hidden_bundle.rs` checks a
    /// hidden proof is refused under it. Assembled once per process.
    pub fn legacy_bundle_program() -> &'static Program {
        static BUNDLE: std::sync::OnceLock<Program> = std::sync::OnceLock::new();
        BUNDLE.get_or_init(crate::guests::bundle)
    }

    /// Digest of the retired `bundle` guest ([`Self::legacy_bundle_program`]). No chain pins it.
    pub fn hc_legacy_bundle() -> Word8 {
        Self::legacy_bundle_program().digest()
    }

    /// The hidden-asset bundle guest (`guests::bundle_hidden`, spec
    /// `docs/superpowers/specs/2026-09-19-hidden-asset-bundle-design.md`): four slots, the asset
    /// private. Node-local — there is no upstream copy to pin it against — and, since chain 14,
    /// the chain's one bundle guest ([`Self::bundle_program`]).
    ///
    /// Assembled once per process: `bundle_heights` calls this on every bundle admission (twice,
    /// in fact — `bundle_proof_digest` then `verify_bundle`), and re-running the assembler on
    /// each gossiped transaction is pure waste. The guest is a compile-time constant, so a
    /// `OnceLock` is the whole of the cache invalidation story.
    pub fn hidden_bundle_program() -> &'static Program {
        static HIDDEN: std::sync::OnceLock<Program> = std::sync::OnceLock::new();
        HIDDEN.get_or_init(crate::guests::bundle_hidden)
    }

    /// Digest of the hidden bundle guest — what a chain-14 genesis pins as `hc_bundle`.
    pub fn hc_hidden_bundle() -> Word8 {
        Self::hidden_bundle_program().digest()
    }

    /// The branch-free hidden-asset guest (`guests::bundle_hidden_v2`, INT-2 / GV-1): the same
    /// relation, witness layout and published digest as [`Self::hidden_bundle_program`], with an
    /// instruction trace that does not depend on the witness, so the program table's unblinded
    /// LogUp terminal no longer tells which input slots are real or how many 1 bits a spent
    /// note's leaf index has. **A genesis selects it** by naming [`Self::hc_hidden_bundle_v2`] as
    /// its `hc_bundle`; chain 15 names v1's. Assembled once per process, like v1.
    pub fn hidden_bundle_v2_program() -> &'static Program {
        static HIDDEN_V2: std::sync::OnceLock<Program> = std::sync::OnceLock::new();
        HIDDEN_V2.get_or_init(crate::guests::bundle_hidden_v2)
    }

    /// Digest of the branch-free hidden guest — what a genesis names as `hc_bundle` to run it.
    pub fn hc_hidden_bundle_v2() -> Word8 {
        Self::hidden_bundle_v2_program().digest()
    }

    /// Bundle guest v3 (`guests::bundle_hidden_v3`, delegated proving Phase 2, spec
    /// `docs/superpowers/specs/2026-09-28-delegated-proving-design.md` §4.1): the branch-free
    /// relation over the v3 witness (`hidden::hidden_input_v3`: `nk` in place of the spend key,
    /// `salt` appended), publishing `hidden::hidden_bundle_digest_v3` — v2's digest with the auth
    /// commitment `c = H(AUTH, nk, salt)` before `bad`. Assembled once per process.
    pub fn hidden_bundle_v3_program() -> &'static Program {
        static HIDDEN_V3: std::sync::OnceLock<Program> = std::sync::OnceLock::new();
        HIDDEN_V3.get_or_init(crate::guests::bundle_hidden_v3)
    }

    /// Digest of bundle guest v3 — what a genesis names as `hc_bundle` to run split
    /// authorisation.
    pub fn hc_hidden_bundle_v3() -> Word8 {
        Self::hidden_bundle_v3_program().digest()
    }

    /// Every bundle guest this build carries, by the `hc_bundle` a genesis pins: the hidden guest
    /// chains 14 and 15 pin, the branch-free one, then v3 (split authorisation). A node refuses
    /// a genesis naming anything else (`node::check_build_runs_genesis`), and a wallet proves
    /// with [`Self::bundle_program_for`] the chain's own.
    pub fn known_hc_bundles() -> [Word8; 3] {
        [Self::hc_hidden_bundle(), Self::hc_hidden_bundle_v2(), Self::hc_hidden_bundle_v3()]
    }

    /// The width of the private-input vector the bundle guest `hc` reads:
    /// `hidden::hidden_input::COUNT` (1 204) for v1 and v2, `hidden::hidden_input_v3::COUNT`
    /// (1 212) for v3. Any other `hc` gets v1's width (no program of this build is proved or
    /// verified at it; the heights only have to be deterministic).
    pub fn bundle_input_words(hc: &Word8) -> usize {
        if *hc == Self::hc_hidden_bundle_v3() {
            crate::hidden::hidden_input_v3::COUNT
        } else {
            crate::hidden::hidden_input::COUNT
        }
    }

    /// The `(program_log_height, input_log_height, public_log_height)` a proof of the bundle
    /// guest `hc` must declare — its program's, its [`Self::bundle_input_words`]-wide witness',
    /// and the transaction binding's. For v1 and v2 this is [`Self::hidden_bundle_heights`];
    /// `tests/hidden_bundle.rs` measures v3's (at this build, the same three heights).
    pub fn bundle_heights_for(hc: &Word8) -> (u8, u8, u8) {
        let program = Self::bundle_program_for(hc).unwrap_or_else(Self::hidden_bundle_program);
        pinned_heights(program, Self::bundle_input_words(hc))
    }

    /// The bundle guest whose digest is `hc`, if this build carries it — what a wallet proves
    /// for a chain whose genesis pins `hc`. `None` for any other digest (the retired 2-in-2-out
    /// guest included: no executor path verifies against it).
    ///
    /// Verification needs no such lookup: the program table is a witness table digested
    /// in-circuit, so `verify_bundle` checks a proof against whatever `hc` the ledger hands it,
    /// at the pinned heights — which the two guests share (their programs pad to the same table
    /// height and read the same input vector; `tests/hidden_bundle.rs` pins it), so one verifier
    /// key and one `bundle_heights` serve both.
    pub fn bundle_program_for(hc: &Word8) -> Option<&'static Program> {
        if *hc == Self::hc_hidden_bundle() {
            Some(Self::hidden_bundle_program())
        } else if *hc == Self::hc_hidden_bundle_v2() {
            Some(Self::hidden_bundle_v2_program())
        } else if *hc == Self::hc_hidden_bundle_v3() {
            Some(Self::hidden_bundle_v3_program())
        } else {
            None
        }
    }

    /// `bundle_heights` for the hidden bundle guest: its program, its fixed
    /// `hidden::hidden_input::COUNT`-word input vector, and the transaction binding.
    pub fn hidden_bundle_heights() -> (u8, u8, u8) {
        pinned_heights(Self::hidden_bundle_program(), crate::hidden::hidden_input::COUNT)
    }

    /// The digest a hidden bundle proof publishes, after the same structural checks (exact
    /// heights, canonical encoding), at v1's heights — for a caller that does not know the
    /// chain's `hc_bundle` (the wallet's remote-prover reply check). Every guest of this build
    /// shares those heights today (`tests/hidden_bundle.rs` asserts it); the ledger's path,
    /// `ConfidentialExecutor::bundle_proof_digest`, is keyed by the chain's `hc_bundle`
    /// ([`Self::hidden_bundle_proof_digest_for`]).
    pub fn hidden_bundle_proof_digest(&self, proof: &[u8]) -> Result<Word8, ConfidentialError> {
        self.pinned_proof_digest(Self::hidden_bundle_heights(), proof)
    }

    /// [`Self::hidden_bundle_proof_digest`] at the heights of the bundle guest `hc`
    /// ([`Self::bundle_heights_for`]) — `ConfidentialExecutor::bundle_proof_digest`, which the
    /// ledger hands its genesis `hc_bundle`.
    pub fn hidden_bundle_proof_digest_for(&self, hc: &Word8, proof: &[u8]) -> Result<Word8, ConfidentialError> {
        self.pinned_proof_digest(Self::bundle_heights_for(hc), proof)
    }

    /// The auth guest (split authorisation, `guests::auth`, spec
    /// `docs/superpowers/specs/2026-09-28-delegated-proving-design.md` §4.1): `sk`, `salt` in,
    /// `c = H(AUTH, nk, salt)` out. Assembled once per process, like the bundle guests.
    pub fn auth_program() -> &'static Program {
        static AUTH: std::sync::OnceLock<Program> = std::sync::OnceLock::new();
        AUTH.get_or_init(crate::guests::auth)
    }

    /// Digest of the auth guest — what a genesis names as `hc_auth` to run split authorisation.
    pub fn hc_auth() -> Word8 {
        Self::auth_program().digest()
    }

    /// The `(program_log_height, input_log_height, public_log_height)` an auth proof must
    /// declare: the auth guest's program, its fixed `auth::auth_input::COUNT`-word witness and the
    /// transaction binding.
    pub fn auth_heights() -> (u8, u8, u8) {
        pinned_heights(Self::auth_program(), crate::auth::auth_input::COUNT)
    }

    /// `ConfidentialExecutor::auth_proof_digest`: the `c` an auth proof publishes, after the
    /// structural checks at the auth guest's pinned shape. Nothing verified.
    pub fn auth_proof_commit(&self, proof: &[u8]) -> Result<Word8, ConfidentialError> {
        let (plh, ilh, pubh) = Self::auth_heights();
        let p = self.decode_and_check(proof, plh, ilh, pubh, true, AUTH_TIER)?;
        published_digest(&p.public_values)
    }

    /// `ConfidentialExecutor::verify_auth`: the auth proof decoded at the pinned shape, verified
    /// against `hc_auth` with `binding` as its public segment (`verify_public`), and the `c` it
    /// publishes returned.
    pub fn verify_auth_proof(
        &self,
        hc_auth: &Word8,
        proof: &[u8],
        binding: &[u32; TX_BINDING_WORDS],
    ) -> Result<Word8, ConfidentialError> {
        let (plh, ilh, pubh) = Self::auth_heights();
        let p = self.decode_and_check(proof, plh, ilh, pubh, true, AUTH_TIER)?;
        self.auth_machine
            .verify_public(hc_auth, binding, &p)
            .map_err(|e| ConfidentialError::InvalidProof(format!("{e:?}")))?;
        published_digest(&p.public_values)
    }

    /// The multisig auth guest (private multisig phase 4, `guests::compiled::msauth`, circuits
    /// Task 8's `msauth.bin`): `msk`, `salt`, a threshold and `M_MAX` signer slots in (each a
    /// Dilithium2 key, signature and Merkle path), `c = H(AUTH, nk_ms, salt)` out, where
    /// `nk_ms = H(NK_MS, msk ‖ policy)`. Assembled once per process, like the other guests.
    pub fn msauth_program() -> &'static Program {
        static MSAUTH: std::sync::OnceLock<Program> = std::sync::OnceLock::new();
        MSAUTH.get_or_init(crate::guests::compiled::msauth)
    }

    /// Digest of the multisig auth guest — what a genesis names as `hc_auth_multisig`
    /// (`tests/guest_provenance.rs` pins it).
    pub fn hc_auth_multisig() -> Word8 {
        Self::msauth_program().digest()
    }

    /// The header every multisig auth proof declares (spec §3.1): [`MSAUTH_TIER`], the guest's
    /// program height, the fixed `MSAUTH_WORDS` witness' input height, the transaction binding's
    /// public height, and the vendored prover's floors (`msauth::pinned_options()`) for keccak,
    /// modq and memory; no sha256 table. The vendored `msauth::PINNED_*` literals are the same
    /// numbers (`tests/auth_msauth.rs` checks both).
    pub fn msauth_heights() -> MsauthShape {
        let o = crate::msauth::pinned_options();
        let (plh, ilh, pubh) = pinned_heights(Self::msauth_program(), crate::msauth::MSAUTH_WORDS);
        MsauthShape {
            tier: MSAUTH_TIER,
            program_log_height: plh,
            input_log_height: ilh,
            keccak_log_height: o.min_keccak_log_height,
            sha256_log_height: NO_SHA256,
            modq_log_height: o.min_modq_log_height,
            public_log_height: pubh,
            mem_log_height: o.min_mem_log_height,
            poseidon2_log_height: o.poseidon2_log_height.expect("msauth::pinned_options pins the poseidon2 height (constraint set 11)"),
        }
    }

    /// The first header word of `p` that is not the multisig shape's, by name; `None` when all
    /// nine (tier and eight heights, the poseidon2 height since constraint set 11) are exactly
    /// [`Self::msauth_heights`].
    fn msauth_header_mismatch(p: &Proof) -> Option<&'static str> {
        let s = Self::msauth_heights();
        let fields: [(&'static str, bool); 9] = [
            ("tier", p.tier.0 == s.tier),
            ("program_log_height", p.program_log_height == s.program_log_height),
            ("input_log_height", p.input_log_height == s.input_log_height),
            ("keccak_log_height", p.keccak_log_height == s.keccak_log_height),
            ("sha256_log_height", p.sha256_log_height == s.sha256_log_height),
            ("modq_log_height", p.modq_log_height == s.modq_log_height),
            ("public_log_height", p.public_log_height == s.public_log_height),
            ("mem_log_height", p.mem_log_height == s.mem_log_height),
            ("poseidon2_log_height", p.poseidon2_log_height == s.poseidon2_log_height),
        ];
        fields.iter().find(|(_, ok)| !ok).map(|(name, _)| *name)
    }

    /// Whether `p` declares the single-key auth guest's pinned header: [`AUTH_TIER`], its
    /// program, input and public heights, and no keccak, sha256 or modq table. (Its memory height
    /// is the tier's `t + 2`, a canonical-proof rule, `non_canonical`.)
    fn is_single_key_header(p: &Proof) -> bool {
        let (plh, ilh, pubh) = Self::auth_heights();
        p.tier == Tier(AUTH_TIER)
            && (p.program_log_height, p.input_log_height, p.public_log_height) == (plh, ilh, pubh)
            && (p.keccak_log_height, p.sha256_log_height, p.modq_log_height) == (NO_KECCAK, NO_SHA256, NO_MODQ)
            && p.poseidon2_log_height == Tier(AUTH_TIER).max_poseidon2_log_height()
    }

    /// Which auth guest's pinned header `proof` declares (spec §3.1), from its canonical decode
    /// alone: the single-key one, the multisig one (all eight words exact), or neither
    /// (`InvalidProof`). Nothing verified and nothing built.
    ///
    /// A header read only — no ranges, no degree bits, no public-value layout. **The ledger
    /// (Task 4) must use `auth_header` ([`Self::auth_header_of`]), which runs the chosen shape's
    /// full structural checks in the same decode; this is a test and tooling convenience.**
    pub fn auth_shape_of(proof: &[u8]) -> Result<randprotocol_core::confidential::AuthShape, ConfidentialError> {
        use randprotocol_core::confidential::AuthShape;
        let p = decode_canonical(proof)?;
        if Self::is_single_key_header(&p) {
            Ok(AuthShape::SingleKey)
        } else if Self::msauth_header_mismatch(&p).is_none() {
            Ok(AuthShape::Multisig)
        } else {
            Err(ConfidentialError::InvalidProof("an auth proof of neither pinned shape".into()))
        }
    }

    /// Every check that must precede the msauth `verify_public`, on a decoded proof: the exact
    /// header (all eight words — a junk header costs comparisons, never a tier-18 key build), the
    /// machine's own ranges, the degree-bits vector of the pinned shape (which is also the
    /// instance-count check), and the public-value layout.
    fn check_msauth_decoded(&self, proof: &Proof) -> Result<(), ConfidentialError> {
        if let Some(field) = Self::msauth_header_mismatch(proof) {
            return Err(ConfidentialError::InvalidProof(format!("not the multisig auth guest's shape: {field}")));
        }
        let s = Self::msauth_heights();
        crate::machine::check_declared_heights_with_modq(
            proof.tier,
            proof.program_log_height,
            proof.input_log_height,
            proof.keccak_log_height,
            proof.sha256_log_height,
            proof.modq_log_height,
            proof.public_log_height,
            proof.mem_log_height,
            proof.poseidon2_log_height,
        )
        .map_err(|e| ConfidentialError::InvalidProof(format!("declared shape: {e:?}")))?;
        let want = self.msauth_machine.log_ext_degrees_for(msauth_vk::key_shape(s), s.mem_log_height);
        if proof.batch.degree_bits != want {
            return Err(ConfidentialError::InvalidProof("degree bits".into()));
        }
        if proof.public_values.len() != pv::NUM {
            return Err(ConfidentialError::MalformedProof);
        }
        if proof.public_values[pv::OUT0..pv::OUT0 + 8].iter().any(|v| *v > u32::MAX as u64) {
            return Err(ConfidentialError::InvalidProof("output not a u32".into()));
        }
        if proof.public_values[pv::IN0..pv::IN0 + 8].iter().any(|v| *v > u32::MAX as u64) {
            return Err(ConfidentialError::InvalidProof("H_IN word not a u32".into()));
        }
        Ok(())
    }

    /// [`Self::check_msauth_decoded`] over proof bytes (the canonical decode first, memoised:
    /// #152).
    fn decode_and_check_msauth(&self, proof: &[u8]) -> Result<std::sync::Arc<Proof>, ConfidentialError> {
        let p = decode_canonical_shared(proof)?;
        self.check_msauth_decoded(&p)?;
        Ok(p)
    }

    /// The `c` a multisig auth proof publishes, after the structural checks at the pinned shape.
    /// Nothing verified.
    pub fn msauth_proof_commit(&self, proof: &[u8]) -> Result<Word8, ConfidentialError> {
        published_digest(&self.decode_and_check_msauth(proof)?.public_values)
    }

    /// The multisig half of `ConfidentialExecutor::verify_auth`: the proof decoded at the pinned
    /// shape (refused there, before any key, if it is not exactly it), the one msauth key taken
    /// through the single flight, the proof verified against `hc` with `binding` as its public
    /// segment, and the `c` it publishes returned.
    ///
    /// The key: `msauth_key` holds the `Arc` the msauth machine's own cache slot holds (the same
    /// allocation), so `verify_public`'s lookup of the identical 7-tuple finds it built. The
    /// machine's cache only ever sees this one shape (the header is pinned before it is asked),
    /// so its slot is never evicted.
    pub fn verify_msauth_proof(&self, hc: &Word8, proof: &[u8], binding: &[u32; TX_BINDING_WORDS]) -> Result<Word8, ConfidentialError> {
        let p = self.decode_and_check_msauth(proof)?;
        let _key = self.msauth_key();
        self.msauth_machine
            .verify_public(hc, binding, &p)
            .map_err(|e| ConfidentialError::InvalidProof(format!("{e:?}")))?;
        published_digest(&p.public_values)
    }

    /// Open the msauth path of `verify_auth` (see the `msauth_enabled` field): this executor runs
    /// a chain whose genesis names `hc_auth_multisig`. `node::load_genesis` calls it for exactly
    /// such a genesis; a wallet or a test that verifies multisig auth proofs calls it itself.
    pub fn enable_auth_multisig(&self) {
        self.msauth_enabled.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether [`Self::enable_auth_multisig`] has been called.
    pub fn auth_multisig_enabled(&self) -> bool {
        self.msauth_enabled.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The msauth key, built at most once ([`Self::msauth_key_with`] over the tier-18 build).
    fn msauth_key(&self) -> std::sync::Arc<p3_batch_stark::CommonData<crate::machine::Config>> {
        self.msauth_key_with(|| {
            let _ = self.msauth_key_source.set(msauth_vk::MsauthKeySource::Built);
            let s = Self::msauth_heights();
            self.msauth_machine.verifier_key_for(msauth_vk::key_shape(s))
        })
    }

    /// The single flight itself: `msauth_key.get_or_init(build)`, counting the builds. Every
    /// concurrent caller waits for the first one's `build` and receives its `Arc`. `build` is a
    /// parameter only so the unit test can stand a cheap key in for the tier-18 one.
    fn msauth_key_with(
        &self,
        build: impl FnOnce() -> std::sync::Arc<p3_batch_stark::CommonData<crate::machine::Config>>,
    ) -> std::sync::Arc<p3_batch_stark::CommonData<crate::machine::Config>> {
        self.msauth_key
            .get_or_init(|| {
                self.msauth_key_builds.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                build()
            })
            .clone()
    }

    /// Install the precomputed msauth verifier key from the key file's bytes (Task 2b, spec
    /// §3.6), instead of building it: [`msauth_vk::check`] against this build's pin for this
    /// executor's profile (digest, decode, profile, shape), then the machine's install, then the
    /// single-flight slot filled from the machine's cache (no build). Afterwards
    /// [`Self::msauth_key_ready`] is true and [`Self::msauth_key_source`] is `Loaded`.
    pub fn install_msauth_vk(&self, blob: &[u8]) -> Result<(), msauth_vk::MsauthVkError> {
        self.install_msauth_vk_with_pin(blob, msauth_vk::pin(self.msauth_machine.profile))
    }

    /// [`Self::install_msauth_vk`] against a given pin: the tests' way to reach the header checks
    /// with a synthetic blob (no real blob hashes to a test's own digest otherwise).
    #[doc(hidden)]
    pub fn install_msauth_vk_with_pin(&self, blob: &[u8], pin: &str) -> Result<(), msauth_vk::MsauthVkError> {
        msauth_vk::check(blob, pin, self.msauth_machine.profile)?;
        msauth_vk::machine_install(&self.msauth_machine, blob, pin)?;
        let s = Self::msauth_heights();
        // The machine holds the installed key in its slot for the 8-component shape, so this lookup returns
        // it without a build; the `OnceLock` is the readiness flag, not a second copy.
        self.msauth_key.get_or_init(|| {
            self.msauth_machine.verifier_key_for(msauth_vk::key_shape(s))
        });
        let _ = self.msauth_key_source.set(msauth_vk::MsauthKeySource::Loaded);
        Ok(())
    }

    /// After a `--build-msauth-key` build: the built key exported (from the machine's cache, no
    /// second build) and its SHA-256 compared with this build's pin. A mismatch means this host
    /// built a key the fleet's pinned blob does not match — a dependency, constraint-set or
    /// profile drift — and is reported, never ignored.
    pub fn check_built_msauth_key(&self) -> Result<(), String> {
        let got = msauth_vk::digest(&msauth_vk::machine_export(&self.msauth_machine, Self::msauth_heights()));
        let want = msauth_vk::pin(self.msauth_machine.profile);
        if got == want {
            Ok(())
        } else {
            Err(format!("the msauth key built here has sha256 {got}, not this build's pin {want}: the pinned blob and this build disagree"))
        }
    }

    /// Where this executor's msauth key came from: `Loaded`, `Built`, or `Absent` (neither yet).
    pub fn msauth_key_source(&self) -> msauth_vk::MsauthKeySource {
        self.msauth_key_source.get().copied().unwrap_or_default()
    }

    /// A test instrument: how many verifier keys the msauth machine itself has built — 0 after a
    /// load, which is what "the node never builds the key" means.
    #[doc(hidden)]
    pub fn msauth_machine_key_builds(&self) -> usize {
        self.msauth_machine.key_builds()
    }

    /// 0 before the msauth key is built, 1 after; never more (the key is one `OnceLock`).
    pub fn cached_msauth_keys(&self) -> usize {
        self.msauth_key.get().is_some() as usize
    }

    /// Whether the msauth key is built — the mempool defers a multisig auth proof, retryably,
    /// until it is (spec §3.5); `ConfidentialExecutor::auth_multisig_key_ready` (Task 4) is this.
    pub fn msauth_key_ready(&self) -> bool {
        self.msauth_key.get().is_some()
    }

    /// A test instrument: how many times the msauth key's builder ran (0 or 1).
    #[doc(hidden)]
    pub fn msauth_key_builds(&self) -> usize {
        self.msauth_key_builds.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Precompute the multisig auth guest's one verifier key (spec §3.4–3.5), under the warm lock
    /// like every warm-up. A node calls it, first, only on a chain whose genesis names
    /// `hc_auth_multisig`; there the key is already loaded from the pinned blob, so this finds the
    /// slot filled and builds nothing. The `ConfidentialExecutor` method of the same name.
    pub fn warm_auth_multisig(&self) {
        self.warming(|| {
            let _ = self.msauth_key();
        })
    }

    /// `ConfidentialExecutor::auth_multisig_key_ready`: [`Self::msauth_key_ready`].
    pub fn auth_multisig_key_ready(&self) -> bool {
        self.msauth_key_ready()
    }

    /// `ConfidentialExecutor::auth_header` (Task 4; spec §3.2, pre-flight finding 14): one
    /// canonical decode, then the shape's exact checks, then the shape, the published `c` and the
    /// declared `pv::GAS` together. Routing: a header that is exactly the single-key one (tier,
    /// program, input, public, no hash or modq table) takes the single-key checks; every other
    /// header takes the multisig checks, whose refusal names the first word that is not the
    /// pinned one (`"not the multisig auth guest's shape: <field>"`). A proof of neither shape is
    /// `InvalidProof` either way, before any key is built.
    pub fn auth_header_of(
        &self,
        proof: &[u8],
    ) -> Result<(randprotocol_core::confidential::AuthShape, Word8, Option<u64>), ConfidentialError> {
        use randprotocol_core::confidential::AuthShape;
        let p = decode_canonical_shared(proof)?;
        let shape = if Self::is_single_key_header(&p) {
            let (plh, ilh, pubh) = Self::auth_heights();
            self.check_decoded_ref(&p, plh, ilh, pubh, true, AUTH_TIER)?;
            AuthShape::SingleKey
        } else {
            self.check_msauth_decoded(&p)?;
            AuthShape::Multisig
        };
        Ok((shape, published_digest(&p.public_values)?, Some(p.public_values[pv::GAS])))
    }

    /// `ConfidentialExecutor::verify_bundle` for a hidden bundle proof: verified against `hc`
    /// with the transaction binding as its public segment (Task 5b), exactly as a `bundle` proof
    /// is — the empty segment and any other transaction's words are refused.
    pub fn verify_hidden_bundle(&self, hc: &Word8, proof: &[u8], binding: &[u32; TX_BINDING_WORDS]) -> Result<(), ConfidentialError> {
        self.verify_pinned_bundle(Self::bundle_heights_for(hc), hc, proof, binding)
    }

    /// `verify_call`, and under genesis `hardening_v6` `verify_call_hardened` (`segment` set — it
    /// is what "hardened" means here: the bound segment and the program-table floor below), and
    /// its decode-only twin (`verify` false: everything but `Machine::verify`).
    ///
    /// INT-4: with `segment` set, a call must carry it as its public segment — its declared public
    /// height is its length's and `pv::PUB0..7` is its digest. The ledger builds it as the
    /// program's deploy-time public words followed by the eight binding words
    /// (`Transaction::call_binding`, `program::hardened_call_segment`), so just the binding for a
    /// program without a public input, where the old rule wants the empty segment. A copy of the
    /// proof under another fee bundle then fails the digest compare. Before issue #55 a program
    /// with a public input kept its recorded digest here — the ledger held only that digest — and
    /// its calls stayed unbound. A segment of any length but `public_len + TX_BINDING_WORDS` is
    /// refused as `PublicValues`.
    fn check_call(
        &self,
        record: &ProgramRecord,
        proof: &[u8],
        segment: Option<&[u32]>,
        verify: bool,
        invoke: bool,
    ) -> Result<CallOutcome, ConfidentialError> {
        // INT-4: the segment this call proves over — `public ‖ call_binding` under the hardened
        // rule; otherwise the deploy-time input, as ever.
        //
        // RPL-2 (`invoke`): `public ‖ call_binding ‖ context`. The ledger has already held the
        // context to the segment rule (`program_state::segment_fits`: the same public table as
        // the hardened call's), and it is held again here, so no invoke can ask for a verifier
        // key a call to the same program would not. Every pin below is the hardened call's.
        let hardened_len = record.public_len as usize + TX_BINDING_WORDS;
        let bad_len = |s: &[u32]| {
            if invoke {
                s.len() < hardened_len
                    || !randprotocol_core::ledger::program_state::segment_fits(record.public_len as usize, s.len() - hardened_len)
            } else {
                s.len() != hardened_len
            }
        };
        if segment.is_some_and(bad_len) {
            return Err(ConfidentialError::InvalidProof(format!("{:?}", crate::machine::VerifyError::PublicValues)));
        }
        let segment_len = segment.map_or(record.public_len as usize, |s| s.len());
        // `Machine::verify` runs `check_declared_heights` on the proof's tier and six declared
        // table heights before using any of them to size anything — but the degree-bits pre-check
        // inside `decode_and_check` shifts by them too, so it runs that same function in front of
        // it, to avoid panicking on an attacker-chosen out-of-range value before ever reaching
        // `verify`. `decode_and_check` only *ranges* a call's tier, program and input heights;
        // the three checks below pin them against what the chain does know, and every one of
        // them runs before `Machine::verify` builds a verifier key for the declared shape.
        let proof = self.decode_and_check(proof, 0, 0, 0, false, 0)?;
        // The tier cap (deep scan 2026-09-24, zkvm). `check_declared_heights` admits every tier
        // in `TIERS`, and `Machine::verify` builds the verifier key for the declared tier
        // *before* it looks at a byte of STARK data — every pre-check in front of that build is
        // satisfiable from public data alone (a consistent `degree_bits`, the tier's memory
        // floor, the tier public value). The tier-20 key costs 216 s and 6.5 GB at the
        // production profile, on validators that are 2–4 GB droplets, so one legal tier-20
        // header — its transaction never mined, its fee bundle's note never spent, so it can be
        // resubmitted forever — was an out-of-memory kill of the admitting node. Refused as its
        // own verdict, with the remedy in the message, so an honest prover above the cap is
        // told what to do rather than handed a `Batch(…)` failure.
        let tier = proof.tier.0 as u8;
        if tier > MAX_CALL_TIER {
            return Err(ConfidentialError::CallTierTooHigh { tier, max: MAX_CALL_TIER });
        }
        // The two optional hash tables, whose preprocessed columns are the key's real cost
        // (`MAX_CALL_KECCAK_LOG_HEIGHT`'s doc comment has the numbers): `check_declared_heights`
        // bounds them by the tier's honest need, which at tier 14 is still a 2^19-row keccak
        // table — 128 s and 8.7 GB of key. `0` declares no table and is always admitted.
        if proof.keccak_log_height > MAX_CALL_KECCAK_LOG_HEIGHT {
            return Err(ConfidentialError::InvalidProof(format!(
                "keccak height {} past the {} a call may declare",
                proof.keccak_log_height, MAX_CALL_KECCAK_LOG_HEIGHT
            )));
        }
        if proof.sha256_log_height > MAX_CALL_SHA256_LOG_HEIGHT {
            return Err(ConfidentialError::InvalidProof(format!(
                "sha256 height {} past the {} a call may declare",
                proof.sha256_log_height, MAX_CALL_SHA256_LOG_HEIGHT
            )));
        }
        // The program height is not a guess: the record holds the deployed words, and
        // `Machine::prove` declares exactly `program_log_height(program.len())` (`Program::len`
        // is `words.len()`), so any other declared height is a proof over a different program
        // table — one the `hc` compare inside `verify` would refuse, but only after a key was
        // built and cached (evicting a warmed one) for the junk height.
        //
        // PROGRAM-TABLE-LEAK: under `hardening_v6` the height is the record's floored at
        // `MIN_PRIVATE_TABLE_LOG_HEIGHT` (`hardened_program_log_height`), exactly — the hardened
        // prover declares that and nothing else, so the pin stays a single value.
        let want_program_height = match segment {
            Some(_) => hardened_program_log_height(record.words.len()),
            None => program::program_log_height(record.words.len()),
        };
        if proof.program_log_height != want_program_height {
            return Err(ConfidentialError::InvalidProof("program height not the deployed program's".into()));
        }
        // The input height is unknown but bounded by the tier, exactly as the keccak height is
        // bounded by it inside `check_declared_heights` (`max_input_log_height`).
        if proof.input_log_height > max_input_log_height(proof.tier) {
            return Err(ConfidentialError::InvalidProof("input height past what the tier can read".into()));
        }
        // A deterministic early reject, before `hc_of` and `Machine::verify`: a call against a
        // program deployed with a public input must declare exactly the public-table height the
        // prover derives from that input's length (`Machine::prove` uses
        // `public_log_height(public.len())`, and the record's `public_len` is that length). Any
        // other height is a proof over a different public segment, which the `PUB0..7` compare
        // below would refuse anyway — but only after `verify` had built (and cached, evicting an
        // honest one) a verifier key for the junk height. Same error as that compare.
        if proof.public_log_height != public::public_log_height(segment_len) {
            return Err(ConfidentialError::InvalidProof(format!("{:?}", crate::machine::VerifyError::PublicValues)));
        }
        let hc = Self::hc_of(record)?;
        // The call limits (spec §5): `verify`, then `pv::PUB0..7` against the public input the
        // program was deployed with — its record's digest, computed once at deploy, so no word is
        // re-hashed here. A program deployed without one takes only `hash::public_digest(&[])`,
        // exactly `verify_public(hc, &[], proof)`, today's rule. Plain `verify` alone would
        // accept any `H_PUB`, bound in-circuit to a public segment the chain never saw (see the
        // module doc comment). A mismatch reports as `verify_public`'s own `PublicValues`.
        //
        // `verify` false is B5's decode path: admission ran `Machine::verify` over these bytes.
        if verify {
            self.machine.verify(&hc, &proof).map_err(|e| ConfidentialError::InvalidProof(format!("{e:?}")))?;
        }
        let want = match segment {
            Some(words) => crate::hash::public_digest(words),
            None => record.public_digest.unwrap_or_else(|| crate::hash::public_digest(&[])),
        };
        if (0..8).any(|i| proof.public_values[pv::PUB0 + i] != want[i] as u64) {
            return Err(ConfidentialError::InvalidProof(format!("{:?}", crate::machine::VerifyError::PublicValues)));
        }
        let outputs = std::array::from_fn(|i| proof.public_values[pv::OUT0 + i] as u32);
        // M4.1/S3: `H_IN` travels to the receipt so a call-input envelope sealed against it can
        // be opened and checked later (spec §6.1). `decode_and_check` has already refused a
        // proof whose `IN0..7` are not `u32`s, so the narrowing below cannot silently truncate.
        let h_in = std::array::from_fn(|i| proof.public_values[pv::IN0 + i] as u32);
        Ok(CallOutcome {
            tier: proof.tier.0 as u8,
            outputs,
            h_in,
            keccak_log_height: proof.keccak_log_height,
            sha256_log_height: proof.sha256_log_height,
            // Constraint set 8: the declared limit, `pv::GAS`. `Machine::verify` holds the run's
            // gas to it and it to `gas_max` of the header (`VerifyError::GasLimit`).
            gas_limit: proof.public_values[pv::GAS],
        })
    }

    /// RPL-3: `verify_perp`'s body, and with `verify` false `decode_perp`'s (everything but
    /// `Machine::verify`). A state proof is of the engine guest the genesis pins by `hc` alone —
    /// the chain holds no record of its words — over the segment the ledger rebuilt, so:
    ///
    /// 1. the canonical decode;
    /// 2. the tier, first, against `perps::TIERS` and the section's `max_tier` — the verifier key
    ///    for a high tier is the expensive thing an attacker would buy with a junk header, and the
    ///    section names the highest one a window may need ([`ConfidentialError::CallTierTooHigh`]);
    /// 3. `check_declared_heights` and the degree bits ([`Self::check_decoded`]), then the two
    ///    hash tables under a call's caps, the input height under the tier's, and the public
    ///    height exactly the segment's — every one before a key is built;
    /// 4. the `H_PUB` compare against `segment` — on both paths, and on the verify path before
    ///    any key (CON-60: `verify_public` makes the same compare only after `Machine::verify`
    ///    has built the key, so a proof of the wrong segment would otherwise buy a key build);
    /// 5. on the verify path, `Machine::check_pre_key` and then
    ///    `Machine::verify_public(engine_hc, segment, proof)` — steps 1–5 are
    ///    [`Self::perp_pre_key`], the very function the pool's
    ///    [`ConfidentialExecutor::perp_proof_admissible`] asks, so a proof the pool lets through
    ///    without a token is never one whose verification builds a key. Moving the compare
    ///    ahead of the key changes no verdict: both orders refuse exactly the proofs failing
    ///    either check, and every refusal but the tier is `InvalidProof`.
    ///
    /// The program height is ranged, not pinned: the chain does not hold the engine's words.
    /// The outcome is a call's (`check_call`'s), the ledger reading the outputs.
    fn check_perp(
        &self,
        engine_hc: &Word8,
        max_tier: u8,
        segment: &[u32],
        bytes: &[u8],
        verify: bool,
    ) -> Result<CallOutcome, ConfidentialError> {
        let proof = if verify {
            let proof = self.perp_pre_key(engine_hc, max_tier, segment, bytes)?;
            let shape = shape_of(&proof);
            // CON-601: under pinned keys the key is the one installed from its file, never a
            // build — `perp_pre_key` refused an unpinned shape; one pinned but not installed (a
            // node started without its file, which `node::start` refuses) is refused here.
            let machine = if self.perp_key_pins.get().is_some() {
                if !Self::perp_cached_in(&self.perp_lineage_machine, &shape) {
                    return Err(ConfidentialError::InvalidProof(format!(
                        "the pinned state-proof key for {shape:?} is not loaded on this node (its key file, {}); a pinned key is never built",
                        perp_vk::file_name(self.profile, &shape)
                    )));
                }
                &self.perp_lineage_machine
            } else {
                // CON-60: the engine's own machines — the canonical one for the chain's canonical
                // shapes, the general one otherwise; whichever already holds the key first.
                self.perp_machine_for(&shape)
            };
            machine.verify_public(engine_hc, segment, &proof).map_err(|e| ConfidentialError::InvalidProof(format!("{e:?}")))?;
            proof
        } else {
            let proof = self.perp_header(max_tier, segment.len(), bytes)?;
            Self::perp_public_digest_matches(segment, &proof)?;
            proof
        };
        let tier = u8::try_from(proof.tier.0).unwrap_or(u8::MAX);
        Ok(CallOutcome {
            tier,
            outputs: std::array::from_fn(|i| proof.public_values[pv::OUT0 + i] as u32),
            h_in: std::array::from_fn(|i| proof.public_values[pv::IN0 + i] as u32),
            keccak_log_height: proof.keccak_log_height,
            sha256_log_height: proof.sha256_log_height,
            gas_limit: proof.public_values[pv::GAS],
        })
    }

    /// CON-60: `segment`'s `H_PUB` against the proof's `pv::PUB0..7` — `Machine::verify_public`'s
    /// post-check, made here before any key.
    fn perp_public_digest_matches(segment: &[u32], proof: &Proof) -> Result<(), ConfidentialError> {
        let want = crate::hash::public_digest(segment);
        if (0..8).any(|i| proof.public_values.get(pv::PUB0 + i) != Some(&(want[i] as u64))) {
            return Err(ConfidentialError::InvalidProof(format!("{:?}", crate::machine::VerifyError::PublicValues)));
        }
        Ok(())
    }

    /// CON-60: every refusal the verify path of [`Self::check_perp`] makes before a verifier key
    /// is built or looked up, in its order — [`Self::perp_header`], the segment's public digest,
    /// then `Machine::check_pre_key` against `engine_hc` (the verifier's own pre-key prefix;
    /// `verify` runs it again, a few comparisons). `check_perp` and the pool's
    /// [`ConfidentialExecutor::perp_proof_admissible`] both call this, so the two cannot drift:
    /// a proof refused here costs no key on either side.
    fn perp_pre_key(&self, engine_hc: &Word8, max_tier: u8, segment: &[u32], bytes: &[u8]) -> Result<Proof, ConfidentialError> {
        let proof = self.perp_header(max_tier, segment.len(), bytes)?;
        Self::perp_public_digest_matches(segment, &proof)?;
        self.perp_machine.check_pre_key(engine_hc, &proof).map_err(|e| ConfidentialError::InvalidProof(format!("{e:?}")))?;
        // CON-601: the FRI transcript's structure, which `verify_fri` checks only after the key.
        if let Some(why) = fri_structure_violation(&proof, self.profile.num_queries()) {
            return Err(ConfidentialError::InvalidProof(why));
        }
        // CON-601: under the genesis key pins, only a pinned shape — the ledger refuses the rest
        // from the header before it asks; this is the executor's own guard, so no caller of
        // `verify_perp` (the pool's pre-screen included) can reach a key for another shape.
        if let Some(pins) = self.perp_key_pins.get() {
            let shape = shape_of(&proof);
            if !pins.contains_key(&shape) {
                return Err(ConfidentialError::InvalidProof(format!(
                    "state proof shape {shape:?} is not one of the chain's {} pinned state-proof key shapes",
                    pins.len()
                )));
            }
        }
        Ok(proof)
    }

    /// Every rule [`Self::check_perp`] applies before a verifier key is touched — the canonical
    /// decode, the tier (in `TIERS`, at most `max_tier`), the declared shape, the hash-table and
    /// input caps, and the public height against a segment of `segment_len` words. CON-60: the
    /// pool asks the same rules ([`ConfidentialExecutor::perp_proof_admissible`]) so a proof the
    /// executor would refuse for free never spends a cold-build token.
    fn perp_header(&self, max_tier: u8, segment_len: usize, bytes: &[u8]) -> Result<Proof, ConfidentialError> {
        let proof = decode_canonical(bytes)?;
        let tier = u8::try_from(proof.tier.0).unwrap_or(u8::MAX);
        if !TIERS.contains(&proof.tier.0) || tier > max_tier {
            return Err(ConfidentialError::CallTierTooHigh { tier, max: max_tier });
        }
        let proof = self.check_decoded(proof, 0, 0, 0, false, 0)?;
        if proof.keccak_log_height > MAX_CALL_KECCAK_LOG_HEIGHT {
            return Err(ConfidentialError::InvalidProof(format!(
                "keccak height {} past the {} a state proof may declare",
                proof.keccak_log_height, MAX_CALL_KECCAK_LOG_HEIGHT
            )));
        }
        if proof.sha256_log_height > MAX_CALL_SHA256_LOG_HEIGHT {
            return Err(ConfidentialError::InvalidProof(format!(
                "sha256 height {} past the {} a state proof may declare",
                proof.sha256_log_height, MAX_CALL_SHA256_LOG_HEIGHT
            )));
        }
        if proof.input_log_height > max_input_log_height(proof.tier) {
            return Err(ConfidentialError::InvalidProof("input height past what the tier can read".into()));
        }
        if proof.public_log_height != public::public_log_height(segment_len) {
            return Err(ConfidentialError::InvalidProof(format!("{:?}", crate::machine::VerifyError::PublicValues)));
        }
        Ok(proof)
    }

    /// CON-60: whether `shape` is of the engine's lineage — it shares its program, keccak and
    /// sha256 heights with a pinned (verified) shape, or matches the genesis
    /// `engine_program_log_height` pin with no hash table.
    fn is_perp_lineage(&self, shape: &randprotocol_core::confidential::ProofShape) -> bool {
        let pin = self.perp_engine_plh.load(std::sync::atomic::Ordering::SeqCst);
        if pin != 0 && shape.program_log_height == pin && shape.keccak_log_height == 0 && shape.sha256_log_height == 0 {
            return true;
        }
        self.perp_pinned.lock().unwrap().pinned.keys().any(|p| {
            p.program_log_height == shape.program_log_height
                && p.keccak_log_height == shape.keccak_log_height
                && p.sha256_log_height == shape.sha256_log_height
        })
    }

    /// CON-60: whether `shape` is this chain's canonical state-proof shape: of the engine's
    /// lineage, with no hash table, at tier `max_tier` and `ledger::perps::canonical_input_log_height`.
    /// The public height is the window's (the pool checks it against the segment).
    fn is_perp_canonical(&self, shape: &randprotocol_core::confidential::ProofShape) -> bool {
        let t = self.perp_max_tier.load(std::sync::atomic::Ordering::SeqCst);
        t != 0
            && shape.tier == t
            && shape.input_log_height == randprotocol_core::ledger::perps::canonical_input_log_height(t)
            && shape.keccak_log_height == 0
            && shape.sha256_log_height == 0
            && shape.poseidon2_log_height == Tier(t as usize).max_poseidon2_log_height()
            && self.is_perp_lineage(shape)
    }

    fn perp_cached_in(m: &Machine, shape: &randprotocol_core::confidential::ProofShape) -> bool {
        m.has_cached_key(perp_key_shape(shape))
    }

    /// CON-60: the machine a state proof of `shape` verifies (and builds) in: the one already
    /// holding its key, else the canonical machine for a canonical shape, else the general one. The
    /// choice only places the key; the verdict is the same in either.
    fn perp_machine_for(&self, shape: &randprotocol_core::confidential::ProofShape) -> &Machine {
        if Self::perp_cached_in(&self.perp_lineage_machine, shape) {
            &self.perp_lineage_machine
        } else if Self::perp_cached_in(&self.perp_machine, shape) {
            &self.perp_machine
        } else if self.is_perp_canonical(shape) {
            &self.perp_lineage_machine
        } else {
            &self.perp_machine
        }
    }

    /// The body of `warm`/`warm_hardened`: every admissible tier's key for one program height and
    /// one public-segment length, at the input heights a call can still be pooled with.
    fn warm_shape(&self, log_height: u8, public_len: usize) {
        self.warming(|| {
            // The smallest input table a call can still be pooled with (COV-2 / INT-6): below
            // `MIN_PRIVATE_TABLE_LOG_HEIGHT` the pool refuses the call before any key is built
            // (`admission::call_reveals_private_inputs`), so warming `input::MIN_LOG_HEIGHT`
            // would spend a key build and a cache slot per tier on a shape no call can use. An
            // upgraded wallet's prover floors the table there too, so the floor *is* the typical
            // height of every small call.
            let smallest = input::MIN_LOG_HEIGHT.max(MIN_PRIVATE_TABLE_LOG_HEIGHT);
            let typical = input::input_log_height(4).max(MIN_PRIVATE_TABLE_LOG_HEIGHT);
            let input_heights: &[u8] = if typical == smallest { &[smallest] } else { &[smallest, typical] };
            let public_height = public::public_log_height(public_len);
            // Every tier a call may declare (`MAX_CALL_TIER` and below) — the cap and this loop
            // move together, so no admissible tier is ever an unwarmed key build at admission.
            //
            // Constraint set 11 (ZKVM-112): and every poseidon2 height an honest call of this
            // program can declare — the prover picks the smallest admitted one that holds the
            // run's permutations, so from the one holding the digests every call pays (at least
            // one program row, the empty input's salt row, the segment's rows) up to the tier's
            // full `t + 2`.
            let mandatory = 1 + crate::hash::input_digest_row_count(0) + crate::hash::public_digest_row_count(public_len);
            for t in TIERS.iter().filter(|t| **t as u8 <= MAX_CALL_TIER) {
                for &in_h in input_heights {
                    for p2 in Tier(*t).admitted_poseidon2_log_heights() {
                        if mandatory * crate::tables::poseidon2::BLOCK > 1usize << p2 {
                            continue;
                        }
                        let shape = crate::machine::VerifierKeyShape {
                            tier: Tier(*t),
                            program_log_height: log_height,
                            input_log_height: in_h,
                            keccak_log_height: NO_KECCAK,
                            sha256_log_height: NO_SHA256,
                            modq_log_height: NO_MODQ,
                            public_log_height: public_height,
                            poseidon2_log_height: p2,
                        };
                        self.machine.verifier_key_for(shape);
                    }
                }
            }
        })
    }

    /// The published digest of a proof of a pinned bundle guest whose heights are `heights`.
    fn pinned_proof_digest(&self, heights: (u8, u8, u8), proof: &[u8]) -> Result<Word8, ConfidentialError> {
        let (plh, ilh, pubh) = heights;
        let p = self.decode_and_check(proof, plh, ilh, pubh, true, BUNDLE_TIER)?;
        published_digest(&p.public_values)
    }

    /// Verifies a proof of a pinned bundle guest (heights `heights`, digest `hc`) against the
    /// transaction binding. `verify_public` against the binding (Task 5b): `H_PUB` must be the
    /// digest of exactly the eight words of `Transaction::binding` for the transaction the bundle
    /// rides in. The empty segment (every pre-fork bundle proof) is refused on its declared
    /// height, and any other transaction's words fail as `PublicValues`.
    fn verify_pinned_bundle(
        &self,
        heights: (u8, u8, u8),
        hc: &Word8,
        proof: &[u8],
        binding: &[u32; TX_BINDING_WORDS],
    ) -> Result<(), ConfidentialError> {
        let (plh, ilh, pubh) = heights;
        let p = self.decode_and_check(proof, plh, ilh, pubh, true, BUNDLE_TIER)?;
        self.bundle_machine
            .verify_public(hc, binding, &p)
            .map_err(|e| ConfidentialError::InvalidBundleProof(format!("{e:?}")))
    }
}

/// The eight output words a proof publishes (`pv::OUT0..8`) as the digest they encode — each a
/// checked `u32::try_from`, never an `as` (ZKG-1, 2026-09-28). `decode_and_check` already refuses
/// a proof with an output outside 32 bits, so on today's path the narrowing could not bite; but
/// `x as u32` of `2^32 + w` is `w`, the very digest an honest proof publishing `w` carries, so a
/// silent truncation here would turn any future gap in that check into a digest match. The pruned
/// path (`Ledger::check_bundle_proof`) reads the same words with `u32::try_from` and refuses with
/// `BadDigest`; this one refuses the proof as malformed, and a vector too short to hold the eight
/// words likewise, rather than indexing past its end.
fn published_digest(public_values: &[u64]) -> Result<Word8, ConfidentialError> {
    let mut digest: Word8 = [0; 8];
    for (k, slot) in digest.iter_mut().enumerate() {
        let word = public_values.get(pv::OUT0 + k).ok_or(ConfidentialError::MalformedProof)?;
        *slot = u32::try_from(*word).map_err(|_| ConfidentialError::MalformedProof)?;
    }
    Ok(digest)
}

/// The core crate's digest record as the hidden guest's (the two are field-for-field the same;
/// core cannot name a zkvm type, so the copy happens on this side).
///
/// `auth_commit` is not a v1 field and is dropped here; [`hidden_digest_input_v3`] carries it.
pub fn hidden_digest_input(i: &BundleDigestInput) -> crate::hidden::HiddenDigestInput {
    let BundleDigestInput { anchor, nullifiers, commitments, fee, burn_a, burn_r, burn_asset, time, auth_commit: _ } = *i;
    crate::hidden::HiddenDigestInput { anchor, nullifiers, commitments, fee, burn_a, burn_r, burn_asset, time }
}

/// The core crate's digest record as bundle guest v3's (split authorisation): the v1 fields and
/// the bundle's `auth_commit`.
pub fn hidden_digest_input_v3(i: &BundleDigestInput) -> crate::hidden::HiddenDigestInputV3 {
    crate::hidden::HiddenDigestInputV3 { base: hidden_digest_input(i), auth_commit: i.auth_commit }
}

/// The `(program_log_height, input_log_height, public_log_height)` every proof of a pinned bundle
/// guest must declare: its program's, its fixed `input_words`-wide private input's, and the
/// transaction binding's ([`TX_BINDING_WORDS`] words, Task 5b). Shared by `bundle` and the hidden
/// bundle so the two cannot drift.
fn pinned_heights(program: &Program, input_words: usize) -> (u8, u8, u8) {
    (
        program::program_log_height(program.words.len()),
        input::input_log_height(input_words),
        public::public_log_height(TX_BINDING_WORDS),
    )
}

/// CON-60: the canonical-shape key cache: a chain has at most four canonical shapes (one per
/// public height, `ledger::perps::segment_public_log_height` over 1..=64 blocks), so 8 is the set
/// plus slack.
pub const PERP_CANONICAL_KEYS: usize = 8;
/// CON-60: the pins of the canonical cache — one per canonical shape. Only canonical shapes
/// build there, so only they take these.
pub const PERP_CANONICAL_PINS: usize = 4;
/// CON-60: the general state-proof key cache (every non-canonical shape). A non-canonical honest
/// shape is the prover's choice, and it pays a rebuild.
///
/// Memory, measured with a counting allocator on the perps shape (program height 14, input
/// `T − 2`, public 7 and 8), Production and Test alike:
/// - **a stored key keeps ~100 KB of live heap at every tier** (102 KB at tiers 10–16; the
///   exported blob is 13 677 bytes) — the build's preprocessed traces and Merkle trees are
///   dropped when it returns, so resident keys cost ~1 MB for all ten;
/// - **a build is what costs memory**: its heap peaks at 14 MB (tier 10), 53 MB (12), 209 MB
///   (14), ~0.84 GB (16), growing 4× a tier step, so ~3.3–4 GB at tier 18 (msauth's tier-18
///   build measured 4.0 GB). Builds therefore run one at a time ([`PERP_KEY_BUILD_GATE`]), and
///   a validator with under 8 GB should run `max_tier` ≤ 16 (`docs/perps.md`).
pub const PERP_GENERAL_KEYS: usize = 2;
/// CON-60: the pins of the general cache. The vendored LRU never evicts a pinned key and grows
/// past its capacity once only pinned keys remain (it then holds `pins + 1`), so a cache's real
/// bound is `max(capacity, pins + 1)`. With pins below capacity in both caches that is the
/// capacity itself: **at most `PERP_GENERAL_KEYS + PERP_CANONICAL_KEYS` = 10 state-proof keys
/// built and held**, whatever is sent (2 general, and on a chain with the genesis pin at most
/// the 4 canonical shapes' keys in the canonical cache, so 6 in practice) — ~100 KB each, about
/// 1 MB in all ([`PERP_GENERAL_KEYS`]). The memory that matters is the one build in flight at a
/// time ([`PERP_KEY_BUILD_GATE`]); the startup warm builds a shape only while its cache has a
/// pin left, and reserves it first.
pub const PERP_GENERAL_PINS: usize = 1;

/// CON-60: the state-proof pins, and the pins reserved by a warm or a keep in flight; both count
/// against a machine's cap ([`PERP_GENERAL_PINS`], [`PERP_CANONICAL_PINS`]).
#[derive(Default)]
struct PerpPins {
    pinned: std::collections::BTreeMap<randprotocol_core::confidential::ProofShape, bool>,
    reserved: std::collections::BTreeMap<randprotocol_core::confidential::ProofShape, bool>,
}

impl PerpPins {
    /// Whether the canonical (`true`) or the general machine has a pin left.
    fn left(&self, canonical: bool) -> bool {
        let cap = if canonical { PERP_CANONICAL_PINS } else { PERP_GENERAL_PINS };
        self.pinned.values().chain(self.reserved.values()).filter(|c| **c == canonical).count() < cap
    }
}

/// CON-60 round 5: the process-wide limit on state-proof verifier-key builds — one at a time,
/// across both state-proof machines of every [`ZkExecutor`], every verify worker and the startup
/// warm (a build at tier 18 peaks at ~3.3–4 GB, so two at once could take a small validator
/// down). Only builds wait here: a proof whose key is built verifies without touching it.
pub struct PerpKeyBuildGate {
    lock: std::sync::Mutex<()>,
    in_flight: std::sync::atomic::AtomicUsize,
    peak: std::sync::atomic::AtomicUsize,
    builds: std::sync::atomic::AtomicUsize,
}

pub static PERP_KEY_BUILD_GATE: PerpKeyBuildGate = PerpKeyBuildGate {
    lock: std::sync::Mutex::new(()),
    in_flight: std::sync::atomic::AtomicUsize::new(0),
    peak: std::sync::atomic::AtomicUsize::new(0),
    builds: std::sync::atomic::AtomicUsize::new(0),
};

impl PerpKeyBuildGate {
    /// The most state-proof key builds that ever ran at once in this process (1 when the gate
    /// holds).
    pub fn peak(&self) -> usize {
        self.peak.load(std::sync::atomic::Ordering::SeqCst)
    }
    /// How many state-proof key builds ran through the gate in this process.
    pub fn builds(&self) -> usize {
        self.builds.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl PerpKeyBuildGate {
    /// CON-60, the pool's side of the gate, advisory: whether a state-proof key build is running
    /// right now. The lock is tried and released at once — never held — so a caller that goes on
    /// to verify takes the key slot first and the gate inside it, the order every build uses.
    /// A node's pool answers `StateProofBusy` for a state proof whose key is not built while this
    /// is `true`, so its verify slots do not queue behind a build; a block's application waits.
    pub fn is_busy(&self) -> bool {
        matches!(self.lock.try_lock(), Err(std::sync::TryLockError::WouldBlock))
    }

    /// A test instrument: hold the gate (a build in flight) until the guard drops.
    #[doc(hidden)]
    pub fn hold_for_test(&'static self) -> std::sync::MutexGuard<'static, ()> {
        self.lock.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// The gate's body: one build at a time (a poisoned lock — a build that panicked — still
/// serialises), counted in [`PerpKeyBuildGate::peak`].
fn perp_key_build(build: &mut dyn FnMut()) {
    use std::sync::atomic::Ordering::SeqCst;
    let g = &PERP_KEY_BUILD_GATE;
    let _held = g.lock.lock().unwrap_or_else(|e| e.into_inner());
    struct Leave;
    impl Drop for Leave {
        fn drop(&mut self) {
            PERP_KEY_BUILD_GATE.in_flight.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
    let now = g.in_flight.fetch_add(1, SeqCst) + 1;
    let _leave = Leave;
    g.peak.fetch_max(now, SeqCst);
    g.builds.fetch_add(1, SeqCst);
    build();
}
const _: () = assert!(PERP_GENERAL_PINS < PERP_GENERAL_KEYS && PERP_CANONICAL_PINS < PERP_CANONICAL_KEYS);

/// CON-60: the leading header of a postcard-encoded [`Proof`], field for field in its order —
/// `tier`, then the declared table heights — so [`proof_shape`] reads them without decoding the
/// batch proof behind them. `tests` pins it against `decode_canonical`.
#[derive(serde::Deserialize)]
struct ProofHeader {
    tier: Tier,
    program_log_height: u8,
    input_log_height: u8,
    keccak_log_height: u8,
    sha256_log_height: u8,
    _modq_log_height: u8,
    public_log_height: u8,
    _mem_log_height: u8,
    poseidon2_log_height: u8,
}

/// CON-60: the shape `bytes` declares (`ConfidentialExecutor::perp_proof_shape`), from its
/// header alone: no allocation, no batch decode, no key. `None` when the header does not decode
/// or names a tier past `u8`.
/// The [`ProofShape`](randprotocol_core::confidential::ProofShape) of a decoded proof.
/// The machine's key shape for a state proof's [`ProofShape`](randprotocol_core::confidential::ProofShape):
/// no modq table (a state proof declaring one is refused before any key, `check_decoded_ref`).
fn perp_key_shape(shape: &randprotocol_core::confidential::ProofShape) -> crate::machine::VerifierKeyShape {
    crate::machine::VerifierKeyShape {
        tier: Tier(shape.tier as usize),
        program_log_height: shape.program_log_height,
        input_log_height: shape.input_log_height,
        keccak_log_height: shape.keccak_log_height,
        sha256_log_height: shape.sha256_log_height,
        modq_log_height: NO_MODQ,
        public_log_height: shape.public_log_height,
        poseidon2_log_height: shape.poseidon2_log_height,
    }
}

fn shape_of(p: &Proof) -> randprotocol_core::confidential::ProofShape {
    randprotocol_core::confidential::ProofShape {
        tier: p.tier.0 as u8,
        program_log_height: p.program_log_height,
        input_log_height: p.input_log_height,
        keccak_log_height: p.keccak_log_height,
        sha256_log_height: p.sha256_log_height,
        public_log_height: p.public_log_height,
        poseidon2_log_height: p.poseidon2_log_height,
    }
}

pub fn proof_shape(bytes: &[u8]) -> Option<randprotocol_core::confidential::ProofShape> {
    let (h, _) = postcard::take_from_bytes::<ProofHeader>(bytes).ok()?;
    Some(randprotocol_core::confidential::ProofShape {
        tier: u8::try_from(h.tier.0).ok()?,
        program_log_height: h.program_log_height,
        input_log_height: h.input_log_height,
        keccak_log_height: h.keccak_log_height,
        sha256_log_height: h.sha256_log_height,
        public_log_height: h.public_log_height,
        poseidon2_log_height: h.poseidon2_log_height,
    })
}

/// Decode a proof and refuse it unless its bytes are the *canonical* postcard encoding of what
/// they decode to — `decode(bytes).to_bytes() == bytes`. `postcard::from_bytes` alone ignores
/// trailing bytes and accepts overlong varints, so without this a proof could be padded (riding
/// free under a byte-priced fee, since the fee is charged on the bytes the chain stores) or
/// re-encoded into a different transaction id for the same statement. Every proof the chain
/// decodes — fee bundle, burn bundle and call, all through `decode_and_check` — passes here
/// first; a non-canonical one is the same `MalformedProof` as an undecodable one. The re-encode
/// costs a linear pass over bytes that are about to be verified anyway.
///
/// A consensus tightening: a chain-12 block holding a non-canonical proof would be refused by
/// this build, which is one more reason the build is chain-13-only (CHANGELOG, v0.4).
pub fn decode_canonical(bytes: &[u8]) -> Result<Proof, ConfidentialError> {
    let proof: Proof = postcard::from_bytes(bytes).map_err(|_| ConfidentialError::MalformedProof)?;
    if proof.to_bytes() != bytes {
        return Err(ConfidentialError::MalformedProof);
    }
    Ok(proof)
}

/// How many canonical decodes [`decode_canonical_shared`] keeps: a bundle and an auth proof for
/// each of a few admissions in flight at once (a node verifies `cores − 2` transactions
/// concurrently). Each entry is a copy of the bytes and the decoded proof, ~3 MB for a tier-14
/// bundle proof, so the memo holds at most ~50 MB.
pub const DECODE_MEMO_ENTRIES: usize = 16;

type DecodeMemo = std::collections::VecDeque<(std::sync::Arc<[u8]>, std::sync::Arc<Proof>)>;
static DECODE_MEMO: std::sync::Mutex<DecodeMemo> = std::sync::Mutex::new(std::collections::VecDeque::new());
static DECODES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// #152: [`decode_canonical`], memoised on the exact bytes. One admission asks for the same proof
/// four times — the canonical-proof rule, `check_auth_fields`' header, the digest and gas reads,
/// and the verify — and each used to decode (and re-encode, the canonical check) its 1.4–1.5 MB
/// afresh: ~10 ms of a 73 ms warm admission. The ledger asks through `&dyn ConfidentialExecutor`
/// with the bytes, as before; this is where those calls meet, so the first decodes and the rest
/// share it. A pure function of the bytes (a hit compares them in full), so no verdict can
/// differ from an unmemoised decode; refusals are not kept. Least recently inserted out.
pub fn decode_canonical_shared(bytes: &[u8]) -> Result<std::sync::Arc<Proof>, ConfidentialError> {
    {
        let memo = DECODE_MEMO.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, p)) = memo.iter().find(|(b, _)| **b == *bytes) {
            return Ok(p.clone());
        }
    }
    DECODES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let proof = std::sync::Arc::new(decode_canonical(bytes)?);
    let mut memo = DECODE_MEMO.lock().unwrap_or_else(|e| e.into_inner());
    if !memo.iter().any(|(b, _)| **b == *bytes) {
        if memo.len() >= DECODE_MEMO_ENTRIES {
            memo.pop_front();
        }
        memo.push_back((std::sync::Arc::from(bytes), proof.clone()));
    }
    Ok(proof)
}

/// A test and bench instrument: how many canonical decodes [`decode_canonical_shared`] ran
/// (misses) in this process.
#[doc(hidden)]
pub fn shared_decodes() -> usize {
    DECODES.load(std::sync::atomic::Ordering::Relaxed)
}

/// A test and bench instrument: empty the decode memo (a bench timing a cold admission).
#[doc(hidden)]
pub fn clear_decode_memo() {
    DECODE_MEMO.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

impl ConfidentialExecutor for ZkExecutor {
    fn check_program(&self, base_pc: u32, words: &[u32]) -> Result<Vec<u8>, ConfidentialError> {
        if !base_pc.is_multiple_of(4) {
            return Err(ConfidentialError::BadInstruction { index: 0, reason: "base_pc not word aligned".into() });
        }
        if words.is_empty() {
            return Err(ConfidentialError::BadInstruction { index: 0, reason: "empty program".into() });
        }
        // ZH4 (2026-09-12 zk audit): a program whose `base_pc + 4·len` wraps the u32 address
        // space can never execute past the wrap (`instr_at` refuses `pc < base_pc`, and
        // `Program::pc_of` wraps in release) — reject it at admission rather than let a deployer
        // pay `deploy_fee` for a program no call could ever prove.
        if base_pc as u64 + 4 * words.len() as u64 > 1 << 32 {
            return Err(ConfidentialError::BadInstruction { index: 0, reason: "program spans the u32 pc wrap".into() });
        }
        for (index, w) in words.iter().enumerate() {
            Instr::decode(*w).map_err(|e| ConfidentialError::BadInstruction { index, reason: format!("{e:?}") })?;
        }
        // M3.4: the on-chain code commitment *is* `hc` now — the exact in-circuit digest
        // `Machine::verify` checks every call's proof against, not just an informational
        // content id (`program_id`, a separate blake3 hash, already covers that role via
        // `ProgramRecord.id`). Stored as 8 little-endian `u32` words (32 bytes); `hc_of` is the
        // inverse.
        let hc = Program { base_pc, words: words.to_vec() }.digest();
        let mut out = Vec::with_capacity(32);
        for w in hc {
            out.extend_from_slice(&w.to_le_bytes());
        }
        Ok(out)
    }

    fn max_callable_program_words(&self, public_segment_words: usize) -> Option<usize> {
        Some(max_callable_program_words(public_segment_words))
    }

    /// Precompute the verifier keys a call against `record` is likely to need, off the node
    /// loop (deploy commit / startup). Since M3.4 the key is `(tier, program_log_height)` and
    /// program-content-independent, so this warms one shared key per tier for this program's
    /// declared height. The security review (a44d3f4) found that warming a single tier left the
    /// first honest call at any other tier paying the uncached key cost inline; warming every
    /// tier would build the Poseidon2 chip's preprocessed round-constant table at `2^22` rows on
    /// a 2-vCPU validator, so this warms the tiers real guests land on today (10, 12, 14 — the
    /// transfer guest proves at 14). Since the deep scan of 2026-09-24 those are also the *only*
    /// tiers a call may declare (`MAX_CALL_TIER`, enforced by `verify_call` before any key is
    /// built), so the set warmed here is exactly the set admissible, and the two are written as
    /// one expression so they cannot drift.
    ///
    /// M4.1 (ruling): the key also carries `input_log_height`, but `warm` only knows the
    /// program's word count — it has no visibility into what any future call's private-input
    /// vector will look like, so it cannot warm "the" input height the way it warms the exact
    /// program height. It warms two classes instead: `input::MIN_LOG_HEIGHT` (`input_log_height`
    /// of a 0..3-word call — the smallest class the table shape has) and
    /// `input::input_log_height(4)` (a 4-word call — what every guest this crate deploys today
    /// actually reads: `balance_check`/`private_payment` both read exactly 4 private inputs via
    /// `guests.rs`'s `read_input(0..3)` pattern), when that is a different class from the first
    /// (it is: `input_log_height(0) == MIN_LOG_HEIGHT == 2`, `input_log_height(4) == 3`). A call
    /// with a differently-sized input vector still verifies; like an unwarmed tier, it just pays
    /// the first-verify key-build cost once per (tier, program_log_height, input_log_height).
    ///
    /// M4.2: the key carries `keccak_log_height` too, and this warms exactly one value of it —
    /// `0`, "no keccak table". That is not a guess in the way the input height is: a proof only
    /// declares a keccak table if its guest actually calls `SYS_KECCAK`, no guest this chain
    /// deploys does, and at the production profile a keccak-bearing proof is ~1.91 MB larger
    /// than one without — 3 106 757 bytes at tier 10, which `randprotocol-core`'s 2 MiB
    /// `MAX_PROOF_BYTES` refuses outright (note 2026-09-28: that is the default cap; chains 13–15
    /// set genesis `max_proof_bytes` to 8 MiB, where such a proof fits and is refused only past
    /// `MAX_CALL_KECCAK_LOG_HEIGHT`). Warming the keccak classes as well would multiply
    /// this by the whole `[5, tier + 5]` range; a call that does declare one (at the `Test`
    /// profile, or once the block-space work makes such a proof admissible) pays the key-build
    /// cost once, like an unwarmed tier.
    ///
    /// Constraint set 6: the key carries `sha256_log_height` and `public_log_height` as well,
    /// and this warms exactly one value of each, on the same grounds as the keccak class —
    /// `NO_SHA256` (no deployed guest calls `SYS_SHA256` either) and
    /// `public::public_log_height(0)` (the empty public segment's declared height,
    /// `tables::public::MIN_LOG_HEIGHT`). A program deployed with a public input (the call
    /// limits, spec §5) proves at `public_log_height(record.public_len)` instead — every call
    /// against it commits to exactly that input, so that one class is warmed in place of the
    /// empty one, and its first call pays no key build.
    fn warm(&self, record: &ProgramRecord) {
        self.warm_shape(program::program_log_height(record.words.len()), record.public_len as usize)
    }

    /// `warm` under genesis `hardening_v6`: every call carries the eight call-binding words after
    /// the program's public input (INT-4 and issue #55, `check_call`), so that is the public height
    /// its keys are built for.
    fn warm_hardened(&self, record: &ProgramRecord) {
        let segment = record.public_len as usize + TX_BINDING_WORDS;
        // And the floored program table (PROGRAM-TABLE-LEAK).
        self.warm_shape(hardened_program_log_height(record.words.len()), segment)
    }


    fn verify_call(&self, record: &ProgramRecord, proof: &[u8]) -> Result<CallOutcome, ConfidentialError> {
        self.check_call(record, proof, None, true, false)
    }

    fn verify_call_hardened(
        &self,
        record: &ProgramRecord,
        proof: &[u8],
        segment: &[u32],
    ) -> Result<CallOutcome, ConfidentialError> {
        self.check_call(record, proof, Some(segment), true, false)
    }

    /// Every check of [`Self::verify_call_hardened`] but `Machine::verify` itself (B5: the
    /// verified set vouches for these bytes).
    fn decode_call_hardened(
        &self,
        record: &ProgramRecord,
        proof: &[u8],
        segment: &[u32],
    ) -> Result<CallOutcome, ConfidentialError> {
        self.check_call(record, proof, Some(segment), false, false)
    }

    /// RPL-2: an `Invoke`'s call proof, over `public ‖ call_binding ‖ context` — the hardened
    /// call's rules with the segment's length relaxed to the segment rule (`check_call`).
    fn verify_invoke(
        &self,
        record: &ProgramRecord,
        proof: &[u8],
        segment: &[u32],
    ) -> Result<CallOutcome, ConfidentialError> {
        self.check_call(record, proof, Some(segment), true, true)
    }

    /// Every check of [`Self::verify_invoke`] but `Machine::verify` itself (B5).
    fn decode_invoke(
        &self,
        record: &ProgramRecord,
        proof: &[u8],
        segment: &[u32],
    ) -> Result<CallOutcome, ConfidentialError> {
        self.check_call(record, proof, Some(segment), false, true)
    }

    /// RPL-3: a `PerpStateProof`'s STARK ([`ZkExecutor::check_perp`]).
    fn verify_perp(
        &self,
        engine_hc: &Word8,
        max_tier: u8,
        segment: &[u32],
        proof: &[u8],
    ) -> Result<CallOutcome, ConfidentialError> {
        self.check_perp(engine_hc, max_tier, segment, proof, true)
    }

    /// CON-60: the declared shape, from the header ([`proof_shape`]).
    fn perp_proof_shape(&self, proof: &[u8]) -> Option<randprotocol_core::confidential::ProofShape> {
        proof_shape(proof)
    }

    /// CON-60: whether either perp machine holds `shape`'s key built (a lookup, not a use).
    fn perp_key_ready(&self, shape: &randprotocol_core::confidential::ProofShape) -> bool {
        Self::perp_cached_in(&self.perp_machine, shape) || Self::perp_cached_in(&self.perp_lineage_machine, shape)
    }

    /// CON-60: [`ZkExecutor::perp_pre_key`] — the very function `check_perp`'s verify path runs
    /// before its key (the header rules, `segment`'s public digest, `Machine::check_pre_key`
    /// against `engine_hc`) — then the genesis pin when set (the ledger's own check before
    /// `verify_perp`). So whatever this refuses, verifying it builds no key.
    fn perp_proof_admissible(
        &self,
        proof: &[u8],
        engine_hc: &Word8,
        max_tier: u8,
        segment: &[u32],
        engine_program_log_height: u8,
    ) -> bool {
        let Ok(p) = self.perp_pre_key(engine_hc, max_tier, segment, proof) else { return false };
        engine_program_log_height == 0
            || (p.program_log_height == engine_program_log_height && p.keccak_log_height == 0 && p.sha256_log_height == 0)
    }

    fn perp_shape_canonical(&self, shape: &randprotocol_core::confidential::ProofShape) -> bool {
        self.is_perp_canonical(shape)
    }

    fn set_perp_config(&self, max_tier: u8, engine_program_log_height: u8) {
        self.perp_max_tier.store(max_tier, std::sync::atomic::Ordering::SeqCst);
        self.perp_engine_plh.store(engine_program_log_height, std::sync::atomic::Ordering::SeqCst);
    }

    /// CON-601: pinned mode, set once and only for a non-empty list (a second call is ignored).
    fn set_perp_pinned_keys(&self, pins: &[(randprotocol_core::confidential::ProofShape, [u8; 32])]) {
        if !pins.is_empty() {
            let _ = self.perp_key_pins.set(pins.iter().copied().collect());
        }
    }

    /// CON-601: [`perp_vk::check`] against the pin whose digest the bytes have (on the raw bytes,
    /// before any decode), then the machine's own pinned install into the canonical machine,
    /// where the key is pinned (never evicted).
    fn install_perp_vk(&self, blob: &[u8]) -> Result<randprotocol_core::confidential::ProofShape, String> {
        let Some(pins) = self.perp_key_pins.get() else {
            return Err("this chain pins no state-proof keys (no perps.state_proof_keys)".into());
        };
        let got = crate::sha256::sha256(blob);
        let Some((shape, want)) = pins.iter().find(|(_, d)| **d == got) else {
            return Err(format!(
                "has sha256 {}, which is none of the {} pinned state-proof key digests ({})",
                perp_vk::hex(&got),
                pins.len(),
                pins.values().map(perp_vk::hex).collect::<Vec<_>>().join(", ")
            ));
        };
        perp_vk::check(blob, want, self.profile, shape)?;
        self.perp_lineage_machine.install_verifier_key_pinned(blob, want).map_err(|e| format!("the machine refused the key: {e:?}"))?;
        self.perp_keys_installed.lock().unwrap().insert(*shape);
        Ok(*shape)
    }

    fn perp_pinned_keys_installed(&self) -> usize {
        self.perp_keys_installed.lock().unwrap().len()
    }

    /// CON-60: pin `shape`'s key where it is built, once a proof of it verified — only when the
    /// key is built already (this never builds) and while that machine has a pin left
    /// ([`PERP_CANONICAL_PINS`] in the canonical machine, [`PERP_GENERAL_PINS`] in the general
    /// one: pins are per cache, so non-canonical proofs, however many verify, never take a
    /// canonical shape's pin). Pinning is the vendored install of the machine's own key, which
    /// marks the slot never evictable.
    ///
    /// A pin a warm reserved for `shape` ([`Self::warm_perp`]) is this pin; otherwise one is
    /// reserved here, under the lock, and the export and install run outside it — so no other
    /// keep can take the same last pin meanwhile, and the lock the pool's lineage check reads is
    /// never held across a key operation.
    fn keep_perp_key(&self, shape: &randprotocol_core::confidential::ProofShape) {
        // CON-601: pinned keys are installed (and pinned in their machine) from their files.
        if self.perp_key_pins.get().is_some() {
            return;
        }
        let canonical = if Self::perp_cached_in(&self.perp_lineage_machine, shape) {
            true
        } else if Self::perp_cached_in(&self.perp_machine, shape) {
            false
        } else {
            return;
        };
        let m = if canonical { &self.perp_lineage_machine } else { &self.perp_machine };
        {
            let mut pins = self.perp_pinned.lock().unwrap();
            if pins.pinned.contains_key(shape) {
                return;
            }
            match pins.reserved.get(shape) {
                Some(c) if *c == canonical => {}
                Some(_) => return, // reserved for the other machine's pin, by a warm in flight
                None if pins.left(canonical) => {
                    pins.reserved.insert(*shape, canonical);
                }
                None => return,
            }
        }
        // The export reads the key only if it is still cached: evicted meanwhile, nothing is
        // built here (this runs on the node loop) and the shape is kept by a later verify or
        // commit that finds its key built again.
        let installed = m.export_cached_verifier_key(perp_key_shape(shape)).is_some_and(|blob| m.install_verifier_key(&blob).is_ok());
        let mut pins = self.perp_pinned.lock().unwrap();
        pins.reserved.remove(shape);
        if installed {
            pins.pinned.insert(*shape, canonical);
        }
    }


    /// CON-60: build `shape`'s key (a node's startup warm, from the shapes its chain's state
    /// proofs used) where a proof of it would verify, and pin it. A shape the header rules
    /// refuse — a tier outside `TIERS`, heights out of range — is skipped, never built.
    fn warm_perp(&self, shape: &randprotocol_core::confidential::ProofShape) {
        // CON-601: under pinned keys nothing is ever built; the keys come from their files.
        if self.perp_key_pins.get().is_some() {
            return;
        }
        // Constraint set 11: the poseidon2 height is ranged with the rest (`VerifierKeyShape::check`).
        if !TIERS.contains(&(shape.tier as usize)) || perp_key_shape(shape).check().is_err() {
            return;
        }
        // A warm key is built to be pinned: with its machine's pins taken it would only sit in
        // the LRU until the next cold shape evicts it, so it is not built at all. The pin is
        // reserved before the build (round 5), so a verify's keep cannot take it meanwhile and
        // leave the warm's key unpinned; the build runs in the machine the pin was reserved in.
        let canonical = std::ptr::eq(self.perp_machine_for(shape), &self.perp_lineage_machine);
        {
            let mut pins = self.perp_pinned.lock().unwrap();
            if pins.pinned.contains_key(shape) || pins.reserved.contains_key(shape) || !pins.left(canonical) {
                return;
            }
            pins.reserved.insert(*shape, canonical);
        }
        let m = if canonical { &self.perp_lineage_machine } else { &self.perp_machine };
        self.warming(|| {
            m.verifier_key_for(perp_key_shape(shape));
        });
        self.keep_perp_key(shape);
        // Whatever the keep did (it consumes the reservation when the key is still where it was
        // built), nothing stays reserved.
        self.perp_pinned.lock().unwrap().reserved.remove(shape);
    }

    /// Every check of [`Self::verify_perp`] but `Machine::verify` itself (B5).
    fn decode_perp(
        &self,
        engine_hc: &Word8,
        max_tier: u8,
        segment: &[u32],
        proof: &[u8],
    ) -> Result<CallOutcome, ConfidentialError> {
        self.check_perp(engine_hc, max_tier, segment, proof, false)
    }

    /// `H_PUB` exactly as the circuit publishes it in `pv::PUB0..7`.
    fn public_digest(&self, words: &[u32]) -> Word8 {
        crate::hash::public_digest(words)
    }

    fn node_hash(&self, left: &Word8, right: &Word8) -> Word8 {
        let mut msg = [0u32; 16];
        msg[..8].copy_from_slice(left);
        msg[8..].copy_from_slice(right);
        crate::notes::hash(crate::notes::domain::NODE, &msg)
    }

    fn hash_domain(&self, domain: u32, msg: &[u32]) -> Word8 {
        crate::notes::hash(domain, msg)
    }

    /// The vendored `Note`'s own commitment, built by fields rather than by `Note::new` (which
    /// draws `r` itself): the ledger is handed `r` on the wire precisely so it can recompute a
    /// deposit note it did not create. `tests/shielded.rs` pins the two against each other.
    fn note_commitment(&self, pk: &Word8, from: &Word8, amount: u64, asset: u32, time: u32, r: &Word8) -> Word8 {
        crate::notes::Note { pk: *pk, from: *from, amount, asset, time, r: *r }.commitment()
    }

    /// The hidden-asset bundle digest (spec §3.4, `hidden::hidden_bundle_digest`) over the core
    /// record's fields — the same eight fields, the same order, and no asset.
    fn bundle_digest(&self, i: &BundleDigestInput) -> Word8 {
        crate::hidden::hidden_bundle_digest(&hidden_digest_input(i))
    }

    /// Bundle guest v3's digest (`hidden::hidden_bundle_digest_v3`): v1's preimage with the
    /// bundle's `auth_commit` before the taint word.
    fn bundle_digest_v3(&self, i: &BundleDigestInput) -> Word8 {
        crate::hidden::hidden_bundle_digest_v3(&hidden_digest_input_v3(i))
    }

    fn bundle_proof_digest(&self, hc_bundle: &Word8, proof: &[u8]) -> Result<Word8, ConfidentialError> {
        self.hidden_bundle_proof_digest_for(hc_bundle, proof)
    }

    /// Either pinned auth shape (private multisig phase 4): the single-key guest's or the
    /// multisig guest's `c`, after that shape's structural checks ([`ZkExecutor::auth_header_of`]).
    fn auth_proof_digest(&self, proof: &[u8]) -> Result<Word8, ConfidentialError> {
        Ok(self.auth_header_of(proof)?.1)
    }

    /// Dispatched on `hc` (spec §3.4): the genesis' `hc_auth_multisig` — the multisig guest's
    /// digest — takes the msauth path, every other `hc` the single-key one. Each path pins its
    /// own full shape before building a key, so a single-key proof sent with the msauth `hc` dies
    /// in the msauth shape check and the reverse in the single-key one: the ledger's choice of
    /// `hc` by shape and this choice of machine by `hc` cannot disagree into a verify.
    ///
    /// Plan Task 3: the msauth path is gated on the genesis field. On an executor that was not
    /// told its chain names `hc_auth_multisig` ([`ZkExecutor::enable_auth_multisig`]) the msauth
    /// `hc` is refused here, before any decode and without touching the msauth key.
    fn verify_auth(
        &self,
        hc_auth: &Word8,
        proof: &[u8],
        binding: &[u32; TX_BINDING_WORDS],
    ) -> Result<Word8, ConfidentialError> {
        if *hc_auth == Self::hc_auth_multisig() {
            if !self.auth_multisig_enabled() {
                return Err(ConfidentialError::InvalidProof(
                    "a multisig auth proof on a chain without hc_auth_multisig".into(),
                ));
            }
            self.verify_msauth_proof(hc_auth, proof, binding)
        } else {
            self.verify_auth_proof(hc_auth, proof, binding)
        }
    }

    /// Constraint set 8: `pv::GAS` of the canonically decoded proof — a decode, no verification
    /// (the trait's contract: trusted only once `verify_bundle` accepted the same bytes).
    fn bundle_gas_limit(&self, proof: &[u8]) -> Result<Option<u64>, ConfidentialError> {
        let proof = decode_canonical_shared(proof)?;
        if proof.public_values.len() != pv::NUM {
            return Err(ConfidentialError::MalformedProof);
        }
        Ok(Some(proof.public_values[pv::GAS]))
    }

    /// Constraint set 8, split authorisation: `pv::GAS` of an auth proof decoded at the auth
    /// guest's pinned shape (tier 10, its heights, no hash table) — a decode, no verification.
    ///
    /// Private multisig phase 4: either pinned shape ([`ZkExecutor::auth_header_of`]); the
    /// multisig pin is `gas::msauth_gas_limit_pin`, the ledger's to compare.
    fn auth_gas_limit(&self, proof: &[u8]) -> Result<Option<u64>, ConfidentialError> {
        Ok(self.auth_header_of(proof)?.2)
    }

    fn verify_bundle(
        &self,
        hc_bundle: &Word8,
        proof: &[u8],
        binding: &[u32; TX_BINDING_WORDS],
    ) -> Result<(), ConfidentialError> {
        self.verify_hidden_bundle(hc_bundle, proof, binding)
    }

    fn non_canonical_proof(&self, proof: &[u8]) -> Option<String> {
        non_canonical_proof(proof)
    }

    /// The bundle guest's verifier key. Unlike `warm`, this needs no guessing: the guest is
    /// pinned, so its `(tier, program_log_height, input_log_height, keccak_log_height,
    /// sha256_log_height, public_log_height)` is a single known sextuple — tier 14, which is
    /// where every witness of the hidden guest lands (`tests/hidden_bundle.rs` measures the worst
    /// case), `NO_KECCAK` and `NO_SHA256` since the guest issues neither hash syscall, and the
    /// transaction binding's public height (`bundle_heights`), since every bundle proof commits
    /// to it.
    fn warm_bundle(&self) {
        self.warming(|| {
            let (plh, ilh, pubh) = Self::bundle_heights();
            let _ = self.bundle_machine.verifier_key(Tier(BUNDLE_TIER), plh, ilh, NO_KECCAK, NO_SHA256, pubh);
        })
    }

    fn install_msauth_vk(&self, blob: &[u8]) -> Result<(), String> {
        ZkExecutor::install_msauth_vk(self, blob).map_err(|e| e.to_string())
    }

    fn enable_auth_multisig(&self) {
        ZkExecutor::enable_auth_multisig(self)
    }

    fn build_msauth_key(&self) -> Result<(), String> {
        ZkExecutor::warm_auth_multisig(self);
        self.check_built_msauth_key()
    }

    /// [`ZkExecutor::auth_header_of`]: header, degree bits and `pv::NUM` checked per shape.
    fn auth_header(&self, proof: &[u8]) -> Result<(randprotocol_core::confidential::AuthShape, Word8, Option<u64>), ConfidentialError> {
        self.auth_header_of(proof)
    }

    fn warm_auth_multisig(&self) {
        ZkExecutor::warm_auth_multisig(self)
    }

    fn auth_multisig_key_ready(&self) -> bool {
        ZkExecutor::auth_multisig_key_ready(self)
    }

    /// The auth guest's one key ([`AUTH_TIER`], its pinned heights, no hash table) — the only key
    /// `verify_auth_proof` ever asks `auth_machine` for.
    fn warm_auth(&self) {
        self.warming(|| {
            let (plh, ilh, pubh) = Self::auth_heights();
            let _ = self.auth_machine.verifier_key(Tier(AUTH_TIER), plh, ilh, NO_KECCAK, NO_SHA256, pubh);
        })
    }

    /// The bare zkVM executor cannot build or verify aggregate proofs: the rVM lives in
    /// `randprotocol-rvm`, which depends on this crate, so linking it here would be a crate cycle.
    /// `rand-node` wraps this executor with the rVM-backed aggregating one.
    fn aggregate_program_digest(
        &self,
        _shape: &randprotocol_core::types::DeclaredShape,
    ) -> Result<[u64; 4], ConfidentialError> {
        Err(ConfidentialError::AggregationUnsupported)
    }

    fn verify_aggregate(
        &self,
        _shape: &randprotocol_core::types::DeclaredShape,
        _covered: &[randprotocol_core::types::CoveredBundle],
        _proof: &[u8],
        _binding: &[u32; 8],
    ) -> Result<Vec<[u32; 8]>, ConfidentialError> {
        Err(ConfidentialError::AggregationUnsupported)
    }
}

/// The zkVM's own commitment to a program: `hc`, the in-circuit Poseidon2 digest
/// `Machine::verify` checks proofs against, as hex. M3.4: no longer `Machine`/tier-dependent —
/// `Program::code_hash` is a pure, deterministic function of `base_pc` and the program's words;
/// kept here (rather than just calling `program.code_hash()` at call sites) for API stability,
/// e.g. explorers that already import it from this module.
pub fn zk_code_hash(program: &Program) -> String {
    program.code_hash()
}

/// Prover entry point for the wallet and tests. Returns (proof bytes, outputs, tier).
///
/// `backend` picks the prover implementation: `Backend::Cpu` always exists, the GPU and
/// reference backends only in builds that enabled their feature. Every backend produces a proof
/// the ordinary CPU verifier accepts, so nothing downstream of here changes with it. There is no
/// fallback: a backend that cannot start (no driver, no PTX) is an error, not a silent CPU run.
///
/// M4.1: every path this delegates to (`Machine::prove_with` → `Machine::prove` on the CPU
/// backend, `Machine::prove_on` for the reference/CUDA backends) draws a fresh per-proof `H_IN`
/// salt from OS entropy internally — never `Machine::prove_salted`, which exists only for tests
/// that need a fixed salt to check against. This entry point must keep it that way: an unsalted
/// or reused `H_IN` is a guessable/linkable commitment to the private inputs, not a hiding one.
///
/// S3: a caller that will publish a call-input envelope needs the salt back and uses
/// [`prove_call`] instead, which draws an equally fresh one on this side of `Machine`. This
/// function stays as it is — it is the path every backend can serve.
///
/// `public` is the program's deploy-time public input (`rand_getProgramPublic`), empty for a
/// program deployed without one. The proof's `H_PUB` commits to it, and the chain checks that
/// against the program's recorded digest (`ZkExecutor::verify_call`), so a proof over any other
/// public input is refused.
///
/// Constraint set 8 (spec 2026-09-28 §3.2, §9): `gas_limit` is the `GAS_LIMIT` the proof
/// declares (`pv::GAS`, what a chain with a `gas` section charges); `None` declares the header's
/// ceiling (`gas::gas_max`), which leaks nothing beyond the header. A limit is a
/// `ProveOptions` field the CPU prover takes; the GPU/reference paths prove under the vendored
/// `Machine::prove_with`, which has no options, so they refuse `Some` rather than drop it.
pub fn prove(
    profile: FriProfile,
    program: &Program,
    inputs: &[u32],
    public: &[u32],
    tier: Option<u8>,
    backend: Backend,
    gas_limit: Option<u64>,
) -> Result<(Vec<u8>, [u32; 8], u8), String> {
    let m = Machine::new(profile);
    let tier = tier.map(|t| Tier(t as usize));
    let proved = if matches!(backend, Backend::Cpu) {
        m.prove_with_options(program, inputs, public, tier, crate::machine::ProveOptions { gas_limit, ..Default::default() })
    } else if gas_limit.is_none() {
        m.prove_with(backend, program, inputs, public, tier)
    } else {
        return Err(format!("{backend:?} proves under the header's gas ceiling only (`--gas-limit max`); declare a gas limit on the CPU backend"));
    };
    let (proof, exec) = proved.map_err(|e| format!("{e:?}"))?;
    Ok((proof.to_bytes(), exec.outputs, proof.tier.0 as u8))
}

/// `prove` for a caller that will publish a call-input envelope: the same proof, plus the
/// `H_IN` salt that produced it (spec §6.1, S3 Task 1).
///
/// The envelope's body carries `(salt, inputs)` and is sealed against the proof's public
/// `H_IN` (`pv::IN0..7`), so whoever opens it can recompute `hash::input_digest(salt, inputs)`
/// and see that the transcript is the one the guest was actually fed
/// (`call_envelope::call_envelope_is_faithful`). That is only possible if the salt leaves the
/// prover, which `Machine::prove` — drawing it internally and dropping it — does not allow;
/// hence this entry point, which draws the same fresh OS-entropy salt itself and hands it to
/// `Machine::prove_salted`. Freshness is still this function's job: a reused or guessable salt
/// makes `H_IN` a guessable commitment to the private inputs, which is the whole reason M4.1
/// salts it (`Machine::prove_salted`'s doc comment).
///
/// Only `Backend::Cpu` can answer: the GPU and reference paths run inside the vendored
/// `Machine::prove_with`, which draws its own salt and never returns it. A caller proving on
/// one of those backends must prove without an envelope (`prove`) — the chain accepts both.
///
/// `public` is the program's deploy-time public input, as for [`prove`]. `max_input_words` is the
/// envelope's input cap (`call_envelope::CallCaps::max_input_words`, derived from the chain's
/// `max_call_envelope_bytes`). `gas_limit` is the declared `GAS_LIMIT`, as for [`prove`].
/// What [`prove_call`] returns: the proof bytes, its eight output words, the tier it proved at,
/// and the input salt the call envelope has to carry.
pub type CallProofWithSalt = (Vec<u8>, [u32; 8], u8, [u32; 4]);

#[allow(clippy::too_many_arguments)]
pub fn prove_call(
    profile: FriProfile,
    program: &Program,
    inputs: &[u32],
    public: &[u32],
    tier: Option<u8>,
    backend: Backend,
    max_input_words: usize,
    gas_limit: Option<u64>,
) -> Result<CallProofWithSalt, String> {
    // The envelope this proof is for cannot carry more than the chain's input cap, and proving
    // is minutes: refuse now rather than after the work is done (`call_envelope`'s own check is
    // the same one, reached by a caller that seals without proving).
    if inputs.len() > max_input_words {
        return Err(format!("a call may prove at most {max_input_words} input words, got {}", inputs.len()));
    }
    match backend {
        Backend::Cpu => {
            use rand::RngExt;
            let salt: [u32; 4] = rand::rng().random();
            let m = Machine::new(profile);
            let (proof, exec) = m
                .prove_salted_with(
                    program,
                    inputs,
                    public,
                    salt,
                    tier.map(|t| Tier(t as usize)),
                    crate::machine::ProveOptions { gas_limit, ..Default::default() },
                )
                .map_err(|e| format!("{e:?}"))?;
            Ok((proof.to_bytes(), exec.outputs, proof.tier.0 as u8, salt))
        }
        #[allow(unreachable_patterns)]
        other => Err(format!(
            "{other:?} draws its H_IN salt inside the prover and cannot return it; \
             prove a call that publishes an input envelope on the CPU backend"
        )),
    }
}

/// The tier `Machine::prove` would pick for a call of `program` over `inputs` with a public
/// segment of `public_segment_words` words — without proving. Under `hardening_v6` that is the
/// program's public input plus [`TX_BINDING_WORDS`] (`program::hardened_call_segment`). What a wallet needs *before* it
/// proves a call under genesis `hardening_v6` (INT-4): the call proof commits to
/// `Transaction::call_binding`, which covers the fee bundle, and the fee follows the tier, so the
/// tier has to be known first. The run uses a zero segment of that length (the binding is not
/// known yet); a guest that branches on its public words could land elsewhere with the real ones,
/// and [`prove_call_hardened`] then fails at the pinned tier rather than proving a different one.
pub fn call_tier(program: &Program, inputs: &[u32], public_segment_words: usize) -> Result<u8, String> {
    dry_run_call(program, inputs, &vec![0u32; public_segment_words]).map(|r| r.tier)
}

/// What a call's dry run says before anything is proved (spec 2026-09-28 §9): the exact gas the
/// circuit's meter will count (`gas::gas_of` over the emulator's run — witness, never published),
/// the tier the prover picks, and the hash-table heights it declares under the default options.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallDryRun {
    pub gas: u64,
    pub tier: u8,
    pub keccak_log_height: u8,
    pub sha256_log_height: u8,
    /// Constraint set 11 (ZKVM-112): the poseidon2 height the prover declares by default — the
    /// smallest admitted one holding the run's permutations (`Tier::poseidon2_log_height_for`).
    pub poseidon2_log_height: u8,
}

impl CallDryRun {
    /// The header's ceiling this run will prove under: what `--gas-limit max` (and a `None`
    /// limit) declares — at the default poseidon2 height since constraint set 11. A declared
    /// limit above it makes the prover raise that height (`build_traces_salted_with`), up to the
    /// full-table ceiling `gas::gas_max`.
    pub fn gas_max(&self) -> u64 {
        crate::gas::gas_max_declared(Tier(self.tier as usize), self.keccak_log_height, self.sha256_log_height, NO_MODQ, self.poseidon2_log_height)
    }
}

/// Run `program` on `inputs` over the public segment `public` in the emulator, no proving:
/// [`CallDryRun`]. `public` is the segment the proof will commit to — the program's public input,
/// or under `hardening_v6` that followed by [`TX_BINDING_WORDS`] zeros (the binding is not known
/// yet; see [`call_tier`]).
pub fn dry_run_call(program: &Program, inputs: &[u32], public: &[u32]) -> Result<CallDryRun, String> {
    let exec = crate::emulator::execute(program, inputs, public, Tier(*TIERS.last().unwrap()).max_cycles()).map_err(|e| format!("{e:?}"))?;
    let digests = program.digest_rows() + crate::hash::input_digest_row_count(inputs.len()) + crate::hash::public_digest_row_count(public.len());
    let absorb_rows = exec.events.iter().filter(|e| matches!(e.hash_row, Some(crate::emulator::HashRow::Absorb { .. }))).count();
    let tier = Tier::for_workload(exec.cycles() + digests, digests + absorb_rows)
        .map(|t| t.0 as u8)
        .ok_or_else(|| format!("no tier holds {} cycles", exec.cycles() + digests))?;
    let poseidon2_log_height = Tier(tier as usize)
        .poseidon2_log_height_for(digests + absorb_rows)
        .ok_or_else(|| format!("tier {tier}'s poseidon2 table does not hold {} permutations", digests + absorb_rows))?;
    let keccaks = exec.events.iter().filter(|e| e.keccak_row.is_some()).count();
    let sha256s = exec.events.iter().filter(|e| e.sha256_row.is_some()).count();
    Ok(CallDryRun {
        gas: crate::gas::gas_of(program, inputs, public, &exec.events),
        tier,
        keccak_log_height: crate::tables::keccak::keccak_log_height(keccaks),
        sha256_log_height: crate::tables::sha256::sha256_log_height(sha256s),
        poseidon2_log_height,
    })
}

/// A fresh `H_IN` salt from OS entropy — the draw [`prove_call`] makes internally, for a caller
/// that has to hold the salt before proving ([`prove_call_hardened`]: the envelope sealed against
/// it is inside the call binding the proof commits to).
pub fn fresh_call_salt() -> [u32; 4] {
    use rand::RngExt;
    rand::rng().random()
}

/// The call prover for a chain whose genesis sets `hardening_v6` (INT-4): [`prove_call`]'s proof,
/// but the public segment is the program's public input followed by `binding` —
/// `Transaction::call_binding` of the transaction the call will ride in, built with both proofs
/// empty (`program::hardened_call_segment`) — so the chain can refuse a copy of the proof under
/// any other fee bundle (`ZkExecutor::verify_call_hardened`). Before issue #55 a program with a
/// public input proved over it alone, and its calls were unbound.
///
/// `salt` is the `H_IN` salt, drawn by the caller: the call-input envelope is sealed against
/// `hash::input_digest(salt, inputs)` and sits inside the binding, so the wallet seals it before
/// this proof exists (the salt's freshness is the caller's duty, exactly as `prove_call`'s doc
/// comment states it). `tier` pins the tier the fee was computed for ([`call_tier`]); `gas_limit`
/// the declared `GAS_LIMIT` it was priced at, as for [`prove`]. CPU only, for `prove_call`'s
/// reason. Returns (proof bytes, outputs, tier).
#[allow(clippy::too_many_arguments)]
pub fn prove_call_hardened(
    profile: FriProfile,
    program: &Program,
    inputs: &[u32],
    public: &[u32],
    binding: &[u32; TX_BINDING_WORDS],
    salt: [u32; 4],
    tier: Option<u8>,
    gas_limit: Option<u64>,
) -> Result<(Vec<u8>, [u32; 8], u8), String> {
    let segment = &randprotocol_core::program::hardened_call_segment(public, binding)[..];
    prove_over_segment(profile, program, inputs, segment, salt, tier, gas_limit)
}

/// RPL-2: prove an `Invoke`'s call — [`prove_call_hardened`] over the longer segment
/// `public ‖ call_binding ‖ context`, where `context` is the transition's
/// (`Transition::context`, with the fee bundle's three burn fields) and `binding` is
/// `Transaction::call_binding` of the transaction built with both proofs empty. The guest reads
/// the context with `read_public(public.len() + 8 + i)`. Refused before any work if the context
/// does not fit the hardened call's public table (the chain would refuse the proof).
#[allow(clippy::too_many_arguments)]
pub fn prove_invoke(
    profile: FriProfile,
    program: &Program,
    inputs: &[u32],
    public: &[u32],
    binding: &[u32; TX_BINDING_WORDS],
    context: &[u32],
    salt: [u32; 4],
    tier: Option<u8>,
    gas_limit: Option<u64>,
) -> Result<(Vec<u8>, [u32; 8], u8), String> {
    if !randprotocol_core::ledger::program_state::segment_fits(public.len(), context.len()) {
        return Err(format!(
            "a {}-word context does not fit beside {} public words and the binding in one public table",
            context.len(),
            public.len()
        ));
    }
    let segment = randprotocol_core::ledger::program_state::invoke_segment(public, binding, context);
    prove_over_segment(profile, program, inputs, &segment, salt, tier, gas_limit)
}

/// RPL-3: prove one window of the perps engine — `program` is the engine guest (the genesis
/// pins its `hc`), `witness` its private input (`[n_state, state…, n_blocks, (n_words,
/// words…)*]`), `segment` the public segment the ledger will rebuild
/// (`ledger::perps::state_proof_segment`). `tier` `None` is the smallest tier whose cycle and
/// permutation budgets fit the emulated run (`Machine::prove`'s choice, as [`prove_invoke`]'s
/// dry run picks it); the chain refuses one above its section's `max_tier`. Returns (proof
/// bytes, the eight outputs the proof publishes, tier). For `rand perp prove`.
pub fn prove_perp(
    profile: FriProfile,
    program: &Program,
    witness: &[u32],
    segment: &[u32],
    tier: Option<u8>,
) -> Result<(Vec<u8>, [u32; 8], u8), String> {
    prove_perp_on(profile, program, witness, segment, tier, Backend::Cpu)
}

/// [`prove_perp`] on `backend` (`rand perp prove --cuda`). The same traces under the same
/// options on every backend — `Machine::prove_with_backend_options` — so a GPU proof declares the
/// shape a CPU proof of the window declares (the canonical one at a pinned tier) and verifies
/// under the same key; only the LDEs and the Merkle commits run elsewhere. No fallback: a backend
/// that cannot start is an error.
pub fn prove_perp_on(
    profile: FriProfile,
    program: &Program,
    witness: &[u32],
    segment: &[u32],
    tier: Option<u8>,
    backend: Backend,
) -> Result<(Vec<u8>, [u32; 8], u8), String> {
    // Constraint set 11 (ZKVM-112): at a pinned tier the poseidon2 table is declared at the tier's
    // full `t + 2`, the canonical state-proof shape's (`is_perp_canonical`), so every window of a
    // canonical prover shares one verifier key whatever its permutation count. Left to the prover
    // (`tier` `None`), the smallest admitted height is declared, as for any call.
    let tier = tier.map(|t| Tier(t as usize));
    let opts = crate::machine::ProveOptions { poseidon2_log_height: tier.map(|t| t.max_poseidon2_log_height()), ..Default::default() };
    let (proof, _) = Machine::new(profile).prove_with_backend_options(backend, program, witness, segment, tier, opts).map_err(|e| format!("{e:?}"))?;
    let outputs = std::array::from_fn(|i| proof.public_values[pv::OUT0 + i] as u32);
    Ok((proof.to_bytes(), outputs, proof.tier.0 as u8))
}

/// The body [`prove_call_hardened`] and [`prove_invoke`] share: a call proved over `segment`
/// with the hardened rules' floored program table.
fn prove_over_segment(
    profile: FriProfile,
    program: &Program,
    inputs: &[u32],
    segment: &[u32],
    salt: [u32; 4],
    tier: Option<u8>,
    gas_limit: Option<u64>,
) -> Result<(Vec<u8>, [u32; 8], u8), String> {
    // `Machine::prove_salted`'s body, from its public parts, with one difference: the program
    // table is floored at `MIN_PRIVATE_TABLE_LOG_HEIGHT` (PROGRAM-TABLE-LEAK,
    // [`hardened_program_log_height`]). A taller program table than the program needs is sound —
    // its extra rows are padding the AIR already allows (`tables::program::program_log_height`'s
    // doc comment) — so only the declared height and the trace change, and the proof commits to
    // the same `hc`.
    let exec = crate::emulator::execute(program, inputs, segment, Tier(*TIERS.last().unwrap()).max_cycles()).map_err(|e| format!("{e:?}"))?;
    let tier = match tier {
        Some(t) if TIERS.contains(&(t as usize)) => Tier(t as usize),
        Some(t) => return Err(format!("tier {t} is not one of {TIERS:?}")),
        // Over the real segment, never `call_tier`'s zero stand-in: an invoke's guest branches on
        // its context words (RPL-2), and a zeroed transition is one it refuses — a tier read off
        // that run was a tier for a run that never halts.
        None => Tier(dry_run_call(program, inputs, segment)?.tier as usize),
    };
    let opts = crate::machine::ProveOptions { gas_limit, ..Default::default() };
    let mut traces = crate::machine::build_traces_salted_with(program, inputs, segment, salt, &exec, tier, opts).map_err(|e| format!("{e:?}"))?;
    let floored = hardened_program_log_height(program.words.len());
    if traces.program_log_height < floored {
        traces.program = crate::tables::program::program_trace(program, &exec.events, 1usize << floored);
        traces.program_log_height = floored;
    }
    let proof = Machine::new(profile).prove_traces(program, &traces, tier);
    Ok((proof.to_bytes(), exec.outputs, proof.tier.0 as u8))
}

/// PROGRAM-TABLE-LEAK (the INT-1 family's open member, 2026-09-27 zkVM/ISA review): the program
/// table height a call declares under genesis `hardening_v6` — the program's own
/// (`tables::program::program_log_height`), floored at [`MIN_PRIVATE_TABLE_LOG_HEIGHT`].
///
/// The program table carries each instruction's fetch count (`MULT`), i.e. the call's control
/// flow, and like every committed table it is hiding only while it has more random rows than the
/// proof opens of it (92 FRI queries since set 11, plus two out-of-domain points). The input, keccak and sha256
/// tables are floored at 2^7 by the prover already (COV-2 / INT-6); the program table was not,
/// because the chain pins its height to the deployed record's — so every program under 64 words
/// (all 105 on chain 15 are 43) proves at 16 to 64 rows and publishes its fetch counts. Flooring it
/// changes what the chain pins, so it waits for the cut: the hardened prover
/// ([`prove_call_hardened`]) declares this height and `verify_call_hardened` pins exactly it;
/// without the flag both keep the record's own height. Since constraint set 7 (v0.6.1)
/// `program_log_height` is itself floored at 2^7 upstream, so this equals it for every length;
/// kept as the name the hardened rule reads.
pub fn hardened_program_log_height(len: usize) -> u8 {
    program::program_log_height(len).max(MIN_PRIVATE_TABLE_LOG_HEIGHT)
}

/// Wallet-side prover for a shielded bundle: proves the chain's bundle guest (the hidden-asset
/// guest, [`ZkExecutor::bundle_program`]) on `inputs` (built by `hidden::hidden_bundle_inputs`)
/// with `binding` as its public input segment, and returns (postcard proof bytes, the published
/// bundle digest, tier). The same as [`prove_hidden_bundle`].
///
/// `binding` is `Transaction::binding` of the transaction this bundle will ride in (Task 5b), so
/// the caller builds that transaction — every field but the proof — *before* proving. The chain
/// verifies against the binding it recomputes (`ZkExecutor::verify_bundle`), so a proof made for
/// any other transaction, or against the empty segment, is refused.
///
/// The tier is not chosen here — `Machine::prove_with` picks the smallest one the trace fits, and
/// the caller asserts what it got rather than pinning it, so a guest that grows past its tier is
/// a visible failure instead of a silent prove error. Like `prove`, every path this delegates to
/// draws a fresh per-proof `H_IN` salt from OS entropy internally; see `prove`'s doc comment for
/// why that must not be weakened.
///
/// A bundle whose witness violates the relation still *proves* — the guest taints its `bad` word
/// instead of failing — so a successful return here says nothing about admissibility. What it
/// yields is a digest the ledger can recompute from the bundle's published plaintext
/// (`ConfidentialExecutor::bundle_digest`); a tainted run's digest matches no such plaintext.
pub fn prove_bundle(
    profile: FriProfile,
    inputs: &[u32],
    binding: &[u32; TX_BINDING_WORDS],
    backend: Backend,
) -> Result<(Vec<u8>, Word8, u8), String> {
    prove_hidden_bundle(profile, inputs, binding, backend)
}

/// `prove_bundle` for the hidden-asset bundle guest (`guests::bundle_hidden`): `inputs` built by
/// `hidden::hidden_bundle_inputs`, proved against the transaction's `binding`, returning (proof
/// bytes, the published digest, tier). Everything `prove_bundle`'s doc comment says holds here
/// too — the binding, the auto-picked tier (14 for every witness, honest or not: the worst case
/// is measured by `tests/hidden_bundle.rs`), the fresh `H_IN` salt, and that a tainted witness
/// still proves to a digest no plaintext matches.
pub fn prove_hidden_bundle(
    profile: FriProfile,
    inputs: &[u32],
    binding: &[u32; TX_BINDING_WORDS],
    backend: Backend,
) -> Result<(Vec<u8>, Word8, u8), String> {
    prove_pinned_bundle(
        profile,
        ZkExecutor::hidden_bundle_program(),
        crate::hidden::hidden_input::COUNT,
        "hidden bundle",
        inputs,
        binding,
        backend,
    )
}

/// [`prove_bundle`] for the bundle guest a chain pins: `hc` is the chain's genesis `hc_bundle`
/// (`rand_status`'s `hc_bundle`), and the guest proved is [`ZkExecutor::bundle_program_for`] of
/// it — v1 on chains 14 and 15, the branch-free v2 on a genesis that names it. Both read the same
/// witness (`hidden::hidden_bundle_inputs`) and publish the same digest, so only the program
/// changes. v3 (split authorisation) reads its own, wider witness (`hidden::hidden_bundle_inputs_v3`,
/// [`ZkExecutor::bundle_input_words`]) and publishes `hidden::hidden_bundle_digest_v3`. An `hc` this build does not carry is refused before any proving: a proof of another
/// guest would publish the right digest and still be refused by every validator, a minute and a
/// half later.
pub fn prove_bundle_for(
    hc: &Word8,
    profile: FriProfile,
    inputs: &[u32],
    binding: &[u32; TX_BINDING_WORDS],
    backend: Backend,
) -> Result<(Vec<u8>, Word8, u8), String> {
    let program = ZkExecutor::bundle_program_for(hc).ok_or_else(|| {
        format!(
            "this build cannot prove for the chain's bundle guest {}: it carries {}; update the wallet",
            randprotocol_core::notes::word8_to_hex(hc),
            ZkExecutor::known_hc_bundles().map(|h| randprotocol_core::notes::word8_to_hex(&h)).join(", ")
        )
    })?;
    prove_pinned_bundle(profile, program, ZkExecutor::bundle_input_words(hc), "hidden bundle", inputs, binding, backend)
}

/// The auth proof a wallet makes itself (split authorisation, spec
/// `docs/superpowers/specs/2026-09-28-delegated-proving-design.md` §4.1): the auth guest over
/// `sk` and the per-transaction `salt` (256 fresh random bits — a repeated salt repeats `c` and
/// links two transactions; the wallet, not the guest, enforces freshness), proved against the
/// transaction's `binding`. Returns (proof bytes, the published `c`, tier) — `c` is
/// `auth::auth_commit(nk, salt)`, the bundle's `auth_commit`.
pub fn prove_auth(
    profile: FriProfile,
    sk: &crate::notes::SpendKey,
    salt: &Word8,
    binding: &[u32; TX_BINDING_WORDS],
    backend: Backend,
) -> Result<(Vec<u8>, Word8, u8), String> {
    let inputs = crate::auth::auth_inputs(sk, salt);
    let m = Machine::new(profile);
    let (proof, exec) =
        m.prove_with(backend, ZkExecutor::auth_program(), &inputs, binding, None).map_err(|e| format!("{e:?}"))?;
    Ok((proof.to_bytes(), exec.outputs, proof.tier.0 as u8))
}

/// Test-only (the chain-18 capstone, `tests/cluster.rs`): [`prove_bundle_for`] declaring
/// `gas_limit` as the bundle proof's `GAS_LIMIT` (`pv::GAS`) instead of the header's ceiling
/// every honest wallet declares. A real proof that verifies — the circuit holds any limit in
/// `[the run's gas, gas_max]` — so the chain's `bundle_gas_limit` pin (spec 2026-09-28 §4.3) is
/// the only rule left to refuse it. CPU only. Never a wallet path.
#[doc(hidden)]
pub fn prove_bundle_for_with_limit(
    hc: &Word8,
    profile: FriProfile,
    inputs: &[u32],
    binding: &[u32; TX_BINDING_WORDS],
    gas_limit: u64,
) -> Result<(Vec<u8>, Word8, u8), String> {
    let program = ZkExecutor::bundle_program_for(hc)
        .ok_or_else(|| format!("this build cannot prove for the bundle guest {}", randprotocol_core::notes::word8_to_hex(hc)))?;
    // Each guest's own witness width: v3 (split authorisation) reads 1 212 words, v1/v2 1 204.
    let words = ZkExecutor::bundle_input_words(hc);
    if inputs.len() != words {
        return Err(format!("hidden bundle inputs must be exactly {words} words, got {}", inputs.len()));
    }
    let opts = crate::machine::ProveOptions { gas_limit: Some(gas_limit), ..Default::default() };
    let (proof, exec) = Machine::new(profile).prove_with_options(program, inputs, binding, None, opts).map_err(|e| format!("{e:?}"))?;
    Ok((proof.to_bytes(), exec.outputs, proof.tier.0 as u8))
}

/// The multisig auth guest in the emulator (no proof): its published `c` for this witness and
/// binding, or `Err` naming the refusal — the guest's sentinel ([`MSAUTH_REFUSAL`] in output 7:
/// below threshold, a signature over another binding, a key off the policy root), a run that did
/// not halt inside [`MSAUTH_TIER`]'s cycles, or a witness of the wrong width. The wallet's
/// pre-flight before the minutes-long prove.
pub fn run_msauth(inputs: &[u32], binding: &[u32; TX_BINDING_WORDS]) -> Result<Word8, String> {
    if inputs.len() != crate::msauth::MSAUTH_WORDS {
        return Err(format!("msauth inputs must be exactly {} words, got {}", crate::msauth::MSAUTH_WORDS, inputs.len()));
    }
    let exec = crate::emulator::execute(ZkExecutor::msauth_program(), inputs, binding, Tier(MSAUTH_TIER).max_cycles())
        .map_err(|e| format!("the multisig auth guest refused this witness (execute: {e:?})"))?;
    if !exec.halted || exec.outputs[7] == MSAUTH_REFUSAL {
        return Err("the multisig auth guest refused this witness (sentinel)".into());
    }
    Ok(std::array::from_fn(|i| exec.outputs[i]))
}

/// The multisig auth proof (private multisig phase 4), through the vendored
/// `msauth::prove_msauth`: the witness' shape pre-flight at the pinned header, the prove at
/// [`MSAUTH_TIER`] under `msauth::pinned_options()` (every variable height floored at its
/// `M_MAX` value, R-hide; `gas_limit: None`, so `pv::GAS` is the header's ceiling, R-gas), and the
/// returned proof's own header checked against the pins. CPU only (`prove_with` takes no
/// options). Returns (proof bytes, the published `c`, tier). Tier 18: minutes and tens of GB.
pub fn prove_msauth(profile: FriProfile, inputs: &[u32], binding: &[u32; TX_BINDING_WORDS]) -> Result<(Vec<u8>, Word8, u8), String> {
    if inputs.len() != crate::msauth::MSAUTH_WORDS {
        return Err(format!("msauth inputs must be exactly {} words, got {}", crate::msauth::MSAUTH_WORDS, inputs.len()));
    }
    let proof = crate::msauth::prove_msauth(&Machine::new(profile), ZkExecutor::msauth_program(), inputs, binding)?;
    let c = published_digest(&proof.public_values).map_err(|e| format!("{e}"))?;
    Ok((proof.to_bytes(), c, proof.tier.0 as u8))
}

/// Fixtures shared by node-local tests (`tests/auth_modq_canonical.rs`, `tests/executor.rs`,
/// `randprotocol-node`'s aggregate-path tests). Not an API.
#[doc(hidden)]
pub mod fixtures {
    use crate::asm::{ops::*, Assembler};
    use crate::isa::{BranchCond, Program, REG_ZERO};
    use crate::modq::{Args, Op};

    /// A tier-10 guest with exactly one `MODQ` block (`modq_log_height = 10`): poly 0 of the arena
    /// at word `BASE_WORDS` gets coefficients `i · 7919 mod 2^23` (all below 2^24) for its first
    /// 128 slots (the rest stay zero: 256 iterations of the fill loop would not fit tier 10's
    /// 1 023 cycles), then one `MODQ` NTT writes poly 1 from poly 0, then halt.
    pub fn one_modq_ntt_program() -> Program {
        const BASE_WORDS: u32 = 0x1000; // byte 0x4000, above the code
        const PTR: u32 = 25;
        const VAL: u32 = 26;
        const CTR: u32 = 27;
        const STEP: u32 = 28;
        const MASK: u32 = 29;
        let mut a = Assembler::new(0);
        a.extend(li(PTR, (BASE_WORDS * 4) as i32)); // byte address of poly 0
        a.extend(li(VAL, 0));
        a.extend(li(CTR, 128));
        a.extend(li(STEP, 7919));
        a.extend(li(MASK, 0x7f_ffff));
        a.label("fill");
        a.push(sw(PTR, VAL, 0));
        a.push(addi(PTR, PTR, 4));
        a.push(add(VAL, VAL, STEP));
        a.push(and(VAL, VAL, MASK)); // VAL = (VAL + 7919) & (2^23 - 1)
        a.push(addi(CTR, CTR, -1));
        a.branch(BranchCond::Ne, CTR, REG_ZERO, "fill");
        a.extend(call_modq(BASE_WORDS, Args { op: Op::Ntt, out: 1, a: 0, b: 0 }.encode()));
        a.extend(halt());
        a.assemble()
    }
}

fn prove_pinned_bundle(
    profile: FriProfile,
    program: &Program,
    input_words: usize,
    what: &str,
    inputs: &[u32],
    binding: &[u32; TX_BINDING_WORDS],
    backend: Backend,
) -> Result<(Vec<u8>, Word8, u8), String> {
    // The guest reads a fixed-width private-input vector; a shorter one makes the emulator read
    // past the end and a longer one silently ignores the tail, so neither is a prove request that
    // could ever produce an admissible bundle.
    if inputs.len() != input_words {
        return Err(format!("{what} inputs must be exactly {input_words} words, got {}", inputs.len()));
    }
    let m = Machine::new(profile);
    // The transaction binding as the public segment. The guest never reads it; the public
    // table's `PUBLIC_DIGEST` bus commits it into `H_PUB` regardless.
    let (proof, exec) = m.prove_with(backend, program, inputs, binding, None).map_err(|e| format!("{e:?}"))?;
    Ok((proof.to_bytes(), exec.outputs, proof.tier.0 as u8))
}

#[cfg(test)]
mod tests {
    /// Audit v6, ZKV-3 (and the paper's Theorem `frisoundness`, `randprotocol.tex`): the
    /// composite soundness of the production FRI profile, computed from the constants the chain
    /// runs — never written down as an answer — must clear the margin the paper claims, at the
    /// largest trace the verifier admits. The accounting, in bits:
    ///
    /// - query term (proven, proximity gaps, unique-decoding regime): a word `δ`-far from the
    ///   rate-`ρ` Reed–Solomon code survives one query with probability at most `(1 + ρ)/2`, so
    ///   `q` queries buy `q · log2(2 / (1 + ρ))` bits — 0.830 a query at `ρ = 1/8` — and `g`
    ///   grinding bits multiply the cheater's attempts by `2^g`: `q · log2(2/(1+ρ)) + g`;
    /// - field/DEEP term: the folding and out-of-domain challenges come from `F_{p^k}`, and a
    ///   break there is a root of a degree-`≤ C·N` identity, `C·N / |F_{p^k}|` by
    ///   Schwartz–Zippel: `k · log2(p) − log2(N) − log2(C)` bits, with the paper's pessimistic
    ///   `C = 8` and `N` the largest committed trace — `2^MAX_MEM_LOG_HEIGHT` rows, doubled by
    ///   the hiding PCS (`degree_bits` counts the zk doubling), the paper's `N ≤ 2^25`;
    /// - the composite is the minimum of the two; the ethSTARK-conjectured query term
    ///   (`q · log2(1/ρ) + g`) is what the "≈ 100 bits, limited by the field" figure rests on.
    ///
    /// Constraint set 11 moved the profile to rate ¼ — 92 queries at `log2(2 / 1.25) = 0.678` bits
    /// each plus 24 grinding bits, `92 × 0.678 + 24 = 86.38` proven (circuits' rate-¼ amendment)
    /// where set 10's 80/⅛/20 gave 86.4. Targets: 86 bits proven classical and a field term
    /// at 100 bits (`2 · 64 − 25 − 3`; `p = 2^64 − 2^32 + 1` rounds to `2^64` in an f64, and the
    /// true term is `100 − 6.7·10⁻¹⁰`), so the conjectured composite is the paper's `≈ 100`. Every constant is read from where the
    /// prover and verifier read it, and each is pinned besides, so the test goes red when the
    /// queries drop (27, the M2.2 retune: 27 × 0.830 + 20 = 42.4), the grinding shrinks, the
    /// blowup or the extension degree moves, or the memory ceiling rises (25 rows of log height
    /// puts the field term at 99 bits, under the paper's claim).
    #[test]
    fn the_production_fri_profiles_composite_soundness_clears_its_target_at_the_memory_ceiling() {
        use crate::machine::{Challenge, FriProfile, Val, MAX_MEM_LOG_HEIGHT};
        use p3_field::{BasedVectorSpace, PrimeField64};
        const PROVEN_TARGET_BITS: f64 = 86.0;
        const FIELD_TERM_TARGET_BITS: f64 = 100.0 - 1e-6;
        const PESSIMISTIC_C_BITS: f64 = 3.0; // C = 8

        let q = FriProfile::Production.num_queries() as f64;
        let g = FriProfile::Production.pow_bits() as f64;
        let rho = 1.0 / (1u64 << super::FRI_LOG_BLOWUP) as f64;
        let k = <Challenge as BasedVectorSpace<Val>>::DIMENSION as f64;
        let log2_p = (Val::ORDER_U64 as f64).log2();
        let log2_n = MAX_MEM_LOG_HEIGHT as f64 + 1.0;

        let per_query = (2.0 / (1.0 + rho)).log2();
        let proven_query_bits = q * per_query + g;
        let conjectured_query_bits = q * (1.0 / rho).log2() + g;
        let field_term_bits = k * log2_p - log2_n - PESSIMISTIC_C_BITS;
        let proven_composite = proven_query_bits.min(field_term_bits);
        let conjectured_composite = conjectured_query_bits.min(field_term_bits);

        assert!((per_query - 0.678).abs() < 5e-4, "0.678 bits a query at ρ = 1/4, got {per_query}");
        assert!(
            proven_composite >= PROVEN_TARGET_BITS,
            "proven composite {proven_composite:.1} bits (queries {proven_query_bits:.1}, field {field_term_bits:.3}) is under the {PROVEN_TARGET_BITS}-bit target"
        );
        assert!(
            field_term_bits >= FIELD_TERM_TARGET_BITS,
            "the field/DEEP term at the memory ceiling is {field_term_bits:.6} bits, under the paper's 100"
        );
        assert!(conjectured_composite >= 99.0 && conjectured_composite < 101.0, "the conjectured composite is the field term, ≈ 100: {conjectured_composite:.3}");
        assert!(conjectured_query_bits > field_term_bits, "under the conjecture the field, not the queries, is the bound");
        // The constants themselves, so a re-vendor that moves one is caught here by name and not
        // only by the arithmetic above.
        assert_eq!(FriProfile::Production.num_queries(), 92);
        assert_eq!(FriProfile::Production.pow_bits(), 24);
        assert_eq!(super::FRI_LOG_BLOWUP, 2);
        assert_eq!(<Challenge as BasedVectorSpace<Val>>::DIMENSION, 2);
        assert_eq!(Val::ORDER_U64, 0xffff_ffff_0000_0001, "Goldilocks, 2^64 − 2^32 + 1");
        assert_eq!(MAX_MEM_LOG_HEIGHT, 24);
        // And the test profile is what ZK-5a says it is: 16 queries, 4 grinding bits, ~17 bits.
        let test_bits = FriProfile::Test.num_queries() as f64 * per_query + FriProfile::Test.pow_bits() as f64;
        assert!(test_bits < 20.0, "the test profile is no protection: {test_bits:.1} bits");
    }

    /// The ledger prices gas with `randprotocol_core::gas::gas_max` (core cannot name this crate);
    /// the verifier refuses a `GAS_LIMIT` above the vendored `gas::gas_max`. The two must agree
    /// for every tier and every height a header can carry, or the chain would pin a
    /// `bundle_gas_limit` (or price a call's ceiling) no proof can declare.
    #[test]
    fn the_cores_gas_max_mirror_matches_the_vendored_one() {
        use crate::machine::Tier;
        let keccak = [0u8].into_iter().chain(5..=13);
        let sha256: Vec<u8> = [0u8].into_iter().chain(6..=13).collect();
        let mut checked = 0;
        // Every tier of the clamp range [10, 20] (the odd ones too) and a few outside it, which
        // both sides clamp.
        for t in 0u8..=24 {
            for k in keccak.clone() {
                for &sh in &sha256 {
                    assert_eq!(
                        randprotocol_core::gas::gas_max(t, k, sh),
                        crate::gas::gas_max(Tier(t as usize), k, sh),
                        "tier {t}, keccak 2^{k}, sha256 2^{sh}"
                    );
                    for m in [0u8, 10, 12, 14, 16] {
                        assert_eq!(
                            randprotocol_core::gas::gas_max_with_modq(t, k, sh, m),
                            crate::gas::gas_max_with_modq(Tier(t as usize), k, sh, m),
                            "tier {t} keccak {k} sha256 {sh} modq {m}"
                        );
                        // Constraint set 11: every declared poseidon2 height, the clamped ones too.
                        for p2 in [0u8, 4, 5, 7, 8, 10, 12, 14, 16, 18, 20, 22, 99] {
                            assert_eq!(
                                randprotocol_core::gas::gas_max_declared(t, k, sh, m, p2),
                                crate::gas::gas_max_declared(Tier(t as usize), k, sh, m, p2),
                                "tier {t} keccak {k} sha256 {sh} modq {m} poseidon2 {p2}"
                            );
                        }
                    }
                    checked += 1;
                }
            }
        }
        assert_eq!(checked, 25 * 10 * 9);
        assert_eq!(randprotocol_core::gas::gas_max(14, 0, 0), 22_527);
        assert_eq!(randprotocol_core::gas::gas_max(10, 0, 0), 1_407);
        // And the mirrored msauth header (tier, keccak, modq, poseidon2) is the vendored pin's.
        assert_eq!(
            (
                randprotocol_core::types::MSAUTH_KECCAK_LOG_HEIGHT,
                randprotocol_core::types::MSAUTH_MODQ_LOG_HEIGHT,
                randprotocol_core::types::MSAUTH_POSEIDON2_LOG_HEIGHT
            ),
            (crate::msauth::PINNED_KECCAK_LOG_HEIGHT, crate::msauth::PINNED_MODQ_LOG_HEIGHT, crate::msauth::PINNED_POSEIDON2_LOG_HEIGHT)
        );
        assert_eq!(randprotocol_core::gas::msauth_gas_limit_pin(), 355_775);
    }

    /// The ledger mirrors this machine's public-value layout as `randprotocol_core::types::pv` (it
    /// cannot name a zkvm type — the dependency points this way). If a constraint-set change
    /// moves the real layout, this fails here, where both sides are visible, rather than
    /// silently desynchronising block-aggregation's admission checks.
    #[test]
    fn the_ledgers_pv_mirror_matches_the_real_layout() {
        use crate::tables::cpu::pv as real;
        use randprotocol_core::types::pv as mirror;
        assert_eq!(mirror::PC_ENTRY, real::PC_ENTRY);
        assert_eq!(mirror::TIER, real::TIER);
        assert_eq!(mirror::OUT0, real::OUT0);
        assert_eq!(mirror::HC0, real::HC0);
        assert_eq!(mirror::IN0, real::IN0);
        assert_eq!(mirror::PUB0, real::PUB0);
        assert_eq!(mirror::GAS, real::GAS);
        assert_eq!(mirror::NUM, real::NUM);
    }

    /// ZKV-11: core's `program::program_table_rows` mirrors this crate's program-table padding
    /// (`1 << program_log_height(len)`), which core cannot call. Every length a deploy may carry
    /// (up to the 16-bit limit) and the edges past it; a re-vendor that moves the padding fails
    /// here, where both sides are visible, rather than letting the pc-window rule drift from the
    /// table the circuit builds.
    #[test]
    fn the_ledgers_program_table_rows_mirror_the_real_padding() {
        use crate::tables::program::program_log_height;
        for len in (0..=70_000usize).chain([1 << 20, (1 << 20) + 1]) {
            assert_eq!(
                randprotocol_core::program::program_table_rows(len),
                1u64 << program_log_height(len),
                "len {len}"
            );
        }
        // PCW-FLOOR: the window is taken over the floored table a hardened call declares, so the
        // floor core mirrors must be this crate's (`hardened_program_log_height`'s).
        assert_eq!(randprotocol_core::program::MIN_PRIVATE_TABLE_LOG_HEIGHT, super::MIN_PRIVATE_TABLE_LOG_HEIGHT);
        assert_eq!(super::MIN_PRIVATE_TABLE_LOG_HEIGHT, crate::tables::MIN_PRIVATE_TABLE_LOG_HEIGHT);
        for len in [0usize, 15, 43, 127, 128, 129, 8_184] {
            assert_eq!(
                randprotocol_core::program::program_table_rows(len).max(1 << randprotocol_core::program::MIN_PRIVATE_TABLE_LOG_HEIGHT),
                1u64 << super::hardened_program_log_height(len),
                "len {len}"
            );
        }
        // The finding's shape: fib (15 words) at 0xffffffc4 passes ZH4 and not the window; at
        // 0xffffffc0 its 16 unfloored rows fit but the 128 floored ones do not (PCW-FLOOR).
        assert!(!randprotocol_core::program::pc_window_fits(0xffff_ffc4, 15));
        assert!(!randprotocol_core::program::pc_window_fits(0xffff_ffc0, 15));
        assert!(randprotocol_core::program::pc_window_fits(0xffff_fe00, 15));
    }

    /// PCW-FLOOR (the v0.6 rescan), on real proofs: the window and the hardened prover agree at the
    /// window's edge. Fib at `0xffffffc0` — admitted by the old, unfloored window — declares a
    /// 128-row program table under `hardening_v6` whose padding PCs cross 2^32, and its proof is
    /// refused (the rescan's reproduction: `OodEvaluationMismatch`); the window now refuses the
    /// deploy. At `2^32 − 512`, the highest start the window admits, the hardened call proves and
    /// verifies. Tier 10, the test profile.
    #[test]
    fn pcw_floor_the_window_and_the_hardened_prover_agree_at_the_edge() {
        use super::*;
        use crate::machine::FriProfile;
        let fib = crate::guests::fib(10);
        let zk = ZkExecutor::new(FriProfile::Test);
        let binding = [9u32; TX_BINDING_WORDS];
        let hardened = |base_pc: u32| {
            let program = crate::isa::Program::new(base_pc, fib.words.clone());
            let record = ProgramRecord {
                id: randprotocol_core::program::program_id(base_pc, &program.words),
                base_pc,
                words: program.words.clone(),
                code_hash: zk.check_program(base_pc, &program.words).unwrap(),
                deployed_at: 0,
                public_digest: None,
                public_len: 0,
            };
            let proved = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                prove_call_hardened(FriProfile::Test, &program, &[], &[], &binding, [0; 4], Some(10), None)
            }));
            match proved {
                Ok(Ok((bytes, _, _))) => zk.verify_call_hardened(&record, &bytes, &binding).map(|_| ()).map_err(|e| format!("{e:?}")),
                Ok(Err(e)) => Err(e),
                Err(_) => Err("prove panicked".into()),
            }
        };
        let edge = 0xffff_fe00u32;
        assert!(randprotocol_core::program::pc_window_fits(edge, fib.words.len()));
        assert_eq!(hardened(edge), Ok(()), "the highest start the window admits proves and verifies");
        assert!(!randprotocol_core::program::pc_window_fits(0xffff_ffc0, fib.words.len()));
        assert!(hardened(0xffff_ffc0).is_err(), "past it the floored table crosses the wrap");
    }

    /// CPU-1: `max_callable_program_words` is the prover's own limit, not a restatement of it.
    /// One word either side of the bound, at `MAX_CALL_TIER`, against `build_traces_salted` —
    /// the function `Machine::prove` runs, which counts the same three digests and refuses with
    /// `TooManyPoseidon2Permutations`: 8 184 words (8 182 nops and the two-instruction halt)
    /// build, 8 185 do not; with a 9-word public segment the bound drops by eight words (three
    /// header-and-word slots for one). The shipped EVM and sBPF interpreter guests are past it —
    /// the report's finding — and the core stub restates the same numbers.
    #[test]
    fn cpu1_the_callable_program_bound_is_the_provers_own_limit() {
        use super::*;
        use crate::machine::{build_traces_salted_with, ProveError};
        let halting = |n: usize| {
            let halt: Vec<u32> = crate::asm::ops::halt().iter().map(|i| i.encode()).collect();
            let mut words = vec![crate::asm::ops::addi(0, 0, 0).encode(); n - halt.len()];
            words.extend(halt);
            Program::new(0, words)
        };
        let tier = Tier(MAX_CALL_TIER as usize);
        let fits = |n: usize, public: &[u32]| {
            let p = halting(n);
            let exec = crate::emulator::execute(&p, &[], public, tier.max_cycles()).expect("halts");
            match build_traces_salted_with(&p, &[], public, [0; 4], &exec, tier, crate::machine::ProveOptions::default()) {
                Ok(_) => true,
                Err(ProveError::TooManyPoseidon2Permutations { .. }) => false,
                Err(e) => panic!("{n} words: {e:?}"),
            }
        };
        assert_eq!(max_callable_program_words(0), 8184, "4 · (2^(14-3) − 1 − 1)");
        assert!(fits(8184, &[]), "the bound itself proves");
        assert!(!fits(8185, &[]), "one word more does not");
        let public = [5u32; 9];
        assert_eq!(max_callable_program_words(public.len()), 8176);
        assert!(fits(8176, &public));
        assert!(!fits(8177, &public));
        assert!(crate::guests::compiled::evm().words.len() > max_callable_program_words(0), "the EVM interpreter");
        assert!(crate::guests::compiled::sbpf().words.len() > max_callable_program_words(0), "the sBPF interpreter");
        for n in [0, 1, 4, 5, 8, 9, 100, 32_768] {
            assert_eq!(
                randprotocol_core::confidential::StubExecutor.max_callable_program_words(n),
                Some(max_callable_program_words(n)),
                "the stub's restatement, public {n}"
            );
        }
    }

    /// INT-5 residual (issue #56): a call proof carrying a keccak or sha256 table was only ranged
    /// (`t + 2 ≤ mem ≤ MAX_MEM_LOG_HEIGHT`, 24), so its prover could declare any of up to a dozen
    /// memory heights for one statement. The honest height is data-dependent — the access count,
    /// not the declared shape, decides it — so it cannot be pinned from the header; but the shape
    /// bounds it: [`hash_bearing_mem_log_height_ceiling`]. Above that ceiling no honest prover
    /// declares, and the proof is non-canonical; every honest hash-bearing proof here is at or
    /// under it, including traces built for workloads that pack a tier with hash calls.
    #[test]
    fn int5_a_hash_bearing_calls_memory_height_is_capped_by_its_declared_shape() {
        use super::*;
        use crate::machine::{Backend, FriProfile, MAX_MEM_LOG_HEIGHT};
        for (what, program) in [("keccak", crate::guests::keccak_demo(b"abc")), ("sha256", crate::guests::sha256_demo())] {
            let (bytes, _, _) = prove(FriProfile::Test, &program, &[], &[], None, Backend::Cpu, None).unwrap();
            let honest = decode_canonical(&bytes).unwrap();
            assert!(honest.keccak_log_height != NO_KECCAK || honest.sha256_log_height != NO_SHA256, "{what} declares a hash table");
            assert_eq!(non_canonical(&honest), None, "{what}: the honest proof is canonical");
            let mut tall = decode_canonical(&bytes).unwrap();
            tall.mem_log_height = MAX_MEM_LOG_HEIGHT;
            assert!(
                non_canonical(&tall).is_some_and(|w| w.starts_with("memory height")),
                "{what}: a memory height of {MAX_MEM_LOG_HEIGHT} (honest {}) is canonical: {:?}",
                honest.mem_log_height,
                non_canonical(&tall)
            );
            let ceiling = hash_bearing_mem_log_height_ceiling(honest.tier, honest.keccak_log_height, honest.sha256_log_height);
            let mut top = decode_canonical(&bytes).unwrap();
            top.mem_log_height = ceiling;
            assert!(
                non_canonical(&top).is_none_or(|w| !w.starts_with("memory height")),
                "{what}: the ceiling itself ({ceiling}) is admitted"
            );
        }
        // The ceiling is an upper bound on what the prover declares, at the far end too: a tier
        // packed with hash calls (a three-cycle loop around the ecall, up to every cycle the tier
        // has) builds traces at or under it.
        use crate::asm::ops::{addi, ecall, halt, li};
        use crate::isa::{BranchCond, REG_A0, REG_A7, SYS_KECCAK, SYS_SHA256};
        use crate::machine::{build_traces_salted_with, Tier};
        const COUNTER: u32 = 5;
        for tier in [Tier(10), Tier(12)] {
            for (what, sys) in [("keccak", SYS_KECCAK), ("sha256", SYS_SHA256)] {
                for fill in [1usize, 2, 3, 4] {
                    let calls = (tier.max_cycles() - 16) * fill / 4 / 3;
                    let mut a = crate::asm::Assembler::new(0);
                    a.extend(li(REG_A7, sys as i32));
                    a.extend(li(REG_A0, 0x10_0000 / 4));
                    a.extend(li(COUNTER, calls as i32));
                    a.label("again");
                    a.push(ecall());
                    a.push(addi(COUNTER, COUNTER, -1));
                    a.branch(BranchCond::Ne, COUNTER, 0, "again");
                    a.extend(halt());
                    let p = a.assemble();
                    let exec = crate::emulator::execute(&p, &[], &[], tier.max_cycles()).expect("halts");
                    let traces = build_traces_salted_with(&p, &[], &[], [0; 4], &exec, tier, crate::machine::ProveOptions::default()).expect("fits the tier");
                    let ceiling = hash_bearing_mem_log_height_ceiling(tier, traces.keccak_log_height, traces.sha256_log_height);
                    assert!(
                        traces.mem_log_height <= ceiling,
                        "tier {}, {calls} {what} calls: the prover declares {} above the ceiling {ceiling}",
                        tier.0,
                        traces.mem_log_height
                    );
                }
            }
        }
    }

    /// VERIFIER-2 / V-VERIFIER-1: the FRI folding schedule and the hiding PCS's random-value
    /// counts are pinned to the honest prover's. The schedule is re-derived from the declared
    /// shape alone (`honest_fri_arities`) and matches every honest proof here — calls at tiers
    /// 10, 12 and 14 and a (tainted, so any-witness) hidden-asset bundle — while a proof whose
    /// schedule is permuted, or whose random-value count is padded, is named non-canonical. None
    /// of these mutants need to verify: the rule reads the transcript's shape only.
    #[test]
    fn verifier2_the_fri_schedule_and_random_counts_are_the_honest_provers() {
        use super::*;
        use crate::machine::{Backend, FriProfile};
        let payment = crate::guests::private_payment(1000);
        let (base, _, _) = prove(FriProfile::Test, &payment, &[400, 250, 300, 75], &[], None, Backend::Cpu, None).unwrap();
        // The mutants first (cheap: one tier-10 proof), the sweep of honest shapes after.
        // The same arities in another order: the same total fold, a different transcript.
        let mut swapped = decode_canonical(&base).unwrap();
        let steps = &mut swapped.batch.opening_proof.1.commit_phase_openings;
        let (i, j) = (0..steps.len()).flat_map(|i| (i + 1..steps.len()).map(move |j| (i, j))).find(|&(i, j)| steps[i].log_arity != steps[j].log_arity).unwrap();
        let (a, b) = (steps[i].log_arity, steps[j].log_arity);
        (steps[i].log_arity, steps[j].log_arity) = (b, a);
        assert!(non_canonical(&swapped).is_some_and(|w| w.starts_with("FRI folding schedule")), "a permuted schedule");
        // One random value too many on one opening point.
        let mut padded = decode_canonical(&base).unwrap();
        padded.batch.opening_proof.0[0][0][0].push(Default::default());
        assert!(non_canonical(&padded).is_some_and(|w| w.starts_with("random-codeword")), "a padded random opening");
        let mut honest: Vec<(String, Vec<u8>)> = vec![("call at tier 10".into(), base)];
        for tier in [Some(12), Some(14)] {
            let (bytes, _, t) = prove(FriProfile::Test, &payment, &[400, 250, 300, 75], &[], tier, Backend::Cpu, None).unwrap();
            honest.push((format!("call at tier {t}"), bytes));
        }
        let (fib, _, _) = prove(FriProfile::Test, &crate::guests::fib(10), &[], &[], None, Backend::Cpu, None).unwrap();
        honest.push(("fib".into(), fib));
        let (bundle, _, _) =
            prove_hidden_bundle(FriProfile::Test, &vec![0; crate::hidden::hidden_input::COUNT], &[7; TX_BINDING_WORDS], Backend::Cpu).unwrap();
        honest.push(("bundle".into(), bundle));
        for (what, bytes) in &honest {
            let p = decode_canonical(bytes).unwrap();
            let got: Vec<u8> = p.batch.opening_proof.1.commit_phase_openings.iter().map(|o| o.log_arity).collect();
            assert_eq!(Some(got), honest_fri_arities(&p), "{what}: the derived schedule is the prover's");
            assert_eq!(non_canonical(&p), None, "{what}: honest is canonical");
        }
        assert_eq!(non_canonical_proof(&padded.to_bytes()), non_canonical(&padded), "the byte form reads the same");
    }

    /// ZKV-4 (audit v6, high, live on chains 15–18): `honest_fri_arities` re-derived the folding
    /// schedule in a loop of one turn per three units of the largest `degree_bits` entry — a
    /// field of the proof, read before any signature or proof check on the node's event loop
    /// (`Mempool::precheck`) and in block validation under `hardening_v6` — so one gossiped
    /// transaction held a node for as long, and in as much memory, as its sender chose. The
    /// entry is bounded first now, by the most an accepted proof can carry; the refusal is still
    /// `non_canonical`'s (the verifier refuses the same header on its degree-bits equality).
    /// Beside it, the two debug-build panics the same header reached: the addition on the
    /// entry, and `chips`' shifts by the declared keccak and sha256 heights.
    #[test]
    fn zkv4_a_declared_degree_is_bounded_before_the_schedule_is_derived() {
        use super::*;
        use crate::machine::{Backend, FriProfile};
        let payment = crate::guests::private_payment(1000);
        let (base, _, _) = prove(FriProfile::Test, &payment, &[400, 250, 300, 75], &[], None, Backend::Cpu, None).unwrap();
        let honest = decode_canonical(&base).unwrap();
        assert_eq!(non_canonical(&honest), None, "the honest proof is canonical");
        assert!(honest.batch.degree_bits.iter().all(|&db| db <= MAX_HONEST_DEGREE_BITS), "and inside the bound");
        // Large enough that the unbounded loop is seconds and hundreds of megabytes, small enough
        // that the unfixed tree still finishes and shows the wrong refusal rather than an abort.
        for (what, value) in [("a large entry", 600_000_000usize), ("one past the bound", MAX_HONEST_DEGREE_BITS + 1), ("the largest", usize::MAX)] {
            for slot in [0, honest.batch.degree_bits.len() - 1] {
                let mut forged = decode_canonical(&base).unwrap();
                forged.batch.degree_bits[slot] = value;
                let started = std::time::Instant::now();
                let verdict = non_canonical(&forged);
                let took = started.elapsed();
                assert!(verdict.as_deref().is_some_and(|w| w.starts_with("degree bits")), "{what} in slot {slot}: {verdict:?}");
                assert!(took < std::time::Duration::from_millis(250), "{what} in slot {slot}: the check took {took:?}");
                assert_eq!(honest_fri_arities(&forged), None, "{what} in slot {slot}: no schedule is derived for it");
                assert_eq!(non_canonical_proof(&forged.to_bytes()), verdict, "the byte form reads the same");
            }
        }
        // The bound itself is an honest value: a proof at it is judged on its schedule as before.
        let mut at_bound = decode_canonical(&base).unwrap();
        at_bound.batch.degree_bits[0] = MAX_HONEST_DEGREE_BITS;
        assert!(non_canonical(&at_bound).is_some_and(|w| w.starts_with("FRI folding schedule")));
        // The declared hash-table heights size a shift in `chips`: any byte must be survivable.
        for height in [21u8, 63, 64, 200, 255] {
            let mut forged = decode_canonical(&base).unwrap();
            forged.keccak_log_height = height;
            forged.sha256_log_height = height;
            let _ = non_canonical(&forged);
            let _ = honest_fri_arities(&forged);
        }
    }

    /// VERIFIER-1: the FRI commit-phase proof-of-work words were read and dropped — the chain's
    /// FRI parameters grind 0 bits there, and `check_witness(0, _)` is `true` for any word — so
    /// anyone relaying a call or a bundle could rewrite one and hold a second valid encoding with
    /// another transaction id. This test first pinned the finding (the rewritten proof verified,
    /// and only the node's canonical check named it); since the circuits `36f07bb` re-vendor,
    /// `Machine::verify` refuses a non-zero word itself, unconditionally
    /// (`VerifyError::CommitPowWitness`), so it now pins the fix on a real call: the rewritten
    /// proof is refused by the verifier against the deployed program, and the node's canonical
    /// check refuses it too — two independent refusals, the pool's before any key is built. The
    /// honest prover writes zero and passes both. (TEST-1, the v0.6 rescan: the stale assertion
    /// was red at 06e688d.)
    #[test]
    fn verifier1_a_rewritten_commit_pow_word_is_refused_by_verify_and_is_non_canonical() {
        use super::*;
        use crate::machine::{Backend, FriProfile, Val};
        use p3_field::PrimeCharacteristicRing;
        let program = crate::guests::private_payment(1000);
        let (bytes, _, _) = prove(FriProfile::Test, &program, &[400, 250, 300, 75], &[], None, Backend::Cpu, None).unwrap();
        let honest = decode_canonical(&bytes).unwrap();
        assert!(honest.batch.opening_proof.1.commit_pow_witnesses.iter().all(|w| *w == Val::ZERO), "the honest prover grinds 0 bits to zero");
        let zk = ZkExecutor::new(FriProfile::Test);
        let record = ProgramRecord {
            id: randprotocol_core::program::program_id(program.base_pc, &program.words),
            base_pc: program.base_pc,
            words: program.words.clone(),
            code_hash: zk.check_program(program.base_pc, &program.words).unwrap(),
            deployed_at: 0,
            public_digest: None,
            public_len: 0,
        };
        let mut rewritten = decode_canonical(&bytes).unwrap();
        rewritten.batch.opening_proof.1.commit_pow_witnesses[0] = Val::from_u64(0xdead_beef);
        let rewritten = rewritten.to_bytes();
        assert_ne!(rewritten, bytes, "another encoding, so another transaction id");
        assert_eq!(
            zk.verify_call(&record, &rewritten),
            Err(ConfidentialError::InvalidProof(format!("{:?}", crate::machine::VerifyError::CommitPowWitness { round: 0 }))),
            "the fix: Machine::verify refuses the rewritten word"
        );
        assert!(zk.verify_call(&record, &bytes).is_ok(), "the honest encoding verifies");
        assert_eq!(non_canonical_proof(&bytes), None);
        assert!(
            non_canonical_proof(&rewritten).is_some_and(|w| w.starts_with("FRI commit-phase proof-of-work word")),
            "{:?}",
            non_canonical_proof(&rewritten)
        );
    }

    /// INT-4 on the real executor: a call proved with the call binding as its public segment
    /// verifies under `verify_call_hardened` with that binding and no other; the old rule refuses
    /// it, and the hardened rule refuses today's unbound proof. `call_tier` predicts the tier the
    /// prover lands on.
    #[test]
    fn int4_a_bound_call_verifies_under_its_own_binding_only() {
        use super::*;
        use crate::machine::{Backend, FriProfile};
        let program = crate::guests::private_payment(1000);
        let inputs = [400, 250, 300, 75];
        let zk = ZkExecutor::new(FriProfile::Test);
        let record = ProgramRecord {
            id: randprotocol_core::program::program_id(program.base_pc, &program.words),
            base_pc: program.base_pc,
            words: program.words.clone(),
            code_hash: zk.check_program(program.base_pc, &program.words).unwrap(),
            deployed_at: 0,
            public_digest: None,
            public_len: 0,
        };
        let binding = [3u32, 1, 4, 1, 5, 9, 2, 6];
        let tier = call_tier(&program, &inputs, TX_BINDING_WORDS).unwrap();
        let (bound, outputs, t) = prove_call_hardened(FriProfile::Test, &program, &inputs, &[], &binding, [1, 2, 3, 4], Some(tier), None).unwrap();
        assert_eq!(t, tier, "the wallet's tier is the prover's");
        let outcome = zk.verify_call_hardened(&record, &bound, &binding).expect("its own binding");
        assert_eq!(outcome.outputs, outputs);
        assert_eq!(zk.decode_call_hardened(&record, &bound, &binding), Ok(outcome), "the decode path agrees");
        let public_values = ConfidentialError::InvalidProof(format!("{:?}", crate::machine::VerifyError::PublicValues));
        let mut other = binding;
        other[0] ^= 1;
        assert_eq!(zk.verify_call_hardened(&record, &bound, &other), Err(public_values.clone()), "another transaction's binding");
        assert_eq!(zk.decode_call_hardened(&record, &bound, &other), Err(public_values));
        // The old rule refuses it too — on its floored program table first (PROGRAM-TABLE-LEAK:
        // private_payment is under 64 words), and on the segment behind that.
        assert!(zk.verify_call(&record, &bound).is_err(), "the old rule wants the empty segment and the record's height");
        let (unbound, _, _) = prove(FriProfile::Test, &program, &inputs, &[], None, Backend::Cpu, None).unwrap();
        // Today's proof under the flag: refused on its record-height program table before the
        // segment is even compared (private_payment is under 64 words).
        assert!(zk.verify_call_hardened(&record, &unbound, &binding).is_err(), "today's proof under the flag");
        assert!(zk.verify_call(&record, &unbound).is_ok());
    }

    /// Issue #55 (INT-4's residual) on the real executor: a program deployed with a public input
    /// is bound too — the hardened prover proves over `public ‖ binding`, which verifies under
    /// that segment and refuses another transaction's binding, the public input alone (the copy
    /// the old hardened rule let through), and the binding alone.
    #[test]
    fn int4_a_call_to_a_program_with_a_public_input_is_bound_too() {
        use super::*;
        use crate::machine::FriProfile;
        let program = crate::guests::private_payment(1000);
        let inputs = [400, 250, 300, 75];
        let public = [7u32, 8, 9];
        let zk = ZkExecutor::new(FriProfile::Test);
        let record = ProgramRecord {
            id: randprotocol_core::program::program_id_with_public(program.base_pc, &program.words, &public),
            base_pc: program.base_pc,
            words: program.words.clone(),
            code_hash: zk.check_program(program.base_pc, &program.words).unwrap(),
            deployed_at: 0,
            public_digest: Some(crate::hash::public_digest(&public)),
            public_len: public.len() as u32,
        };
        let binding = [3u32, 1, 4, 1, 5, 9, 2, 6];
        let segment = randprotocol_core::program::hardened_call_segment(&public, &binding);
        let tier = call_tier(&program, &inputs, segment.len()).unwrap();
        let (bound, outputs, _) = prove_call_hardened(FriProfile::Test, &program, &inputs, &public, &binding, [1, 2, 3, 4], Some(tier), None).unwrap();
        let outcome = zk.verify_call_hardened(&record, &bound, &segment).expect("public ‖ its own binding");
        assert_eq!(outcome.outputs, outputs);
        assert_eq!(zk.decode_call_hardened(&record, &bound, &segment), Ok(outcome), "the decode path agrees");
        let public_values = Err(ConfidentialError::InvalidProof(format!("{:?}", crate::machine::VerifyError::PublicValues)));
        let mut other = binding;
        other[0] ^= 1;
        let lifted = randprotocol_core::program::hardened_call_segment(&public, &other);
        assert_eq!(zk.verify_call_hardened(&record, &bound, &lifted), public_values, "another transaction's binding");
        assert_eq!(zk.verify_call_hardened(&record, &bound, &public), public_values, "the public input alone");
        assert_eq!(zk.verify_call_hardened(&record, &bound, &binding), public_values, "the binding alone");
    }

    /// RPL-2 on the real executor: an invoke's proof is made over `public ‖ binding ‖ context`
    /// and verifies under `verify_invoke` with exactly that segment — not with another context,
    /// another binding, or under the call rules — and the guest decides which transitions have a
    /// proof at all.
    #[test]
    fn rpl2_an_invoke_verifies_over_its_own_transition_only() {
        use super::*;
        use crate::machine::FriProfile;
        use randprotocol_core::ledger::program_state::{invoke_segment, Cell, Inflow, Transition};
        let program = crate::guests::rpl2_counter();
        let zk = ZkExecutor::new(FriProfile::Test);
        let record = ProgramRecord {
            id: randprotocol_core::program::program_id(program.base_pc, &program.words),
            base_pc: program.base_pc,
            words: program.words.clone(),
            code_hash: zk.check_program(program.base_pc, &program.words).unwrap(),
            deployed_at: 0,
            public_digest: None,
            public_len: 0,
        };
        let step = |from: u32, to: u32| Transition {
            reads: vec![Cell { key: [1, 0, 0, 0, 0, 0, 0, 0], value: [from, 0, 0, 0, 0, 0, 0, 0] }],
            writes: vec![Cell { key: [1, 0, 0, 0, 0, 0, 0, 0], value: [to, 0, 0, 0, 0, 0, 0, 0] }],
            inflow: Inflow::None,
            pays: vec![],
            mints: vec![],
        };
        let binding = [3u32, 1, 4, 1, 5, 9, 2, 6];
        let context = step(41, 42).context(0, 0, 0);
        let segment = invoke_segment(&[], &binding, &context);
        let run = dry_run_call(&program, &[], &segment).expect("the counter accepts 41 → 42");
        let (proof, outputs, tier) =
            prove_invoke(FriProfile::Test, &program, &[], &[], &binding, &context, [1, 2, 3, 4], Some(run.tier), None).unwrap();
        assert_eq!((outputs[0], tier), (42, run.tier));
        let outcome = zk.verify_invoke(&record, &proof, &segment).expect("its own segment");
        assert_eq!(outcome.outputs, outputs);
        assert_eq!(zk.decode_invoke(&record, &proof, &segment), Ok(outcome), "the decode path agrees");

        let public_values = Err(ConfidentialError::InvalidProof(format!("{:?}", crate::machine::VerifyError::PublicValues)));
        // Another transition — the write the chain would apply — under the same proof.
        let forged = invoke_segment(&[], &binding, &step(41, 1_000_000).context(0, 0, 0));
        assert_eq!(zk.verify_invoke(&record, &proof, &forged), public_values, "another written value");
        let funded = invoke_segment(&[], &binding, &step(41, 42).context(7, 0, 0));
        assert_eq!(zk.verify_invoke(&record, &proof, &funded), public_values, "another burn");
        let mut other = binding;
        other[0] ^= 1;
        assert_eq!(zk.verify_invoke(&record, &proof, &invoke_segment(&[], &other, &context)), public_values, "another transaction");
        // The call rules want exactly the binding, and the invoke rules at least it.
        assert_eq!(zk.verify_call_hardened(&record, &proof, &segment), public_values, "not a call");
        assert_eq!(zk.verify_invoke(&record, &proof, &binding[..7]), public_values, "shorter than a binding");
        // Past the segment rule: refused before any key is built, and the prover refuses to start.
        let long = vec![0u32; 120];
        assert_eq!(zk.verify_invoke(&record, &proof, &invoke_segment(&[], &binding, &long)), public_values);
        assert!(prove_invoke(FriProfile::Test, &program, &[], &[], &binding, &long, [0; 4], None, None).is_err());
        // A transition the program does not accept has no run, so no proof.
        let bad = invoke_segment(&[], &binding, &step(41, 43).context(0, 0, 0));
        assert!(dry_run_call(&program, &[], &bad).is_err(), "41 → 43 is not a step");
    }

    /// PST-1 on the real executor, the three ways a run can end on a transition the program
    /// refuses: a guest that **panics** (`guest-sdk`'s handler: output 7 = the sentinel, then halt)
    /// has a run, so a proof that `verify_invoke` accepts — what the ledger's
    /// `program_state.refuse_panics` rule and every node's pool refuse on its outputs; a guest that
    /// **traps** (an `ecall` naming no syscall) has no run and no proof; and a **normal exit** on
    /// the transition it accepts proves with an ordinary output 7.
    #[test]
    fn pst1_a_panicking_invoke_proves_with_the_sentinel_a_trapping_one_has_no_proof() {
        use super::*;
        use crate::machine::FriProfile;
        use randprotocol_core::ledger::program_state::{invoke_segment, panicked, Cell, Inflow, Transition, PANIC_SENTINEL};
        let zk = ZkExecutor::new(FriProfile::Test);
        let record_of = |program: &Program| ProgramRecord {
            id: randprotocol_core::program::program_id(program.base_pc, &program.words),
            base_pc: program.base_pc,
            words: program.words.clone(),
            code_hash: zk.check_program(program.base_pc, &program.words).unwrap(),
            deployed_at: 0,
            public_digest: None,
            public_len: 0,
        };
        let step = |from: u32, to: u32| Transition {
            reads: vec![Cell { key: [1, 0, 0, 0, 0, 0, 0, 0], value: [from, 0, 0, 0, 0, 0, 0, 0] }],
            writes: vec![Cell { key: [1, 0, 0, 0, 0, 0, 0, 0], value: [to, 0, 0, 0, 0, 0, 0, 0] }],
            inflow: Inflow::None,
            pays: vec![],
            mints: vec![],
        };
        let binding = [3u32, 1, 4, 1, 5, 9, 2, 6];
        let forged = step(41, 1_000_000).context(0, 0, 0);
        let honest = step(41, 42).context(0, 0, 0);

        // Panic: the forged transition halts through the handler, proves, and verifies.
        let panicking = crate::guests::rpl2_counter_panicking();
        let rec = record_of(&panicking);
        let (proof, outputs, _) =
            prove_invoke(FriProfile::Test, &panicking, &[], &[], &binding, &forged, [1, 2, 3, 4], None, None).expect("a panicked run proves");
        assert_eq!(outputs[7], PANIC_SENTINEL);
        let outcome = zk.verify_invoke(&rec, &proof, &invoke_segment(&[], &binding, &forged)).expect("the STARK alone accepts it");
        assert!(panicked(&outcome.outputs), "what the ledger's rule reads");
        assert_eq!(call_proof_outputs(&proof), Some(outcome.outputs), "and the pool's header read agrees");
        // The same program's normal exit on the transition it accepts.
        let (ok, ok_out, _) = prove_invoke(FriProfile::Test, &panicking, &[], &[], &binding, &honest, [1, 2, 3, 4], None, None).unwrap();
        assert_eq!(ok_out[0], 42);
        let ok_outcome = zk.verify_invoke(&rec, &ok, &invoke_segment(&[], &binding, &honest)).unwrap();
        assert!(!panicked(&ok_outcome.outputs), "a normal exit publishes no sentinel");
        assert_eq!(call_proof_outputs(&ok), Some(ok_outcome.outputs));
        assert_eq!(call_proof_outputs(&[1, 2, 3]), None, "bytes that do not decode");

        // Trap: no run, so the prover has nothing to prove.
        let trapping = crate::guests::rpl2_counter_trapping();
        let seg = invoke_segment(&[], &binding, &forged);
        assert!(matches!(dry_run_call(&trapping, &[], &seg), Err(_)), "a trapping run does not execute");
        assert!(prove_invoke(FriProfile::Test, &trapping, &[], &[], &binding, &forged, [1, 2, 3, 4], None, None).is_err(), "and has no proof");
        assert!(prove_invoke(FriProfile::Test, &trapping, &[], &[], &binding, &honest, [1, 2, 3, 4], None, None).is_ok(), "its normal exit proves");
    }

    /// RPL-2: `prove_invoke` left to pick the tier itself picks it from a run over the *real*
    /// segment. The guest branches on the context words — that is the whole point of an invoke —
    /// so a tier read off a zero segment (`call_tier`'s stand-in for an unknown binding) is a tier
    /// for a run that never halts: the counter refuses a zeroed transition and spins to the cycle
    /// cap, and the prover reported `OutOfCycles` for a transition it had just executed fine.
    #[test]
    fn rpl2_an_invoke_left_to_pick_its_tier_runs_the_real_segment() {
        use super::*;
        use crate::machine::FriProfile;
        use randprotocol_core::ledger::program_state::{Cell, Inflow, Transition};
        let program = crate::guests::rpl2_counter();
        let step = Transition {
            reads: vec![Cell { key: [1, 0, 0, 0, 0, 0, 0, 0], value: [41, 0, 0, 0, 0, 0, 0, 0] }],
            writes: vec![Cell { key: [1, 0, 0, 0, 0, 0, 0, 0], value: [42, 0, 0, 0, 0, 0, 0, 0] }],
            inflow: Inflow::None,
            pays: vec![],
            mints: vec![],
        };
        let binding = [3u32, 1, 4, 1, 5, 9, 2, 6];
        let context = step.context(0, 0, 0);
        let (_, outputs, tier) =
            prove_invoke(FriProfile::Test, &program, &[], &[], &binding, &context, [1, 2, 3, 4], None, None).expect("the tier is the real run's");
        assert_eq!(outputs[0], 42);
        let run = dry_run_call(&program, &[], &randprotocol_core::ledger::program_state::invoke_segment(&[], &binding, &context)).unwrap();
        assert_eq!(tier, run.tier, "the tier the dry run over the same segment picks");
    }

    /// `program_state::public_table_rows` is core's mirror of the public table's height: pinned to
    /// the real function over every length an invoke's segment can have, and past it.
    #[test]
    fn rpl2_cores_public_table_mirror_is_the_zkvms() {
        use randprotocol_core::ledger::program_state::{public_table_rows, segment_fits};
        use randprotocol_core::types::TX_BINDING_WORDS;
        for n in 0..1100usize {
            assert_eq!(public_table_rows(n), 1u64 << crate::tables::public::public_log_height(n), "{n} words");
        }
        // What the segment rule means in table heights: an invoke declares the hardened call's.
        for public in [0usize, 1, 100, 119, 120, 500] {
            for context in [0usize, 11, 46, 119, 120, 300] {
                let call = crate::tables::public::public_log_height(public + TX_BINDING_WORDS);
                let invoke = crate::tables::public::public_log_height(public + TX_BINDING_WORDS + context);
                assert_eq!(segment_fits(public, context), call == invoke, "{public} public, {context} context");
            }
        }
    }

    /// PROGRAM-TABLE-LEAK (the INT-1 family's open member): a call's program table was as tall as
    /// its program needed — 16 rows for fib's 15 words, 64 for every 43-word program on chain 15 —
    /// and a table under 2^7 rows is opened at more points than it has random rows, so its fetch
    /// counts (the control flow) read off the proof. v0.6 floored it on this side under
    /// `hardening_v6` (the hardened prover declared `max(record height, 7)` and the executor pinned
    /// exactly that). Constraint set 7 floors every declared table upstream, so
    /// `program_log_height` itself is the floor for such a program: the vendored prover and the
    /// hardened one declare the same height, both rules pin it, and what separates them is only
    /// the public segment (the binding, INT-4).
    #[test]
    fn program_table_leak_the_hardened_call_floors_the_program_table() {
        use super::*;
        use crate::machine::FriProfile;
        let program = crate::guests::fib(10);
        assert!(program.words.len() + 1 < 1 << MIN_PRIVATE_TABLE_LOG_HEIGHT, "a program the leak reaches");
        assert_eq!(program::program_log_height(program.words.len()), MIN_PRIVATE_TABLE_LOG_HEIGHT, "cs7: the floor is upstream's");
        assert_eq!(hardened_program_log_height(program.words.len()), MIN_PRIVATE_TABLE_LOG_HEIGHT);
        let zk = ZkExecutor::new(FriProfile::Test);
        let record = ProgramRecord {
            id: randprotocol_core::program::program_id(program.base_pc, &program.words),
            base_pc: program.base_pc,
            words: program.words.clone(),
            code_hash: zk.check_program(program.base_pc, &program.words).unwrap(),
            deployed_at: 0,
            public_digest: None,
            public_len: 0,
        };
        let binding = [9u32; TX_BINDING_WORDS];
        let (bytes, _, _) = prove_call_hardened(FriProfile::Test, &program, &[], &[], &binding, [0; 4], None, None).unwrap();
        let proof = decode_canonical(&bytes).unwrap();
        assert_eq!(proof.program_log_height, MIN_PRIVATE_TABLE_LOG_HEIGHT, "the hardened prover floors the program table");
        assert!(zk.verify_call_hardened(&record, &bytes, &binding).is_ok(), "and the hardened rule accepts it");
        assert_eq!(non_canonical_proof(&bytes), None, "a floored proof is canonical");
        // The old rule pins the same height now; it refuses the proof on its segment, not its height.
        let public_values = Err(ConfidentialError::InvalidProof(format!("{:?}", crate::machine::VerifyError::PublicValues)));
        assert_eq!(zk.verify_call(&record, &bytes), public_values, "the old rule checks the empty segment");
        // The vendored prover over the same segment declares the floored height as well, and the
        // hardened rule accepts its proof.
        let (vendored, _) = Machine::new(FriProfile::Test).prove_salted(&program, &[], &binding, [0; 4], None).unwrap();
        assert_eq!(vendored.program_log_height, MIN_PRIVATE_TABLE_LOG_HEIGHT);
        assert!(zk.verify_call_hardened(&record, &vendored.to_bytes(), &binding).is_ok());
    }

    /// CON-60: `proof_shape` reads exactly the header `decode_canonical` decodes — the tier and
    /// the declared heights — from the prefix alone (a truncated proof still has its header), and
    /// nothing from bytes that are not a proof's.
    #[test]
    fn the_proof_shape_is_the_decoded_header() {
        use super::*;
        use crate::machine::FriProfile;
        let program = crate::guests::fib(10);
        let binding = [9u32; TX_BINDING_WORDS];
        let (bytes, _, _) = prove_call_hardened(FriProfile::Test, &program, &[], &[], &binding, [0; 4], None, None).unwrap();
        let p = decode_canonical(&bytes).unwrap();
        let shape = proof_shape(&bytes).expect("a proof's header");
        assert_eq!(
            shape,
            randprotocol_core::confidential::ProofShape {
                tier: p.tier.0 as u8,
                program_log_height: p.program_log_height,
                input_log_height: p.input_log_height,
                keccak_log_height: p.keccak_log_height,
                sha256_log_height: p.sha256_log_height,
                public_log_height: p.public_log_height,
                poseidon2_log_height: p.poseidon2_log_height,
            }
        );
        assert_eq!(proof_shape(&bytes[..16]), Some(shape), "the header alone");
        assert_eq!(ZkExecutor::new(FriProfile::Test).perp_proof_shape(&bytes), Some(shape));
        assert_eq!(proof_shape(b""), None);
        assert_eq!(proof_shape(&[0xff; 3]), None);
    }

    /// CON-60: state-proof keys live in their own machine; a warmed (or verified-and-kept)
    /// shape is pinned there and survives eviction, `keep_perp_key` never builds, and repeating a
    /// shape costs no second build.
    #[test]
    fn a_kept_state_proof_key_is_pinned_and_keeping_never_builds() {
        use super::*;
        use crate::machine::FriProfile;
        use randprotocol_core::confidential::ProofShape;
        let program = crate::guests::fib(10);
        let binding = [9u32; TX_BINDING_WORDS];
        let (bytes, _, _) = prove_call_hardened(FriProfile::Test, &program, &[], &[], &binding, [0; 4], None, None).unwrap();
        // A state proof declares its tier's full poseidon2 height (`prove_perp` with a tier).
        let base = proof_shape(&bytes).map(|s| ProofShape { poseidon2_log_height: crate::machine::Tier(s.tier as usize).max_poseidon2_log_height(), ..s }).unwrap();
        let with_input = |h: u8| ProofShape { input_log_height: h, ..base };
        let (s, t, u) = (with_input(7), with_input(8), with_input(9));
        let zk = ZkExecutor::with_perp_key_capacity(FriProfile::Test, 2);
        zk.keep_perp_key(&s);
        assert_eq!(zk.perp_key_builds(), 0, "keeping a cold shape builds nothing");
        assert!(!zk.perp_key_ready(&s));
        zk.warm_perp(&s);
        assert!(zk.perp_key_ready(&s));
        zk.warm_perp(&s);
        assert_eq!(zk.perp_key_builds(), 1, "one build per shape");
        // Two more shapes through a two-key cache: the pinned one stays, the unpinned LRU goes.
        zk.perp_machine.verifier_key_for(perp_key_shape(&t));
        zk.perp_machine.verifier_key_for(perp_key_shape(&u));
        assert!(zk.perp_key_ready(&s), "pinned");
        assert!(zk.perp_key_ready(&u));
        assert!(!zk.perp_key_ready(&t), "evicted");
        // A shape the header rules refuse is never built by the warm.
        zk.warm_perp(&ProofShape { tier: 11, ..base });
        assert_eq!(zk.perp_key_builds(), 3);
        // Call keys live elsewhere: the calls' machine holds none of these.
        assert!(!zk.machine.has_cached_key(perp_key_shape(&s)));
        // Lineage: `s` is pinned, so a shape sharing its program/keccak/sha heights is lineage;
        // another program height is not.
        assert!(zk.is_perp_lineage(&with_input(10)));
        assert!(!zk.is_perp_lineage(&ProofShape { program_log_height: base.program_log_height + 1, ..base }));
        // Canonical (lineage, tier max_tier, the canonical input height) builds in the canonical
        // machine; a lineage shape at another input height in the general one.
        let c = ZkExecutor::new(FriProfile::Test);
        c.set_perp_config(base.tier, base.program_log_height);
        let canon = with_input(randprotocol_core::ledger::perps::canonical_input_log_height(base.tier));
        assert!(c.is_perp_canonical(&canon));
        c.warm_perp(&canon);
        assert!(ZkExecutor::perp_cached_in(&c.perp_lineage_machine, &canon) && !ZkExecutor::perp_cached_in(&c.perp_machine, &canon));
        let off = with_input(canon.input_log_height + 1);
        assert!(!c.is_perp_canonical(&off));
        c.warm_perp(&off);
        assert!(ZkExecutor::perp_cached_in(&c.perp_machine, &off) && !ZkExecutor::perp_cached_in(&c.perp_lineage_machine, &off));
        // The genesis pin alone makes a shape lineage, before any proof was seen; canonical is
        // lineage at tier max_tier and the canonical input height, no hash table.
        let fresh = ZkExecutor::new(FriProfile::Test);
        assert!(!fresh.is_perp_lineage(&base));
        fresh.set_perp_config(18, base.program_log_height);
        assert!(fresh.is_perp_lineage(&base));
        assert!(!fresh.is_perp_lineage(&ProofShape { keccak_log_height: 5, ..base }), "a hash table is not the engine's");
        let canon = ProofShape { tier: 18, input_log_height: 16, poseidon2_log_height: 20, ..base };
        assert!(fresh.is_perp_canonical(&canon));
        assert!(!fresh.is_perp_canonical(&ProofShape { poseidon2_log_height: 18, ..canon }), "below the tier's full poseidon2 height");
        assert!(!fresh.is_perp_canonical(&ProofShape { input_log_height: 15, ..canon }));
        assert!(!fresh.is_perp_canonical(&ProofShape { tier: 16, ..canon }));
    }

    /// CON-60 round 5: state-proof key builds run one at a time across the process — four
    /// threads verifying or warming cold shapes on both machines of two executors build
    /// serially (the gate's peak stays 1), every build goes through the gate, and a warm whose
    /// pin a concurrent keep could take reserves it first: no key is left unpinned past its cache.
    #[test]
    fn state_proof_key_builds_are_serial_across_the_process() {
        use super::*;
        use crate::machine::FriProfile;
        use randprotocol_core::confidential::ProofShape;
        let program = crate::guests::fib(10);
        let binding = [9u32; TX_BINDING_WORDS];
        let (bytes, _, _) = prove_call_hardened(FriProfile::Test, &program, &[], &[], &binding, [0; 4], None, None).unwrap();
        // A state proof declares its tier's full poseidon2 height (`prove_perp` with a tier).
        let base = proof_shape(&bytes).map(|s| ProofShape { poseidon2_log_height: crate::machine::Tier(s.tier as usize).max_poseidon2_log_height(), ..s }).unwrap();
        let a = ZkExecutor::new(FriProfile::Test);
        let b = ZkExecutor::new(FriProfile::Test);
        a.set_perp_config(base.tier, base.program_log_height);
        let canon_h = randprotocol_core::ledger::perps::canonical_input_log_height(base.tier);
        let shape = |h: u8| ProofShape { input_log_height: h, ..base };
        // Four input heights other than the canonical one.
        let hs: Vec<u8> = (7..=13u8).filter(|h| *h != canon_h).collect();
        let gate = &PERP_KEY_BUILD_GATE;
        let before = gate.builds();
        let build = |zk: &ZkExecutor, s: ProofShape| {
            zk.perp_machine_for(&s).verifier_key_for(perp_key_shape(&s));
        };
        std::thread::scope(|t| {
            t.spawn(|| a.warm_perp(&shape(canon_h))); // the canonical machine, through the warm
            t.spawn(|| build(&a, shape(hs[0])));
            t.spawn(|| build(&b, shape(hs[1])));
            t.spawn(|| {
                build(&b, shape(hs[2]));
                b.keep_perp_key(&shape(hs[2]));
            });
        });
        assert_eq!(a.perp_key_builds() + b.perp_key_builds(), 4);
        assert!(gate.builds() - before >= 4, "every state-proof build passed the gate");
        assert_eq!(gate.peak(), 1, "two state-proof key builds ran at once");
        // The warm's pin was reserved before its build and taken after it.
        let pins = a.perp_pinned.lock().unwrap();
        assert_eq!(pins.pinned.get(&shape(canon_h)), Some(&true));
        assert!(pins.reserved.is_empty());
        drop(pins);
        // A warm of a general shape on `b`, whose one general pin `shape(hs[2])` holds: no build,
        // no reservation left behind.
        let n = b.perp_key_builds();
        b.warm_perp(&shape(hs[3]));
        assert_eq!(b.perp_key_builds(), n);
        assert!(b.perp_pinned.lock().unwrap().reserved.is_empty());
        assert!(b.perp_machine.cached_keys() <= PERP_GENERAL_KEYS);
    }

    /// CON-60 (review): `keep_perp_key` exports only a key that is cached now. The cached export
    /// is the full export's blob, `None` once the key is evicted — and neither it nor a keep of
    /// the evicted shape builds anything (the keep runs on the node loop).
    #[test]
    fn keeping_a_state_proof_key_never_builds_one() {
        use super::*;
        use crate::machine::FriProfile;
        let program = crate::guests::fib(10);
        let binding = [9u32; TX_BINDING_WORDS];
        let (bytes, _, _) = prove_call_hardened(FriProfile::Test, &program, &[], &[], &binding, [0; 4], None, None).unwrap();
        let base = proof_shape(&bytes).unwrap();
        let zk = ZkExecutor::new(FriProfile::Test);
        let m = &zk.perp_machine;
        let at = |h: u8| perp_key_shape(&randprotocol_core::confidential::ProofShape { input_log_height: h, ..base });
        let export = |h: u8| m.export_cached_verifier_key(at(h));
        assert!(export(7).is_none(), "not built: nothing to export");
        assert_eq!(zk.perp_key_builds(), 0, "and nothing built by asking");
        m.verifier_key_for(at(7));
        let cached = export(7).expect("built: exported from the cache");
        let full = m.export_verifier_key(at(7));
        assert_eq!(cached.to_bytes(), full.to_bytes(), "the same blob the full export gives");
        assert_eq!(zk.perp_key_builds(), 1);
        // Fill the general cache past its size: the first key is evicted.
        for h in 8..8 + PERP_GENERAL_KEYS as u8 {
            m.verifier_key_for(at(h));
        }
        let builds = zk.perp_key_builds();
        assert!(export(7).is_none(), "evicted: nothing to export");
        let evicted = randprotocol_core::confidential::ProofShape { input_log_height: 7, ..base };
        zk.keep_perp_key(&evicted);
        assert_eq!(zk.perp_key_builds(), builds, "a keep of an evicted shape builds nothing");
        assert!(!zk.perp_key_ready(&evicted));
        assert!(zk.perp_pinned.lock().unwrap().reserved.is_empty());
    }

    /// CON-60 (re-review): the pool's side of the gate is advisory. `is_busy` is `true` while a
    /// build holds the gate and `false` once it is free, answers at once, and never leaves the
    /// gate held: a build right after it goes through.
    #[test]
    fn the_pools_busy_check_never_holds_the_build_gate() {
        use super::*;
        let gate = &PERP_KEY_BUILD_GATE;
        let held = gate.hold_for_test();
        let (busy, took) = std::thread::spawn(|| {
            let t0 = std::time::Instant::now();
            (PERP_KEY_BUILD_GATE.is_busy(), t0.elapsed())
        })
        .join()
        .unwrap();
        assert!(busy, "busy while a build holds it");
        assert!(took < std::time::Duration::from_secs(1), "answered at once");
        drop(held);
        // The check itself holds nothing: a build after it (from another thread) runs.
        let built = std::thread::spawn(|| {
            let _ = PERP_KEY_BUILD_GATE.is_busy();
            let mut ran = false;
            perp_key_build(&mut || ran = true);
            ran
        })
        .join()
        .unwrap();
        assert!(built);
    }

    /// CON-60 round 4: pins are per cache. The general cache takes [`PERP_GENERAL_PINS`] pins and
    /// so never holds more than [`PERP_GENERAL_KEYS`] keys, however many shapes verify; valid
    /// non-canonical shapes cannot take a canonical shape's pin; a warm with no pin left builds
    /// nothing.
    #[test]
    fn pins_are_per_cache_and_the_general_cache_stays_at_its_capacity() {
        use super::*;
        use crate::machine::FriProfile;
        use randprotocol_core::confidential::ProofShape;
        let program = crate::guests::fib(10);
        let binding = [9u32; TX_BINDING_WORDS];
        let (bytes, _, _) = prove_call_hardened(FriProfile::Test, &program, &[], &[], &binding, [0; 4], None, None).unwrap();
        // A state proof declares its tier's full poseidon2 height (`prove_perp` with a tier).
        let base = proof_shape(&bytes).map(|s| ProofShape { poseidon2_log_height: crate::machine::Tier(s.tier as usize).max_poseidon2_log_height(), ..s }).unwrap();
        let zk = ZkExecutor::new(FriProfile::Test);
        zk.set_perp_config(base.tier, base.program_log_height);
        let canon_h = randprotocol_core::ledger::perps::canonical_input_log_height(base.tier);
        let general: Vec<ProofShape> =
            (7..=12u8).filter(|h| *h != canon_h).take(4).map(|h| ProofShape { input_log_height: h, ..base }).collect();
        // Four valid general shapes "verify" (built, then kept): one pin, and never more than
        // two keys held, where the global cap of 8 let this cache grow to 9.
        for s in &general {
            zk.perp_machine.verifier_key_for(perp_key_shape(&s));
            zk.keep_perp_key(s);
            assert!(zk.perp_machine.cached_keys() <= PERP_GENERAL_KEYS, "{} keys", zk.perp_machine.cached_keys());
        }
        assert!(zk.perp_key_ready(&general[0]), "the first is pinned");
        assert_eq!(zk.perp_pinned.lock().unwrap().pinned.len(), 1);
        // A warm of another general shape has no pin to take: nothing built.
        let builds = zk.perp_key_builds();
        zk.warm_perp(&ProofShape { input_log_height: 13, ..base });
        assert_eq!(zk.perp_key_builds(), builds, "no pin left, no warm build");
        // The canonical shape still has its own pin.
        let canon = ProofShape { input_log_height: canon_h, ..base };
        assert!(zk.is_perp_canonical(&canon));
        zk.warm_perp(&canon);
        assert!(ZkExecutor::perp_cached_in(&zk.perp_lineage_machine, &canon));
        assert_eq!(zk.perp_pinned.lock().unwrap().pinned.get(&canon), Some(&true), "pinned in the canonical cache");
    }

    /// CON-60: `perp_proof_admissible` is `check_perp`'s header rules plus `Machine::check_pre_key`
    /// (the verifier's own pre-key prefix) and the segment's public digest: the honest proof
    /// passes; a tier over `max_tier`, another public height or digest, the wrong pin, bytes that do
    /// not decode canonically, another `hc` (HC0 flipped), a non-zero PoW witness fail — and none
    /// of it builds a key. A proof it admits then verifies under exactly one build.
    #[test]
    fn perp_proof_admissible_is_the_verifiers_pre_key_prefix() {
        use super::*;
        use crate::machine::{FriProfile, Val};
        use p3_field::PrimeCharacteristicRing;
        let program = crate::guests::fib(10);
        let binding = [9u32; TX_BINDING_WORDS];
        let (bytes, _, _) = prove_call_hardened(FriProfile::Test, &program, &[], &[], &binding, [0; 4], None, None).unwrap();
        let shape = proof_shape(&bytes).unwrap();
        let hc = program.digest();
        let zk = ZkExecutor::new(FriProfile::Test);
        let seg: &[u32] = &binding;
        assert!(zk.perp_proof_admissible(&bytes, &hc, 20, seg, 0));
        assert!(zk.perp_proof_admissible(&bytes, &hc, 20, seg, shape.program_log_height));
        assert!(!zk.perp_proof_admissible(&bytes, &hc, shape.tier - 2, seg, 0), "over max_tier");
        assert!(!zk.perp_proof_admissible(&bytes, &hc, 20, &[0u32; 4096], 0), "another public height");
        assert!(!zk.perp_proof_admissible(&bytes, &hc, 20, &[8u32; TX_BINDING_WORDS], 0), "another public digest");
        assert!(!zk.perp_proof_admissible(&bytes, &hc, 20, seg, shape.program_log_height + 1), "the pin");
        let mut padded = bytes.clone();
        padded.push(0);
        assert!(!zk.perp_proof_admissible(&padded, &hc, 20, seg, 0), "not canonical");
        assert!(!zk.perp_proof_admissible(b"junk", &hc, 20, seg, 0));
        let mut other = hc;
        other[0] ^= 1;
        assert!(!zk.perp_proof_admissible(&bytes, &other, 20, seg, 0), "HC0 flipped: the verifier's public-values check");
        let mut pow = decode_canonical(&bytes).unwrap();
        pow.batch.opening_proof.1.commit_pow_witnesses[0] = Val::from_u64(1);
        let pow = pow.to_bytes();
        assert_eq!(proof_shape(&pow), Some(shape), "the same header");
        assert!(!zk.perp_proof_admissible(&pow, &hc, 20, seg, 0), "a PoW witness flipped");
        assert_eq!(zk.perp_key_builds(), 0, "nothing built");
        // Admitted, then verified: one build.
        zk.check_perp(&hc, 20, seg, &bytes, true).expect("the honest proof verifies as a state proof");
        assert_eq!(zk.perp_key_builds(), 1);
    }

    /// CON-601: a state proof whose FRI transcript has the wrong *structure* — commit-phase
    /// proof-of-work words, commitments and openings of unequal counts, no commit round at all,
    /// a folding arity outside `1..=max`, a round opening another number of queries than the
    /// profile samples, a final polynomial of another length — is refused before any verifier key
    /// is built, by the pool's `perp_proof_admissible` and by `verify_perp` alike. Each rule is
    /// one `verify_fri` itself applies after the key, so the verdict does not move: the old order
    /// (header, then `Machine::verify_public`, which builds the key first) refuses every one too.
    #[test]
    fn con601_a_structurally_forged_fri_transcript_builds_no_key_and_keeps_its_verdict() {
        use super::*;
        use crate::machine::{FriProfile, Val};
        use p3_field::PrimeCharacteristicRing;
        let program = crate::guests::fib(10);
        let hc = program.digest();
        let segment: Vec<u32> = (0..40).collect();
        let (bytes, _, _) = prove_perp(FriProfile::Test, &program, &[], &segment, None).unwrap();
        let edit = |f: &dyn Fn(&mut Proof)| {
            let mut p = decode_canonical(&bytes).unwrap();
            f(&mut p);
            p.to_bytes()
        };
        let forged: Vec<(&str, Vec<u8>)> = vec![
            ("no commit PoW words", edit(&|p| p.batch.opening_proof.1.commit_pow_witnesses.clear())),
            ("one commit PoW word short", edit(&|p| {
                p.batch.opening_proof.1.commit_pow_witnesses.pop();
            })),
            ("one commit PoW word extra", edit(&|p| p.batch.opening_proof.1.commit_pow_witnesses.push(Val::ZERO))),
            ("no commit round at all", edit(&|p| {
                let fri = &mut p.batch.opening_proof.1;
                fri.commit_pow_witnesses.clear();
                fri.commit_phase_commits.clear();
                fri.commit_phase_openings.clear();
            })),
            ("one commitment short", edit(&|p| {
                p.batch.opening_proof.1.commit_phase_commits.pop();
            })),
            ("arity 0", edit(&|p| p.batch.opening_proof.1.commit_phase_openings[0].log_arity = 0)),
            ("arity past the maximum", edit(&|p| p.batch.opening_proof.1.commit_phase_openings[0].log_arity = 9)),
            ("a round opens one query short", edit(&|p| {
                p.batch.opening_proof.1.commit_phase_openings[0].sibling_values.pop();
            })),
            ("a final polynomial too long", edit(&|p| {
                let extra = p.batch.opening_proof.1.final_poly[0];
                p.batch.opening_proof.1.final_poly.push(extra);
            })),
            ("an empty final polynomial", edit(&|p| p.batch.opening_proof.1.final_poly.clear())),
        ];
        let zk = ZkExecutor::new(FriProfile::Test);
        let old_machine = Machine::new(FriProfile::Test);
        for (name, p) in &forged {
            assert_eq!(proof_shape(p), proof_shape(&bytes), "{name}: the same header");
            assert!(!zk.perp_proof_admissible(p, &hc, 20, &segment, 0), "{name}: the pool refuses it for free");
            assert!(zk.verify_perp(&hc, 20, &segment, p).is_err(), "{name}");
            assert_eq!(zk.perp_key_builds(), 0, "{name}: verifying it built a key");
            // The verdict the full verifier gives the same bytes (it builds the key first).
            let old = zk
                .perp_header(20, segment.len(), p)
                .and_then(|proof| old_machine.verify_public(&hc, &segment, &proof).map_err(|e| ConfidentialError::InvalidProof(format!("{e:?}"))));
            assert!(old.is_err(), "{name}: the full verifier accepts it — this rule would move a verdict");
        }
        // The honest proof still passes the pre-key rules and verifies under one build.
        assert!(zk.perp_proof_admissible(&bytes, &hc, 20, &segment, 0));
        assert!(zk.verify_perp(&hc, 20, &segment, &bytes).is_ok());
        assert_eq!(zk.perp_key_builds(), 1);
    }

    /// CON-60 round 4: on the real executor, a state proof of the wrong segment (a wrong public
    /// digest) — which the pool admits for free — makes `verify_perp` build no key; nor does any
    /// other proof `perp_proof_admissible` refuses. And comparing the digest before the key moved
    /// no verdict: for every refusal class, `check_perp` refuses exactly when the old order
    /// (`perp_header`, then `Machine::verify_public`, which builds the key before it compares the
    /// digest) did, with the same error kind.
    #[test]
    fn a_wrong_digest_state_proof_builds_no_key_and_no_refusal_changes_its_verdict() {
        use super::*;
        use crate::machine::{FriProfile, Val};
        use p3_field::PrimeCharacteristicRing;
        let program = crate::guests::fib(10);
        let hc = program.digest();
        let segment: Vec<u32> = (0..40).collect();
        let (bytes, _, tier) = prove_perp(FriProfile::Test, &program, &[], &segment, None).unwrap();
        let mut wrong_seg = segment.clone();
        wrong_seg[29] ^= 1;
        let mut other_hc = hc;
        other_hc[0] ^= 1;
        let edit = |f: &dyn Fn(&mut Proof)| {
            let mut p = decode_canonical(&bytes).unwrap();
            f(&mut p);
            p.to_bytes()
        };
        let pow = edit(&|p| p.batch.opening_proof.1.commit_pow_witnesses[0] = Val::from_u64(1));
        let degree = edit(&|p| p.batch.degree_bits[0] += 1);
        let output = edit(&|p| p.public_values[pv::OUT0 + 2] ^= 1);
        let mut padded = bytes.clone();
        padded.push(0);
        let long = vec![0u32; 4096];
        // (name, proof, hc, max_tier, segment): every class the pool refuses for free first.
        let refused: Vec<(&str, Vec<u8>, Word8, u8, &[u32])> = vec![
            ("wrong public digest", bytes.clone(), hc, 20, &wrong_seg),
            ("HC0 flipped", bytes.clone(), other_hc, 20, &segment),
            ("HC0 flipped and wrong digest", bytes.clone(), other_hc, 20, &wrong_seg),
            ("PoW witness", pow.clone(), hc, 20, &segment),
            ("PoW witness and wrong digest", pow, hc, 20, &wrong_seg),
            ("degree bits", degree, hc, 20, &segment),
            ("over max_tier", bytes.clone(), hc, tier - 2, &segment),
            ("another public height", bytes.clone(), hc, 20, &long),
            ("not canonical", padded, hc, 20, &segment),
            ("junk", b"junk".to_vec(), hc, 20, &segment),
        ];
        let zk = ZkExecutor::new(FriProfile::Test);
        let old_machine = Machine::new(FriProfile::Test);
        let old_order = |p: &[u8], hc: &Word8, max_tier: u8, seg: &[u32]| {
            zk.perp_header(max_tier, seg.len(), p).and_then(|proof| {
                old_machine.verify_public(hc, seg, &proof).map_err(|e| ConfidentialError::InvalidProof(format!("{e:?}")))?;
                Ok(())
            })
        };
        let kind = |r: &Result<(), ConfidentialError>| r.as_ref().err().map(std::mem::discriminant);
        for (name, p, h, t, seg) in &refused {
            assert!(!zk.perp_proof_admissible(p, h, *t, seg, 0), "{name}: the pool refuses it for free");
            let new = zk.verify_perp(h, *t, seg, p).map(|_| ());
            assert!(new.is_err(), "{name}");
            assert_eq!(zk.perp_key_builds(), 0, "{name}: verifying it built a key");
            assert_eq!(kind(&new), kind(&old_order(p, h, *t, seg)), "{name}: the verdict moved");
        }
        assert_eq!(old_machine.key_builds(), 1, "the old order built a key for the wrong digest: the hole this closes");
        // What the pool does let through costs a key, and keeps the old verdict too: a forged
        // output (the STARK refuses it), then the honest proof under the same key.
        assert!(zk.perp_proof_admissible(&output, &hc, 20, &segment, 0));
        let new = zk.verify_perp(&hc, 20, &segment, &output).map(|_| ());
        assert!(new.is_err());
        assert_eq!(kind(&new), kind(&old_order(&output, &hc, 20, &segment)));
        assert_eq!(zk.perp_key_builds(), 1);
        assert!(zk.verify_perp(&hc, 20, &segment, &bytes).is_ok());
        assert!(old_order(&bytes, &hc, 20, &segment).is_ok());
        assert_eq!(zk.perp_key_builds(), 1, "the honest proof reuses the key");
    }

    /// ZKG-1: an output word past 32 bits is refused, never narrowed. `x as u32` of
    /// `2^32 + w` is `w`, so a truncating read would hand back exactly the digest a proof
    /// publishing `w` does — the pruned path (`Ledger::check_bundle_proof`) already refuses the
    /// same record with `BadDigest`.
    #[test]
    fn a_published_output_word_past_32_bits_is_refused_not_truncated() {
        use super::*;
        let mut pvs = vec![0u64; pv::NUM];
        for k in 0..8 {
            pvs[pv::OUT0 + k] = 7 + k as u64;
        }
        let honest = published_digest(&pvs).expect("u32 words");
        assert_eq!(honest, std::array::from_fn(|k| 7 + k as u32));
        pvs[pv::OUT0 + 3] += 1 << 32;
        let got = published_digest(&pvs);
        assert!(
            matches!(got, Err(ConfidentialError::MalformedProof)),
            "a word past u32 read as {got:?}, the honest digest {honest:?}"
        );
        pvs.truncate(pv::OUT0 + 4);
        assert!(matches!(published_digest(&pvs), Err(ConfidentialError::MalformedProof)), "a short vector is refused too");
    }

    /// Split authorisation: the trait's v3 digest is bundle guest v3's own
    /// (`hidden::hidden_bundle_digest_v3` over the core record, `auth_commit` included), the v1
    /// digest ignores `auth_commit`, and `hc_auth` is the auth guest's digest.
    #[test]
    fn the_v3_digest_and_hc_auth_are_the_guests() {
        use super::*;
        let input = BundleDigestInput {
            anchor: [1; 8],
            nullifiers: [[2; 8], [3; 8], [4; 8], [5; 8]],
            commitments: [[6; 8], [7; 8], [8; 8], [9; 8]],
            fee: 10,
            burn_a: 11,
            burn_r: 12,
            burn_asset: 13,
            time: 14,
            auth_commit: [15; 8],
        };
        let ex = ZkExecutor::new(FriProfile::Test);
        let want = crate::hidden::hidden_bundle_digest_v3(&crate::hidden::HiddenDigestInputV3 {
            base: hidden_digest_input(&input),
            auth_commit: [15; 8],
        });
        assert_eq!(ex.bundle_digest_v3(&input), want);
        let mut other = input;
        other.auth_commit[0] ^= 1;
        assert_ne!(ex.bundle_digest_v3(&other), want);
        assert_eq!(ex.bundle_digest(&other), ex.bundle_digest(&input), "v1 does not read auth_commit");
        assert_ne!(ex.bundle_digest(&input), want);
        assert_eq!(ZkExecutor::hc_auth(), crate::guests::auth().digest());
        assert!(!ZkExecutor::known_hc_bundles().contains(&ZkExecutor::hc_auth()), "not a bundle guest");
        assert_eq!(ZkExecutor::auth_heights().2, public::public_log_height(TX_BINDING_WORDS));
        // Core's mirror of the auth tier, which prices the auth proof's gas pin.
        assert_eq!(AUTH_TIER as u8, randprotocol_core::types::AUTH_PROOF_TIER);
        assert_eq!(ex.auth_gas_limit(b"junk"), Err(ConfidentialError::MalformedProof));
        // Junk is refused by the cheap reader, never read as a `c`.
        assert_eq!(ex.auth_proof_digest(b"junk"), Err(ConfidentialError::MalformedProof));
        assert_eq!(ex.verify_auth(&ZkExecutor::hc_auth(), b"junk", &[0; 8]), Err(ConfidentialError::MalformedProof));
    }

    /// RPL-3: `prove_perp` → `verify_perp` round trip on the real executor. The proof verifies
    /// over its own segment and engine only, the decode path agrees and still compares the
    /// segment, and a tier above the section's cap is refused by name before any verification.
    #[test]
    fn rpl3_a_state_proof_verifies_over_its_own_segment_under_the_tier_cap() {
        use super::*;
        use crate::machine::FriProfile;
        let program = crate::guests::fib(10);
        let hc = program.digest();
        let zk = ZkExecutor::new(FriProfile::Test);
        let segment: Vec<u32> = (0..40).collect();
        let (bytes, outputs, tier) = prove_perp(FriProfile::Test, &program, &[], &segment, None).unwrap();
        let outcome = zk.verify_perp(&hc, 20, &segment, &bytes).expect("its own segment");
        assert_eq!((outcome.outputs, outcome.tier), (outputs, tier));
        assert_eq!(zk.decode_perp(&hc, 20, &segment, &bytes), Ok(outcome), "the decode path agrees");
        let public_values = ConfidentialError::InvalidProof(format!("{:?}", crate::machine::VerifyError::PublicValues));
        let mut other = segment.clone();
        other[29] ^= 1;
        assert_eq!(
            zk.verify_perp(&hc, 20, &other, &bytes),
            Err(public_values.clone()),
            "another segment (the fees word)"
        );
        assert_eq!(
            zk.decode_perp(&hc, 20, &other, &bytes),
            Err(public_values.clone()),
            "the decode path compares it too"
        );
        assert_eq!(zk.verify_perp(&hc, 20, &segment[..39], &bytes), Err(public_values), "a shorter segment");
        assert!(zk.verify_perp(&[7; 8], 20, &segment, &bytes).is_err(), "another engine");
        assert_eq!(
            zk.verify_perp(&hc, tier - 1, &segment, &bytes),
            Err(ConfidentialError::CallTierTooHigh { tier, max: tier - 1 }),
            "above the section's cap"
        );
        let (high, _, t) = prove_perp(FriProfile::Test, &program, &[], &segment, Some(12)).unwrap();
        assert_eq!(t, 12, "a pinned tier is the prover's");
        assert_eq!(
            zk.verify_perp(&hc, 10, &segment, &high),
            Err(ConfidentialError::CallTierTooHigh { tier: 12, max: 10 })
        );
        assert!(zk.verify_perp(&hc, 12, &segment, &high).is_ok());
        assert_eq!(zk.verify_perp(&hc, 20, &segment, b"junk"), Err(ConfidentialError::MalformedProof));
    }

    /// Constraint set 9: a modq table is the msauth guest's alone. A bundle, a single-key auth proof
    /// and a call declaring one are refused by header, before any key is built.
    #[test]
    fn a_modq_table_is_refused_on_every_proof_but_msauth() {
        use super::*;
        let ex = ZkExecutor::new(FriProfile::Test);
        let (auth, _, _) = prove_auth(FriProfile::Test, &crate::notes::SpendKey([7; 8]), &[6; 8], &[0; 8], Backend::Cpu).unwrap();
        let mut p = decode_canonical(&auth).unwrap();
        p.modq_log_height = 10;
        let (plh, ilh, pubh) = ZkExecutor::auth_heights();
        match ex.check_decoded(p, plh, ilh, pubh, true, AUTH_TIER) {
            Err(ConfidentialError::InvalidProof(why)) => assert!(why.contains("modq"), "{why}"),
            other => panic!("{:?}", other.map(|_| ())),
        }
        // The bundle's exact pin is the same branch (`pinned_tier` = `BUNDLE_TIER`).
        let mut p = decode_canonical(&auth).unwrap();
        p.modq_log_height = 10;
        p.tier = Tier(BUNDLE_TIER);
        p.mem_log_height = Tier(BUNDLE_TIER).min_mem_log_height();
        assert!(matches!(ex.check_decoded(p, plh, ilh, pubh, true, BUNDLE_TIER), Err(ConfidentialError::InvalidProof(_))));
        // And a call (`exact` false), by its own message.
        let mut p = decode_canonical(&auth).unwrap();
        p.modq_log_height = 10;
        match ex.check_decoded(p, 0, 0, 0, false, 0) {
            Err(ConfidentialError::InvalidProof(why)) => assert!(why.contains("declares no modq table"), "{why}"),
            other => panic!("{:?}", other.map(|_| ())),
        }
        assert_eq!(ex.cached_keys() + ex.cached_bundle_keys() + ex.cached_msauth_keys(), 0);
    }

    /// Spec §3.5 (pre-flight finding 3): the msauth key is single-flight. Eight threads asking for
    /// it at once run one build and all receive the same `Arc`. The builder here is a cheap
    /// tier-10 key standing in for the tier-18 one (`tests/auth_msauth.rs`'s ignored
    /// `measure_the_msauth_verifier_key_build_alone` runs the real build eight-wide).
    #[test]
    fn eight_concurrent_msauth_key_requests_build_once() {
        use super::*;
        let ex = std::sync::Arc::new(ZkExecutor::new(FriProfile::Test));
        let (plh, ilh, pubh) = ZkExecutor::auth_heights();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let keys: Vec<_> = (0..8)
            .map(|_| {
                let (ex, barrier) = (ex.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    ex.msauth_key_with(|| {
                        std::thread::sleep(std::time::Duration::from_millis(50));
                        ex.auth_machine.verifier_key(Tier(AUTH_TIER), plh, ilh, NO_KECCAK, NO_SHA256, pubh)
                    })
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(ex.msauth_key_builds(), 1, "one build for eight callers");
        assert!(keys.iter().all(|k| std::sync::Arc::ptr_eq(k, &keys[0])), "every caller holds the one key");
        assert_eq!(ex.cached_msauth_keys(), 1);
        assert!(ex.msauth_key_ready());
    }
}
